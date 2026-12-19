//! The Hub core (design/hub.md section 4): stores the pushed site, composes each machine's desired
//! state using the same nett-site logic, and notifies node connections when the site changes. The
//! Hub has no key that can sign: each push, and each signed artifact in it, is verified against the
//! trust anchors pinned at link time, which change only by an update the recovery key signed.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use nett_core::id::NodeId;
use nett_mesh::config::DesiredMeshDoc;
use nett_site::state::{Learned, NodeKeys, State};
use nett_site::updates::{LearnedFor, Updates};
use nett_trust::admission::{AdmissionMaterial, AdmissionProof, AdmissionProofDoc};
use nett_trust::anchors::{TrustAnchors, TrustAnchorsDoc};
use nett_trust::release::Version;
use nett_trust::revocation::{Revocation, Revocations};
use nett_trust::signed::{SignedPayload, Signer};
use tokio::sync::{Mutex, Notify, RwLock, mpsc, watch};
use x25519_dalek::StaticSecret;

use crate::db::{Db, DbError};

#[derive(Debug, thiserror::Error)]
pub enum PushError {
    #[error("the Hub is not linked to a site yet")]
    NotLinked,
    #[error("{0}")]
    Rejected(String),
    /// The push did not start from the Hub's current revision.
    #[error("the site changed since this computer fetched it: the Hub holds revision {revision}")]
    Stale { revision: u64 },
    #[error(transparent)]
    Db(#[from] DbError),
}

/// What a signing computer pushes (design/hub.md section 4).
pub enum Push {
    /// The bytes of the site state and the `site_state` signature over them.
    Signed {
        bytes: Vec<u8>,
        signature: SignedPayload,
    },
    /// A site state from a release before signatures: taken only while the trust anchors name no
    /// signer.
    Unsigned(Box<State>),
}

/// A verified signed push, to store as it arrived.
struct SignedPush {
    text: String,
    signature: String,
    revision: u64,
    signer: Signer,
}

/// The current site: generation, site state, and the composed desired state of each machine (the
/// content of the mesh partition).
pub struct Site {
    pub generation: u64,
    pub state: State,
    pub desired: HashMap<NodeId, Desired>,
    /// A machine's identity public key → node ID: used to recognize a node when it connects.
    pub by_identity: HashMap<[u8; 32], NodeId>,
    pub revoked: HashSet<NodeId>,
}

/// A machine's desired state as the `mesh` partition carries it.
pub struct Desired {
    full: Vec<u8>,
    /// The same without device links, when it has any: a release before [`DEVICE_LINKS_SINCE`]
    /// refuses a document with a field it does not know (design/devices.md section 9).
    without_device_links: Option<Vec<u8>>,
}

/// The first release that knows the links of devices.
const DEVICE_LINKS_SINCE: Version = Version {
    major: 0,
    minor: 16,
    patch: 0,
};

impl Desired {
    /// The document for a node that runs `version`. A development build carries the version of the
    /// release before it, as the Hub built with it does.
    pub fn for_version(&self, version: &str) -> &[u8] {
        let knows_links = version == env!("CARGO_PKG_VERSION")
            || version
                .parse::<Version>()
                .is_ok_and(|v| v >= DEVICE_LINKS_SINCE);
        match &self.without_device_links {
            Some(plain) if !knows_links => plain,
            _ => &self.full,
        }
    }
}

impl Site {
    fn build(generation: u64, state: State) -> Result<Self, String> {
        let mut desired = HashMap::new();
        let mut by_identity = HashMap::new();
        for (name, m) in &state.machines {
            if let Some(doc) =
                nett_site::compose::desired(&state, name).map_err(|e| e.to_string())?
            {
                let bytes =
                    |doc: &DesiredMeshDoc| serde_json::to_vec(doc).map_err(|e| e.to_string());
                let documents = Desired {
                    full: bytes(&doc)?,
                    without_device_links: doc
                        .without_device_links()
                        .as_ref()
                        .map(bytes)
                        .transpose()?,
                };
                desired.insert(m.node_id.clone(), documents);
            }
            if let Some(keys) = m.keys {
                by_identity.insert(*keys.identity.as_bytes(), m.node_id.clone());
            }
        }
        let revoked = state.revoked.iter().map(|r| r.node_id.clone()).collect();
        Ok(Self {
            generation,
            state,
            desired,
            by_identity,
            revoked,
        })
    }
}

pub struct Hub {
    pub db: Db,
    pub key: StaticSecret,
    pub url: String,
    site: RwLock<Option<Arc<Site>>>,
    changes: watch::Sender<u64>,
    /// The current connection of each machine: a new connection replaces the old one.
    live: Mutex<HashMap<NodeId, Live>>,
    /// The open live views, and what the machines send them (design/top.md section 6).
    pub views: crate::live::LiveViews,
    /// The latest release (design/release.md section 7), sent as the `release` partition to the
    /// machines approved for it (ADR 0027).
    release: watch::Sender<Option<Arc<Release>>>,
    /// The programs of that release, which nodes fetch over their session (ADR 0025); only with a
    /// data directory.
    pub mirror: Option<crate::mirror::Mirror>,
    /// Node connections and handshakes in progress (protocol.md section 11).
    pub connections: Arc<tokio::sync::Semaphore>,
    pub handshakes: Arc<tokio::sync::Semaphore>,
    /// Link requests being read (protocol.md section 11).
    pub links: tokio::sync::Semaphore,
    /// Set when the Hub stops: every node session then says goodbye and ends.
    stopping: watch::Sender<bool>,
    /// Where the database snapshot for a backup is made; no backups without it.
    data: Option<std::path::PathBuf>,
    /// The latest sealed backup (design/hub.md section 8.2).
    backup: Mutex<Option<Backup>>,
    /// The Hub's own program in its data directory, which it upgrades (ADR 0026).
    pub upgrade: Option<Arc<nett_node::launch::Staged>>,
    /// Notified when a node session starts: the Hub's new version has settled once one has.
    sessions: Notify,
    /// Why the Hub's own program of a higher release could not be placed for its upgrade yet.
    upgrade_waiting: std::sync::Mutex<Option<String>>,
    /// The approved upgrade of the Hub, its program waiting in the data directory: the Hub stops
    /// and runs it (design/release.md section 7).
    upgrade_ready: watch::Sender<Option<SelfUpgrade>>,
}

/// A release the Hub holds: the manifest as fetched, already checked.
#[derive(Debug)]
pub struct Release {
    pub version: Version,
    pub manifest: nett_trust::release::Manifest,
    pub bytes: Vec<u8>,
}

/// The release the Hub upgrades itself to (design/release.md section 7).
#[derive(Debug, Clone)]
pub struct SelfUpgrade {
    pub version: Version,
    /// The release signature of the Hub's program, kept next to it.
    pub minisig: String,
}

/// A sealed backup of the Hub (design/hub.md section 8.2).
#[derive(Debug, Clone)]
pub struct Backup {
    pub sha256: [u8; 32],
    pub sealed: Arc<Vec<u8>>,
    /// The site's generation and backup key when it was made, and when.
    generation: u64,
    recipient: nett_trust::keys::X25519PublicKey,
    pub made_at: i64,
}

/// What a backup holds, before it is sealed: the Hub identity key and a copy of the database.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupBundle {
    pub v: u32,
    pub made_at: i64,
    #[serde(with = "nett_trust::encoding::b64_fixed")]
    pub hub_key: [u8; 32],
    #[serde(with = "nett_trust::encoding::b64")]
    pub db: Vec<u8>,
}

/// A backup is made again when the site changed, or after this long.
const BACKUP_AGE_SECS: i64 = 24 * 3600;

/// A machine's current connection: how to end it, and its queue of switch messages from its peers.
struct Live {
    replaced: Arc<Notify>,
    switches: mpsc::Sender<(NodeId, Vec<u8>)>,
}

/// Switch messages queued for one node (protocol.md section 11).
pub const SWITCH_QUEUE: usize = 16;

/// Node connections at a time: the site's member limit (protocol.md section 11).
pub const MAX_CONNECTIONS: usize = nett_mesh::config::MAX_MEMBERS;
/// Handshakes in progress at a time.
pub const MAX_HANDSHAKES: usize = 16;
/// Link requests read at a time: anyone who reaches the Hub can send one, and a site links once.
pub const MAX_LINK_REQUESTS: usize = 4;

/// The reason an enrollment is rejected, told to that machine as is (protocol.md section 4.3).
#[derive(Debug, thiserror::Error)]
pub enum EnrollError {
    #[error("{0}")]
    Refused(String),
    #[error(transparent)]
    Db(#[from] DbError),
}

impl Hub {
    /// Loads the Hub. With a data directory it makes backups there (design/hub.md section 8.2) and
    /// keeps the programs of the current release, verified with `release_keys`.
    pub async fn load(
        db: Db,
        key: StaticSecret,
        url: String,
        data: Option<std::path::PathBuf>,
        release_keys: nett_trust::release::ReleaseKeys,
        upgrade: Option<nett_node::launch::Staged>,
    ) -> Result<Arc<Self>, String> {
        let site = match db.site().await.map_err(|e| e.to_string())? {
            Some(row) => {
                let state = State::from_json(row.state.as_bytes()).map_err(|e| e.to_string())?;
                Some(Arc::new(Site::build(
                    row.generation.try_into().unwrap_or(0),
                    state,
                )?))
            }
            None => None,
        };
        let generation = site.as_ref().map_or(0, |s| s.generation);
        Ok(Arc::new(Self {
            db,
            key,
            url,
            site: RwLock::new(site),
            changes: watch::channel(generation).0,
            live: Mutex::new(HashMap::new()),
            views: crate::live::LiveViews::default(),
            release: watch::channel(None).0,
            mirror: data
                .as_deref()
                .map(|d| crate::mirror::Mirror::new(d, release_keys)),
            connections: Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS)),
            handshakes: Arc::new(tokio::sync::Semaphore::new(MAX_HANDSHAKES)),
            links: tokio::sync::Semaphore::new(MAX_LINK_REQUESTS),
            stopping: watch::channel(false).0,
            data,
            backup: Mutex::new(None),
            upgrade: upgrade.map(Arc::new),
            sessions: Notify::new(),
            upgrade_waiting: std::sync::Mutex::new(None),
            upgrade_ready: watch::channel(None).0,
        }))
    }

    /// Completes once a node session has started since the Hub started.
    pub async fn first_session(&self) {
        self.sessions.notified().await;
    }

    /// The backup made last, without making a new one.
    pub async fn latest_backup(&self) -> Option<Backup> {
        self.backup.lock().await.clone()
    }

    /// The latest sealed backup, made now when the site changed since the last one or it is a day old;
    /// `None` when the site has no backup key yet or the Hub keeps no data directory.
    pub async fn backup(&self) -> Result<Option<Backup>, String> {
        let (Some(site), Some(dir)) = (self.site().await, self.data.as_ref()) else {
            return Ok(None);
        };
        let Some(recipient) = site.state.backup_key else {
            return Ok(None);
        };
        let now = crate::now();
        let mut cached = self.backup.lock().await;
        if let Some(b) = cached.as_ref()
            && b.generation == site.generation
            && b.recipient == recipient
            && now - b.made_at < BACKUP_AGE_SECS
        {
            return Ok(Some(b.clone()));
        }
        let tag: [u8; 8] =
            crate::random().map_err(|_| "the system random number generator failed")?;
        let tmp = dir.join(format!("backup-{}.db", u64::from_be_bytes(tag)));
        let _ = tokio::fs::remove_file(&tmp).await;
        self.db.snapshot(&tmp).await.map_err(|e| e.to_string())?;
        let db = tokio::fs::read(&tmp).await;
        let _ = tokio::fs::remove_file(&tmp).await;
        let db = db.map_err(|e| format!("reading the database copy: {e}"))?;
        let bundle = zeroize::Zeroizing::new(
            serde_json::to_vec(&BackupBundle {
                v: 1,
                made_at: now,
                hub_key: self.key.to_bytes(),
                db,
            })
            .map_err(|e| e.to_string())?,
        );
        let sealed = nett_trust::backup::seal(&recipient, &bundle).map_err(|e| e.to_string())?;
        let mut sha256 = [0u8; 32];
        sha256.copy_from_slice(&crate::sha256(&sealed));
        let backup = Backup {
            sha256,
            sealed: Arc::new(sealed),
            generation: site.generation,
            recipient,
            made_at: now,
        };
        tracing::info!(bytes = backup.sealed.len(), "Hub backup made");
        *cached = Some(backup.clone());
        Ok(Some(backup))
    }

    /// The latest release the Hub holds.
    pub fn release(&self) -> Option<Arc<Release>> {
        self.release.borrow().clone()
    }

    pub fn subscribe_release(&self) -> watch::Receiver<Option<Arc<Release>>> {
        self.release.subscribe()
    }

    /// The release to send node `node`: the one the Hub holds, when the user approved this
    /// machine's upgrade to its version (ADR 0027), and the Hub is not about to upgrade itself to
    /// it first.
    pub async fn release_for(&self, node: &NodeId) -> Option<Arc<Release>> {
        let release = self.release()?;
        let site = self.site().await?;
        let approved = site.state.by_id(node)?.upgrade_to?;
        (approved >= release.version && !self.hub_upgrade_pending(&site.state, &release))
            .then_some(release)
    }

    /// Whether the user approved the Hub's upgrade to `release` and the Hub has not made it yet: it
    /// upgrades before the machines approved with it. A release without a program the Hub can run,
    /// and one that failed before, leave the machines to go ahead.
    fn hub_upgrade_pending(&self, state: &State, release: &Release) -> bool {
        let Some(staged) = &self.upgrade else {
            return false;
        };
        let version = release.version.to_string();
        release.version > staged.current
            && state.hub_upgrade_to.is_some_and(|v| v >= release.version)
            && release.manifest.programs.contains_key(&staged.target)
            && !self
                .mirror
                .as_ref()
                .is_some_and(|m| m.refused(&version, &staged.target))
            && nett_node::upgrade_state::failure(&staged.dir, release.version).is_none()
    }

    /// The approved upgrade of the Hub, once its program waits in the data directory.
    pub fn upgrade_ready(&self) -> watch::Receiver<Option<SelfUpgrade>> {
        self.upgrade_ready.subscribe()
    }

    /// Takes a newly fetched release manifest: holds its programs first, so that machines find
    /// them when they learn of the release, keeps it as the release the Hub holds, and readies the
    /// Hub's own upgrade when the user approved it. Returns why each program not held could not
    /// be, and why the Hub's program could not be placed; they are tried again when it is taken
    /// again.
    pub async fn take_release(&self, bytes: Vec<u8>) -> Result<Vec<String>, String> {
        let manifest = nett_trust::release::Manifest::parse(&bytes).map_err(|e| e.to_string())?;
        let version = manifest.version().map_err(|e| e.to_string())?;
        let mut missing = match &self.mirror {
            Some(mirror) => mirror.update(&manifest).await,
            None => Vec::new(),
        };
        self.release.send_if_modified(|current| {
            if current.as_ref().is_some_and(|r| r.bytes == bytes) {
                return false;
            }
            *current = Some(Arc::new(Release {
                version,
                manifest,
                bytes,
            }));
            true
        });
        missing.extend(self.consider_upgrade().await);
        Ok(missing)
    }

    /// Readies the Hub's upgrade when the user approved it for the release the Hub holds; returns
    /// why it could not be, for trying again.
    pub async fn consider_upgrade(&self) -> Option<String> {
        if self.upgrade_ready.borrow().is_some() {
            return None;
        }
        let (Some(release), Some(site)) = (self.release(), self.site().await) else {
            return None;
        };
        if !self.hub_upgrade_pending(&site.state, &release) {
            return None;
        }
        let readied = self.ready_upgrade(&release).await;
        *self
            .upgrade_waiting
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = readied.as_ref().err().cloned();
        match readied {
            Ok(Some(upgrade)) => {
                self.upgrade_ready.send_replace(Some(upgrade));
                None
            }
            Ok(None) => None,
            Err(reason) => Some(reason),
        }
    }

    /// Copies the Hub's own verified program of a higher release from the mirror to where the
    /// upgrade places it from (design/release.md section 7), unless that version failed before.
    /// `Err` says why it could not be copied; it is tried again.
    async fn ready_upgrade(&self, release: &Release) -> Result<Option<SelfUpgrade>, String> {
        let (Some(staged), Some(mirror)) = (self.upgrade.as_ref(), self.mirror.as_ref()) else {
            return Ok(None);
        };
        let version = release.version;
        let Some(program) = release.manifest.programs.get(&staged.target) else {
            return Ok(None);
        };
        let Some(held) = mirror.get(&version.to_string(), &staged.target) else {
            return Err(format!("{version}: the Hub's program is not fetched yet"));
        };
        let incoming = staged.incoming();
        let copied = tokio::task::spawn_blocking(move || {
            std::fs::remove_file(&incoming).ok();
            std::fs::copy(&held.path, &incoming).map_err(|e| {
                format!(
                    "copying {} to {}: {e}",
                    held.path.display(),
                    incoming.display()
                )
            })
        })
        .await
        .map_err(|e| e.to_string())
        .and_then(|copied| copied);
        if let Err(error) = copied {
            tracing::warn!(%version, %error, "readying the Hub's upgrade; trying again later");
            return Err(format!("{version}: not placed yet ({error})"));
        }
        tracing::info!(%version, "the Hub upgrades itself, as approved, before the machines");
        Ok(Some(SelfUpgrade {
            version,
            minisig: program.minisig.clone(),
        }))
    }

    /// The Hub's last upgrade that was not installed or was rolled back, with why, or why the
    /// program of a higher release could not be placed yet.
    pub fn upgrade_problem(&self) -> Option<String> {
        let staged = self.upgrade.as_ref()?;
        let failed = nett_node::upgrade_state::last_failure(&staged.dir)
            .filter(|(version, _)| *version > staged.current)
            .map(|(version, reason)| format!("{version}: {reason}"));
        failed.or_else(|| {
            self.upgrade_waiting
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        })
    }

    pub async fn site(&self) -> Option<Arc<Site>> {
        self.site.read().await.clone()
    }

    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.changes.subscribe()
    }

    /// Registers a node connection and returns the notification for when it is replaced, and the
    /// switch messages its peers send it; the same machine's previous connection ends with it.
    pub async fn connected(
        &self,
        node: &NodeId,
    ) -> (Arc<Notify>, mpsc::Receiver<(NodeId, Vec<u8>)>) {
        let replaced = Arc::new(Notify::new());
        let (switches, rx) = mpsc::channel(SWITCH_QUEUE);
        let live = Live {
            replaced: replaced.clone(),
            switches,
        };
        if let Some(old) = self.live.lock().await.insert(node.clone(), live) {
            old.replaced.notify_one();
        }
        self.sessions.notify_one();
        (replaced, rx)
    }

    /// Completes once the Hub is stopping.
    pub async fn stopping(&self) {
        // The sender lives as long as the Hub, so this waits for the value alone
        let _ = self.stopping.subscribe().wait_for(|s| *s).await;
    }

    /// Ends every node session with a `Goodbye` (protocol.md section 5), and waits at most `grace`
    /// until each has recorded when its machine was last seen and the disconnection.
    pub async fn shut_down(&self, grace: std::time::Duration) {
        self.stopping.send_replace(true);
        // A session holds its connection permit until it has finished recording
        let all = u32::try_from(MAX_CONNECTIONS).expect("the connection limit fits in u32");
        if tokio::time::timeout(grace, self.connections.acquire_many(all))
            .await
            .is_err()
        {
            tracing::warn!("node sessions were still ending when the Hub stopped");
        }
    }

    pub async fn disconnected(&self, node: &NodeId, notify: &Arc<Notify>) {
        let mut live = self.live.lock().await;
        if live
            .get(node)
            .is_some_and(|l| Arc::ptr_eq(&l.replaced, notify))
        {
            live.remove(node);
        }
    }

    /// Passes a switch message from `from` to `to` (design/mesh.md section 8.4): only between two
    /// members the site connects, only to a node connected now, and never queued beyond
    /// [`SWITCH_QUEUE`]. Returns whether it was passed on.
    pub async fn path_switch(&self, from: &NodeId, to: &NodeId, message: Vec<u8>) -> bool {
        let Some(site) = self.site().await else {
            return false;
        };
        let pair = if from < to {
            (from.clone(), to.clone())
        } else {
            (to.clone(), from.clone())
        };
        if !nett_site::compose::connections(&site.state).contains(&pair) {
            return false;
        }
        let live = self.live.lock().await;
        live.get(to)
            .is_some_and(|l| l.switches.try_send((from.clone(), message)).is_ok())
    }

    /// The name the site gives the machine with this node ID.
    pub async fn machine_name(&self, node: &NodeId) -> Option<String> {
        let site = self.site().await?;
        site.state
            .machines
            .iter()
            .find(|(_, m)| m.node_id == *node)
            .map(|(name, _)| name.to_string())
    }

    pub async fn online(&self) -> HashSet<NodeId> {
        self.live.lock().await.keys().cloned().collect()
    }

    async fn anchors(&self) -> Result<TrustAnchorsDoc, PushError> {
        let hub = self.db.hub().await?.ok_or(PushError::NotLinked)?;
        let anchors_json = hub.trust_anchors.ok_or(PushError::NotLinked)?;
        serde_json::from_str(&anchors_json)
            .map_err(|e| PushError::Rejected(format!("stored trust anchors: {e}")))
    }

    /// Events that happen on the Hub side and that the site has not yet fetched (design/hub.md
    /// section 4).
    pub async fn updates(&self) -> Result<Updates, PushError> {
        let mut updates = Updates::default();
        for row in self.db.updates().await? {
            if let Some(json) = &row.enrolled {
                updates.enrolled.push(
                    serde_json::from_str::<AdmissionMaterial>(json).map_err(|e| {
                        PushError::Rejected(format!("stored admission material: {e}"))
                    })?,
                );
            }
            if row.left_at.is_some()
                && let Ok(node) = row.node_id.parse::<NodeId>()
            {
                updates.left.push(node);
            }
        }
        for row in self.db.nodes().await? {
            if let (Some(json), Ok(node_id)) = (&row.learned, row.node_id.parse::<NodeId>())
                && let Ok(learned) = serde_json::from_str::<Learned>(json)
            {
                updates.learned.push(LearnedFor { node_id, learned });
            }
        }
        Ok(updates)
    }

    /// Accepts a pushed site state (design/hub.md section 4): a key in its trust anchors signed it
    /// as the revision after the Hub's, and those anchors are the Hub's or follow from them by an
    /// update; then apply what happened on the Hub side, and verify the signed artifacts one by
    /// one: a version lower than the stored one, or the same version as the stored one with
    /// different content, is rejected as a whole; a revoked machine cannot be restored. Returns
    /// the generation.
    pub async fn push(&self, push: Push, token_id: &str, now: i64) -> Result<u64, PushError> {
        let held = self.anchors().await?;
        let mut current = self.site.write().await;
        let row = self.db.site().await?;
        let (pushed, signed) = match push {
            Push::Signed { bytes, signature } => {
                let verified = nett_site::pushed::verify(&bytes, &signature)
                    .and_then(|v| nett_site::pushed::follows(&held, &v.state).map(|()| v))
                    .map_err(|e| PushError::Rejected(e.to_string()))?;
                let revision = row
                    .as_ref()
                    .and_then(|r| r.revision)
                    .map_or(0, |r| u64::try_from(r).unwrap_or(0));
                // The same push again, after its reply was lost
                if let (Some(row), Some(site)) = (&row, current.as_ref())
                    && verified.revision == revision
                    && row.pushed.as_deref().map(str::as_bytes) == Some(&bytes[..])
                {
                    return Ok(site.generation);
                }
                let restored = row.as_ref().is_some_and(|r| r.restored);
                if verified.revision != revision + 1 && !(restored && verified.revision > revision)
                {
                    return Err(PushError::Stale { revision });
                }
                let text = String::from_utf8(bytes)
                    .map_err(|_| PushError::Rejected("the site state is not UTF-8".into()))?;
                let signature = serde_json::to_string(&signature)
                    .map_err(|e| PushError::Rejected(e.to_string()))?;
                let signed = SignedPush {
                    text,
                    signature,
                    revision: verified.revision,
                    signer: verified.signer,
                };
                (verified.state, Some(signed))
            }
            Push::Unsigned(state) => {
                let state = *state;
                if !held.signers.is_empty() {
                    return Err(PushError::Rejected(
                        "this site has signing computers, so each push carries its signature: \
                         upgrade nett on this computer"
                            .into(),
                    ));
                }
                (state, None)
            }
        };
        // Events already contained in the pushed state are no longer kept
        for row in self.db.updates().await? {
            let machine = row
                .node_id
                .parse::<NodeId>()
                .ok()
                .and_then(|id| pushed.by_id(&id).cloned());
            let enrolled = row.enrolled.is_some()
                && machine.as_ref().is_none_or(|m| {
                    m.keys.is_some_and(|k| {
                        serde_json::from_str::<AdmissionMaterial>(
                            row.enrolled.as_deref().unwrap_or(""),
                        )
                        .ok()
                        .and_then(|a| proof_keys(&a))
                        .is_some_and(|keys| keys == k)
                    })
                });
            let left = row.left_at.is_some() && machine.is_none();
            if enrolled || left {
                self.db.acknowledge(&row.node_id, enrolled, left).await?;
            }
        }
        let mut state = pushed;
        self.updates()
            .await?
            .apply(&mut state)
            .map_err(|e| PushError::Rejected(e.to_string()))?;
        // The same site pushed again by a release before signatures (for example no reply was
        // received after the last push): the generation does not change and machines do not need
        // to apply again
        if signed.is_none()
            && let Some(site) = current.as_ref()
            && site.state == state
        {
            return Ok(site.generation);
        }
        verify(&held, current.as_ref().map(|s| &s.state), &state).map_err(PushError::Rejected)?;
        let generation = self
            .commit_push(&mut current, state, signed.as_ref(), &held, token_id, now)
            .await?;
        drop(current);
        // The token issued at link time belongs to the signer whose key signs a push made with it
        if let Some(SignedPush {
            signer: Signer::SigningKey(id),
            ..
        }) = &signed
        {
            self.db.bind_token(token_id, id.as_str()).await?;
        }
        // The push may approve the Hub's upgrade (ADR 0027)
        if let Some(reason) = self.consider_upgrade().await {
            tracing::warn!(%reason, "readying the Hub's upgrade; trying again with the next check of the release");
        }
        Ok(generation)
    }

    /// Saves with a new generation and distributes it.
    /// Stores a push: the generation goes up only when the state the machines get changed.
    async fn commit_push(
        &self,
        current: &mut Option<Arc<Site>>,
        state: State,
        signed: Option<&SignedPush>,
        held: &TrustAnchorsDoc,
        token_id: &str,
        now: i64,
    ) -> Result<u64, PushError> {
        let unchanged = current
            .as_ref()
            .filter(|s| s.state == state)
            .map(|s| s.generation);
        let generation =
            unchanged.unwrap_or_else(|| current.as_ref().map_or(0, |s| s.generation) + 1);
        let json = serde_json::to_string(&state).map_err(|e| PushError::Rejected(e.to_string()))?;
        let anchors = if state.trust_anchors == *held {
            None
        } else {
            Some(
                serde_json::to_string(&state.trust_anchors)
                    .map_err(|e| PushError::Rejected(e.to_string()))?,
            )
        };
        let signers: Vec<String> = state
            .trust_anchors
            .signers
            .iter()
            .map(|s| s.id.to_string())
            .collect();
        let revision = signed.map(|s| i64::try_from(s.revision).unwrap_or(i64::MAX));
        let push = signed
            .zip(revision)
            .map(|(s, revision)| crate::db::PushRow {
                pushed: &s.text,
                signature: &s.signature,
                revision,
            });
        let site = match unchanged {
            Some(_) => None,
            None => Some(Site::build(generation, state).map_err(PushError::Rejected)?),
        };
        self.db
            .put_push(
                i64::try_from(generation).unwrap_or(i64::MAX),
                &json,
                now,
                push.as_ref(),
                anchors.as_deref().map(|a| (a, &signers[..])),
                token_id,
            )
            .await?;
        if anchors.is_some() {
            tracing::info!(signers = signers.len(), "trust anchors updated");
        }
        let Some(site) = site else {
            return Ok(generation);
        };
        let keep: Vec<String> = site
            .state
            .machines
            .values()
            .map(|m| m.node_id.to_string())
            .collect();
        self.db.prune(&keep).await?;
        *current = Some(Arc::new(site));
        self.changes.send_replace(generation);
        Ok(generation)
    }

    async fn commit(
        &self,
        current: &mut Option<Arc<Site>>,
        state: State,
        now: i64,
    ) -> Result<u64, PushError> {
        let generation = current.as_ref().map_or(0, |s| s.generation) + 1;
        let site = Site::build(generation, state).map_err(PushError::Rejected)?;
        let json =
            serde_json::to_string(&site.state).map_err(|e| PushError::Rejected(e.to_string()))?;
        self.db
            .put_site(i64::try_from(generation).unwrap_or(i64::MAX), &json, now)
            .await?;
        let keep: Vec<String> = site
            .state
            .machines
            .values()
            .map(|m| m.node_id.to_string())
            .collect();
        self.db.prune(&keep).await?;
        *current = Some(Arc::new(site));
        self.changes.send_replace(generation);
        Ok(generation)
    }

    /// Applies a Hub-side event to the current site; when the site changes as a result, a new
    /// generation is distributed.
    async fn apply(&self, updates: &Updates, now: i64) -> Result<(), PushError> {
        let anchors = self.anchors().await?;
        let mut current = self.site.write().await;
        self.apply_locked(&mut current, &anchors, updates, now)
            .await
    }

    async fn apply_locked(
        &self,
        current: &mut Option<Arc<Site>>,
        anchors: &TrustAnchorsDoc,
        updates: &Updates,
        now: i64,
    ) -> Result<(), PushError> {
        let Some(site) = current.as_ref() else {
            return Ok(());
        };
        let mut state = site.state.clone();
        updates
            .apply(&mut state)
            .map_err(|e| PushError::Rejected(e.to_string()))?;
        if state == site.state {
            return Ok(());
        }
        verify(anchors, Some(&site.state), &state).map_err(PushError::Rejected)?;
        self.commit(current, state, now).await.map(|_| ())
    }

    /// A new machine joins (design/hub.md section 6): the machine with this node ID in the site is
    /// waiting to join, the token has not expired, and the admission
    /// proof verifies with the enrollment public key in its node policy, and the identity public key in
    /// the proof is the one used for the handshake.
    pub async fn enroll(
        &self,
        node_id: &str,
        identity: &[u8; 32],
        proof: &[u8],
        now: i64,
    ) -> Result<NodeId, EnrollError> {
        let refuse = |m: String| EnrollError::Refused(m);
        let proof: AdmissionProof = serde_json::from_slice(proof)
            .map_err(|_| refuse("the admission proof is not valid".into()))?;
        let node: NodeId = node_id
            .parse()
            .map_err(|_| refuse("the node ID is not valid".into()))?;
        let anchors = self.anchors().await.map_err(|e| match e {
            PushError::Db(e) => EnrollError::Db(e),
            other => refuse(other.to_string()),
        })?;
        // The check and the save are under the same lock: when two machines use the same token at
        // once only one succeeds
        let mut current = self.site.write().await;
        let site = current
            .clone()
            .ok_or_else(|| refuse("this Hub has no site yet".into()))?;
        let name = site
            .state
            .name_of(&node)
            .ok_or_else(|| refuse("this machine is not in the site".into()))?;
        let m = site
            .state
            .machine(name)
            .map_err(|e| refuse(e.to_string()))?;
        if m.keys.is_some() {
            return Err(refuse(format!(
                "`{name}` has already joined with another machine; on the computer that holds the \
                 site, `nett site remove {name}` and add it again"
            )));
        }
        let pending = m
            .enrollment
            .as_ref()
            .ok_or_else(|| refuse(format!("`{name}` is not waiting to join")))?;
        if now > pending.expires_at {
            return Err(refuse(format!(
                "the token for `{name}` expired; `nett site invite {name}` prints a new one"
            )));
        }
        let policy = pending
            .policy
            .as_ref()
            .ok_or_else(|| refuse(format!("`{name}` has no signed node policy yet")))?;
        let material = AdmissionMaterial {
            policy: policy.signed.clone(),
            proof,
        };
        // The handshake's identity public key is the one in the proof: even if the token falls into
        // someone else's hands, it cannot impersonate any identity other than this machine's
        if proof_keys(&material).is_none_or(|k| k.identity.as_bytes() != identity) {
            return Err(refuse(
                "the admission proof is not for the identity key of this connection".into(),
            ));
        }
        let mut check = site.state.clone();
        nett_site::updates::record_enrollment(&mut check, &material)
            .map_err(|e| refuse(e.to_string()))?;
        let json = serde_json::to_string(&material).map_err(|e| refuse(e.to_string()))?;
        self.db.put_enrolled(node.as_str(), &json).await?;
        let updates = Updates {
            enrolled: vec![material],
            ..Updates::default()
        };
        self.apply_locked(&mut current, &anchors, &updates, now)
            .await
            .map_err(|e| match e {
                PushError::Db(e) => EnrollError::Db(e),
                other => refuse(other.to_string()),
            })?;
        tracing::info!(node_id = %node, machine = %name, "machine joined");
        self.event(&node, "joined", &format!("as {name}")).await;
        Ok(node)
    }

    /// A machine leaves on its own (`nett leave`, auth.md section 8.3): lowers privileges,
    /// effective immediately.
    pub async fn leave(&self, node: &NodeId, now: i64) -> Result<(), PushError> {
        self.db.put_left(node.as_str(), now).await?;
        let updates = Updates {
            left: vec![node.clone()],
            ..Updates::default()
        };
        self.apply(&updates, now).await?;
        tracing::info!(node_id = %node, "machine left");
        self.event(node, "left", "nett leave on the machine").await;
        Ok(())
    }

    /// Records an event of a machine (design/hub.md section 8); a failure is logged, not fatal.
    pub async fn event(&self, node: &NodeId, kind: &str, detail: &str) {
        if let Err(e) = self
            .db
            .add_event(node.as_str(), crate::now(), kind, detail)
            .await
        {
            tracing::warn!(node_id = %node, error = %e, "recording an event");
        }
    }

    /// Changes what the Hub learned about a machine, starting from what it knows now.
    pub async fn learn(
        &self,
        node: &NodeId,
        change: impl FnOnce(&mut Learned),
        now: i64,
    ) -> Result<(), PushError> {
        let mut learned = self
            .site()
            .await
            .and_then(|s| s.state.by_id(node).map(|m| m.learned.clone()))
            .unwrap_or_default();
        change(&mut learned);
        self.learned(node, learned, now).await
    }

    /// Records what the Hub learned about a machine: its public address, and the fingerprint of its
    /// relay's certificate (design/hub.md section 5); when it changes, a new generation is
    /// distributed.
    pub async fn learned(
        &self,
        node: &NodeId,
        learned: Learned,
        now: i64,
    ) -> Result<(), PushError> {
        let unchanged = self
            .site()
            .await
            .and_then(|s| s.state.by_id(node).map(|m| m.learned == learned))
            .unwrap_or(true);
        if unchanged {
            return Ok(());
        }
        let json =
            serde_json::to_string(&learned).map_err(|e| PushError::Rejected(e.to_string()))?;
        self.db.set_learned(node.as_str(), &json).await?;
        let updates = Updates {
            learned: vec![LearnedFor {
                node_id: node.clone(),
                learned,
            }],
            ..Updates::default()
        };
        self.apply(&updates, now).await
    }
}

/// The public key in the admission proof (the signature is not verified: verification is in
/// `record_enrollment`).
fn proof_keys(material: &AdmissionMaterial) -> Option<NodeKeys> {
    let value = nett_trust::canonical::parse_canonical(&material.proof.payload).ok()?;
    let doc: AdmissionProofDoc = serde::Deserialize::deserialize(&value).ok()?;
    Some(NodeKeys {
        mesh: doc.mesh_public_key,
        identity: doc.identity_public_key,
    })
}

/// Whether a pushed site state can be accepted: its trust anchors are the ones the Hub holds, or
/// the update in it makes them from those (design/auth.md section 11.2), and every signed artifact
/// in it verifies against them.
pub fn verify(anchors: &TrustAnchorsDoc, old: Option<&State>, new: &State) -> Result<(), String> {
    nett_site::pushed::follows(anchors, new).map_err(|e| e.to_string())?;
    new.check().map_err(|e| e.to_string())?;
    let trusted = TrustAnchors::from_doc(&new.trust_anchors).map_err(|e| e.to_string())?;
    let mut revocations = Revocations::default();
    for r in &new.revoked {
        revocations.apply(&Revocation::Node {
            node_id: r.node_id.clone(),
        });
    }
    for (name, m) in &new.machines {
        let Some(policy) = &m.policy else {
            continue;
        };
        let member = nett_trust::admission::admit(&policy.material, &trusted, &revocations)
            .map_err(|e| format!("machine `{name}`: {e}"))?;
        if member.node_id != m.node_id || member.policy_version != policy.version {
            return Err(format!(
                "machine `{name}`: the signed policy is for another node or version"
            ));
        }
        if let Some(keys) = m.keys
            && (member.mesh_public_key != keys.mesh || member.identity_public_key != keys.identity)
        {
            return Err(format!(
                "machine `{name}`: the signed keys differ from the machine's"
            ));
        }
        if let Some(routes) = &m.routes_signed {
            routes
                .signed
                .verify(&trusted)
                .map_err(|e| format!("machine `{name}`: advertised routes: {e}"))?;
        }
    }
    for r in &new.revoked_credentials {
        revocations.apply(&Revocation::DeviceCredential {
            credential_id: r.credential_id.clone(),
        });
    }
    for (name, d) in &new.devices {
        let Some(signed) = &d.credential.signed else {
            return Err(format!("device `{name}`: the credential is not signed"));
        };
        let verified = signed
            .verify(&trusted)
            .map_err(|e| format!("device `{name}`: {e}"))?;
        let mut credentials = verified.payload.device_credentials();
        let matches = match (credentials.next(), credentials.next()) {
            (Some((_, c)), None) => {
                c.device_id == d.device_id
                    && c.credential_id == d.credential.id
                    && c.public_key == d.credential.public_key
                    && c.addresses == d.credential.addresses
            }
            _ => false,
        };
        if !matches {
            return Err(format!(
                "device `{name}`: the signed credential differs from the device's"
            ));
        }
        if revocations.is_credential_revoked(&d.credential.id) {
            return Err(format!("device `{name}`: its credential is revoked"));
        }
    }
    if let Some(rules) = &new.access_rules {
        let verified = rules
            .signed
            .verify(&trusted)
            .map_err(|e| format!("access rules: {e}"))?;
        let (_, set) = verified
            .payload
            .access_rule_set()
            .ok_or("access rules: the signed payload carries no rule set")?;
        if set.version != rules.version {
            return Err("access rules: the signed version differs from the site's".into());
        }
    }
    let Some(old) = old else {
        return Ok(());
    };
    for r in &old.revoked {
        if !new.revoked.iter().any(|n| n.node_id == r.node_id) {
            return Err(format!(
                "node {} was revoked and cannot come back",
                r.node_id
            ));
        }
    }
    for r in &old.revoked_credentials {
        if !new
            .revoked_credentials
            .iter()
            .any(|n| n.credential_id == r.credential_id)
        {
            return Err(format!(
                "device credential {} was revoked and cannot come back",
                r.credential_id
            ));
        }
    }
    for (name, o) in &old.devices {
        let kept = new
            .devices
            .values()
            .any(|n| n.credential.id == o.credential.id);
        let revoked = new
            .revoked_credentials
            .iter()
            .any(|r| r.credential_id == o.credential.id);
        if !kept && !revoked {
            return Err(format!("device `{name}` is gone without a revocation"));
        }
    }
    for (name, o) in &old.machines {
        let Some(n) = new.machines.values().find(|n| n.node_id == o.node_id) else {
            if !new.revoked.iter().any(|r| r.node_id == o.node_id) {
                return Err(format!("machine `{name}` is gone without a revocation"));
            }
            continue;
        };
        match (&o.policy, &n.policy) {
            (Some(_), None) => {
                return Err(format!("machine `{name}`: the signed node policy is gone"));
            }
            (Some(a), Some(b))
                if b.version < a.version
                    || (b.version == a.version && b.material != a.material) =>
            {
                return Err(format!(
                    "machine `{name}`: node policy version {} does not follow version {}",
                    b.version, a.version
                ));
            }
            _ => {}
        }
        // Removing all advertised routes is only a narrowing: the artifact may be absent, but the
        // highest signed version cannot decrease
        let highest = |m: &nett_site::state::Machine| {
            m.routes_version
                .max(m.routes_signed.as_ref().map_or(0, |r| r.version))
        };
        if highest(n) < highest(o) {
            return Err(format!(
                "machine `{name}`: advertised routes go back in version"
            ));
        }
        if let (Some(a), Some(b)) = (&o.routes_signed, &n.routes_signed)
            && b.version == a.version
            && b.signed != a.signed
        {
            return Err(format!(
                "machine `{name}`: advertised routes changed without a new version"
            ));
        }
    }
    match (&old.access_rules, &new.access_rules) {
        (Some(_), None) => Err("the signed access rules are gone".into()),
        (Some(a), Some(b))
            if b.version < a.version || (b.version == a.version && b.signed != a.signed) =>
        {
            Err(format!(
                "access rules version {} does not follow version {}",
                b.version, a.version
            ))
        }
        _ => Ok(()),
    }
}
