//! The signing tool and the Hub (design/hub.md sections 3 and 4): `nett site link` links the
//! site; every command first fetches what happened on the Hub side; every modifying command pushes
//! the site to the Hub after signing and waits for the machines to confirm; `nett site status`
//! shows the status the Hub aggregates; `nett site add` and `invite` generate the tokens for a new
//! machine to join and for an existing machine to attach. `hub.json` (`0600`) in the site directory
//! records the Hub's address, identity public key and the site's token.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context as _, bail, ensure};
use nett_core::id::NodeId;
use nett_core::name::NodeName;
use nett_mesh::status::{
    CandidateStateDoc, PathKindDoc, PeerRole, PeerState, PeerStatus, StatusDoc,
};
use nett_node::http::{HttpError, Target, call};
use nett_proto::api::{
    BackupStatus, EVENTS_PATH, Event, LINK_PATH, LinkRequest, LinkResponse, MachineStatus,
    PushRequest, PushResponse, RELEASE_CHECK_PATH, ReleaseCheck, SITE_PATH, STATUS_PATH,
    SignerLinkResponse, SiteResponse, StatusResponse, UPDATES_PATH,
};
use nett_proto::token::{Bytes32, Enroll, JoinToken, LinkCode, Secret32};
use nett_site::changes::path_kind;
use nett_site::compose::connections;
use nett_site::dir::{SiteDir, site_bytes};
use nett_site::pushed;
use nett_site::state::State;
use nett_site::updates::Updates;
use nett_trust::encoding::Timestamp;
use nett_trust::keys::KeyKind;
use nett_trust::release::Version;
use nett_trust::signed::SignedPayload;
use nett_trust::signing::{EnrollmentKeyPair, PayloadSigner};
use serde::{Deserialize, Serialize};

use crate::layout::{key_values, table};

pub const SITE_HUB_FILE: &str = "hub.json";
/// Script that installs `nett` on a new machine (design/release.md section 6): installs the program
/// only, does not read the token.
pub const INSTALL_SCRIPT: &str = "curl -fsSL https://nett.gotry.io/install.sh | sh";
/// Validity period of an enrollment token (design/auth.md section 8.1).
const ENROLL_MINUTES: i64 = 30;
pub const ENROLL_VALIDITY_SECS: i64 = ENROLL_MINUTES * 60;
/// Release 0.20 is the first that reads a site with hybrid keys (ADR 0040).
pub const HYBRID_SINCE: u64 = 20;
/// Release 0.21 is the first that reads a relay's QUIC port and the paths over it (ADR 0042).
pub const QUIC_SINCE: u64 = 21;
/// Upper bound for waiting for the machines to confirm after a push (design/hub.md section 3.2).
const WAIT_APPLIED: Duration = Duration::from_secs(10);
const POLL: Duration = Duration::from_millis(300);
/// Upper bound for waiting until the Hub holds the programs of a release it found
/// (design/release.md section 7).
const WAIT_RELEASE: Duration = Duration::from_secs(10 * 60);
/// Events shown by `nett site status <name>`.
const RECENT_EVENTS: usize = 10;

/// The Hub a site is linked to.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiteHub {
    pub url: String,
    pub hub_key: Bytes32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_fingerprint: Option<Bytes32>,
    /// This computer's site token: can push signed artifacts, cannot approve any change that
    /// raises privileges (hard rule 3).
    pub token: String,
}

impl SiteHub {
    pub fn load(dir: &Path) -> anyhow::Result<Option<Self>> {
        let path = dir.join(SITE_HUB_FILE);
        match nett_core::file::read_bounded(&path, 64 * 1024)
            .with_context(|| format!("reading {}", path.display()))?
        {
            None => Ok(None),
            Some(bytes) => serde_json::from_slice(&bytes)
                .map(Some)
                .with_context(|| format!("{} is not valid", path.display())),
        }
    }

    fn save(&self, dir: &Path) -> anyhow::Result<()> {
        let json = serde_json::to_vec_pretty(self)?;
        nett_core::file::write_private(&dir.join(SITE_HUB_FILE), &json).map_err(anyhow::Error::msg)
    }

    pub(crate) fn target(&self) -> Target {
        Target {
            url: self.url.clone(),
            tls_fingerprint: self.tls_fingerprint.map(|f| f.0),
        }
    }
}

/// One Hub request from the command line: single-threaded runtime, the request itself has a
/// timeout.
fn block_on<F: std::future::Future>(f: F) -> anyhow::Result<F::Output> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("starting the async runtime")?;
    Ok(runtime.block_on(f))
}

fn request<T: for<'de> Deserialize<'de>>(
    target: &Target,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<Vec<u8>>,
) -> anyhow::Result<T> {
    let bytes = block_on(call(target, method, path, token, body))?.map_err(|e| {
        let e = anyhow::Error::from(e);
        if token.is_some() {
            explain_refused_token(e)
        } else {
            e
        }
    })?;
    serde_json::from_slice(&bytes)
        .with_context(|| format!("the Hub's answer to {method} {path} is not valid"))
}

/// Says what to do when the Hub does not take this computer's token: it holds one for each signing
/// key the trust anchors name (design/hub.md section 3.1).
fn explain_refused_token(e: anyhow::Error) -> anyhow::Error {
    if status_of(&e) != Some(401) {
        return e;
    }
    e.context(
        "the Hub does not take this computer: its signing key was removed from the site or replaced \
         (`nett site signer key` prints the line that adds it again), or the Hub was set up anew \
         (`nett site link`)",
    )
}

pub(crate) fn rules_text(state: &State) -> String {
    state.access_rules.as_ref().map_or_else(
        || "no access rules".to_owned(),
        |r| format!("access rules v{}", r.version),
    )
}

/// `nett site link <link code>` (design/hub.md section 3.1): links the site from the computer
/// that holds it, or, with a code `nett site signer add` printed, another signing computer.
pub fn link(dir: &Path, code: &str) -> anyhow::Result<()> {
    let code = LinkCode::decode(code)?;
    if code.anchors.is_some() {
        return link_signer(dir, code);
    }
    let site = SiteDir::open(dir)?;
    let mut state = site.load()?;
    // The Hub seals its backups to this key; the private half stays in the site directory
    if site.ensure_backup_key(&mut state)? {
        site.save(&state)?;
        outln!(
            "Created {}: the Hub's backups open only with it. Keep a copy offline with {}.",
            site.path().join(nett_site::dir::BACKUP_FILE).display(),
            nett_site::dir::RECOVERY_FILE
        );
    }
    if let Some(old) = SiteHub::load(dir)?
        && old.url != code.url
    {
        outln!("Replacing the link to {}.", old.url);
    }
    let target = Target {
        url: code.url.clone(),
        tls_fingerprint: code.tls_fingerprint.map(|f| f.0),
    };
    let body = serde_json::to_vec(&LinkRequest {
        secret: code.secret,
        trust_anchors: Some(serde_json::to_value(&state.trust_anchors)?),
    })?;
    let reply: LinkResponse =
        request(&target, "POST", LINK_PATH, None, Some(body)).map_err(|e| {
            // A Hub before 0.20 reads no hybrid key; the code is still good, since it was not used
            if status_of(&e) == Some(400) && state.trust_anchors.kind() == KeyKind::Hybrid {
                e.context(
                "the Hub does not take this site's trust anchors; a site with post-quantum keys \
                 needs nett-hub 0.20 or later",
            )
            } else {
                e
            }
        })?;
    let hub = SiteHub {
        url: code.url,
        hub_key: code.hub_key,
        tls_fingerprint: code.tls_fingerprint,
        token: reply.token,
    };
    if state
        .backup_key
        .as_ref()
        .is_some_and(nett_trust::backup::BackupPublicKey::is_post_quantum)
    {
        require_backup_kind(
            &hub,
            "install the nett-hub of this command's release on its host, then link with a new \
             code: `nett-hub reset`, then `nett-hub init`",
        )?;
    }
    hub.save(dir)?;
    // A newly linked Hub holds no site: this one is its first revision
    let key = site.key(&state.trust_anchors)?;
    push_revision(&hub, &site, &state, &key, 1)?;
    outln!(
        "Linked to {}. Pushed {} machines, {}.\nConnect each existing machine with `nett site invite <name>`.",
        hub.url,
        state.machines.len(),
        rules_text(&state)
    );
    if !site.holds_backup_key(&state)? {
        outln!(
            "The Hub's backups open with a key that is not in this directory: another computer \
             that signs the site has it, or your offline copy. If it is lost, `nett site \
             backup-key` replaces it."
        );
    }
    Ok(())
}

/// `nett site link` on another signing computer (design/hub.md section 3.1): proves itself with
/// the secret, fetches the site, and keeps it only when its trust anchor list has the fingerprint
/// the code names, holds this computer's key, and a key in it signed the site state. A computer that
/// signed this site before the recovery key was replaced has a copy of it, which the site takes the
/// place of when it follows from the copy.
fn link_signer(dir: &Path, code: LinkCode) -> anyhow::Result<()> {
    let site = SiteDir::open_for_signer(dir)?;
    let key = site.signer_key()?.with_context(|| {
        format!(
            "{} holds no signing key; this code is for the computer whose key `nett site signer \
             add` added",
            dir.display()
        )
    })?;
    let copy = dir
        .join(nett_site::dir::STATE_FILE)
        .exists()
        .then(|| anyhow::Ok((site.load()?.trust_anchors, site.copy_revision()?)))
        .transpose()?;
    if copy.is_some() && SiteHub::load(dir)?.is_none_or(|hub| hub.url != code.url) {
        bail!(
            "{} already holds a site; link another signing computer from an empty site directory \
             (--dir)",
            dir.display()
        );
    }
    let target = Target {
        url: code.url.clone(),
        tls_fingerprint: code.tls_fingerprint.map(|f| f.0),
    };
    let body = serde_json::to_vec(&LinkRequest {
        secret: code.secret,
        trust_anchors: None,
    })?;
    let reply: LinkResponse = request(&target, "POST", LINK_PATH, None, Some(body))?;
    let hub = SiteHub {
        url: code.url,
        hub_key: code.hub_key,
        tls_fingerprint: code.tls_fingerprint,
        token: reply.token,
    };
    let fetched: SiteResponse = request(&hub.target(), "GET", SITE_PATH, Some(&hub.token), None)?;
    let (Some(text), Some(signature)) = (fetched.state, fetched.signature) else {
        bail!("the Hub holds no signed site yet");
    };
    let signature: SignedPayload =
        serde_json::from_value(signature).context("the site's signature is not valid")?;
    let verified = pushed::verify(text.as_bytes(), &signature)?;
    let anchors = &verified.state.trust_anchors;
    let fingerprint = anchors
        .token_fingerprint()
        .map_err(|e| anyhow::anyhow!("the site's trust anchors: {e}"))?;
    ensure!(
        code.anchors.as_deref() == Some(fingerprint.as_str()),
        "the Hub's trust anchors are not the ones the link code names; ask for a new code with \
         `nett site signer link <name>` on a computer that signs the site"
    );
    let me = nett_site::signers::find_by_key(anchors, &key.public_key())
        .context("the site's trust anchors do not name this computer's key")?;
    let name = me.name.clone();
    if let Some((held, revision)) = copy {
        pushed::follows(&held, &verified.state)
            .and_then(|()| {
                (verified.revision >= revision)
                    .then_some(())
                    .ok_or_else(|| {
                        nett_site::SiteError::invalid(format!(
                            "its revision {} is before {revision}, the one here",
                            verified.revision
                        ))
                    })
            })
            .with_context(|| {
                format!(
                    "the Hub's site is not a later one of the site in {}",
                    dir.display()
                )
            })?;
    }
    site.save_copy(text.as_bytes(), Some(&signature))?;
    site.settle_keys(anchors)?;
    hub.save(dir)?;
    outln!(
        "Linked to {} as signing computer {name}. The site has {} machines, {}.",
        hub.url,
        verified.state.machines.len(),
        rules_text(&verified.state)
    );
    Ok(())
}

/// The push the Hub refused because another computer pushed since this one fetched the site.
#[derive(Debug)]
pub struct SiteChanged(String);

impl std::fmt::Display for SiteChanged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "another computer changed the site since this command fetched it, so nothing was \
             changed; run the command again ({})",
            self.0
        )
    }
}

impl std::error::Error for SiteChanged {}

/// The site of a Hub restored from a backup that this computer's copy is ahead of.
#[derive(Debug)]
pub struct Behind {
    pub state: State,
    pub revision: u64,
}

/// Brings this computer's copy of the site up to the one the Hub holds (design/hub.md section 4),
/// taking only a site signed by a key in trust anchors that follow from the ones the copy holds.
/// A Hub restored from a backup behind the copy keeps the copy, and is returned; a Hub without a
/// site yet gets the copy as its next push, revision 1.
pub fn fetch_site(hub: &SiteHub, site: &SiteDir) -> anyhow::Result<Option<Behind>> {
    let reply = request(&hub.target(), "GET", SITE_PATH, Some(&hub.token), None)?;
    take_site(site, reply)
}

fn take_site(site: &SiteDir, reply: SiteResponse) -> anyhow::Result<Option<Behind>> {
    let (bytes, signature) = site.load_copy()?;
    let copy_revision = site.copy_revision()?;
    let (Some(text), Some(theirs)) = (reply.state, reply.signature) else {
        if signature.is_some() {
            site.save_copy(&bytes, None)?;
        }
        return Ok(None);
    };
    if reply.revision < copy_revision && !reply.restored {
        bail!(
            "the Hub holds revision {} of the site, behind the copy here at revision \
             {copy_revision}; a Hub rebuilt from a backup is restored with `nett-hub restore`, \
             which lets the copy go on",
            reply.revision
        );
    }
    if reply.revision == copy_revision && text.as_bytes() == bytes {
        return Ok(None);
    }
    let theirs: SignedPayload =
        serde_json::from_value(theirs).context("the Hub's site signature is not valid")?;
    let verified = pushed::verify(text.as_bytes(), &theirs).context("the site from the Hub")?;
    ensure!(
        verified.revision == reply.revision,
        "the site from the Hub is signed as revision {}, not {}",
        verified.revision,
        reply.revision
    );
    if verified.revision < copy_revision {
        return Ok(Some(Behind {
            state: verified.state,
            revision: verified.revision,
        }));
    }
    let copy = State::from_json(&bytes)?;
    pushed::follows(&copy.trust_anchors, &verified.state).context("the site from the Hub")?;
    site.save_copy(text.as_bytes(), Some(&theirs))?;
    Ok(None)
}

/// The HTTP status of a failed Hub request.
fn status_of(e: &anyhow::Error) -> Option<u16> {
    match e.downcast_ref::<HttpError>() {
        Some(HttpError::Status { status, .. }) => Some(*status),
        _ => None,
    }
}

/// Whether a request failed at the Hub or on the way to it, rather than in what it brought back.
pub fn hub_failed(e: &anyhow::Error) -> bool {
    e.downcast_ref::<HttpError>().is_some()
}

/// Pushes `state` as the revision after this computer's copy, signed with `key`, and makes it the
/// copy once the Hub takes it. Returns the generation.
pub fn push(
    hub: &SiteHub,
    site: &SiteDir,
    state: &State,
    key: &(impl PayloadSigner + ?Sized),
) -> anyhow::Result<u64> {
    push_revision(hub, site, state, key, site.copy_revision()? + 1)
}

fn push_revision(
    hub: &SiteHub,
    site: &SiteDir,
    state: &State,
    key: &(impl PayloadSigner + ?Sized),
    revision: u64,
) -> anyhow::Result<u64> {
    let bytes = site_bytes(state)?;
    let signature = pushed::sign(&bytes, revision, key)?;
    let body = PushRequest {
        state: String::from_utf8(bytes.clone()).context("the site state is not UTF-8")?,
        signature: serde_json::to_value(&signature)?,
    };
    let sent = request::<PushResponse>(
        &hub.target(),
        "PUT",
        SITE_PATH,
        Some(&hub.token),
        Some(serde_json::to_vec(&body)?),
    );
    let reply = match sent {
        Ok(reply) => reply,
        Err(e) if status_of(&e) == Some(412) => {
            return Err(SiteChanged(format!("{e:#}")).into());
        }
        Err(e) => return Err(e),
    };
    site.save_copy(&bytes, Some(&signature))?;
    Ok(reply.generation)
}

/// A link code for another signing computer (design/hub.md section 3.1).
pub fn signer_link_code(hub: &SiteHub, state: &State, signer: &str) -> anyhow::Result<String> {
    let path = nett_proto::api::signer_link_path(signer);
    let reply: SignerLinkResponse = request(&hub.target(), "POST", &path, Some(&hub.token), None)?;
    let anchors = state
        .trust_anchors
        .token_fingerprint()
        .map_err(|e| anyhow::anyhow!("the site's trust anchors: {e}"))?;
    Ok(LinkCode {
        url: hub.url.clone(),
        hub_key: hub.hub_key,
        secret: reply.secret,
        tls_fingerprint: hub.tls_fingerprint,
        anchors: Some(anchors),
    }
    .encode())
}

/// What happened on the Hub side that the site has not fetched yet (design/hub.md section 4).
pub fn fetch_updates(hub: &SiteHub) -> anyhow::Result<Updates> {
    request(&hub.target(), "GET", UPDATES_PATH, Some(&hub.token), None)
}

pub(crate) fn fetch_status(hub: &SiteHub) -> anyhow::Result<StatusResponse> {
    request(&hub.target(), "GET", STATUS_PATH, Some(&hub.token), None)
}

/// Refuses when the Hub runs a release that cannot read a site with a post-quantum backup key, as
/// those before 0.19 cannot (ADR 0040); `remedy` says what to do then.
pub fn require_backup_kind(hub: &SiteHub, remedy: &str) -> anyhow::Result<()> {
    let running = fetch_status(hub)
        .context("reading the Hub's version; a change needs the Hub")?
        .hub_version;
    ensure!(
        runs(&running, 19)?,
        "the Hub runs nett-hub {running}, which cannot read a site with a post-quantum backup key; \
         {remedy}"
    );
    Ok(())
}

/// Whether `running` is a release 0.`minor` or later, the first that reads what this command is about
/// to make.
fn runs(running: &str, minor: u64) -> anyhow::Result<bool> {
    let since = Version {
        major: 0,
        minor,
        patch: 0,
    };
    // A build of the sources before that release carries the version before it
    let needed = since.min(env!("CARGO_PKG_VERSION").parse()?);
    Ok(running.parse::<Version>().is_ok_and(|v| v >= needed))
}

/// Refuses `what` while the Hub or a member runs a release before 0.`minor`, which cannot read it,
/// or while a member's release is not known (design/site.md sections 3.2 and 4.1): such a machine
/// would keep the configuration it has, and take no change after this one.
pub fn require_release(hub: &SiteHub, state: &State, minor: u64, what: &str) -> anyhow::Result<()> {
    let status = fetch_status(hub).context("reading which releases run; a change needs the Hub")?;
    let older = before(minor, &status, state)?;
    ensure!(
        older.is_empty(),
        "{what} needs nett 0.{minor} or later on the Hub and on every machine:\n  {}\n\
         `nett site upgrade` upgrades them, and `nett site remove` removes a machine that is gone. \
         Nothing was changed",
        older.join("\n  ")
    );
    Ok(())
}

/// What the Hub and the members run where that is a release before 0.`minor`, a line each.
fn before(minor: u64, status: &StatusResponse, state: &State) -> anyhow::Result<Vec<String>> {
    let mut older = Vec::new();
    if !runs(&status.hub_version, minor)? {
        older.push(format!("the Hub runs {}", status.hub_version));
    }
    for (name, _) in state.machines.iter().filter(|(_, m)| m.keys.is_some()) {
        let reported = status
            .machines
            .iter()
            .find(|m| m.name == name.as_str())
            .and_then(|m| m.nett_version.as_deref());
        match reported {
            None => older.push(format!("{name} has never connected to the Hub")),
            Some(v) if !runs(v, minor)? => older.push(format!("{name} runs {v}")),
            Some(_) => {}
        }
    }
    Ok(older)
}

/// The release the Hub holds, when the Hub or a machine runs an older one, and the command that
/// approves it (design/hub.md section 3.4).
fn available(reply: &StatusResponse) -> Option<String> {
    let release: Version = reply.release.as_deref()?.parse().ok()?;
    let older = |v: &str| v.parse::<Version>().is_ok_and(|v| v < release);
    let hub = older(&reply.hub_version);
    let machines = reply
        .machines
        .iter()
        .filter(|m| m.nett_version.as_deref().is_some_and(older))
        .count();
    let plural = if machines == 1 { "" } else { "s" };
    let who = match (hub, machines) {
        (false, 0) => return None,
        (true, 0) => "the Hub".to_owned(),
        (false, n) => format!("{n} machine{plural}"),
        (true, n) => format!("the Hub and {n} machine{plural}"),
    };
    Some(format!("{release} available for {who}: nett site upgrade"))
}

/// Has the Hub check for a release and waits until it holds what it found (design/release.md
/// section 7). Returns why the release it holds may not be the latest, when the check did not get
/// everything.
pub fn check_releases(hub: &SiteHub) -> anyhow::Result<Option<String>> {
    outln!("Checking for a release...");
    let deadline = Instant::now() + WAIT_RELEASE;
    wait_for_check(
        || {
            request(
                &hub.target(),
                "POST",
                RELEASE_CHECK_PATH,
                Some(&hub.token),
                None,
            )
        },
        || Instant::now() >= deadline,
        |line| outln!("{line}"),
    )
}

/// Asks the Hub how far the check is until it has ended; each reply waits a few seconds for the end
/// itself.
fn wait_for_check(
    mut ask: impl FnMut() -> anyhow::Result<ReleaseCheck>,
    mut too_long: impl FnMut() -> bool,
    mut say: impl FnMut(String),
) -> anyhow::Result<Option<String>> {
    let mut shown = None;
    loop {
        let check = match ask() {
            Ok(check) => check,
            // A Hub on a release before this request
            Err(e)
                if matches!(
                    e.downcast_ref(),
                    Some(HttpError::Status { status: 404, .. })
                ) =>
            {
                return Ok(Some(
                    "The Hub's version checks for releases only on its own, when it starts and \
                     every 6 hours"
                        .to_owned(),
                ));
            }
            Err(e) => return Err(e.context("asking the Hub to check for a release")),
        };
        if !check.running {
            return Ok(check
                .problem
                .map(|why| format!("The Hub's check did not get everything: {why}")));
        }
        ensure!(
            !too_long(),
            "the Hub is still fetching the release and goes on; run the command again later"
        );
        if check.fetching.is_some() && check.fetching != shown {
            if let Some(f) = &check.fetching {
                say(format!(
                    "The Hub is fetching {}: {} of {} programs done",
                    f.version, f.done, f.programs
                ));
            }
            shown = check.fetching;
        }
    }
}

/// What `nett site upgrade` approves: the release the Hub holds, and who runs an older one.
pub struct UpgradePlan {
    pub release: nett_trust::release::Version,
    hub: Option<nett_trust::release::Version>,
    machines: std::collections::HashMap<String, Option<nett_trust::release::Version>>,
}

impl UpgradePlan {
    pub fn hub_behind(&self) -> bool {
        self.hub.is_none_or(|v| v < self.release)
    }

    /// Whether `machine` runs an older release, or has not reported one.
    pub fn behind(&self, machine: &str) -> bool {
        self.machines
            .get(machine)
            .copied()
            .flatten()
            .is_none_or(|v| v < self.release)
    }
}

/// The release the Hub holds and the versions it knows (design/release.md section 7).
/// `unchecked` says why it may not be the latest.
pub fn upgrade_plan(hub: &SiteHub, unchecked: Option<&str>) -> anyhow::Result<UpgradePlan> {
    let status = fetch_status(hub).context("reading the release the Hub holds")?;
    let hub_version = status.hub_version.parse::<Version>().ok();
    let release: Version = status
        .release
        .as_deref()
        .with_context(|| match unchecked {
            Some(why) => format!("the Hub holds no release yet. {why}"),
            None => "the Hub holds no release yet".to_owned(),
        })?
        .parse()
        .context("the release the Hub holds")?;
    Ok(UpgradePlan {
        release,
        hub: hub_version,
        machines: status
            .machines
            .iter()
            .map(|m| {
                (
                    m.name.clone(),
                    m.nett_version.as_deref().and_then(|v| v.parse().ok()),
                )
            })
            .collect(),
    })
}

/// One machine's confirmation of `generation`.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Applied,
    Problems(String),
    Rejected(String),
    Pending(String),
    /// Online, not confirmed yet.
    Waiting,
    NeverConnected,
    Offline(i64),
}

fn outcome(m: &MachineStatus, generation: u64) -> Outcome {
    let reason = || m.reason.clone().unwrap_or_default();
    if m.applied_generation.is_some_and(|g| g >= generation) {
        return match m.result.as_deref() {
            Some("applied") if m.reason.is_none() => Outcome::Applied,
            Some("applied") => Outcome::Problems(reason()),
            Some("rejected") => Outcome::Rejected(reason()),
            _ => Outcome::Pending(reason()),
        };
    }
    match (m.online, m.last_seen) {
        (true, _) => Outcome::Waiting,
        (false, None) => Outcome::NeverConnected,
        (false, Some(t)) => Outcome::Offline(t),
    }
}

/// After a push, waits for the machines to confirm generation `generation`, at most 10 seconds
/// (design/hub.md section 3.2).
/// Returns the Hub's status, and whether any machine rejected it or still has a problem after
/// applying it.
pub fn wait(
    hub: &SiteHub,
    state: &State,
    generation: u64,
) -> anyhow::Result<(StatusResponse, bool)> {
    let deadline = Instant::now() + WAIT_APPLIED;
    let wanted = |s: &StatusResponse| {
        s.machines
            .iter()
            .filter(|m| has_desired(state, &m.name))
            .map(|m| outcome(m, generation))
            .collect::<Vec<_>>()
    };
    let status = loop {
        let status = fetch_status(hub)?;
        if Instant::now() >= deadline
            || !wanted(&status)
                .iter()
                .any(|o| matches!(o, Outcome::Waiting | Outcome::Pending(_)))
        {
            break status;
        }
        std::thread::sleep(POLL);
    };
    let now = Timestamp::now().unix_seconds();
    let mut applied = 0;
    let mut total = 0;
    let mut notes = Vec::new();
    let mut failed = false;
    for m in status
        .machines
        .iter()
        .filter(|m| has_desired(state, &m.name))
    {
        total += 1;
        match outcome(m, generation) {
            Outcome::Applied => applied += 1,
            Outcome::Problems(reason) => {
                applied += 1;
                failed = true;
                notes.push(format!("{} applied it with problems: {reason}", m.name));
            }
            Outcome::Rejected(reason) => {
                failed = true;
                notes.push(format!("{} rejected it: {reason}", m.name));
            }
            Outcome::Pending(reason) => {
                notes.push(format!("{} has it, not applied yet: {reason}", m.name))
            }
            Outcome::Waiting => notes.push(format!("{} has not answered yet", m.name)),
            Outcome::NeverConnected => notes.push(format!(
                "{} has not connected yet; `nett site invite {}` connects it",
                m.name, m.name
            )),
            Outcome::Offline(t) => notes.push(format!(
                "{} is offline (last seen {}); it gets the change when it connects",
                m.name,
                crate::status::ago(
                    Timestamp::from_unix_seconds(t),
                    Timestamp::from_unix_seconds(now)
                )
            )),
        }
    }
    outln!("Pushed. {applied} of {total} machines applied.");
    for note in notes {
        outln!("  {note}");
    }
    Ok((status, failed))
}

fn has_desired(state: &State, name: &str) -> bool {
    name.parse::<NodeName>()
        .ok()
        .and_then(|n| state.machines.get(&n))
        .is_some_and(|m| m.policy.is_some())
}

/// Token for an existing member machine to attach to the Hub (design/hub.md section 3.5): no
/// secret, the machine connects with its own identity key.
pub fn join_token(hub: &SiteHub, state: &State, name: &NodeName) -> anyhow::Result<String> {
    let m = state.machine(name)?;
    if m.keys.is_none() {
        bail!("{name} has no keys in the site; joining new machines through the Hub comes later");
    }
    machine_token(hub, state, &m.node_id, None)
}

/// Enrollment token for a new machine (design/hub.md section 6): adds the enrollment secret
/// and an expiry time, valid for 30 minutes, usable once.
pub fn enrollment_token(
    hub: &SiteHub,
    state: &State,
    name: &NodeName,
    key: &EnrollmentKeyPair,
) -> anyhow::Result<String> {
    let m = state.machine(name)?;
    let pending = m
        .enrollment
        .as_ref()
        .with_context(|| format!("{name} is not waiting to join"))?;
    let enroll = Enroll {
        key: Secret32::new(*key.secret()),
        post_quantum: key.public_key().kind() == KeyKind::Hybrid,
        expires_at: pending.expires_at,
    };
    machine_token(hub, state, &m.node_id, Some(enroll))
}

fn machine_token(
    hub: &SiteHub,
    state: &State,
    node_id: &NodeId,
    enroll: Option<Enroll>,
) -> anyhow::Result<String> {
    let anchors = state
        .trust_anchors
        .token_fingerprint()
        .map_err(|e| anyhow::anyhow!("the site's trust anchors: {e}"))?;
    Ok(JoinToken {
        url: hub.url.clone(),
        hub_key: hub.hub_key,
        node_id: node_id.to_string(),
        anchors,
        tls_fingerprint: hub.tls_fingerprint,
        enroll,
    }
    .encode())
}

/// The one line to run on the new machine (design/hub.md section 3.3): the same on all platforms.
pub fn print_enrollment(name: &NodeName, token: &str) {
    outln!(
        "On {name}, run within {ENROLL_MINUTES} minutes (once):\n  {INSTALL_SCRIPT} && sudo nett install {token}"
    );
}

/// `nett site status` when linked to a Hub (design/hub.md section 3.4).
pub fn status(
    hub: &SiteHub,
    state: &State,
    machine: Option<&NodeName>,
    json: bool,
) -> anyhow::Result<()> {
    let reply = fetch_status(hub)?;
    let now = Timestamp::now();
    if let Some(name) = machine {
        let m = reply
            .machines
            .iter()
            .find(|m| m.name == name.as_str())
            .with_context(|| format!("the Hub has no machine named {name}"))?;
        if json {
            outln!("{}", serde_json::to_string_pretty(m)?);
            return Ok(());
        }
        let mut lines = vec![
            ("hub", hub_line(m, now)),
            ("config", config_text(m, reply.generation)),
        ];
        if let Some(public) = public_text(state, name) {
            lines.push(("public", public));
        }
        if let Some(pending) = pending_text(state, name, now) {
            lines.push(("joining", pending));
        }
        if let Some(upgrade) = upgrade_text(m) {
            lines.push(("upgrade", upgrade));
        }
        out!("{}", key_values(&lines));
        match m.status.clone().map(serde_json::from_value::<StatusDoc>) {
            Some(Ok(doc)) => out!("\n{}", crate::status::overview(&doc, now)),
            Some(Err(_)) => {
                outln!("\nIts status is in a format this version cannot read; see --json.")
            }
            None => outln!("\nIt has not reported its status yet."),
        }
        let events: Vec<Event> = request(
            &hub.target(),
            "GET",
            &format!("{EVENTS_PATH}?node={}&limit={RECENT_EVENTS}", m.node_id),
            Some(&hub.token),
            None,
        )?;
        if !events.is_empty() {
            let mut rows = vec![["WHEN", "EVENT", "DETAIL"].map(String::from)];
            rows.extend(events.iter().map(|e| {
                [
                    crate::status::ago(Timestamp::from_unix_seconds(e.at), now),
                    e.kind.clone(),
                    e.detail.clone(),
                ]
            }));
            outln!("\nRecent events:\n{}", table(&rows).trim_end());
        }
        return Ok(());
    }
    if json {
        outln!("{}", serde_json::to_string_pretty(&reply)?);
        return Ok(());
    }
    let backup = match (&reply.backup, &state.backup_key) {
        (Some(b), key) => {
            let mut text = backup_text(b, &reply.machines, Timestamp::now());
            if key.as_ref().is_some_and(|k| !k.is_post_quantum()) {
                text.push_str(
                    "; its key is X25519 alone, `nett site backup-key` replaces it with a \
                     post-quantum one",
                );
            }
            text
        }
        (None, Some(_)) => "none yet: machines ask for it when they connect".to_owned(),
        (None, None) => "no backup key: the Hub makes backups after `nett site link`".to_owned(),
    };
    let mut lines = vec![(
        "hub",
        format!("{}, nett-hub {}", reply.url, reply.hub_version),
    )];
    if let Some(problem) = &reply.hub_upgrade {
        lines.push(("hub upgrade", format!("not installed: {problem}")));
    }
    if let Some(available) = available(&reply) {
        lines.push(("release", available));
    }
    lines.push((
        "site",
        format!("{} machines, {}", state.machines.len(), rules_text(state)),
    ));
    lines.push(("backup", backup));
    out!("{}", key_values(&lines));
    let docs = status_docs(&reply);
    let problems = machine_problems(state, &reply, &docs, now);
    let mut rows =
        vec![["MACHINE", "ADDRESS", "HUB", "VERSION", "CONFIG", "PROBLEMS"].map(String::from)];
    for m in &reply.machines {
        rows.push([
            m.name.clone(),
            m.address.clone(),
            hub_state(m).to_owned(),
            m.nett_version.clone().unwrap_or_else(|| "-".into()),
            config_text(m, reply.generation),
            problems
                .get(&m.node_id)
                .cloned()
                .unwrap_or_else(|| "-".into()),
        ]);
    }
    outln!("\n{}", table(&rows).trim_end());
    for line in limit_lines(&reply, &docs) {
        outln!("{line}");
    }

    let mut pairs = Vec::new();
    for pair in site_pairs(state) {
        let (st, path, rtt) = match measured(&docs, &pair) {
            Some((_, p)) => (
                crate::status::state(p.state).to_owned(),
                p.path
                    .as_ref()
                    .map_or_else(|| "-".to_owned(), crate::status::path_label),
                p.rtt_ms.map_or_else(|| "-".to_owned(), crate::status::ms),
            ),
            None => (
                "-".to_owned(),
                path_kind(state, &pair.ids[0], &pair.ids[1]),
                "-".to_owned(),
            ),
        };
        let [a, b] = pair.names;
        pairs.push([a, b, st, path, rtt]);
    }
    if !pairs.is_empty() {
        let mut rows = vec![["PEER A", "PEER B", "STATE", "PATH", "RTT"].map(String::from)];
        rows.extend(pairs);
        outln!("\n{}", table(&rows).trim_end());
        for line in choice_lines(state, &docs) {
            outln!("{line}");
        }
    }
    Ok(())
}

/// What the user chose for pairs of machines (design/mesh.md section 8.6), and where a pair is that
/// is not on its chosen path now.
fn choice_lines(state: &State, docs: &BTreeMap<String, StatusDoc>) -> Vec<String> {
    site_pairs(state)
        .iter()
        .filter_map(|pair| {
            let choice =
                state.path_choice(&nett_site::compose::pair(&pair.ids[0], &pair.ids[1]))?;
            let [a, b] = &pair.names;
            let mut line = format!(
                "{a} - {b}: {} chosen with `nett site path`",
                choice.text(|id| state.node_label(id))
            );
            let elsewhere = measured(docs, pair).and_then(|(_, p)| {
                let current = p
                    .candidates
                    .iter()
                    .find(|c| c.state == CandidateStateDoc::Current)?;
                (!current.chosen).then_some(p.path.as_ref()?)
            });
            if let Some(path) = elsewhere {
                line.push_str(&format!("; on {} now", crate::status::path_label(path)));
            }
            Some(line)
        })
        .collect()
}

/// The machines that refuse connections themselves (design/mesh.md section 12.2): a rule that allows
/// one of these has no effect there.
fn limit_lines(reply: &StatusResponse, docs: &BTreeMap<String, StatusDoc>) -> Vec<String> {
    reply
        .machines
        .iter()
        .filter_map(|m| {
            let limits = &docs.get(&m.node_id)?.node.limits;
            (!limits.is_empty()).then(|| {
                format!(
                    "{} refuses {limits} from the mesh, set there with `nett block`",
                    m.name
                )
            })
        })
        .collect()
}

/// Each machine's status the Hub holds, by node ID.
pub(crate) fn status_docs(reply: &StatusResponse) -> BTreeMap<String, StatusDoc> {
    reply
        .machines
        .iter()
        .filter_map(|m| {
            let doc = serde_json::from_value(m.status.clone()?).ok()?;
            Some((m.node_id.clone(), doc))
        })
        .collect()
}

/// The machine's connection to the Hub (design/hub.md section 3.4).
pub(crate) fn hub_state(m: &MachineStatus) -> &'static str {
    if m.online {
        "online"
    } else if m.last_seen.is_some() {
        "offline"
    } else {
        "never"
    }
}

/// What needs attention on each machine, by node ID, as `PROBLEMS` shows it (design/hub.md
/// section 3.4); machines with nothing are left out.
pub(crate) fn machine_problems(
    state: &State,
    reply: &StatusResponse,
    docs: &BTreeMap<String, StatusDoc>,
    now: Timestamp,
) -> BTreeMap<String, String> {
    let owners: Vec<PortOwner> = state
        .machines
        .iter()
        .filter_map(|(name, m)| {
            Some(PortOwner {
                name: name.to_string(),
                id: m.node_id.clone(),
                port: m.listen_port(state.listen_port)?,
                obfs: m.obfs_port,
            })
        })
        .collect();
    let unanswered = unanswered_ports(&owners, docs);
    let mut out = BTreeMap::new();
    for m in &reply.machines {
        let problems = m
            .name
            .parse::<NodeName>()
            .ok()
            .and_then(|n| pending_text(state, &n, now))
            .unwrap_or_else(|| problems_text(m, now));
        let problems = match (problems.as_str(), unanswered.get(&m.node_id)) {
            ("-", None) => continue,
            (_, None) => problems,
            ("-", Some(port)) => port.clone(),
            (_, Some(port)) => format!("{problems}; {port}"),
        };
        out.insert(m.node_id.clone(), problems);
    }
    out
}

/// Two machines the site connects (site.md section 6), the names in order.
pub(crate) struct Pair {
    pub names: [String; 2],
    pub ids: [NodeId; 2],
}

/// The site's pairs, sorted by name.
pub(crate) fn site_pairs(state: &State) -> Vec<Pair> {
    let mut pairs: Vec<Pair> = connections(state)
        .into_iter()
        .filter_map(|(a, b)| {
            let mut names = [
                state.name_of(&a)?.to_string(),
                state.name_of(&b)?.to_string(),
            ];
            let mut ids = [a, b];
            if names[0] > names[1] {
                names.swap(0, 1);
                ids.swap(0, 1);
            }
            Some(Pair { names, ids })
        })
        .collect();
    pairs.sort_by(|x, y| x.names.cmp(&y.names));
    pairs
}

/// The end of a pair that measures it (0 or 1) and its view of the other end: the decider, which
/// measures the path (mesh.md section 8.3); when neither says so, the end with measurements.
pub(crate) fn measured<'a>(
    docs: &'a BTreeMap<String, StatusDoc>,
    pair: &Pair,
) -> Option<(usize, &'a PeerStatus)> {
    let view = |from: usize| {
        let to = &pair.ids[1 - from];
        docs.get(pair.ids[from].as_str())
            .and_then(|d| d.peers.iter().find(|p| p.id == *to))
            .map(|p| (from, p))
    };
    [view(0), view(1)]
        .into_iter()
        .flatten()
        .max_by_key(|(_, p)| (p.role == Some(PeerRole::Decider), p.rtt_ms.is_some()))
}

fn hub_line(m: &MachineStatus, now: Timestamp) -> String {
    match (m.online, m.last_seen) {
        (true, _) => "online".to_owned(),
        (false, Some(t)) => format!(
            "offline, last seen {}",
            crate::status::ago(Timestamp::from_unix_seconds(t), now)
        ),
        (false, None) => "has not connected yet".to_owned(),
    }
}

fn config_text(m: &MachineStatus, generation: u64) -> String {
    match outcome(m, generation) {
        Outcome::Applied | Outcome::Problems(_) => "current".to_owned(),
        Outcome::Rejected(_) => "rejected".to_owned(),
        Outcome::Pending(_) => "pending".to_owned(),
        Outcome::Waiting | Outcome::Offline(_) => "behind".to_owned(),
        Outcome::NeverConnected => "-".to_owned(),
    }
}

/// The machine's last answer to the release manifest (design/release.md section 7).
fn upgrade_text(m: &MachineStatus) -> Option<String> {
    let reason = m.upgrade_reason.as_deref().unwrap_or("");
    match m.upgrade_result.as_deref()? {
        "rejected" => Some(format!("not upgraded: {reason}")),
        "pending" => Some(reason.to_owned()),
        _ => None,
    }
}

/// A machine waiting to join: how long until its token expires (design/hub.md section 3.3).
fn pending_text(state: &State, name: &NodeName, now: Timestamp) -> Option<String> {
    let pending = state.machines.get(name)?.enrollment.as_ref()?;
    let left = pending.expires_at - now.unix_seconds();
    Some(if left > 0 {
        format!(
            "waiting to join; the token expires in {} min",
            (left + 59) / 60
        )
    } else {
        format!("waiting to join; the token expired, `nett site invite {name}` prints a new one")
    })
}

/// Public address of a `public` machine and its source (design/hub.md section 5).
fn public_text(state: &State, name: &NodeName) -> Option<String> {
    let m = state.machines.get(name)?;
    let port = m.listen_port(state.listen_port)?;
    let one = |written: Option<String>, learned: Option<(String, String)>| {
        written
            .map(|ip| format!("{ip} (written in the site)"))
            .or_else(|| learned.map(|(ip, from)| format!("{ip} ({from})")))
    };
    let parts: Vec<String> = [
        one(
            m.ipv4.map(|ip| format!("{ip}:{port}")),
            m.learned
                .ipv4
                .map(|l| (format!("{}:{port}", l.ip), l.from.to_string())),
        ),
        one(
            m.ipv6.map(|ip| format!("[{ip}]:{port}")),
            m.learned
                .ipv6
                .map(|l| (format!("[{}]:{port}", l.ip), l.from.to_string())),
        ),
    ]
    .into_iter()
    .flatten()
    .collect();
    Some(if parts.is_empty() {
        "address not known yet; the Hub learns it when the machine connects".to_owned()
    } else {
        parts.join(", ")
    })
}

/// How many machines hold a Hub backup and how current the oldest copy is (design/hub.md section
/// 8.2): a machine's copy holds the site as of the time it last confirmed it held the latest one.
fn backup_text(backup: &BackupStatus, machines: &[MachineStatus], now: Timestamp) -> String {
    let made = crate::status::ago(Timestamp::from_unix_seconds(backup.made_at), now);
    let total = machines.len();
    // A Hub of the release before sends no confirmation times, only who holds the latest backup
    if machines.iter().all(|m| m.backup_at.is_none()) {
        return format!(
            "made {made}, kept by {} of {total} machines",
            backup.held_by.len()
        );
    }
    let mut none: Vec<&str> = machines
        .iter()
        .filter(|m| m.backup_at.is_none())
        .map(|m| m.name.as_str())
        .collect();
    none.sort_unstable();
    let kept = if none.is_empty() {
        format!("kept by all {total} machines")
    } else {
        format!(
            "kept by {} of {total} machines (none on {})",
            total - none.len(),
            none.join(", ")
        )
    };
    let oldest = machines
        .iter()
        .filter_map(|m| Some((m.backup_at?, m.name.as_str())))
        .min()
        .map(|(at, name)| {
            format!(
                ", the oldest current as of {} ({name})",
                crate::status::ago(Timestamp::from_unix_seconds(at), now)
            )
        })
        .unwrap_or_default();
    format!("made {made}, {kept}{oldest}")
}

/// What needs attention on a machine (design/hub.md section 3.4). Problems left after applying a
/// push are taken from the status the machine reports every 15 seconds, which shows whether they
/// have healed since; the reason it gave when it applied describes that moment only. A push it
/// rejected or left pending keeps its reason.
/// Machines that must see a public machine's WireGuard port fail before it is named.
const UNANSWERED_FROM: usize = 2;

/// A `public` machine's WireGuard port.
struct PortOwner {
    name: String,
    id: NodeId,
    port: u16,
    /// The obfuscated port it offers.
    obfs: Option<u16>,
}

/// Each `public` machine whose WireGuard port answers no probe from at least [`UNANSWERED_FROM`]
/// machines that reach it over another path and not over its obfuscated port, by node ID
/// (design/hub.md section 3.4). This is their own measurement, from the status they report; the
/// machines it does answer show that the port is open to some sources, which rules out opening it
/// as the fix.
fn unanswered_ports(
    owners: &[PortOwner],
    docs: &BTreeMap<String, StatusDoc>,
) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for PortOwner {
        name,
        id,
        port,
        obfs,
    } in owners
    {
        let (port, obfs) = (*port, *obfs);
        let mut from = Vec::new();
        let mut answers = Vec::new();
        for doc in docs.values().filter(|doc| doc.node.id != *id) {
            let Some(peer) = doc.peers.iter().find(|p| p.id == *id) else {
                continue;
            };
            let on = |kind: PathKindDoc, port: u16, states: &[CandidateStateDoc]| {
                peer.candidates.iter().any(|c| {
                    c.kind == kind && c.endpoint.port() == port && states.contains(&c.state)
                })
            };
            const WORKS: &[CandidateStateDoc] =
                &[CandidateStateDoc::Current, CandidateStateDoc::Ok];
            const FAILS: &[CandidateStateDoc] =
                &[CandidateStateDoc::Failing, CandidateStateDoc::Blocked];
            let reporter = doc
                .node
                .name
                .as_ref()
                .map_or_else(|| doc.node.id.to_string(), ToString::to_string);
            if on(PathKindDoc::Direct, port, WORKS) {
                answers.push(reporter);
            } else if peer.state == PeerState::Connected
                && on(PathKindDoc::Direct, port, FAILS)
                && !obfs.is_some_and(|obfs| on(PathKindDoc::DirectObfs, obfs, WORKS))
            {
                from.push(reporter);
            }
        }
        if from.len() < UNANSWERED_FROM {
            continue;
        }
        from.sort();
        answers.sort();
        let measured = format!(
            "WireGuard port {port} answers no probe from {}, which reach it otherwise",
            from.join(", ")
        );
        let line = match (answers.is_empty(), obfs.is_some()) {
            (true, false) => format!(
                "{measured}; open UDP {port} to it, or give it an obfuscated port: \
                 nett site set {name} --obfs"
            ),
            (true, true) => measured,
            (false, false) => format!(
                "{measured}, but answers {}; give it an obfuscated port: nett site set {name} --obfs",
                answers.join(", ")
            ),
            (false, true) => format!("{measured}, but answers {}", answers.join(", ")),
        };
        out.insert(id.to_string(), line);
    }
    out
}

fn problems_text(m: &MachineStatus, now: Timestamp) -> String {
    let mut out = Vec::new();
    let status = m
        .status
        .clone()
        .and_then(|s| serde_json::from_value::<StatusDoc>(s).ok());
    let applied = m.result.as_deref() == Some("applied");
    let reason = m.reason.as_ref().filter(|_| !applied || status.is_none());
    if let Some(reason) = reason {
        out.push(reason.clone());
    }
    if let Some(upgrade) = upgrade_text(m)
        && m.upgrade_result.as_deref() == Some("rejected")
    {
        out.push(upgrade);
    }
    if let Some(doc) = &status
        && reason.is_none()
    {
        match doc.problems.as_slice() {
            [] => {}
            [one] => out.push(crate::status::problem_text(one)),
            many => out.push(format!("{} problems", many.len())),
        }
    }
    if !m.online
        && let Some(t) = m.last_seen
    {
        out.push(format!(
            "last seen {}",
            crate::status::ago(Timestamp::from_unix_seconds(t), now)
        ));
    }
    if out.is_empty() {
        "-".to_owned()
    } else {
        out.join("; ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn machine(
        online: bool,
        last_seen: Option<i64>,
        ack: Option<(u64, &str, Option<&str>)>,
    ) -> MachineStatus {
        MachineStatus {
            name: "nas".into(),
            node_id: "node_01J9Z3K8Q2T7V4X6Y8A0B2C401".into(),
            address: "100.88.0.6".into(),
            online,
            last_seen,
            nett_version: None,
            platform: None,
            applied_generation: ack.map(|a| a.0),
            result: ack.map(|a| a.1.to_owned()),
            reason: ack.and_then(|a| a.2.map(str::to_owned)),
            status: None,
            status_at: None,
            upgrade_result: None,
            upgrade_reason: None,
            backup_at: None,
        }
    }

    /// The site view names the pairs with a chosen path and where one is that is not on it, and the
    /// machines that refuse connections themselves (design/mesh.md sections 8.6 and 12.2).
    #[test]
    fn the_site_view_names_chosen_paths_and_limits() {
        use nett_mesh::config::{PathChoice, PathWay};
        let tmp = tempfile::tempdir().expect("temp dir");
        let path = tmp.path().join("site");
        nett_site::dir::SiteDir::init(&path, "https://nett.invalid").expect("init");
        let mut state = nett_site::dir::SiteDir::open(&path)
            .expect("open")
            .load()
            .expect("load");
        let name = |n: &str| n.parse::<NodeName>().expect("name");
        for n in ["mac", "vps"] {
            let options = nett_site::ops::MachineOptions {
                public: n == "vps",
                ..Default::default()
            };
            let id = nett_site::dir::new_node_id().expect("id");
            state.add(name(n), options, id).expect("add");
        }
        let id = |n: &str| state.machine(&name(n)).expect("machine").node_id.clone();
        let (mac, vps) = (id("mac"), id("vps"));
        let status = |current_chosen: bool| {
            let candidate = |kind: &str, state: &str, chosen: bool| {
                serde_json::json!({"kind": kind, "relay": null, "endpoint": "203.0.113.10:41820",
                    "punched": false, "rtt_ms": 1.0, "loss": 0.0, "state": state, "chosen": chosen})
            };
            let kind = if current_chosen { "direct" } else { "relay" };
            let (other, other_chosen) = if current_chosen {
                ("relay", false)
            } else {
                ("direct", true)
            };
            let doc: StatusDoc = serde_json::from_value(serde_json::json!({
                "v": 1, "version": "0.17.1",
                "node": {"id": mac, "name": "mac", "admitted": true, "mesh": [], "edge": [],
                    "routes": [], "reachability": "dial-only", "dataplane": "kernel",
                    "listen_port": 1, "nat": null, "clock_trusted": true,
                    "started_at": "2026-12-01T00:00:00Z", "limits": {"ports": ["22/tcp"]}},
                "config": {"applied_at": null, "access_rules_version": null},
                "peers": [{"id": vps, "name": "vps", "mesh": [], "edge": [], "routes": [],
                    "state": "connected", "role": "decider",
                    "path": {"kind": kind, "relay": null, "endpoint": null, "punched": false,
                        "since": null, "reason": null},
                    "rtt_ms": 1.0, "loss": 0.0, "jitter_ms": 0.1, "last_handshake": null,
                    "last_received": null, "rx_bytes": 0, "tx_bytes": 0,
                    "candidates": [candidate(kind, "current", current_chosen),
                        candidate(other, "failing", other_chosen)]}],
                "problems": [], "events": []
            }))
            .expect("status");
            BTreeMap::from([(mac.to_string(), doc)])
        };
        assert!(choice_lines(&state, &status(true)).is_empty());
        let direct = PathChoice {
            way: Some(PathWay::Direct),
            transport: None,
        };
        state
            .choose_path(&name("vps"), &name("mac"), Some(direct))
            .expect("chosen");
        assert_eq!(
            choice_lines(&state, &status(true)),
            ["mac - vps: direct chosen with `nett site path`"]
        );
        assert_eq!(
            choice_lines(&state, &status(false)),
            ["mac - vps: direct chosen with `nett site path`; on relay now"]
        );
        assert_eq!(
            choice_lines(&state, &BTreeMap::new()),
            ["mac - vps: direct chosen with `nett site path`"]
        );
        let reply = StatusResponse {
            machines: vec![MachineStatus {
                name: "mac".into(),
                node_id: mac.to_string(),
                ..machine(true, None, None)
            }],
            ..serde_json::from_value(serde_json::json!({
                "url": "", "hub_version": "", "generation": 1, "machines": []
            }))
            .expect("reply")
        };
        assert_eq!(
            limit_lines(&reply, &status(true)),
            ["mac refuses 22/tcp from the mesh, set there with `nett block`"]
        );
    }

    /// The backup line counts every machine that holds a copy and names how current the oldest
    /// one is, from the time each machine last confirmed it held the latest backup, and the
    /// machines that hold none (design/hub.md section 8.2). A machine that took the latest one first
    /// does not make the others' copies count as missing.
    #[test]
    fn the_backup_line_counts_every_copy_and_names_the_oldest() {
        let now = Timestamp::from_unix_seconds(1_795_570_000);
        let held = |name: &str, hours_ago: Option<i64>| MachineStatus {
            name: name.into(),
            backup_at: hours_ago.map(|h| now.unix_seconds() - h * 3600),
            ..machine(true, None, None)
        };
        let backup = BackupStatus {
            made_at: now.unix_seconds() - 3600,
            bytes: 267_766,
            held_by: vec!["edge-vps".into()],
        };
        let all = [
            held("edge-vps", Some(1)),
            held("vps-02", Some(2)),
            held("mac", Some(1)),
        ];
        assert_eq!(
            backup_text(&backup, &all, now),
            "made 1h ago, kept by all 3 machines, the oldest current as of 2h ago (vps-02)"
        );
        let some = [
            held("edge-vps", Some(1)),
            held("vps-03", None),
            held("nas", None),
        ];
        assert_eq!(
            backup_text(&backup, &some, now),
            "made 1h ago, kept by 1 of 3 machines (none on nas, vps-03), the oldest current as of \
             1h ago (edge-vps)"
        );
        let older_hub = [held("edge-vps", None), held("vps-02", None)];
        assert_eq!(
            backup_text(&backup, &older_hub, now),
            "made 1h ago, kept by 1 of 2 machines"
        );
    }

    /// A machine's reported status with these problems.
    fn reporting(mut m: MachineStatus, problems: serde_json::Value) -> MachineStatus {
        m.status = Some(serde_json::json!({
            "v": 1, "version": "0.8.0",
            "node": {
                "id": m.node_id, "name": m.name, "admitted": true,
                "mesh": ["100.88.0.6", "fd00:88::6"], "edge": [], "routes": [],
                "reachability": "dial-only", "dataplane": "userspace", "listen_port": 53557,
                "nat": null, "clock_trusted": true, "started_at": "2026-11-22T07:00:00Z"
            },
            "config": {"applied_at": "2026-11-22T07:48:00Z", "access_rules_version": 18},
            "peers": [], "problems": problems, "events": []
        }));
        m
    }

    #[test]
    fn problems_after_applying_follow_the_reported_status() {
        let now = Timestamp::from_unix_seconds(1_795_300_000);
        let bind = "port 8080/tcp: binding TCP 100.88.0.6:8080: Address already in use";
        let applied = machine(true, Some(1), Some((3, "applied", Some(bind))));
        // The port was bound on a retry: the status reported since lists nothing
        assert_eq!(
            problems_text(&reporting(applied.clone(), serde_json::json!([])), now),
            "-"
        );
        // Still failing: the status lists it
        let still = serde_json::json!([
            {"kind": "serve", "node": null, "at": "2026-11-22T07:48:08Z", "reason": bind}
        ]);
        assert_eq!(
            problems_text(&reporting(applied.clone(), still.clone()), now),
            format!("a served port is not forwarded: {bind}")
        );
        let two = serde_json::json!([
            {"kind": "serve", "node": null, "at": "2026-11-22T07:48:08Z", "reason": bind},
            {"kind": "names", "node": null, "at": "2026-11-22T07:48:08Z", "reason": "port 53"}
        ]);
        assert_eq!(
            problems_text(&reporting(applied.clone(), two), now),
            "2 problems"
        );
        // Before any status arrives, the reason given when applying is all there is
        assert_eq!(problems_text(&applied, now), bind);
        // A rejected push keeps its reason, whatever the status lists
        let rejected = machine(true, Some(1), Some((3, "rejected", Some("older"))));
        assert_eq!(
            problems_text(&reporting(rejected, serde_json::json!([])), now),
            "older"
        );
    }

    #[test]
    fn acknowledgements_read_as_outcomes() {
        assert_eq!(
            outcome(&machine(true, Some(1), Some((3, "applied", None))), 3),
            Outcome::Applied
        );
        assert_eq!(
            outcome(
                &machine(
                    true,
                    Some(1),
                    Some((3, "applied", Some("member x rejected")))
                ),
                3
            ),
            Outcome::Problems("member x rejected".into())
        );
        assert_eq!(
            outcome(
                &machine(true, Some(1), Some((4, "rejected", Some("older")))),
                3
            ),
            Outcome::Rejected("older".into())
        );
        assert_eq!(
            outcome(&machine(true, Some(1), Some((2, "applied", None))), 3),
            Outcome::Waiting
        );
        assert_eq!(
            outcome(&machine(false, None, None), 3),
            Outcome::NeverConnected
        );
        assert_eq!(
            outcome(&machine(false, Some(9), Some((2, "applied", None))), 3),
            Outcome::Offline(9)
        );
        assert_eq!(
            outcome(
                &machine(true, Some(1), Some((3, "pending", Some("busy")))),
                3
            ),
            Outcome::Pending("busy".into())
        );
    }

    /// A reporting machine's view of one peer, `peer`, reached over a relay while its WireGuard
    /// port's candidate is in `direct` and, when it lists one, its obfuscated port's in `obfs`.
    fn view(
        me: (&str, char),
        peer: char,
        state: &str,
        direct: &str,
        obfs: Option<&str>,
    ) -> StatusDoc {
        let id = |c: char| format!("node_01JD7M3XQ4W8N2K5R9T6V3B7C{c}");
        let mut candidates = vec![
            serde_json::json!({"kind": "direct", "relay": null, "endpoint": "198.51.100.9:41820",
                               "punched": false, "rtt_ms": null, "loss": 1.0, "state": direct}),
            serde_json::json!({"kind": "relay", "relay": null, "endpoint": "198.51.100.9:41822",
                               "punched": false, "rtt_ms": 150.0, "loss": 0.0, "state": "current"}),
        ];
        if let Some(obfs) = obfs {
            candidates.push(serde_json::json!({
                "kind": "direct_obfs", "relay": null, "endpoint": "198.51.100.9:42001",
                "punched": false, "rtt_ms": 150.0, "loss": 0.0, "state": obfs
            }));
        }
        serde_json::from_value(serde_json::json!({
            "v": 1, "version": "0.11.0",
            "node": {"id": id(me.1), "name": me.0, "admitted": true, "mesh": [], "edge": [],
                     "routes": [], "reachability": "public", "dataplane": "kernel",
                     "listen_port": 41820, "nat": null, "clock_trusted": true,
                     "started_at": "2026-11-24T00:00:00Z"},
            "config": {"applied_at": "2026-11-24T00:00:00Z", "access_rules_version": 1},
            "peers": [{
                "id": id(peer), "name": "far", "mesh": [], "edge": [], "routes": [],
                "state": state, "role": "decider", "path": null, "rtt_ms": null, "loss": null,
                "jitter_ms": null, "last_handshake": null, "last_received": null,
                "rx_bytes": 0, "tx_bytes": 0,
                "candidates": candidates
            }],
            "problems": [], "events": []
        }))
        .expect("fixture")
    }

    fn docs(views: Vec<StatusDoc>) -> BTreeMap<String, StatusDoc> {
        views
            .into_iter()
            .map(|d| (d.node.id.to_string(), d))
            .collect()
    }

    fn far(obfs: Option<u16>) -> PortOwner {
        PortOwner {
            name: "far".into(),
            id: "node_01JD7M3XQ4W8N2K5R9T6V3B7C9".parse().expect("id"),
            port: 41820,
            obfs,
        }
    }

    fn named(owner: &PortOwner, views: Vec<StatusDoc>) -> Option<String> {
        unanswered_ports(std::slice::from_ref(owner), &docs(views)).remove(owner.id.as_str())
    }

    /// A public machine's WireGuard port that two machines reaching it otherwise cannot probe is
    /// named, with the machines that measured it and those it answers (design/hub.md section 3.4):
    /// with none answering, opening the port is advised; with one answering, the port is open to
    /// some sources and only an obfuscated port is; a machine with one gets no advice to add one.
    /// One such machine, or machines that do not reach it at all, are not enough.
    #[test]
    fn a_wireguard_port_others_cannot_reach_is_named() {
        let both = || {
            vec![
                view(("a", '1'), '9', "connected", "failing", None),
                view(("b", '2'), '9', "connected", "blocked", None),
            ]
        };
        assert_eq!(
            named(&far(None), both()).as_deref(),
            Some(
                "WireGuard port 41820 answers no probe from a, b, which reach it otherwise; open \
                 UDP 41820 to it, or give it an obfuscated port: nett site set far --obfs"
            )
        );
        let mut answered = both();
        answered.push(view(("c", '3'), '9', "connected", "ok", None));
        assert_eq!(
            named(&far(None), answered.clone()).as_deref(),
            Some(
                "WireGuard port 41820 answers no probe from a, b, which reach it otherwise, but \
                 answers c; give it an obfuscated port: nett site set far --obfs"
            )
        );
        assert_eq!(
            named(&far(Some(42001)), both()).as_deref(),
            Some("WireGuard port 41820 answers no probe from a, b, which reach it otherwise")
        );
        assert_eq!(
            named(&far(Some(42001)), answered).as_deref(),
            Some(
                "WireGuard port 41820 answers no probe from a, b, which reach it otherwise, but \
                 answers c"
            )
        );

        for views in [
            vec![view(("a", '1'), '9', "connected", "failing", None)],
            vec![
                view(("a", '1'), '9', "connected", "failing", None),
                view(("b", '2'), '9', "unreachable", "failing", None),
            ],
            vec![
                view(("a", '1'), '9', "connected", "failing", None),
                view(("b", '2'), '9', "connected", "ok", None),
            ],
        ] {
            assert_eq!(named(&far(Some(42001)), views), None);
        }
    }

    /// Machines that cannot probe a WireGuard port but reach the machine's obfuscated port are
    /// carried by it, as obfuscation is meant to carry them, so they are not counted (design/hub.md
    /// section 3.4): with all of them on it the port is not named, and with some of them on it only
    /// the others are. An obfuscated candidate to another port does not count.
    #[test]
    fn a_wireguard_port_obfuscation_carries_is_not_named() {
        let carried = |obfs: &str| {
            vec![
                view(("a", '1'), '9', "connected", "failing", Some(obfs)),
                view(("b", '2'), '9', "connected", "blocked", Some("ok")),
                view(("c", '3'), '9', "connected", "ok", None),
            ]
        };
        assert_eq!(named(&far(Some(42001)), carried("current")), None);
        assert_eq!(
            named(&far(Some(42046)), carried("current")).as_deref(),
            Some(
                "WireGuard port 41820 answers no probe from a, b, which reach it otherwise, but \
                 answers c"
            )
        );
        let mut some = carried("failing");
        some.push(view(
            ("d", '4'),
            '9',
            "connected",
            "failing",
            Some("untested"),
        ));
        assert_eq!(
            named(&far(Some(42001)), some).as_deref(),
            Some(
                "WireGuard port 41820 answers no probe from a, d, which reach it otherwise, but \
                 answers c"
            )
        );
    }

    /// A site gets hybrid keys once the Hub and every member run a release that reads them; a machine
    /// waiting to join has none yet (design/site.md section 3.2).
    #[test]
    fn what_an_earlier_release_cannot_read_waits_for_every_member() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path().join("site");
        SiteDir::init(&dir, "https://nett.invalid").expect("init");
        let mut state = SiteDir::open(&dir).expect("open").load().expect("load");
        for (n, key) in [
            ("mac", Some(1)),
            ("nas", Some(2)),
            ("vps", Some(3)),
            ("box", None),
        ] {
            let public = nett_trust::keys::X25519PublicKey::from_bytes;
            let options = nett_site::ops::MachineOptions {
                keys: key.map(|k| nett_site::state::NodeKeys {
                    mesh: public([k; 32]),
                    identity: public([k + 100; 32]),
                }),
                ..Default::default()
            };
            let id = nett_site::dir::new_node_id().expect("id");
            state
                .add(n.parse().expect("name"), options, id)
                .expect("add");
        }
        let status = |hub: &str, machines: [Option<&str>; 3]| StatusResponse {
            hub_version: hub.into(),
            hub_upgrade: None,
            release: None,
            url: "https://hub.example.com".into(),
            generation: 1,
            machines: ["mac", "nas", "vps"]
                .into_iter()
                .zip(machines)
                .map(|(name, version)| {
                    serde_json::from_value(serde_json::json!({
                        "name": name, "node_id": "", "address": "", "online": true,
                        "nett_version": version,
                    }))
                    .expect("machine")
                })
                .collect(),
            backup: None,
        };
        let current = env!("CARGO_PKG_VERSION");
        let asked = |s: &StatusResponse| before(HYBRID_SINCE, s, &state).expect("read");
        assert!(
            asked(&status(
                current,
                [Some(current), Some("1.0.0"), Some(current)]
            ))
            .is_empty()
        );
        assert_eq!(
            asked(&status("0.18.2", [Some("0.19.2"), None, Some(current)])),
            [
                "the Hub runs 0.18.2",
                "mac runs 0.19.2",
                "nas has never connected to the Hub"
            ]
        );
        let quic = status(current, [Some("0.20.0"), Some(current), Some(current)]);
        assert_eq!(
            before(QUIC_SINCE, &quic, &state).expect("read"),
            ["mac runs 0.20.0"]
        );
    }

    /// What the Hub holds decides what happens to this computer's copy: a site ahead of the copy
    /// replaces it, a Hub restored from a backup keeps it and is told what it lacks, and a Hub that
    /// went back by itself is an error (design/hub.md sections 4 and 8.2).
    #[test]
    fn a_restored_hub_behind_the_copy_is_reported_and_keeps_it() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path().join("site");
        SiteDir::init(&dir, "https://nett.invalid").expect("init");
        let site = SiteDir::open(&dir).expect("open");
        let key = site
            .key(&site.load().expect("load").trust_anchors)
            .expect("key");
        let signed = |revision: u64| {
            let mut state = site.load().expect("load");
            state.next_rule = u32::try_from(revision).expect("small");
            let bytes = site_bytes(&state).expect("bytes");
            let signature = pushed::sign(&bytes, revision, &key).expect("signed");
            (bytes, signature)
        };
        let reply = |revision: u64, restored: bool| {
            let (bytes, signature) = signed(revision);
            SiteResponse {
                state: Some(String::from_utf8(bytes).expect("UTF-8")),
                signature: Some(serde_json::to_value(signature).expect("json")),
                revision,
                restored,
            }
        };
        let copy = || site.copy_revision().expect("copy");
        let (bytes, signature) = signed(4);
        site.save_copy(&bytes, Some(&signature)).expect("copy");

        let behind = take_site(&site, reply(2, true))
            .expect("restored")
            .expect("behind");
        assert_eq!((behind.revision, copy()), (2, 4));
        let error = take_site(&site, reply(2, false)).expect_err("went back");
        assert!(
            error.to_string().contains("behind the copy here"),
            "{error}"
        );
        assert_eq!(copy(), 4);
        // Once the Hub holds the copy or more, restored or not, there is nothing to bring back
        for (revision, restored) in [(4, true), (5, true), (6, false)] {
            let behind = take_site(&site, reply(revision, restored)).expect("taken");
            assert!(behind.is_none());
            assert_eq!(copy(), revision);
        }
    }

    /// Runs `wait_for_check` over the Hub's `replies`; returns its result and what it said.
    fn checked(
        replies: Vec<anyhow::Result<ReleaseCheck>>,
        patience: usize,
    ) -> (anyhow::Result<Option<String>>, Vec<String>) {
        let mut replies = replies.into_iter();
        let mut left = patience;
        let mut said = Vec::new();
        let result = wait_for_check(
            || {
                replies
                    .next()
                    .expect("asked once more than the Hub answers")
            },
            || {
                left = left.saturating_sub(1);
                left == 0
            },
            |line| said.push(line),
        );
        (result, said)
    }

    fn fetching(done: usize) -> anyhow::Result<ReleaseCheck> {
        Ok(ReleaseCheck {
            running: true,
            fetching: Some(nett_proto::api::ReleaseFetch {
                version: "9.9.9".into(),
                done,
                programs: 13,
            }),
            problem: None,
        })
    }

    fn ended(problem: Option<&str>) -> anyhow::Result<ReleaseCheck> {
        Ok(ReleaseCheck {
            running: false,
            fetching: None,
            problem: problem.map(str::to_owned),
        })
    }

    /// `nett site upgrade` waits until the Hub holds the release, says each step once, and gives up
    /// waiting at its bound (design/release.md section 7).
    #[test]
    fn an_upgrade_waits_until_the_hub_holds_the_release() {
        let (result, said) = checked(
            vec![fetching(4), fetching(4), fetching(9), ended(None)],
            100,
        );
        assert_eq!(result.expect("checked"), None);
        assert_eq!(
            said,
            [
                "The Hub is fetching 9.9.9: 4 of 13 programs done",
                "The Hub is fetching 9.9.9: 9 of 13 programs done",
            ]
        );
        let (result, _) = checked(vec![fetching(4), fetching(4)], 2);
        let error = result.expect_err("too long").to_string();
        assert!(error.contains("run the command again"), "{error}");
    }

    /// A check that failed, and a Hub on a release before the request, leave the release the Hub
    /// holds to approve, with the reason; a Hub that refuses or cannot be reached ends the command.
    #[test]
    fn an_upgrade_goes_on_with_what_the_hub_holds() {
        let answered = |status| {
            Err(HttpError::Status {
                url: "https://hub.example.com".into(),
                status,
                title: "Upgrades are off".into(),
                detail: String::new(),
            }
            .into())
        };
        let (result, _) = checked(vec![ended(Some("no answer within 30s"))], 100);
        let why = result.expect("goes on").expect("a reason");
        assert!(why.contains("no answer within 30s"), "{why}");
        let (result, _) = checked(vec![answered(404)], 100);
        let why = result.expect("goes on").expect("a reason");
        assert!(why.contains("every 6 hours"), "{why}");
        let (result, _) = checked(vec![answered(409)], 100);
        let error = format!("{:#}", result.expect_err("refused"));
        assert!(error.contains("Upgrades are off"), "{error}");
    }

    #[test]
    fn a_refused_token_says_how_to_come_back() {
        let answered = |status| {
            explain_refused_token(
                HttpError::Status {
                    url: "https://hub.example.com".into(),
                    status,
                    title: "Unauthorized".into(),
                    detail: String::new(),
                }
                .into(),
            )
        };
        let refused = answered(401);
        assert!(format!("{refused:#}").contains("nett site signer key"));
        // Callers still see what the Hub answered
        assert_eq!(status_of(&refused), Some(401));
        assert!(hub_failed(&refused));
        assert!(!format!("{:#}", answered(503)).contains("signer key"));
    }

    #[test]
    fn site_and_node_hub_files_are_private_and_reject_each_other() {
        use nett_node::config::HubConfig;
        use std::os::unix::fs::PermissionsExt as _;

        let site = tempfile::tempdir().expect("site");
        let node = tempfile::tempdir().expect("machine");
        let dir = site.path();
        let hub = SiteHub {
            url: "https://hub.example.com".into(),
            hub_key: Bytes32([3; 32]),
            tls_fingerprint: None,
            token: "nett_tok_00_x".into(),
        };
        hub.save(dir).expect("site credential");
        let pin = HubConfig {
            url: hub.url.clone(),
            hub_key: hub.hub_key,
            tls_fingerprint: hub.tls_fingerprint,
            node_id: "node_01J9Z3K8Q2T7V4X6Y8A0B2C401".into(),
        };
        pin.save(node.path()).expect("machine pin");
        for path in [dir, node.path()] {
            let metadata = std::fs::metadata(path.join("hub.json")).expect("saved");
            assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        }
        assert_eq!(
            SiteHub::load(dir).expect("site").map(|h| h.token),
            Some(hub.token)
        );
        assert_eq!(HubConfig::load(node.path()).expect("node"), Some(pin));
        assert!(SiteHub::load(node.path()).is_err());
        assert!(HubConfig::load(dir).is_err());

        let file = dir.join("hub.json");
        let mut mixed: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&file).expect("file")).expect("site json");
        mixed["node_id"] = "node_01J9Z3K8Q2T7V4X6Y8A0B2C401".into();
        std::fs::write(file, mixed.to_string()).expect("mixed fields");
        assert!(SiteHub::load(dir).is_err());
        assert!(HubConfig::load(dir).is_err());
    }
}
