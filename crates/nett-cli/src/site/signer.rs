//! `nett site signer`, `nett site signers` and `nett site recovery-key` (design/site.md sections 3.1
//! and 3.2, ADR 0036, ADR 0040): with a Hub, several computers sign the site, each with a key of its
//! own, and the recovery key alone changes the trust anchor list that names them.

use std::path::Path;

use anyhow::{Context as _, bail, ensure};
use nett_core::name::NodeName;
use nett_site::dir::{RECOVERY_FILE, SIGNER_FILE, SiteDir, new_signer_id, recovery_at};
use nett_site::signers::{self, NewSigner};
use nett_site::state::State;
use nett_trust::anchors::TrustAnchorsDoc;
use nett_trust::encoding::Timestamp;
use nett_trust::keys::KeyKind;
use nett_trust::signing::{PayloadSigner as _, RecoveryKeyPair};

use super::{Signs, Steps, modify};
use crate::hub::SiteHub;
use crate::layout::table;

/// `nett site signer key`: creates this computer's signing key when it has none, and prints the
/// line that adds it.
pub fn key(dir: &Path) -> anyhow::Result<()> {
    let site = SiteDir::open_for_signer(dir)?;
    let (key, created) = site.ensure_signer_key()?;
    let public_key = key.public_key();
    if created {
        outln!(
            "Created this computer's signing key in {}.",
            dir.join(SIGNER_FILE).display()
        );
    }
    if dir.join(nett_site::dir::STATE_FILE).exists() {
        let anchors = site.load()?.trust_anchors;
        if let Some((me, _)) = site.own_signer(&anchors)? {
            if anchors.kind() == KeyKind::Hybrid {
                outln!("This computer signs the site as {}.", me.name);
                return Ok(());
            }
            outln!(
                "This computer signs the site as {} with a key of the earlier kind, which counts \
                 until the site's recovery key is replaced. After that, add its new key.",
                me.name
            );
        }
    }
    outln!(
        "On a computer that holds the site's recovery key, run:\n  nett site signer add <name> {}",
        signers::key_line(&public_key)
    );
    Ok(())
}

/// `nett site signer add <name> [<key>]`: adds the computer the key line belongs to, or this one.
pub fn add(
    dir: &Path,
    name: NodeName,
    line: Option<&str>,
    recovery: Option<&Path>,
    yes: bool,
) -> anyhow::Result<()> {
    let hub = need_hub(dir)?;
    let (recovery, public_key, this_computer) = {
        let site = SiteDir::open(dir)?;
        let anchors = site.load()?.trust_anchors;
        ensure!(
            anchors.kind() == KeyKind::Hybrid,
            "this site has keys of the earlier kind and takes no new signing computer; `nett site \
             recovery-key` gives it post-quantum keys, then add the computer"
        );
        let recovery = recovery_key(&site, &anchors, recovery)?;
        let own = site.signer_key()?.map(|k| k.public_key());
        match line {
            Some(line) => {
                let key = signers::parse_key_line(line)?;
                let mine = own.as_ref() == Some(&key);
                (recovery, key, mine)
            }
            None => (recovery, site.ensure_signer_key()?.0.public_key(), true),
        }
    };
    let id = new_signer_id()?;
    let shown = name.clone();
    let linking = |state: &State| -> anyhow::Result<()> {
        if this_computer {
            outln!(
                "This computer signs with its own key now. The recovery key is needed only to add \
                 or remove a signing computer, so it can move offline."
            );
            return Ok(());
        }
        let code = crate::hub::signer_link_code(&hub, state, id.as_str())?;
        outln!("On {shown}, run within 1 hour (once):\n  nett site link {code}");
        Ok(())
    };
    let recovery_key = &recovery;
    modify(
        dir,
        yes,
        Box::new(|s| {
            Ok(signers::add(
                s,
                recovery_key,
                id.clone(),
                name.clone(),
                public_key.clone(),
            )?)
        }),
        Steps {
            signs: Signs::Recovery(&recovery),
            after: Some(&linking),
            ..Steps::default()
        },
    )
}

/// `nett site signer remove <name>`: the recovery key signs a list without it, and signs again what
/// it signed (design/auth.md section 11.2). The Hub ends the removed computer's token, unless that
/// is the token of this command, which holds the recovery key.
pub fn remove(
    dir: &Path,
    name: NodeName,
    recovery: Option<&Path>,
    yes: bool,
) -> anyhow::Result<()> {
    need_hub(dir)?;
    let recovery = {
        let site = SiteDir::open(dir)?;
        recovery_key(&site, &site.load()?.trust_anchors, recovery)?
    };
    let recovery_key = &recovery;
    modify(
        dir,
        yes,
        Box::new(|s| {
            signers::remove(s, recovery_key, &name, Timestamp::now())?;
            Ok(())
        }),
        Steps {
            signs: Signs::Recovery(&recovery),
            ..Steps::default()
        },
    )
}

/// `nett site signer link <name>`: a new link code for a signing computer that has not linked yet
/// (design/hub.md section 3.1).
pub fn link(dir: &Path, name: &NodeName) -> anyhow::Result<()> {
    let hub = need_hub(dir)?;
    let site = SiteDir::open(dir)?;
    let state = site.load()?;
    let signer = state
        .trust_anchors
        .signers
        .iter()
        .find(|s| s.name == *name)
        .with_context(|| format!("no signing computer is named `{name}`"))?;
    if site
        .own_signer(&state.trust_anchors)?
        .is_some_and(|(me, _)| me.id == signer.id)
    {
        bail!("{name} is this computer, which is linked already");
    }
    let code = crate::hub::signer_link_code(&hub, &state, signer.id.as_str())?;
    outln!("On {name}, run within 1 hour (once):\n  nett site link {code}");
    Ok(())
}

/// `nett site signers`: each signing computer, which one this is, and whether this computer holds
/// the recovery key.
pub fn list(dir: &Path, json: bool) -> anyhow::Result<()> {
    let site = SiteDir::open(dir)?;
    let state = site.load()?;
    let own = site
        .own_signer(&state.trust_anchors)?
        .map(|(me, _)| me.id.clone());
    let recovery = site.recovery(&state.trust_anchors)?.is_some();
    let post_quantum = state.trust_anchors.kind() == KeyKind::Hybrid;
    if json {
        let list: Vec<serde_json::Value> = state
            .trust_anchors
            .signers
            .iter()
            .map(|s| {
                serde_json::json!({
                    "name": s.name,
                    "id": s.id,
                    "this_computer": own.as_ref() == Some(&s.id),
                })
            })
            .collect();
        let doc = serde_json::json!({
            "trust_anchors_version": state.trust_anchors.version,
            "signers": list,
            "recovery_key_here": recovery,
            "post_quantum": post_quantum,
        });
        outln!("{}", serde_json::to_string_pretty(&doc)?);
        return Ok(());
    }
    if state.trust_anchors.signers.is_empty() {
        outln!(
            "No signing computers: the recovery key signs the site. `nett site signer add <name>` \
             adds one."
        );
    } else {
        let mut rows = vec![["NAME", "ID", ""].map(String::from)];
        for s in &state.trust_anchors.signers {
            rows.push([
                s.name.to_string(),
                s.id.to_string(),
                if own.as_ref() == Some(&s.id) {
                    "this computer".to_owned()
                } else {
                    String::new()
                },
            ]);
        }
        out!("{}", table(&rows));
    }
    outln!(
        "{}",
        if recovery {
            "This computer holds the recovery key."
        } else {
            "The recovery key is not on this computer."
        }
    );
    if !post_quantum {
        outln!(
            "The site's keys are of the earlier kind; `nett site recovery-key` gives it \
             post-quantum ones."
        );
    }
    Ok(())
}

/// `nett site recovery-key` (design/site.md section 3.2): replaces the recovery key, and with it
/// this computer's signing key when that one is of the earlier kind. The new keys are on disk before
/// the push and take their places once the change is made, so a command that failed in between is run
/// again and goes on with the same keys.
pub fn replace(dir: &Path, recovery: Option<&Path>, yes: bool) -> anyhow::Result<()> {
    let hub = SiteHub::load(dir)?;
    let site = SiteDir::open(dir)?;
    let state = site.load()?;
    let anchors = &state.trust_anchors;
    if settle(&site, anchors)? {
        return Ok(());
    }
    match &hub {
        Some(hub) => crate::hub::require_release(
            hub,
            &state,
            crate::hub::HYBRID_SINCE,
            "the new recovery key",
        )?,
        None if anchors.kind() == KeyKind::Earlier => outln!(
            "Every machine needs nett 0.20 or later before it gets this change: an earlier release \
             refuses it."
        ),
        None => {}
    }
    let present = recovery_key(&site, anchors, recovery)?;
    let next = site.next_recovery_key()?;
    // A hybrid signing key stays in the list; one of the earlier kind makes room for a new one
    let own = site
        .own_signer(anchors)?
        .filter(|_| anchors.kind() == KeyKind::Earlier)
        .map(|(me, _)| anyhow::Ok((me.id.clone(), new_signer_id()?, site.ensure_signer_key()?.0)))
        .transpose()?;
    // `modify` opens the directory itself
    drop(site);
    let changed = modify(
        dir,
        yes,
        Box::new(|s| {
            let own = own.as_ref().map(|(replaces, id, key)| NewSigner {
                replaces: replaces.clone(),
                id: id.clone(),
                key,
            });
            signers::replace_recovery_key(s, &present, &next, own.as_ref(), Timestamp::now())?;
            Ok(())
        }),
        Steps {
            signs: Signs::Handover(&next),
            ..Steps::default()
        },
    );
    // Said also when a machine did not apply the change, which is made by then
    let site = SiteDir::open(dir)?;
    let anchors = site.load()?.trust_anchors;
    if next.named_in(&anchors) {
        replaced(&site, &anchors)?;
    }
    changed
}

/// Puts the new keys in place when a `nett site recovery-key` that stopped halfway left them beside
/// the old ones, and says so. Returns whether it did.
pub fn settle(site: &SiteDir, anchors: &TrustAnchorsDoc) -> anyhow::Result<bool> {
    let settled = site.settle_keys(anchors)?;
    if settled {
        outln!(
            "The site has its new recovery key: finishing the `nett site recovery-key` that made it."
        );
        replaced(site, anchors)?;
    }
    Ok(settled)
}

/// What to do with the new recovery key and copies of the old one.
fn replaced(site: &SiteDir, anchors: &TrustAnchorsDoc) -> anyhow::Result<()> {
    let file = site.path().join(RECOVERY_FILE);
    if site.own_signer(anchors)?.is_some() {
        outln!(
            "The new recovery key is in {}. Store it offline, then delete it here: this computer \
             signs with its own key.",
            file.display()
        );
    } else {
        outln!(
            "The new recovery key is in {} and signs everything in this network. Back it up offline \
             now.",
            file.display()
        );
    }
    outln!(
        "Delete copies of the old one once every machine has applied the change{}.",
        if SiteHub::load(site.path())?.is_some() {
            " and `nett site status` shows a backup made after it"
        } else {
            ""
        }
    );
    Ok(())
}

fn need_hub(dir: &Path) -> anyhow::Result<SiteHub> {
    SiteHub::load(dir)?.context(
        "signing computers share the site through a Hub; link one first with `nett site link`",
    )
}

/// The site's recovery key: in the site directory, or the file `--recovery` names.
fn recovery_key(
    site: &SiteDir,
    anchors: &TrustAnchorsDoc,
    path: Option<&Path>,
) -> anyhow::Result<RecoveryKeyPair> {
    let Some(path) = path else {
        return site.recovery(anchors)?.with_context(|| {
            format!(
                "this signs with the site's recovery key, which is not in {}; --recovery <file> \
                 names a copy of it",
                site.path().display()
            )
        });
    };
    let key = recovery_at(path)?;
    ensure!(
        key.named_in(anchors),
        "{} is not the recovery key of this site",
        path.display()
    );
    Ok(key)
}
