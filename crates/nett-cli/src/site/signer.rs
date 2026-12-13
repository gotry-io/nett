//! `nett site signer` and `nett site signers` (design/site.md section 3.1, ADR 0036): with a Hub,
//! several computers sign the site, each with a key of its own, and the recovery key alone changes
//! the trust anchor list that names them.

use std::path::Path;

use anyhow::{Context as _, bail};
use nett_core::name::NodeName;
use nett_site::dir::{RECOVERY_FILE, SIGNER_FILE, SiteDir, new_signer_id, recovery_at};
use nett_site::signers;
use nett_site::state::State;
use nett_trust::encoding::Timestamp;
use nett_trust::signing::RecoveryKeyPair;

use super::{Steps, modify, require_release};
use crate::hub::SiteHub;
use crate::layout::table;

/// The first release that knows signing computers (ADR 0036): a machine before it refuses a
/// desired state whose trust anchors name one.
const SIGNERS_SINCE: &str = "0.15.0";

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
    if dir.join(nett_site::dir::STATE_FILE).exists()
        && let Some(me) = signers::find_by_key(&site.load()?.trust_anchors, &public_key)
    {
        outln!("This computer signs the site as {}.", me.name);
        return Ok(());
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
    let recovery = recovery_key(dir, recovery)?;
    let (public_key, this_computer) = {
        let site = SiteDir::open(dir)?;
        let own = site.signer_key()?.map(|k| k.public_key());
        match line {
            Some(line) => {
                let key = signers::parse_key_line(line)?;
                let mine = own.as_ref() == Some(&key);
                (key, mine)
            }
            None => (site.ensure_signer_key()?.0.public_key(), true),
        }
    };
    let state = SiteDir::open(dir)?.load()?;
    if state.trust_anchors.signers.is_empty() {
        require_release(dir, SIGNERS_SINCE, "the first signing computer is added")?;
    }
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
            recovery: Some(&recovery),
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
    let recovery = recovery_key(dir, recovery)?;
    let recovery_key = &recovery;
    modify(
        dir,
        yes,
        Box::new(|s| {
            signers::remove(s, recovery_key, &name, Timestamp::now())?;
            Ok(())
        }),
        Steps {
            recovery: Some(&recovery),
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
        .signer_key()?
        .is_some_and(|k| k.public_key() == signer.public_key)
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
    let own = site.signer_key()?.map(|k| k.public_key());
    let recovery = dir.join(RECOVERY_FILE).exists();
    let mine = |public_key: &str| own.as_deref() == Some(public_key);
    if json {
        let list: Vec<serde_json::Value> = state
            .trust_anchors
            .signers
            .iter()
            .map(|s| {
                serde_json::json!({
                    "name": s.name,
                    "id": s.id,
                    "this_computer": mine(&s.public_key),
                })
            })
            .collect();
        let doc = serde_json::json!({
            "trust_anchors_version": state.trust_anchors.version,
            "signers": list,
            "recovery_key_here": recovery,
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
                if mine(&s.public_key) {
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
    Ok(())
}

fn need_hub(dir: &Path) -> anyhow::Result<SiteHub> {
    SiteHub::load(dir)?.context(
        "signing computers share the site through a Hub; link one first with `nett site link`",
    )
}

/// The site's recovery key: `recovery.pk8` in the site directory, or the file `--recovery` names.
fn recovery_key(dir: &Path, path: Option<&Path>) -> anyhow::Result<RecoveryKeyPair> {
    let path = path.map_or_else(|| dir.join(RECOVERY_FILE), Path::to_path_buf);
    recovery_at(&path).with_context(|| {
        "adding or removing a signing computer signs with the site's recovery key; --recovery \
         <file> names a copy of it"
    })
}
