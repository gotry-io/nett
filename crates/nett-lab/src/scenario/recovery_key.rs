//! The recovery key is replaced (design/site.md section 3.2, ADR 0040): a site as a release before
//! 0.20 left it, with P-256 keys, the recovery key offline and a computer that signs with its own
//! key, gets hybrid keys. The Hub runs in h; a, b and c join the site first, and `box` waits to
//! join. c is away while the recovery key is replaced twice. Checks:
//!
//! - a and b take each new trust anchor list and everything signed again, and the packets between
//!   them never stop;
//! - c, back after both handovers, follows them and reaches b;
//! - The Hub, restored from a backup made before the first handover, takes the computer's copy back,
//!   and the members go on;
//! - The token `box` had stops working, and a new one joins it.

use std::path::Path;
use std::time::Duration;

use anyhow::Context as _;
use nett_core::time::now_ms;
use nett_site::dir::{SiteDir, new_signer_id};
use nett_site::signers;
use nett_trust::signing::{RecoveryKeyPair, SignerKeyPair};

use super::hub::{HubLab, join_token};
use super::machine_obfs::{longest_gap, probe_stream};
use super::{Lab, LabNode, Report, count, events, nett_status, ping, wait_for, write_report};
use crate::net::Underlay;
use crate::topology::Topology;

/// Upper bound for the members to report a change applied, also after the Hub restarted: nett-node's
/// backoff is at most 60 seconds.
const APPLIED: Duration = Duration::from_secs(90);
/// The longest the probe stream may stop: nothing in a handover touches a connection, so this is
/// what a busy machine under the lab may add.
const GAP_LIMIT_MS: u64 = 1_000;

pub fn recovery_key(topology: &Path, nett: &Path, out: &Path) -> anyhow::Result<Report> {
    let topo = Topology::load(topology)?;
    let underlay = Underlay::plan(&topo)?;
    let ns = |name: &str| -> anyhow::Result<String> {
        Ok(underlay
            .node(name)
            .with_context(|| format!("the recovery-key scenario needs a node `{name}`"))?
            .netns
            .clone())
    };
    let net_h = underlay.node("h").context("planned node")?;
    let hub_ip = net_h.public_ipv4.unwrap_or(net_h.ipv4);
    let (ns_h, ns_a, ns_b) = (ns("h")?, ns("a")?, ns("b")?);
    let (ns_c, ns_box) = (ns("c")?, ns("d")?);
    underlay.down()?;
    let mut report = Report::new("recovery-key");
    std::fs::create_dir_all(out).with_context(|| format!("creating {}", out.display()))?;
    let mut lab = Lab::bring_up(underlay, &topo)?;

    let site = out.join("site");
    let offline = out.join("offline.pk8");
    earlier_site(&site, &offline)?;
    let mut h = HubLab::linked_to(nett, out, site, &ns_h, hub_ip, &["a", "b", "c"])?;
    let b = h.join(&mut lab, out, "b", &ns_b, true, false)?;
    let a = h.join(&mut lab, out, "a", &ns_a, false, false)?;
    let userspace = topo.node("c").is_some_and(|n| n.userspace);
    let c = h.join(&mut lab, out, "c", &ns_c, false, userspace)?;
    h.site_cmd(&["allow", "a,c", "b", "--yes"])?;
    let added = h.site_cmd(&["add", "box", "--yes"])?;
    let old_token = join_token(&added).context("nett site add printed no token")?;
    h.wait_acked("applied", APPLIED)?;
    for (name, netns) in [("a", &ns_a), ("c", &ns_c)] {
        let reached = ping(netns, &b.mesh_ipv4.to_string());
        report.check(
            &format!("start:{name}-reaches-b"),
            reached.is_ok(),
            reached.unwrap_or_else(|e| format!("{e:#}")),
        );
    }
    let backup = out.join("hub-before.db");
    h.backup(&backup)?;
    let stream = std::net::SocketAddr::new(b.mesh_ipv4.into(), 7000);
    let stream = probe_stream(&mut lab, "a", "b", stream, out)?;
    std::thread::sleep(Duration::from_secs(2));
    let from = now_ms();

    // c is away for both handovers: the first to hybrid keys with the key kept offline, the second
    // from the one the first left in the site directory, as after a leak
    lab.stop("c")?;
    let online = ["a".to_owned(), "b".to_owned()];
    let offline = offline.to_string_lossy().into_owned();
    let handovers: [(&str, &[&str], u64); 2] = [
        (
            "first",
            &["recovery-key", "--recovery", &offline, "--yes"],
            3,
        ),
        ("second", &["recovery-key", "--yes"], 4),
    ];
    for (which, args, version) in handovers {
        let taken = [&a, &b].map(|n| count(&events(n), "trust_anchors_updated"));
        let replaced = h.site_cmd(args);
        let said = format!("~ trust anchors v{} -> v{version}", version - 1);
        report.check(
            &format!("{which}:pushed"),
            replaced
                .as_ref()
                .is_ok_and(|o| o.contains(&said) && o.contains("The new recovery key is in")),
            replaced.unwrap_or_else(|e| format!("{e:#}")),
        );
        let applied = h.wait_acked_by(&online, "applied", APPLIED);
        report.check(
            &format!("{which}:members-apply"),
            applied.is_ok(),
            applied.map_or_else(
                |e| format!("{e:#}"),
                |s| format!("generation {}", s.generation),
            ),
        );
        for (node, before) in [&a, &b].into_iter().zip(taken) {
            took_anchors(&mut report, which, node, before);
        }
    }
    let signers = h.site_cmd(&["signers"]);
    report.check(
        "computer:signs-with-its-new-key",
        signers.as_ref().is_ok_and(|s| {
            s.contains("desk") && s.contains("this computer") && !s.contains("earlier kind")
        }),
        signers.unwrap_or_else(|e| format!("{e:#}")),
    );
    let changed = h.site_cmd(&["allow", "b", "a", "22/tcp", "--yes"]);
    report.check(
        "computer:changes-the-site",
        changed.is_ok(),
        changed.unwrap_or_else(|e| format!("{e:#}")),
    );

    let before = count(&events(&c), "trust_anchors_updated");
    lab.spawn(&c, nett)?;
    took_anchors(&mut report, "back", &c, before);
    let applied = h.wait_acked("applied", APPLIED);
    report.check(
        "back:c-applies",
        applied.is_ok(),
        applied.map_or_else(
            |e| format!("{e:#}"),
            |s| format!("generation {}", s.generation),
        ),
    );
    let reached = ping(&ns_c, &b.mesh_ipv4.to_string());
    report.check(
        "back:c-reaches-b",
        reached.is_ok(),
        reached.unwrap_or_else(|e| format!("{e:#}")),
    );

    h.restore(&backup)?;
    let back = h.site_cmd(&["status", "--yes"]);
    report.check(
        "restored:takes-the-copy",
        back.as_ref().is_ok_and(|o| o.contains("Pushed.")),
        back.unwrap_or_else(|e| format!("{e:#}")),
    );
    let applied = h.wait_acked("applied", APPLIED);
    report.check(
        "restored:members-apply",
        applied.is_ok(),
        applied.map_or_else(
            |e| format!("{e:#}"),
            |s| format!("generation {}", s.generation),
        ),
    );

    let gap = longest_gap(&stream, from);
    report.check(
        "stream:never-stops",
        gap.as_ref().is_ok_and(|g| *g < GAP_LIMIT_MS),
        gap.map_or_else(|e| format!("{e:#}"), |g| format!("longest gap {g} ms")),
    );
    for node in [&a, &b, &c] {
        let problems = nett_status(nett, node).map(|s| s.problems);
        report.check(
            &format!("{}:no-problems", node.name),
            problems.as_ref().is_ok_and(Vec::is_empty),
            format!("{problems:?}"),
        );
    }

    let dir = out.join("box");
    let refused = join(nett, &ns_box, &dir, old_token);
    report.check(
        "box:old-token-refused",
        refused
            .as_ref()
            .is_err_and(|e| format!("{e:#}").contains("expired")),
        refused.map_or_else(|e| format!("{e:#}"), |o| format!("unexpected success: {o}")),
    );
    let joined = h
        .site_cmd(&["invite", "box", "--yes"])
        .and_then(|said| join(nett, &ns_box, &dir, join_token(&said).unwrap_or_default()));
    report.check(
        "box:new-token-joins",
        joined.is_ok(),
        joined.unwrap_or_else(|e| format!("{e:#}")),
    );
    if !report.passed {
        report.record("diagnosis", super::diagnose(&lab, &[a, b, c]));
    }
    write_report(out, &report)?;
    Ok(report)
}

/// A site of the earlier kind in `dir`, whose recovery key is moved to `offline`, on a computer that
/// signs it with its own key as `desk`: what `nett site init` and `nett site signer add` of a
/// release before 0.20 leave.
fn earlier_site(dir: &Path, offline: &Path) -> anyhow::Result<()> {
    std::fs::remove_dir_all(dir).ok();
    let recovery = RecoveryKeyPair::generate_earlier()?;
    SiteDir::init_with(dir, "https://nett.invalid", &recovery)?;
    let site = SiteDir::open(dir)?;
    let mut state = site.load()?;
    let key = SignerKeyPair::generate_earlier()?;
    signers::add(
        &mut state,
        &recovery,
        new_signer_id()?,
        "desk".parse()?,
        key.public_key(),
    )?;
    site.save(&state)?;
    nett_core::file::write_private(&dir.join("signer.pk8"), &key.to_file())
        .map_err(anyhow::Error::msg)?;
    std::fs::rename(dir.join("recovery.pk8"), offline)?;
    Ok(())
}

/// `nett join` with new keys in `dir`, in the namespace `netns`.
fn join(nett: &Path, netns: &str, dir: &Path, token: &str) -> anyhow::Result<String> {
    std::fs::remove_dir_all(dir).ok();
    let dir = dir.to_string_lossy();
    crate::cmd::run_in(
        netns,
        &nett.display().to_string(),
        ["join", token, "--dir", &dir],
    )
}

/// Checks that `node` takes trust anchors beyond the `before` updates it had taken.
fn took_anchors(report: &mut Report, which: &str, node: &LabNode, before: usize) {
    let updated = wait_for(node, "trust_anchors_updated", |ev| {
        count(ev, "trust_anchors_updated") > before
    });
    report.check(
        &format!("{which}:{}:takes-the-anchors", node.name),
        updated.is_ok(),
        updated.map_or_else(
            |e| format!("{e:#}"),
            |()| {
                events(node)
                    .iter()
                    .rfind(|e| e["event"] == "trust_anchors_updated")
                    .map(ToString::to_string)
                    .unwrap_or_default()
            },
        ),
    );
}
