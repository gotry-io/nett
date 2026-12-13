//! Several signing computers (ADR 0036, design/hub.md section 10): the site and the Hub run in a;
//! a and b join through the Hub. A second computer, `laptop` (a site directory of its own),
//! creates its key, the first computer adds it with the recovery key, and it links with the code
//! that prints. The laptop changes the access rules with its own key, the members apply them, and
//! the first computer's next command starts from the laptop's change. Then the first computer
//! removes the laptop: the rules the laptop signed are signed again with the recovery key and
//! arrive with the trust anchor update, the members take the update and keep their connection,
//! and the laptop's token no longer works.

use std::path::Path;
use std::time::Duration;

use anyhow::Context as _;

use super::hub::HubLab;
use super::{Lab, Report, count, events, nett_status, ping, wait_for, write_report};
use crate::net::Underlay;
use crate::topology::Topology;

/// Upper bound for every member to report a change applied.
const APPLIED: Duration = Duration::from_secs(30);

pub fn signers(topology: &Path, nett: &Path, out: &Path) -> anyhow::Result<Report> {
    let topo = Topology::load(topology)?;
    let underlay = Underlay::plan(&topo)?;
    let net_a = underlay
        .node("a")
        .context("the signers scenario needs a node `a`")?;
    let hub_ip = net_a.public_ipv4.unwrap_or(net_a.ipv4);
    let ns_a = net_a.netns.clone();
    let ns_b = underlay
        .node("b")
        .context("the signers scenario needs a node `b`")?
        .netns
        .clone();
    underlay.down()?;
    let mut report = Report::new("signers");
    std::fs::create_dir_all(out).with_context(|| format!("creating {}", out.display()))?;
    let mut lab = Lab::bring_up(underlay, &topo)?;

    let h = HubLab::linked(nett, out, &ns_a, hub_ip, &["a", "b"])?;
    let a = h.join(&mut lab, out, "a", &ns_a, true, false)?;
    let b = h.join(&mut lab, out, "b", &ns_b, true, false)?;
    h.site_cmd(&["allow", "a", "b", "--yes"])?;
    h.site_cmd(&["allow", "b", "a", "--yes"])?;
    h.wait_acked("applied", APPLIED)?;
    let reached = ping(&ns_a, &b.mesh_ipv4.to_string());
    report.check(
        "start:a-reaches-b",
        reached.is_ok(),
        reached.unwrap_or_else(|e| format!("{e:#}")),
    );

    // The laptop creates its key; the first computer adds it with the recovery key
    let laptop = out.join("laptop");
    std::fs::remove_dir_all(&laptop).ok();
    let key = h.site_cmd_at(&laptop, &["signer", "key"])?;
    let line = key
        .split_whitespace()
        .find(|w| w.starts_with(nett_site::signers::KEY_PREFIX))
        .context("nett site signer key printed no key line")?
        .to_owned();
    let added = h.site_cmd(&["signer", "add", "laptop", &line, "--yes"]);
    report.check(
        "add:pushed",
        added
            .as_ref()
            .is_ok_and(|o| o.contains("+ signing computer laptop")),
        added
            .as_ref()
            .map_or_else(|e| format!("{e:#}"), Clone::clone),
    );
    let code = added
        .as_deref()
        .unwrap_or_default()
        .split_whitespace()
        .find(|w| w.starts_with(nett_proto::token::LINK_PREFIX))
        .context("nett site signer add printed no link code")?
        .to_owned();
    let applied = h.wait_acked("applied", APPLIED);
    report.check(
        "add:members-take-the-update",
        applied.is_ok(),
        applied.map_or_else(
            |e| format!("{e:#}"),
            |s| format!("generation {}", s.generation),
        ),
    );
    let linked = h.site_cmd_at(&laptop, &["link", &code]);
    report.check(
        "link:laptop",
        linked.is_ok(),
        linked.unwrap_or_else(|e| format!("{e:#}")),
    );

    // The laptop signs a change with its own key; the members apply it
    let changed = h.site_cmd_at(&laptop, &["allow", "a", "b", "8080/tcp", "--yes"]);
    report.check(
        "laptop:change-pushed",
        changed.is_ok(),
        changed.unwrap_or_else(|e| format!("{e:#}")),
    );
    let applied = h.wait_acked("applied", APPLIED);
    report.check(
        "laptop:members-apply",
        applied.is_ok(),
        applied.map_or_else(
            |e| format!("{e:#}"),
            |s| format!("generation {}", s.generation),
        ),
    );
    let site_rules = h.site_cmd(&["rules", "--json"])?;
    report.check(
        "first:starts-from-the-laptop",
        site_rules.contains("8080"),
        site_rules,
    );
    let versions = |when: &str, report: &mut Report| -> Option<u64> {
        let status = nett_status(nett, &a);
        let version = status
            .as_ref()
            .ok()
            .and_then(|s| s.config.access_rules_version);
        report.record(
            &format!("{when}:a-access-rules"),
            status.map_or_else(
                |e| format!("{e:#}"),
                |s| format!("v{version:?}, problems {:?}", s.problems),
            ),
        );
        version
    };
    let by_laptop = versions("laptop", &mut report);

    // The first computer removes the laptop: what it signed is signed again with the recovery key
    let anchors_a = count(&events(&a), "trust_anchors_updated");
    let anchors_b = count(&events(&b), "trust_anchors_updated");
    let removed = h.site_cmd(&["signer", "remove", "laptop", "--yes"]);
    report.check(
        "remove:pushed",
        removed
            .as_ref()
            .is_ok_and(|o| o.contains("- signing computer laptop")),
        removed
            .as_ref()
            .map_or_else(|e| format!("{e:#}"), Clone::clone),
    );
    for (node, before) in [(&a, anchors_a), (&b, anchors_b)] {
        let updated = wait_for(node, "trust_anchors_updated", |ev| {
            count(ev, "trust_anchors_updated") > before
        });
        report.check(
            &format!("remove:{}:takes-the-update", node.name),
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
    let applied = h.wait_acked("applied", APPLIED);
    report.check(
        "remove:members-apply",
        applied.is_ok(),
        applied.map_or_else(
            |e| format!("{e:#}"),
            |s| format!("generation {}", s.generation),
        ),
    );
    let by_recovery = versions("removed", &mut report);
    report.check(
        "remove:rules-signed-again",
        matches!((by_laptop, by_recovery), (Some(l), Some(r)) if r > l),
        format!("{by_laptop:?} -> {by_recovery:?}"),
    );
    let problems = nett_status(nett, &a).map(|s| s.problems);
    report.check(
        "remove:no-problems",
        problems.as_ref().is_ok_and(Vec::is_empty),
        format!("{problems:?}"),
    );
    let reached = ping(&ns_a, &b.mesh_ipv4.to_string());
    report.check(
        "remove:a-still-reaches-b",
        reached.is_ok(),
        reached.unwrap_or_else(|e| format!("{e:#}")),
    );
    let refused = h.site_cmd_at(&laptop, &["allow", "b", "a", "9090/tcp", "--yes"]);
    report.check(
        "remove:laptop-refused",
        refused.is_err(),
        refused.map_or_else(|e| format!("{e:#}"), |o| format!("unexpected success: {o}")),
    );
    if !report.passed {
        report.record("diagnosis", super::diagnose(&lab, &[a, b]));
    }
    write_report(out, &report)?;
    Ok(report)
}
