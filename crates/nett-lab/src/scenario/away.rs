//! A machine that is off the network for minutes (design/mesh.md section 7, design/prototype.md
//! scenario 43): its peer sends little for it meanwhile, and the pair works again within seconds of its
//! return, whichever of the two was away.

use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::Context as _;
use nett_core::time::now_ms;

use super::{Report, count, diagnose, ping, start, switches_since, wait_for, write_report};
use crate::cmd::run_in;
use crate::fault;
use crate::material;
use crate::net::Underlay;
use crate::topology::Topology;

/// Rounds of probes wait a tenth of the peer's silence: 18 seconds at the end.
const AWAY: Duration = Duration::from_secs(180);
const WATCHED: Duration = Duration::from_secs(60);
/// What the peer sends in [`WATCHED`] at the end: the relays' probes, four rounds of all paths,
/// WireGuard's handshake every 5 seconds, and up to three key requests of 1.3 KB. Probing as in the
/// first seconds takes over 50 KB.
const SENT_LIMIT: u64 = 15_000;
/// The relays are probed every 5 seconds, and the first reply brings a round for every peer; then a
/// handshake.
const RETURN_LIMIT: Duration = Duration::from_secs(12);

pub fn away(topology: &Path, nett: &Path, out: &Path) -> anyhow::Result<Report> {
    let topo = Topology::load(topology)?;
    let underlay = Underlay::plan(&topo)?;
    underlay.down()?;
    let generated = material::generate(&topo, &underlay, out, false)?;
    let lab = start(&topo, &generated, underlay, nett)?;
    let mut report = Report::new("43-away");
    for node in &generated.nodes {
        wait_for(node, "peers_applied", |ev| count(ev, "peers_applied") > 0)?;
    }
    let node = |name: &str| {
        let mut nodes = generated.nodes.iter();
        nodes
            .find(|n| n.name == name)
            .with_context(|| format!("node {name}"))
    };
    let a = node("a")?;
    let b = node("b")?.mesh_ipv4.to_string();
    let ns_a = lab.underlay.node("a").context("node a")?.netns.clone();
    ping(&ns_a, &b)?;
    std::thread::sleep(Duration::from_secs(30));

    for name in ["b", "a"] {
        fault::set_plugged(&lab.underlay, name, false)?;
        std::thread::sleep(AWAY.saturating_sub(WATCHED));
        let watched_at = now_ms();
        let before = fault::counters(&ns_a, "eth0")?;
        std::thread::sleep(WATCHED);
        let after = fault::counters(&ns_a, "eth0")?;
        if name == "b" {
            let sent = after.1.saturating_sub(before.1);
            report.check(
                "b-away:a-sends-little",
                (1..=SENT_LIMIT).contains(&sent),
                format!("{sent} bytes in the last {WATCHED:?} of {AWAY:?}"),
            );
            // The paths it tries in turn are no news
            let during = switches_since(a, watched_at);
            report.check(
                "b-away:a-records-no-switches",
                during.is_empty(),
                format!("{during:?}"),
            );
        }
        fault::set_plugged(&lab.underlay, name, true)?;
        let back = Instant::now();
        let reached = loop {
            if run_in(&ns_a, "ping", ["-c", "1", "-W", "1", &b]).is_ok() {
                break Some(back.elapsed());
            }
            if back.elapsed() >= 5 * RETURN_LIMIT {
                break None;
            }
            std::thread::sleep(Duration::from_millis(200));
        };
        report.check(
            &format!("{name}-back:reached-within-seconds"),
            reached.is_some_and(|t| t <= RETURN_LIMIT),
            format!("after {reached:?}"),
        );
        std::thread::sleep(Duration::from_secs(30));
    }
    if !report.passed {
        report.record("diagnosis", diagnose(&lab, &generated.nodes));
    }
    write_report(out, &report)?;
    Ok(report)
}
