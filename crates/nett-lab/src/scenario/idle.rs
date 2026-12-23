//! A pair nobody uses (design/mesh.md section 7, design/prototype.md scenario 42): its tunnel carries
//! a few probes a minute, a direct path that breaks meanwhile is left within seconds, so the peer's
//! first packet finds a working path, and once somebody uses it the pair returns to direct.

use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::Context as _;
use nett_core::time::now_ms;

use super::{
    Report, count, diagnose, events, nett_status, ping, start, switches_since, wait_for,
    write_report,
};
use crate::cmd::run_in;
use crate::fault;
use crate::material;
use crate::net::Underlay;
use crate::topology::Topology;

/// The first minute of the candidates' probes, 30 seconds since the last packet, and room.
const REST: Duration = Duration::from_secs(75);
const WATCHED: Duration = Duration::from_secs(60);
/// Both ways in the tunnel over [`WATCHED`]: seven probes and their replies, a handshake and
/// keepalives. A pair in use takes over 10 KB.
const TUNNEL_LIMIT: u64 = 3_000;
/// A probe every 10 seconds, and as long to find the path broken as on a pair in use.
const LEAVE_LIMIT: Duration = Duration::from_secs(15);
const RETURN_LIMIT: Duration = Duration::from_secs(60);

pub fn idle(topology: &Path, nett: &Path, out: &Path) -> anyhow::Result<Report> {
    let topo = Topology::load(topology)?;
    let underlay = Underlay::plan(&topo)?;
    underlay.down()?;
    let generated = material::generate(&topo, &underlay, out, false)?;
    let lab = start(&topo, &generated, underlay, nett)?;
    let mut report = Report::new("42-idle");
    for node in &generated.nodes {
        wait_for(node, "peers_applied", |ev| count(ev, "peers_applied") > 0)?;
    }
    let node = |name: &str| {
        generated
            .nodes
            .iter()
            .find(|n| n.name == name)
            .with_context(|| format!("node {name}"))
    };
    let (a, b) = (node("a")?, node("b")?);
    let netns = |name: &str| {
        let node = lab.underlay.node(name);
        node.map(|n| n.netns.clone())
            .with_context(|| format!("node {name} has no namespace"))
    };
    let (ns_a, ns_b) = (netns("a")?, netns("b")?);
    ping(&ns_a, &b.mesh_ipv4.to_string())?;
    std::thread::sleep(REST);

    let tunnel = || -> anyhow::Result<u64> {
        let status = nett_status(nett, a)?;
        let peer = status
            .peers
            .iter()
            .find(|p| p.mesh.contains(&b.mesh_ipv4.into()))
            .context("b in a's status")?;
        Ok(peer.rx_bytes + peer.tx_bytes)
    };
    let watched_at = now_ms();
    let (tunnel_before, wire_before) = (tunnel()?, fault::counters(&ns_a, "eth0")?);
    std::thread::sleep(WATCHED);
    let (tunnel_after, wire_after) = (tunnel()?, fault::counters(&ns_a, "eth0")?);
    let carried = tunnel_after.saturating_sub(tunnel_before);
    report.check(
        "idle:tunnel-carries-a-few-probes",
        (1..=TUNNEL_LIMIT).contains(&carried),
        format!("{carried} bytes in {WATCHED:?}, both ways"),
    );
    report.record(
        "idle:link",
        format!(
            "{} bytes received and {} sent by a in {WATCHED:?}",
            wire_after.0.saturating_sub(wire_before.0),
            wire_after.1.saturating_sub(wire_before.1)
        ),
    );
    let during = switches_since(a, watched_at);
    report.check(
        "idle:stays-on-its-path",
        during.is_empty(),
        format!("{during:?}"),
    );

    let a_egress = lab.underlay.egress_ipv4("a").context("a egress")?;
    let broke_at = now_ms();
    fault::block_udp_with("b", &[a_egress.into()])?;
    let started = Instant::now();
    let left = loop {
        let left = events(a)
            .iter()
            .filter(|e| e["event"] == "path_switched")
            .find_map(|e| e["at_ms"].as_u64()?.checked_sub(broke_at));
        if left.is_some() || started.elapsed() >= 2 * LEAVE_LIMIT {
            break left;
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    report.check(
        "broken:left-while-idle",
        left.is_some_and(|ms| u128::from(ms) <= LEAVE_LIMIT.as_millis()),
        format!("after {left:?} ms: {:?}", switches_since(a, broke_at)),
    );
    // The peer, which does not decide the path, is the first to need it
    std::thread::sleep(Duration::from_secs(2));
    let reached = run_in(
        &ns_b,
        "ping",
        ["-c", "3", "-i", "0.2", "-W", "1", &a.mesh_ipv4.to_string()],
    );
    report.check(
        "broken:the-peer-reaches-it",
        reached.is_ok(),
        reached.unwrap_or_else(|e| format!("{e:#}")),
    );

    std::thread::sleep(REST);
    fault::unblock_udp("b")?;
    std::thread::sleep(Duration::from_secs(5));
    let used_at = now_ms();
    let started = Instant::now();
    let back = loop {
        run_in(
            &ns_a,
            "ping",
            ["-c", "1", "-W", "1", &b.mesh_ipv4.to_string()],
        )
        .ok();
        let back = switches_since(a, used_at)
            .into_iter()
            .find(|(to, _)| to.starts_with("direct"));
        if back.is_some() || started.elapsed() >= RETURN_LIMIT {
            break back.map(|s| (started.elapsed(), s));
        }
        std::thread::sleep(Duration::from_millis(500));
    };
    report.check(
        "used:returns-to-direct",
        back.is_some(),
        format!("{back:?}"),
    );
    if !report.passed {
        report.record("diagnosis", diagnose(&lab, &generated.nodes));
    }
    write_report(out, &report)?;
    Ok(report)
}
