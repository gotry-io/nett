//! A relay the peer's WireGuard port cannot reach (design/mesh.md section 7.1, design/prototype.md
//! scenario 27): the network drops what leaves b's WireGuard port toward r1, and b's TLS to r1, while
//! b's other UDP ports reach r1. Every path through r1 needs a leg to b, so a settles on r2 over TLS
//! and stays there. With b's TLS passing, b could meet a at r1 over it.

use std::path::Path;
use std::time::Duration;

use anyhow::Context as _;
use nett_core::time::now_ms;

use super::{
    PathMonitor, Report, count, diagnose, settle_on_relay, start, start_workload, switches_since,
    wait_for, write_report,
};
use crate::material;
use crate::measure::{probe_stats, tcp_stats};
use crate::net::Underlay;
use crate::topology::Topology;

/// How long the pair is watched once it has settled. A relay path that WireGuard cannot cross but
/// that looks healthy is tried again within seconds of leaving it, and more slowly after each
/// failure; this window holds several such attempts.
const WATCH: Duration = Duration::from_secs(90);

pub fn relay_port_block(topology: &Path, nett: &Path, out: &Path) -> anyhow::Result<Report> {
    let topo = Topology::load(topology)?;
    let underlay = Underlay::plan(&topo)?;
    underlay.down()?;
    let generated = material::generate(&topo, &underlay, out, false)?;
    let mut lab = start(&topo, &generated, underlay, nett)?;
    let mut report = Report::new("27-relay-port-block");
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
    let r1 = lab.underlay.public_ipv4("r1").context("r1's address")?;
    crate::fault::block_udp_port_toward("b", material::LISTEN_PORT, &[r1.into()])?;
    crate::fault::block_tcp_toward("b", &[r1.into()])?;

    let relays = ["r1", "r2"];
    let links = relays
        .iter()
        .map(|r| {
            lab.underlay
                .node(r)
                .map(|n| (n.netns.clone(), "eth0".to_owned()))
                .with_context(|| format!("relay {r}"))
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    let monitor = PathMonitor::start(links);
    let (probe_file, tcp_file) = start_workload(&mut lab, "a", "b", b.mesh_ipv4.into(), out)?;
    let settled = settle_on_relay(&monitor, &probe_file, "nett")
        .map_err(|e| e.context(diagnose(&lab, &generated.nodes)))?;
    report.check(
        "settles-on-r2",
        relays[settled] == "r2",
        format!("traffic through {}", relays[settled]),
    );

    let from = now_ms();
    std::thread::sleep(WATCH);
    let to = now_ms();
    let later = switches_since(a, from);
    report.check(
        "stays-off-r1",
        later.is_empty(),
        format!("switches in {WATCH:?}: {later:?}"),
    );
    let probes = probe_stats(&probe_file, from, to)?;
    report.check(
        "no-interruption",
        probes.max_gap_ms < 1000,
        format!("longest gap {} ms", probes.max_gap_ms),
    );
    let tcp = tcp_stats(&tcp_file, from, to)?;
    report.check(
        "long-connection-never-reset",
        tcp.ended.is_none(),
        format!("{tcp:?}"),
    );
    if !report.passed {
        report.record("diagnosis", diagnose(&lab, &generated.nodes));
    }
    write_report(out, &report)?;
    Ok(report)
}
