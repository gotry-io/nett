//! Scenario 44 (design/prototype.md section 6.3), a network that lets UDP through only on port 443:
//! 1. Starts on `Direct` with candidates `[direct, relay:r1, relay-quic:r1, relay-tls:r1]`.
//! 2. Blocks all UDP except UDP 443 upstream of `a`: `a` selects `RelayQuic` over `RelayTls`, and
//!    passes full 1280 B MTU IPv4 packets (`ping -M do -s 1252`, total 1280 B) plus bulk TCP.
//! 3. Narrows the network to an MTU of 1300 under the connection: full-size packets fit no QUIC
//!    datagram there, so `a` moves to `RelayTls`, and a transfer completes each way.
//! 4. Widens the network again, and blocks all UDP upstream of `a`: `a` stays on `RelayTls` and
//!    continues passing traffic.
//! 5. Lifts the block: `a` returns to `Direct`.

use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::Context as _;
use nett_mesh::status::PathKindDoc;

use super::{Report, bulk_transfer, count, diagnose, start, wait_for, write_report};
use crate::cmd::run_in;
use crate::material::{self, LabNode};
use crate::net::Underlay;
use crate::topology::Topology;

const SETTLE: Duration = Duration::from_secs(25);
const POLL: Duration = Duration::from_millis(250);
/// An outer MTU that carries the mesh's small packets and probes over QUIC, and no full-size one.
const NARROW_MTU: u16 = 1300;
const TRANSFER: u64 = 4 << 20;

pub fn quic_fallback(topology: &Path, nett: &Path, out: &Path) -> anyhow::Result<Report> {
    let topo = Topology::load(topology)?;
    let underlay = Underlay::plan(&topo)?;
    underlay.down()?;
    let generated = material::generate(&topo, &underlay, out, false)?;
    let mut lab = start(&topo, &generated, underlay, nett)?;
    let mut report = Report::new("quic-fallback");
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
    let ns_a = lab.underlay.node("a").context("ns a")?.netns.clone();
    let target = b.mesh_ipv4.to_string();

    // 1. Direct path initially
    let on_direct = wait_path(a, "b", SETTLE, |k| k == PathKindDoc::Direct);
    report.check(
        "starts-direct",
        on_direct.is_ok(),
        on_direct.unwrap_or_else(|e| format!("{e:#}")),
    );
    let ping_direct = super::ping(&ns_a, &target);
    report.check(
        "ping-direct",
        ping_direct.is_ok(),
        ping_direct.unwrap_or_else(|e| format!("{e:#}")),
    );

    // 2. Block all UDP except 443 upstream of a -> selects RelayQuic over RelayTls
    crate::fault::block_udp_except_port_upstream(&lab.underlay, "a", material::RELAY_QUIC_PORT)?;
    let on_quic = wait_path(a, "b", SETTLE, |k| k == PathKindDoc::RelayQuic);
    report.check(
        "selects-quic-over-tls",
        on_quic.is_ok(),
        on_quic.unwrap_or_else(|e| format!("{e:#}")),
    );

    // Full 1280 B MTU IPv4 packet (20 B IP + 8 B ICMP + 1252 B payload = 1280 B) with DF set
    let mtu_ping = run_in(
        &ns_a,
        "ping",
        [
            "-c", "5", "-i", "0.2", "-W", "2", "-M", "do", "-s", "1252", &target,
        ],
    );
    report.check(
        "quic-full-1280-mtu",
        mtu_ping.is_ok(),
        mtu_ping
            .map(|_| "5 full 1280 B DF pings passed over QUIC".to_owned())
            .unwrap_or_else(|e| format!("{e:#}")),
    );

    // 3. The path under the connection gets narrower: small packets still pass over QUIC, full-size
    // ones do not, and a transfer needs them
    lab.underlay.set_internet_mtu(NARROW_MTU)?;
    for (port, from, to) in [(7100, a, b), (7101, b, a)] {
        let moved = bulk_transfer(&mut lab, from, to, TRANSFER, port, out);
        report.check(
            &format!("narrow-path:{}-to-{}", from.name, to.name),
            moved.as_ref().is_ok_and(|r| r.complete()),
            moved.map_or_else(|e| format!("{e:#}"), |r| format!("{r:?}")),
        );
    }
    let on_tls = wait_path(a, "b", SETTLE, |k| k == PathKindDoc::RelayTls);
    report.check(
        "narrow-path-uses-tls",
        on_tls.is_ok(),
        on_tls.unwrap_or_else(|e| format!("{e:#}")),
    );
    lab.underlay.set_internet_mtu(1500)?;

    // 4. Block all UDP including 443 -> RelayTls
    crate::fault::unblock_udp_upstream(&lab.underlay, "a")?;
    crate::fault::block_udp_upstream(&lab.underlay, "a")?;
    let on_tls = wait_path(a, "b", SETTLE, |k| k == PathKindDoc::RelayTls);
    report.check(
        "falls-back-to-tls",
        on_tls.is_ok(),
        on_tls.unwrap_or_else(|e| format!("{e:#}")),
    );
    let ping_tls = super::ping(&ns_a, &target);
    report.check(
        "ping-tls",
        ping_tls.is_ok(),
        ping_tls.unwrap_or_else(|e| format!("{e:#}")),
    );

    // 5. Restore UDP -> returns to Direct
    crate::fault::unblock_udp_upstream(&lab.underlay, "a")?;
    let back_direct = wait_path(a, "b", SETTLE, |k| k == PathKindDoc::Direct);
    report.check(
        "returns-to-direct",
        back_direct.is_ok(),
        back_direct.unwrap_or_else(|e| format!("{e:#}")),
    );

    if !report.passed {
        report.record("diagnosis", diagnose(&lab, &generated.nodes));
    }
    write_report(out, &report)?;
    Ok(report)
}

pub(super) fn wait_path(
    node: &LabNode,
    peer_name: &str,
    within: Duration,
    want: impl Fn(PathKindDoc) -> bool,
) -> anyhow::Result<String> {
    let sock = node.dir.join("mesh.sock");
    let start = Instant::now();
    let mut last = None;
    loop {
        if let Ok(doc) = nett_mesh::status::query(&sock)
            && let Some(peer) = doc
                .peers
                .iter()
                .find(|p| p.name.as_ref().is_some_and(|n| n.as_str() == peer_name))
            && let Some(path) = &peer.path
        {
            if want(path.kind) {
                return Ok(format!(
                    "{:?} in {:.1} s",
                    path.kind,
                    start.elapsed().as_secs_f64()
                ));
            }
            last = Some(path.kind);
        }
        if start.elapsed() >= within {
            anyhow::bail!("still on {last:?} after {within:?}");
        }
        std::thread::sleep(POLL);
    }
}
