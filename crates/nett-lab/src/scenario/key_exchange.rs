//! The key exchange between two members (design/mesh.md section 4.3, design/prototype.md scenario
//! 41): with its messages dropped the pair has no WireGuard session at all, while a key it has stays
//! in use; a pair that lost its keys connects again by itself, under loss and with a clock an hour
//! off.

use std::collections::BTreeSet;
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::Context as _;
use nett_core::time::now_ms;
use nett_mesh::dataplane::INTERFACE_NAME;
use nett_mesh::status::{PeerState, ProblemKind};

use super::{
    Lab, Report, diagnose, nett_status, spawn_all, start_workload, wg_peers, write_report,
};
use crate::cmd::run_in;
use crate::fault::Netem;
use crate::material::{self, LabNode};
use crate::measure::{probe_stats, tcp_stats};
use crate::net::Underlay;
use crate::topology::Topology;

/// The mesh reports an exchange that fails after 30 seconds of requests without a response; the
/// pair's next exchange is at most 2 minutes away (3 for the end that follows).
const REPORTED_AT_START: Duration = Duration::from_secs(45);
const REPORTED_IN_USE: Duration = Duration::from_secs(170);
/// Requests go out at most 15 seconds apart while the peer is heard.
const AFTER_THE_BLOCK: Duration = Duration::from_secs(20);
const UNDER_LOSS: Duration = Duration::from_secs(30);
const LOSS_PERCENT: f32 = 10.0;
/// What a stream may stop for when the peer lost its keys, without the Hub to tell of it.
const KEYS_LOST_GAP_LIMIT_MS: u64 = 5_000;
const WATCH: Duration = Duration::from_secs(10);
const CLOCK_SKEW_MS: &str = "3600000";

pub fn key_exchange(topology: &Path, nett: &Path, out: &Path) -> anyhow::Result<Report> {
    let topo = Topology::load(topology)?;
    let underlay = Underlay::plan(&topo)?;
    underlay.down()?;
    let generated = material::generate(&topo, &underlay, out, false)?;
    let mut report = Report::new("41-key-exchange");
    let mut lab = Lab::bring_up(underlay, &topo)?;
    let node = |name: &str| {
        generated
            .nodes
            .iter()
            .find(|n| n.name == name)
            .with_context(|| format!("node {name}"))
    };
    let (a, b) = (node("a")?, node("b")?);
    let netns = |lab: &Lab, name: &str| -> anyhow::Result<String> {
        Ok(lab
            .underlay
            .node(name)
            .context("planned node")?
            .netns
            .clone())
    };
    let (ns_a, ns_b) = (netns(&lab, "a")?, netns(&lab, "b")?);
    let to_b = b.mesh_ipv4.to_string();

    // Nothing of the exchange reaches or leaves b from the start: every WireGuard message at b
    // would be a session without the key
    crate::fault::drop_key_messages("b")?;
    let capture = out.join("cap-b-wireguard.txt");
    lab.tool(
        &ns_b,
        "tcpdump",
        &[
            "-n",
            "-l",
            "-i",
            "eth0",
            "udp and udp[8] >= 1 and udp[8] <= 4 and udp[9:2] = 0 and udp[11] = 0",
        ],
        &capture,
    )?;
    spawn_all(&mut lab, &generated, nett, |_| Vec::new(), &[])?;
    let reported = wait_problem(nett, a, REPORTED_AT_START);
    report.check(
        "dropped-from-the-start:reported",
        reported
            .as_deref()
            .is_some_and(|r| r.contains("no connection")),
        format!("{reported:?}"),
    );
    let reached = connected(&ns_a, &to_b, Duration::from_secs(5));
    let state = nett_status(nett, a)?.peers.first().map(|p| p.state);
    let peers: BTreeSet<String> = wg_peers(&ns_a)?
        .into_iter()
        .chain(wg_peers(&ns_b)?)
        .collect();
    let sent = packets(&capture);
    report.check(
        "dropped-from-the-start:no-wireguard",
        reached.is_none() && state == Some(PeerState::Connecting) && peers.is_empty() && sent == 0,
        format!("reached {reached:?}, state {state:?}, peers {peers:?}, {sent} WireGuard packets"),
    );
    crate::fault::unblock_udp("b")?;
    let after = connected(&ns_a, &to_b, AFTER_THE_BLOCK);
    report.check(
        "let-through:connected",
        after.is_some(),
        format!("after {after:?}"),
    );
    let first = preshared(&ns_a)?;
    report.check(
        "let-through:same-preshared-key",
        first.is_some() && first == preshared(&ns_b)?,
        String::new(),
    );

    // With a key in use: the exchange fails, the connection goes on; then the key changes under it
    let (probe_file, tcp_file) = start_workload(&mut lab, "a", "b", b.mesh_ipv4.into(), out)?;
    std::thread::sleep(WATCH);
    let from = now_ms();
    crate::fault::drop_key_messages("b")?;
    let reported = wait_problem(nett, a, REPORTED_IN_USE);
    report.check(
        "dropped-in-use:reported",
        reported.as_deref().is_some_and(|r| r.contains("last key")),
        format!("{reported:?} after {} s", (now_ms() - from) / 1000),
    );
    let kept = preshared(&ns_a)?;
    crate::fault::unblock_udp("b")?;
    let renewed = wait_until(AFTER_THE_BLOCK, || {
        Ok(preshared(&ns_a)?.is_some_and(|k| Some(k) != kept)
            && preshared(&ns_a)? == preshared(&ns_b)?)
    })?;
    std::thread::sleep(WATCH);
    let to = now_ms();
    let problem = problem(nett, a)?;
    report.check(
        "let-through-again:key-changed",
        renewed.is_some() && problem.is_none(),
        format!("after {renewed:?}; problem {problem:?}"),
    );
    let probes = probe_stats(&probe_file, from, to)?;
    report.check(
        "in-use:no-interruption",
        probes.max_gap_ms < 1_000,
        format!(
            "longest gap {} ms in {} s",
            probes.max_gap_ms,
            (to - from) / 1000
        ),
    );

    // b comes back without its keys, as after a reboot; nobody tells a
    let from = now_ms();
    restart_without_keys(&mut lab, b, &ns_b, nett, &[])?;
    std::thread::sleep(WATCH * 2);
    let probes = probe_stats(&probe_file, from, now_ms())?;
    report.check(
        "keys-lost:longest-gap",
        probes.max_gap_ms <= KEYS_LOST_GAP_LIMIT_MS,
        format!("{} ms; gaps {:?}", probes.max_gap_ms, probes.gaps),
    );
    let tcp = tcp_stats(&tcp_file, from, now_ms())?;
    report.check(
        "long-connection-never-reset",
        tcp.ended.is_none(),
        format!("{tcp:?}"),
    );

    // Both come back without keys while the link loses packets
    crate::fault::set_link(&lab.underlay, "a", &Netem::loss(LOSS_PERCENT))?;
    restart_without_keys(&mut lab, a, &ns_a, nett, &[])?;
    restart_without_keys(&mut lab, b, &ns_b, nett, &[])?;
    let lossy = connected(&ns_a, &to_b, UNDER_LOSS);
    report.check(
        "under-loss:connected",
        lossy.is_some(),
        format!("after {lossy:?}"),
    );
    crate::fault::clear_link(&lab.underlay, "a")?;

    // b's clock is an hour ahead, so no probe between the two counts
    restart_without_keys(
        &mut lab,
        b,
        &ns_b,
        nett,
        &["--clock-offset-ms".to_owned(), CLOCK_SKEW_MS.to_owned()],
    )?;
    let skewed = connected(&ns_a, &to_b, AFTER_THE_BLOCK);
    report.check(
        "wrong-clock:connected",
        skewed.is_some() && preshared(&ns_a)? == preshared(&ns_b)?,
        format!("after {skewed:?}"),
    );

    if !report.passed {
        report.record("diagnosis", diagnose(&lab, &generated.nodes));
    }
    write_report(out, &report)?;
    Ok(report)
}

/// Starts a node again as after a reboot: kernel WireGuard's interface is gone with its keys.
fn restart_without_keys(
    lab: &mut Lab,
    node: &LabNode,
    netns: &str,
    nett: &Path,
    extra: &[String],
) -> anyhow::Result<()> {
    lab.stop(&node.name)?;
    run_in(netns, "ip", ["link", "del", INTERFACE_NAME])?;
    lab.spawn_with(node, nett, extra, &[])
}

/// The key exchange problem a node's status lists.
fn problem(nett: &Path, node: &LabNode) -> anyhow::Result<Option<String>> {
    Ok(nett_status(nett, node)?
        .problems
        .into_iter()
        .find(|p| p.kind == ProblemKind::KeyExchange)
        .map(|p| p.reason))
}

fn wait_problem(nett: &Path, node: &LabNode, within: Duration) -> Option<String> {
    let mut found = None;
    wait_until(within, || {
        // The daemon may not answer yet
        found = problem(nett, node).unwrap_or_default();
        Ok(found.is_some())
    })
    .ok()?;
    found
}

/// How long until a ping gets through.
fn connected(netns: &str, to: &str, within: Duration) -> Option<Duration> {
    wait_until(within, || {
        Ok(run_in(netns, "ping", ["-c", "1", "-W", "1", to]).is_ok())
    })
    .ok()?
}

fn wait_until(
    within: Duration,
    mut done: impl FnMut() -> anyhow::Result<bool>,
) -> anyhow::Result<Option<Duration>> {
    let start = Instant::now();
    while start.elapsed() < within {
        if done()? {
            return Ok(Some(start.elapsed()));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(None)
}

/// The preshared key of the node's one peer. It is compared and never printed.
fn preshared(netns: &str) -> anyhow::Result<Option<String>> {
    let out = run_in(netns, "wg", ["show", INTERFACE_NAME, "preshared-keys"])?;
    Ok(out
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .filter(|k| *k != "(none)")
        .map(str::to_owned))
}

/// Packets tcpdump wrote to `capture`, one line each, between its own messages.
fn packets(capture: &Path) -> usize {
    std::fs::read_to_string(capture)
        .unwrap_or_default()
        .lines()
        .filter(|l| l.contains(" IP ") || l.contains(" IP6 "))
        .count()
}
