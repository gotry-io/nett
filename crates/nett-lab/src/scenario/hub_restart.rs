//! A machine that restarted tells its peers through the Hub (design/prototype.md scenario 35,
//! design/mesh.md section 8.4): the site and the Hub run in h; a, b and c join through the Hub, and
//! `nett site set b --obfs` gives b its own obfuscated port, which a (kernel WireGuard) and c (the
//! userspace data plane) reach. b's nett daemon restarts, then c's: each restart loses the sessions
//! of the userspace data plane. b's notice through the Hub has a and c, which decide their pairs,
//! handshake again at once, where the probes alone take about 3 seconds (scenario 34); c handshakes
//! as soon as it sends again. d, public on kernel WireGuard, only answers c over a link with 150 ms
//! of delay: c's notice reaches it while the handshake c began is on its way, which kernel WireGuard
//! does not show yet.

use std::path::Path;
use std::time::Duration;

use anyhow::Context as _;
use nett_core::time::now_ms;
use nett_mesh::status::PathKindDoc;

use super::hub::HubLab;
use super::machine_obfs::{longest_gap, probe_stream, probe_streams, wait_tunnel};
use super::wireguard_block::candidates;
use super::{
    Lab, LabNode, Report, count, events, nett_status, switches_since, wait_for, write_report,
};
use crate::net::Underlay;
use crate::topology::Topology;

/// How long a pair has to reach the path a step expects.
const SETTLE: Duration = Duration::from_secs(60);
/// How long the pairs are watched before and after a restart.
const WATCH: Duration = Duration::from_secs(20);
/// How long b's nett daemon has to exit once its port needs the userspace data plane.
const EXIT_WITHIN: Duration = Duration::from_secs(10);
/// The longest a probe stream may stop when its peer restarts: the daemon starting, its Hub session
/// coming up, one trip through the Hub and a handshake. The probes alone take about 3 seconds, and
/// WireGuard alone 15.
const RESTART_GAP_LIMIT_MS: u64 = 2_000;
const OBFS_PORT: &str = "41920";
/// Added to d's link in each direction: a handshake with d takes as long as c's Hub session to come
/// up, or longer.
const D_DELAY_MS: u32 = 150;

pub fn hub_restart(
    topology: &Path,
    nett: &Path,
    out: &Path,
    with_tailscale: bool,
) -> anyhow::Result<Report> {
    let topo = Topology::load(topology)?;
    let underlay = Underlay::plan(&topo)?;
    let ns = |name: &str| -> anyhow::Result<String> {
        Ok(underlay
            .node(name)
            .with_context(|| format!("the hub-restart scenario needs a node `{name}`"))?
            .netns
            .clone())
    };
    let net_h = underlay.node("h").context("planned node")?;
    let hub_ip = net_h.public_ipv4.unwrap_or(net_h.ipv4);
    let ns_h = ns("h")?;
    let names: Vec<(String, String)> = ["b", "a", "c", "d"]
        .into_iter()
        .map(|n| Ok((n.to_owned(), ns(n)?)))
        .collect::<anyhow::Result<_>>()?;
    underlay.down()?;
    let mut report = Report::new("35-hub-restart");
    std::fs::create_dir_all(out).with_context(|| format!("creating {}", out.display()))?;
    let mut lab = Lab::bring_up(underlay, &topo)?;

    let h = HubLab::linked(nett, out, &ns_h, hub_ip, &["a", "b", "c", "d"])?;
    let mut nodes = Vec::new();
    for (name, netns) in &names {
        nodes.push(h.join(
            &mut lab,
            out,
            name,
            netns,
            name == "b" || name == "d",
            topo.node(name).is_some_and(|n| n.userspace),
        )?);
    }
    let (b, a, c, d) = (&nodes[0], &nodes[1], &nodes[2], &nodes[3]);
    h.site_cmd(&["allow", "a", "b", "--yes"])?;
    h.site_cmd(&["allow", "c", "b", "--yes"])?;
    h.site_cmd(&["allow", "c", "d", "--yes"])?;

    // b's own obfuscated port: its daemon starts again on the userspace data plane
    let changes = count(&events(b), "data_plane_changes");
    let set = h.site_cmd(&["set", "b", "--obfs", "--obfs-port", OBFS_PORT, "--yes"]);
    report.check(
        "b:offers-its-port",
        set.is_ok(),
        set.unwrap_or_else(|e| format!("{e:#}")),
    );
    wait_for(b, "data_plane_changes", |ev| {
        count(ev, "data_plane_changes") > changes
    })?;
    lab.wait_exit("b", EXIT_WITHIN)?;
    lab.spawn(b, nett)?;
    for (name, client) in [("a", a), ("c", c)] {
        let reached = wait_tunnel(nett, client, b, SETTLE, PathKindDoc::DirectObfs);
        report.check(
            &format!("{name}:on-the-obfuscated-port"),
            reached.is_ok(),
            match reached {
                Ok(s) => candidates(&s, b),
                Err(e) => format!(
                    "{e:#}; {}",
                    nett_status(nett, client)
                        .map_or_else(|e| format!("{e:#}"), |s| candidates(&s, b))
                ),
            },
        );
    }
    let files = probe_streams(&mut lab, b.mesh_ipv4.into(), out)?;
    crate::fault::set_link(
        &lab.underlay,
        "d",
        &crate::fault::Netem {
            delay_ms: Some(D_DELAY_MS),
            ..Default::default()
        },
    )?;
    let to_d = probe_stream(
        &mut lab,
        "c",
        "d",
        std::net::SocketAddr::new(d.mesh_ipv4.into(), 7200),
        out,
    )?;
    std::thread::sleep(WATCH);

    // b restarts: a and c, which decide their pairs, handshake again on their paths
    let restarted = now_ms();
    lab.stop("b")?;
    lab.spawn(b, nett)?;
    let gaps = back(
        nett,
        &mut report,
        "b",
        [("a", a), ("c", c)],
        b,
        &files,
        restarted,
    )?;
    // c restarts: b, which follows in that pair, handshakes again on its endpoint
    let restarted = now_ms();
    lab.stop("c")?;
    lab.spawn(c, nett)?;
    let c_gap = back(
        nett,
        &mut report,
        "c",
        [("c", c)],
        b,
        &files[1..],
        restarted,
    )?;
    // c handshakes as soon as it sends again, often before its Hub session is up: b then has a new
    // session already and no notice to act on
    report.record(
        "c:b-switches-since-the-restart",
        format!("{:?}", switches_since(b, restarted)),
    );
    // d only answers c: what it does on c's notice must not cost the session c is making
    let d_gap = longest_gap(&to_d, restarted)?;
    report.check(
        "c:d-longest-gap",
        d_gap <= RESTART_GAP_LIMIT_MS,
        format!(
            "{d_gap} ms; d's switches since the restart: {:?}",
            switches_since(d, restarted)
        ),
    );
    if with_tailscale {
        let ts = tailscale_restart(&topo, &out.join("tailscale"))?;
        report.record(
            "tailscale:longest-gaps",
            format!(
                "b restarts: a {} ms, c {} ms; c restarts: c {} ms",
                ts[0], ts[1], ts[2]
            ),
        );
        report.check(
            "not-worse-than-tailscale",
            gaps[0] <= ts[0].max(RESTART_GAP_LIMIT_MS)
                && gaps
                    .get(1)
                    .is_none_or(|g| *g <= ts[1].max(RESTART_GAP_LIMIT_MS))
                && c_gap[0] <= ts[2].max(RESTART_GAP_LIMIT_MS),
            format!("nett: {gaps:?}, {c_gap:?}; tailscale: {ts:?}"),
        );
    }
    if !report.passed {
        report.record("diagnosis", super::diagnose(&lab, &nodes));
    }
    write_report(out, &report)?;
    drop(h);
    Ok(report)
}

/// After `restarted` restarted at `from_ms`: each client is back on b's obfuscated port, its probe
/// stream stopped no longer than [`RESTART_GAP_LIMIT_MS`], and a client that decides its pair
/// handshook again on the notice; the longest gaps.
fn back<const N: usize>(
    nett: &Path,
    report: &mut Report,
    restarted: &str,
    clients: [(&str, &LabNode); N],
    b: &LabNode,
    files: &[std::path::PathBuf],
    from_ms: u64,
) -> anyhow::Result<Vec<u64>> {
    let mut gaps = Vec::new();
    for (name, client) in clients {
        let back = wait_tunnel(nett, client, b, SETTLE, PathKindDoc::DirectObfs);
        report.check(
            &format!("{restarted}:{name}-back-on-the-obfuscated-port"),
            back.is_ok(),
            back.err().map(|e| format!("{e:#}")).unwrap_or_default(),
        );
    }
    std::thread::sleep(WATCH);
    for ((name, client), file) in clients.into_iter().zip(files) {
        let gap = longest_gap(file, from_ms)?;
        report.check(
            &format!("{restarted}:{name}-longest-gap"),
            gap <= RESTART_GAP_LIMIT_MS,
            format!("{gap} ms"),
        );
        if name != restarted {
            let switches = switches_since(client, from_ms);
            report.check(
                &format!("{restarted}:{name}-handshook-again-on-the-notice"),
                switches
                    .iter()
                    .any(|(_, reason)| reason == "peer_restarted"),
                format!("{switches:?}"),
            );
        }
        gaps.push(gap);
    }
    Ok(gaps)
}

/// Scenario 35 with Tailscale in nett's place: b's tailscaled restarts, then c's; the longest gaps
/// in a's and c's probe streams when b restarts and in c's when c does.
fn tailscale_restart(topo: &Topology, out: &Path) -> anyhow::Result<[u64; 3]> {
    use crate::tailscale::TailscaleLab;
    let underlay = Underlay::plan(topo)?;
    underlay.down()?;
    std::fs::create_dir_all(out).with_context(|| format!("creating {}", out.display()))?;
    let mut lab = Lab::bring_up(underlay, topo)?;
    let mut ts = TailscaleLab::up(out, &["a", "b", "c"])?;
    let ip_b = ts.ipv4("b")?;
    for from in ["a", "c"] {
        ts.cli(from, &["ping", "-c", "20", &ip_b.to_string()]).ok();
    }
    let files = probe_streams(&mut lab, ip_b.into(), out)?;
    std::thread::sleep(WATCH);
    let restarted = now_ms();
    ts.stop_node("b");
    ts.start_node("b")?;
    std::thread::sleep(SETTLE);
    let b_gaps = [
        longest_gap(&files[0], restarted)?,
        longest_gap(&files[1], restarted)?,
    ];
    let restarted = now_ms();
    ts.stop_node("c");
    ts.start_node("c")?;
    std::thread::sleep(SETTLE);
    let c_gap = longest_gap(&files[1], restarted)?;
    drop(ts);
    drop(lab);
    Ok([b_gaps[0], b_gaps[1], c_gap])
}
