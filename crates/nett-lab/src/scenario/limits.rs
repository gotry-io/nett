//! Scenario 39, limits set on the machine (design/mesh.md section 12.2, ADR 0037, design/prototype.md
//! section 6): the signed rules let client reach every port of web, and `nett block` on web refuses
//! some of them. Checks:
//!
//! - a blocked port refuses new connections and the others do not, also a port published with
//!   destination NAT as Docker does, by the port that is dialed; a connection that was open stays;
//! - reading the signed rules again and starting the daemon again change nothing;
//! - with a limits file that cannot be read, the daemon starts refusing everything and says so;
//! - `block all` leaves what web opens itself, and lifting the limits brings the signed rules back;
//! - `nett trust` lists the members, the rules and the limits from the machine's own trust store.
//!
//! With `--userspace web`, web's daemon leaves the kernel's nftables alone and filters in its own
//! data plane, as on DSM and macOS.

use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::Context as _;
use nett_core::time::now_ms;
use nett_mesh::status::ProblemKind;

use super::{Report, count, nett_status, ping, start_with, start_workload, wait_for, write_report};
use crate::cmd::{run, run_in};
use crate::material;
use crate::measure::{probe_stats, tcp_stats};
use crate::net::Underlay;
use crate::topology::Topology;

const BLOCKED: u16 = 22;
const OPEN: u16 = 8080;
/// Published to [`OPEN`].
const PUBLISHED: u16 = 9090;
/// The port of the long-lived connection [`start_workload`] opens.
const HELD: u16 = 7001;
/// A first connection may wait for the tunnel, and after a restart for its handshake.
const CONNECT_LIMIT: Duration = Duration::from_secs(20);

pub fn limits(topology: &Path, nett: &Path, out: &Path) -> anyhow::Result<Report> {
    let topo = Topology::load(topology)?;
    let underlay = Underlay::plan(&topo)?;
    underlay.down()?;
    let generated = material::generate(&topo, &underlay, out, false)?;
    let own_filter = topo.node("web").is_some_and(|n| n.userspace);
    let extra = |name: &str| -> Vec<String> {
        if name == "web" && own_filter {
            vec!["--without-nftables".to_owned()]
        } else {
            Vec::new()
        }
    };
    let mut lab = start_with(&topo, &generated, underlay, nett, extra, &[])?;
    let mut report = Report::new("39-limits");
    let node = |name: &str| {
        generated
            .nodes
            .iter()
            .find(|n| n.name == name)
            .with_context(|| format!("node `{name}` in the limits topology"))
    };
    let (web, client) = (node("web")?, node("client")?);
    let ns = |lab: &super::Lab, name: &str| -> anyhow::Result<String> {
        let net = lab.underlay.node(name).context("planned node")?;
        Ok(net.netns.clone())
    };
    let (ns_web, ns_client) = (ns(&lab, "web")?, ns(&lab, "client")?);
    for n in &generated.nodes {
        wait_for(n, "peers_applied", |ev| count(ev, "peers_applied") > 0)?;
    }
    for (netns, ip, port) in [
        (&ns_web, web.mesh_ipv4, BLOCKED),
        (&ns_web, web.mesh_ipv4, OPEN),
        (&ns_client, client.mesh_ipv4, OPEN),
    ] {
        let name = format!("accept-{ip}-{port}");
        lab.helper_in(
            netns,
            &[
                "accept-log",
                "--listen",
                &format!("{ip}:{port}"),
                "--out",
                &out.join(format!("{name}.txt")).to_string_lossy(),
            ],
            &out.join(format!("{name}.log")),
        )?;
    }
    // As Docker publishes a container's port: in the NAT table, before the packet is routed
    let publish = format!(
        "table ip lab_publish {{\n chain prerouting {{\n  type nat hook prerouting priority dstnat;\n  \
         iifname \"nett0\" tcp dport {PUBLISHED} redirect to :{OPEN}\n }}\n}}\n"
    );
    crate::cmd::run_with_input(
        "ip",
        ["netns", "exec", &ns_web, "nft", "-f", "-"],
        Some(publish.as_bytes()),
        crate::cmd::COMMAND_TIMEOUT,
    )?;

    let me = std::env::current_exe().context("locating nett-lab")?;
    let connect = |netns: &str, ip: std::net::Ipv4Addr, port: u16| -> String {
        let to = format!("{ip}:{port}");
        run_in(
            netns,
            &me.to_string_lossy(),
            ["connect", "--to", to.as_str(), "--duration", "3"],
        )
        .map_or_else(|e| format!("error {e:#}"), |o| o.trim().to_owned())
    };
    let reaches = |port: u16| -> String {
        let deadline = Instant::now() + CONNECT_LIMIT;
        loop {
            let result = connect(&ns_client, web.mesh_ipv4, port);
            if result == "connected" || Instant::now() >= deadline {
                return result;
            }
        }
    };
    let refused = |port: u16| connect(&ns_client, web.mesh_ipv4, port);
    let dir = web.dir.to_string_lossy().into_owned();
    let socket = web.dir.join("mesh.sock").to_string_lossy().into_owned();
    let command = |args: &[&str]| -> String {
        let mut all = args.to_vec();
        all.extend(["--dir", &dir]);
        if args.first() != Some(&"trust") {
            all.extend(["--socket", &socket]);
        }
        run_in(&ns_web, &nett.to_string_lossy(), &all)
            .map_or_else(|e| format!("error {e:#}"), |o| o.trim().to_owned())
    };

    for port in [BLOCKED, OPEN, PUBLISHED] {
        let result = reaches(port);
        report.check(
            &format!("signed-rules-allow:{port}"),
            result == "connected",
            result,
        );
    }
    let (probe_file, tcp_file) =
        start_workload(&mut lab, "client", "web", web.mesh_ipv4.into(), out)?;
    std::thread::sleep(Duration::from_secs(3));

    let blocked_at = now_ms();
    let ports = [BLOCKED, PUBLISHED, HELD].map(|p| format!("{p}/tcp"));
    let text = command(&["block", &ports[0], &ports[1], &ports[2]]);
    report.check(
        "block:confirmed",
        text.contains("22/tcp, 9090/tcp, 7001/tcp") && !text.starts_with("error"),
        text,
    );
    let after = |report: &mut Report, when: &str| {
        let open = reaches(OPEN);
        report.check(
            &format!("{when}:other-port-open"),
            open == "connected",
            open,
        );
        for port in [BLOCKED, PUBLISHED] {
            let result = refused(port);
            report.check(
                &format!("{when}:refused:{port}"),
                result.starts_with("blocked"),
                result,
            );
        }
    };
    after(&mut report, "block");
    let held = refused(HELD);
    report.check(
        "block:refused:port-in-use",
        held.starts_with("blocked"),
        held,
    );
    let tcp = tcp_stats(&tcp_file, blocked_at, now_ms())?;
    let probes = probe_stats(&probe_file, blocked_at, now_ms())?;
    report.check(
        "block:open-connection-stays",
        tcp.ended.is_none() && tcp.bytes > 0 && probes.max_gap_ms < 1000,
        format!(
            "{tcp:?}; probe stream: longest gap {} ms",
            probes.max_gap_ms
        ),
    );

    // The signed rules, which allow the ports, are read and applied again
    let pid = lab.pid("web").context("web's process")?;
    run("kill", ["-HUP", &pid.to_string()])?;
    std::thread::sleep(Duration::from_secs(1));
    after(&mut report, "signed-rules-again");

    lab.stop("web")?;
    lab.spawn_with(web, nett, &extra("web"), &[])?;
    after(&mut report, "restart");
    let status = nett_status(nett, web)?;
    report.check(
        "restart:status-shows-the-limits",
        status.node.limits.ports.len() == 3,
        status.node.limits.to_string(),
    );
    let trust = command(&["trust"]);
    report.check(
        "trust:lists-what-was-accepted",
        trust.contains("with `nett block`: 22/tcp")
            && trust.contains("Access rules v")
            && generated
                .nodes
                .iter()
                .all(|n| trust.contains(n.node_id.as_str())),
        trust,
    );

    // A file that cannot be read: what was refused is not known, so everything is
    let file = web.dir.join(nett_mesh::limits::LIMITS_FILE);
    lab.stop("web")?;
    std::fs::write(&file, b"{").with_context(|| format!("writing {}", file.display()))?;
    lab.spawn_with(web, nett, &extra("web"), &[])?;
    let up = ping(&ns_web, &client.mesh_ipv4.to_string());
    let result = refused(OPEN);
    let problems = nett_status(nett, web)?.problems;
    report.check(
        "unreadable-limits:everything-refused",
        up.is_ok()
            && result.starts_with("blocked")
            && problems.iter().any(|p| p.kind == ProblemKind::Limits),
        format!("tunnel {up:?}; {result}; {problems:?}"),
    );
    std::fs::remove_file(&file).with_context(|| format!("removing {}", file.display()))?;

    let text = command(&["block", "all"]);
    report.check(
        "all:confirmed",
        text.contains("everything") && !text.starts_with("error"),
        text,
    );
    let (inward, outward) = (refused(OPEN), connect(&ns_web, client.mesh_ipv4, OPEN));
    report.check(
        "all:refuses-new-connections-only-inward",
        inward.starts_with("blocked") && outward == "connected",
        format!("to web: {inward}; from web: {outward}"),
    );
    let text = command(&["unblock", "all"]);
    report.check(
        "lifted:confirmed-and-no-file-left",
        !text.starts_with("error") && !file.exists(),
        text,
    );
    for port in [BLOCKED, OPEN, PUBLISHED] {
        let result = reaches(port);
        report.check(
            &format!("lifted:signed-rules-allow:{port}"),
            result == "connected",
            result,
        );
    }
    write_report(out, &report)?;
    Ok(report)
}
