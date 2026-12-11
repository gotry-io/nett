//! Scenario 38, a smart gateway without nftables (design/mesh.md section 10.2, ADR 0033,
//! design/prototype.md section 6): the IPv4 part of scenario 37 with g's daemon on the userspace
//! data plane leaving the kernel's nftables alone, as on DSM. h runs the Hub and the site; g is
//! behind the home router, whose LAN holds a host that runs no nett, listening on TCP port 8080
//! and answering DNS queries on UDP port 5353; m is a public member with a rule to those ports and
//! to the host's port 2223, where nothing listens. g advertises the host and an address whose
//! packets go to a hardware address nobody has, so nothing answers there. Checks:
//!
//! - g opens its forwarding port;
//! - m reaches the host over TCP and UDP, and the host sees g's LAN address for both; a port no
//!   rule allows stays blocked;
//! - a connection m opens to the port where the host refuses, and one to the address where nothing
//!   answers, are closed within 10 seconds;
//! - a connection m opens straight to g's forwarding port gets nowhere, even with a rule that
//!   allows m everything on g, and one from g itself is closed at once;
//! - with 1100 connections opened at once, each held 30 seconds, the host has 1024 before the
//!   first can close and the rest wait, each forwarded once one of the first closes, and once they
//!   end the forwarder holds none;
//! - after the load and the idle time, g's daemon is within the idle budget, judged with a release
//!   build (an idle time of zero leaves it out);
//! - after `nett site routes g --none`, the port is closed and m no longer reaches the host.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::Context as _;

use super::devices::until;
use super::hub::HubLab;
use super::{DAEMON_BUDGET_KIB, Lab, Report, count, events, memory_kib};
use crate::cmd::run_in;
use crate::net::{LAN_HOST_NETNS, Underlay, add_netns, attach, netns};
use crate::topology::Topology;

/// How soon the connections of the load count as forwarded at once: a SYN the gateway's own TCP
/// drops while its queue fills is sent again after 1 and 3 seconds.
pub const PROMPT: Duration = Duration::from_secs(10);
/// Upper bound for a first connection through the gateway: the paths come up after the change is
/// delivered.
const REACH: Duration = Duration::from_secs(45);
/// Upper bound for a change to show on the gateway.
const RETRY: Duration = Duration::from_secs(90);
/// How long a connection attempt that should be blocked is given.
const BLOCKED: Duration = Duration::from_secs(3);
/// The gateway closes a connection whose destination refuses or does not answer within this
/// (design/mesh.md section 10.2), and a second for the close to reach the member.
const CLOSE_WITHIN: Duration = Duration::from_secs(11);
/// A connection to the silent address lasts at least this: the gateway waits for an answer.
const UNANSWERED_AFTER: Duration = Duration::from_secs(9);
/// What g's own connection to its forwarding port may last before the forwarder closes it.
const AT_ONCE: Duration = Duration::from_secs(1);
/// The connections of the load, how many the gateway forwards at once, and how long each is held.
const LOAD: usize = 1100;
const BOUND: usize = 1024;
/// Long enough for each of the first connections to reach the host before any closes: the member
/// connects within [`PROMPT`], and the gateway connects on within its 10 seconds.
const HOLD: Duration = Duration::from_secs(30);
/// The longest the load takes: the waiting connections' SYNs are sent again up to 63 seconds
/// after the first, and each is then held.
const LOAD_LIMIT: Duration = Duration::from_secs(150);
/// The host's last byte on the home LAN, and the address where nothing answers.
const HOST: u8 = 50;
const SILENT: u8 = 52;
/// The host's ports: one a rule allows, one it allows where nothing listens, one no rule allows,
/// and its DNS port.
const OPEN_PORT: u16 = 8080;
const REFUSED_PORT: u16 = 2223;
const OTHER_PORT: u16 = 2222;
const DNS_PORT: u16 = 5353;
const DNS_ANSWER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

pub fn gateway_forwarding(
    topology: &Path,
    nett: &Path,
    out: &Path,
    idle: Duration,
) -> anyhow::Result<Report> {
    let topo = Topology::load(topology)?;
    let underlay = Underlay::plan(&topo)?;
    let net = |name: &str| {
        underlay
            .node(name)
            .cloned()
            .with_context(|| format!("the gateway-forwarding scenario needs a node `{name}`"))
    };
    let (net_h, net_g) = (net("h")?, net("g")?);
    let (ns_h, ns_g, ns_m) = (net_h.netns.clone(), net_g.netns.clone(), net("m")?.netns);
    let hub_ip = net_h.public_ipv4.unwrap_or(net_h.ipv4);
    let home = net_g
        .switch_ns
        .strip_prefix("nl-")
        .context("g is behind a router")?
        .to_owned();
    let lan_v4 = |last: u8| {
        let o = net_g.ipv4.octets();
        Ipv4Addr::new(o[0], o[1], o[2], last)
    };
    let (host_v4, silent_v4, g_v4) = (lan_v4(HOST), lan_v4(SILENT), net_g.ipv4);
    underlay.down()?;
    let mut report = Report::new("gateway-forwarding");
    std::fs::create_dir_all(out).with_context(|| format!("creating {}", out.display()))?;
    underlay.up(&topo)?;
    let mut lab = Lab {
        underlay,
        processes: Vec::new(),
        relays: Vec::new(),
        helpers: Vec::new(),
    };

    add_netns(LAN_HOST_NETNS)?;
    attach(LAN_HOST_NETNS, &netns(&home), "v-lanhost", "lan")?;
    run_in(
        LAN_HOST_NETNS,
        "ip",
        ["addr", "add", &format!("{host_v4}/24"), "dev", "eth0"],
    )?;
    run_in(
        LAN_HOST_NETNS,
        "ip",
        ["route", "add", "default", "via", &lan_v4(1).to_string()],
    )?;
    // The silent address resolves to a hardware address nobody has: g's packets to it go out and
    // nothing answers, as with a host that drops them, rather than failing at once without a
    // neighbor
    let route = run_in(&ns_g, "ip", ["-o", "route", "get", &silent_v4.to_string()])?;
    let lan_dev = route
        .split_whitespace()
        .skip_while(|w| *w != "dev")
        .nth(1)
        .context("g's route to its LAN")?
        .to_owned();
    run_in(
        &ns_g,
        "ip",
        [
            "neigh",
            "replace",
            &silent_v4.to_string(),
            "lladdr",
            "02:00:00:00:00:52",
            "nud",
            "permanent",
            "dev",
            &lan_dev,
        ],
    )?;

    let h = HubLab::linked(nett, out, &ns_h, hub_ip, &["g", "m"])?;
    let g = h.join_with(
        &mut lab,
        out,
        "g",
        &ns_g,
        false,
        true,
        &["--without-nftables".to_owned()],
    )?;
    let m_userspace = topo.node("m").is_some_and(|n| n.userspace);
    h.join(&mut lab, out, "m", &ns_m, true, m_userspace)?;

    let tcp_log = out.join("accept-host-8080.txt");
    let udp_log = out.join("dns-host-5353.txt");
    let host = |port: u16| SocketAddr::new(IpAddr::V4(host_v4), port);
    lab.helper_in(
        LAN_HOST_NETNS,
        &[
            "accept-log",
            "--hold",
            "--listen",
            &host(OPEN_PORT).to_string(),
            "--out",
            &tcp_log.to_string_lossy(),
        ],
        &out.join("accept-host-8080.log"),
    )?;
    lab.helper_in(
        LAN_HOST_NETNS,
        &[
            "dns-answer",
            "--listen",
            &host(DNS_PORT).to_string(),
            "--answer",
            &DNS_ANSWER.to_string(),
            "--out",
            &udp_log.to_string_lossy(),
        ],
        &out.join("dns-host-5353.log"),
    )?;
    let seen = |log: &Path| -> Vec<String> {
        std::fs::read_to_string(log)
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    };
    let only_g =
        |lines: &[String]| !lines.is_empty() && lines.iter().all(|l| *l == g_v4.to_string());

    let routes = h.site_cmd(&[
        "routes",
        "g",
        &format!("{host_v4}/32"),
        &format!("{silent_v4}/32"),
        "--yes",
    ]);
    report.check(
        "routes:advertised",
        routes.is_ok(),
        routes.unwrap_or_else(|e| format!("{e:#}")),
    );
    let ports = format!("{OPEN_PORT}/tcp,{REFUSED_PORT}/tcp,{DNS_PORT}/udp");
    for (to, ports) in [("g.routes", Some(ports.as_str())), ("g", None)] {
        let mut args = vec!["allow", "m", to];
        args.extend(ports);
        args.push("--yes");
        let allowed = h.site_cmd(&args);
        report.check(
            &format!("allow:m-to-{to}"),
            allowed.is_ok(),
            allowed.unwrap_or_else(|e| format!("{e:#}")),
        );
    }

    // The forwarding port, from the event g records when it opens it
    let forward_port = || {
        events(&g)
            .iter()
            .rev()
            .find(|e| e["event"] == "forwarding")
            .and_then(|e| e["port"].as_u64())
            .and_then(|p| u16::try_from(p).ok())
    };
    let opened = until(RETRY, || forward_port().is_some());
    let port = forward_port().unwrap_or(0);
    report.check(
        "forwarding:port-open",
        opened && listening(&ns_g, port),
        format!("g forwards through TCP port {port}"),
    );

    let me = std::env::current_exe().context("locating nett-lab")?;
    let helper = |netns: &str, args: &[&str]| -> String {
        run_in(netns, &me.to_string_lossy(), args)
            .map_or_else(|e| format!("error {e:#}"), |o| o.trim().to_owned())
    };
    let connect = |netns: &str, to: SocketAddr, secs: u64| {
        helper(
            netns,
            &[
                "connect",
                "--to",
                &to.to_string(),
                "--duration",
                &secs.to_string(),
            ],
        )
    };

    // m through g, over TCP and UDP, from g's LAN address
    report.check(
        "m:reaches-the-host",
        until(REACH, || connect(&ns_m, host(OPEN_PORT), 2) == "connected"),
        format!("m connects to {}", host(OPEN_PORT)),
    );
    report.check(
        "m:the-host-sees-g",
        only_g(&seen(&tcp_log)),
        format!("the host saw {:?}", seen(&tcp_log)),
    );
    let resolve = || {
        helper(
            &ns_m,
            &[
                "resolve",
                "--to",
                &host(DNS_PORT).to_string(),
                "--name",
                "lan.example",
            ],
        )
    };
    let answered = until(REACH, || resolve() == format!("answer {DNS_ANSWER}"));
    report.check(
        "m:udp-reaches-the-host",
        answered,
        format!("m asks {}: {}", host(DNS_PORT), resolve()),
    );
    report.check(
        "m:the-host-sees-g-over-udp",
        only_g(&seen(&udp_log)),
        format!("the host saw {:?}", seen(&udp_log)),
    );
    let other = connect(&ns_m, host(OTHER_PORT), BLOCKED.as_secs());
    report.check(
        "m:other-port-blocked",
        other == "blocked TimedOut",
        format!("m to {}: {other}", host(OTHER_PORT)),
    );

    // Destinations that refuse or do not answer: the gateway closes the member's connection
    let closes = |to: SocketAddr| {
        helper(
            &ns_m,
            &["closes", "--to", &to.to_string(), "--duration", "20"],
        )
    };
    let closed_in_time =
        |outcome: &str| closed_after(outcome).is_some_and(|after| after <= CLOSE_WITHIN);
    let refused = closes(host(REFUSED_PORT));
    report.check(
        "m:refused-closes-within-10s",
        closed_in_time(&refused),
        format!("m to {}: {refused}", host(REFUSED_PORT)),
    );
    let silent = SocketAddr::new(IpAddr::V4(silent_v4), OPEN_PORT);
    let unanswered = closes(silent);
    report.check(
        "m:unanswered-closes-within-10s",
        closed_in_time(&unanswered)
            && closed_after(&unanswered).is_some_and(|after| after >= UNANSWERED_AFTER),
        format!("m to {silent}: {unanswered}"),
    );

    // The forwarding port takes only the data plane's own redirects: the data plane drops a
    // connection from the mesh to it, and the forwarder closes one from g itself at once
    let at_port = SocketAddr::new(IpAddr::V4(g.mesh_ipv4), port);
    let from_m = connect(&ns_m, at_port, BLOCKED.as_secs());
    let from_g = helper(
        &ns_g,
        &["closes", "--to", &at_port.to_string(), "--duration", "5"],
    );
    report.check(
        "forwarding-port:not-reached-directly",
        from_m.starts_with("blocked")
            && closed_after(&from_g).is_some_and(|after| after <= AT_ONCE),
        format!("to {at_port}: from m {from_m}, from g {from_g}"),
    );

    // The load: 1024 at once, the rest wait for a place
    let before = seen(&tcp_log).len();
    let load_log = out.join("connect-many.log");
    std::fs::remove_file(&load_log).ok();
    lab.helper_in(
        &ns_m,
        &[
            "connect-many",
            "--to",
            &host(OPEN_PORT).to_string(),
            "--count",
            &LOAD.to_string(),
            "--duration",
            &HOLD.as_secs().to_string(),
        ],
        &load_log,
    )?;
    let started = Instant::now();
    // Just before the first connection can close: the first ones have all reached the host, and
    // none of the rest has had a place
    let first_close = HOLD - Duration::from_secs(1);
    std::thread::sleep(first_close);
    let at_once = seen(&tcp_log).len() - before;
    report.check(
        "load:forwarded-at-once",
        at_once == BOUND,
        format!(
            "the host had {at_once} of {LOAD} connections after {} s",
            first_close.as_secs()
        ),
    );
    let summary = || {
        std::fs::read_to_string(&load_log)
            .unwrap_or_default()
            .lines()
            .find(|l| l.starts_with("soon "))
            .map(str::to_owned)
    };
    until(LOAD_LIMIT.saturating_sub(started.elapsed()), || {
        summary().is_some()
    });
    let summary = summary().unwrap_or_else(|| "no summary".to_owned());
    let numbers: Vec<u64> = summary
        .split_whitespace()
        .filter_map(|w| w.parse().ok())
        .collect();
    report.check(
        "load:the-rest-wait-and-get-through",
        numbers.len() == 4
            && numbers[0] == BOUND as u64
            && numbers[1] == (LOAD - BOUND) as u64
            && numbers[2] == 0
            && Duration::from_millis(numbers[3]) >= HOLD,
        format!("m: {summary} (connected soon, later, failed, last ms)"),
    );
    let all = seen(&tcp_log)[before..].to_vec();
    report.check(
        "load:the-host-sees-all-from-g",
        all.len() == LOAD && only_g(&all),
        format!("the host had {} connections, from {:?}", all.len(), {
            let mut from: Vec<&String> = all.iter().collect();
            from.dedup();
            from
        }),
    );
    let held = || established(&ns_g, port, host(OPEN_PORT));
    report.check(
        "load:the-forwarder-holds-none",
        until(Duration::from_secs(30), || held() == 0),
        format!("{} connections through g still established", held()),
    );

    // Idle after the load: within the daemon's budget. A debug build linked against glibc, as CI
    // builds the lab's, keeps the heap the load freed, where a release build's musl returns it, so
    // the budget is judged with a release build and a zero idle time leaves it out
    if !idle.is_zero() {
        std::thread::sleep(idle);
        let memory = lab.pid("g").and_then(memory_kib);
        report.check(
            "idle:within-budget",
            memory
                .as_ref()
                .is_some_and(|m| m.anon <= DAEMON_BUDGET_KIB),
            memory.as_ref().map_or_else(
                || "g's daemon is not running".to_owned(),
                |m| {
                    format!(
                        "after {} s idle: RSS {} KiB, PSS {} KiB, anonymous {} KiB (budget {DAEMON_BUDGET_KIB} KiB)",
                        idle.as_secs(),
                        m.rss,
                        m.pss,
                        m.anon
                    )
                },
            ),
        );
    }

    // The routes removed: the port closes and nothing reaches the host through g
    let removed = h.site_cmd(&["routes", "g", "--none", "--yes"]);
    report.check(
        "routes:removed",
        removed.is_ok(),
        removed.unwrap_or_else(|e| format!("{e:#}")),
    );
    let stopped = until(RETRY, || {
        count(&events(&g), "forwarding_stopped") > 0 && !listening(&ns_g, port)
    });
    report.check(
        "forwarding:port-closed",
        stopped,
        format!("g's port {port} closed"),
    );
    report.check(
        "m:stopped",
        until(RETRY, || {
            connect(&ns_m, host(OPEN_PORT), 2).starts_with("blocked")
        }),
        "m no longer reaches the host",
    );

    drop(lab);
    Ok(report)
}

/// Whether something in `netns` listens on TCP `port`.
/// How long a connection lasted, from what `nett-lab closes` printed.
fn closed_after(outcome: &str) -> Option<Duration> {
    outcome
        .strip_prefix("closed ")
        .and_then(|ms| ms.parse().ok())
        .map(Duration::from_millis)
}

fn listening(netns: &str, port: u16) -> bool {
    port != 0
        && run_in(netns, "ss", ["-Htln", &format!("sport = :{port}")])
            .is_ok_and(|o| !o.trim().is_empty())
}

/// Established TCP connections in `netns` on the forwarding port or to `target`.
fn established(netns: &str, port: u16, target: SocketAddr) -> usize {
    run_in(netns, "ss", ["-Htn", "state", "established"])
        .unwrap_or_default()
        .lines()
        .filter(|l| l.contains(&format!(":{port} ")) || l.contains(&target.to_string()))
        .count()
}
