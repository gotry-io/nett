//! Scenario 37, a smart gateway (design/mesh.md section 10, design/prototype.md section 6): h runs
//! the Hub and the site; g and l are members behind the same home router, whose LAN also holds a
//! host that runs no nett, listening on ports 8080 and 2222 over IPv4 and on 8080 over IPv6. g
//! advertises that host, IPv4 and IPv6, and its `filter FORWARD` chains drop forwarded traffic as
//! Docker sets them. m, a public member, has a rule to the host's port 8080 and runs the relay of
//! phone, a device with a rule to every port of the host; l has a rule to the host too; n, a public
//! member, a rule to g only. Checks:
//!
//! - nett adds its accepts for everything from `nett0` and for replies to it at the top of g's
//!   `FORWARD` chains, and iptables still reads the chain;
//! - m reaches the host's port 8080 and not 2222, and phone both, through g, and the host sees g's
//!   LAN address for each connection;
//! - m reaches a port g publishes as Docker publishes a container's, translated to a LAN address g
//!   does not advertise;
//! - a container on g and one on m, each on a bridge network behind its gateway's masquerade as
//!   Docker runs them, reach a port on the other gateway: the replies arrive on `nett0` to be
//!   forwarded to the container;
//! - a transfer from phone to the host goes through at speed while g's LAN card computes no
//!   checksums, so that Linux splits and completes what g's data plane coalesced (ADR 0041);
//! - m had its own route to the host's IPv6 address before g advertised it: that route stays, and
//!   once it is removed m routes the address through the mesh within a check of its routes and
//!   reaches the host over IPv6, which sees g's IPv6 address;
//! - n has no route to the host; a route n adds by hand sends its connection through its tunnel to
//!   g, which drops it;
//! - l, on the host's LAN, keeps reaching it there, with its own address, and routes nothing to it
//!   into the mesh;
//! - with IPv4 forwarding off on g, g lists the problem at its next check, and it goes once
//!   forwarding is back on;
//! - after `nett site routes g --none`, m no longer reaches the host, g's accepts and forwarding
//!   table are gone, and l's route to its LAN is still there.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::time::Duration;

use anyhow::Context as _;

use super::devices::{until, wireguard_device};
use super::hub::HubLab;
use super::{Lab, Report, bulk_between, nett_status};
use crate::cmd::{run, run_in};
use crate::net::{
    CONTAINER_NETNS, DEVICE_NETNS, INET_NETNS, LAN_HOST_NETNS, Underlay, add_netns, attach, netns,
};
use crate::topology::Topology;

/// Upper bound for a first connection through the gateway: the paths come up after the change is
/// delivered.
const REACH: Duration = Duration::from_secs(45);
/// Upper bound for a change to show on the gateway: the forwarding is installed again every 60 s.
const RETRY: Duration = Duration::from_secs(90);
/// Upper bound for a member to take up a route the system no longer holds: its routes are checked
/// every 10 s.
const ROUTES: Duration = Duration::from_secs(30);
/// How long a connection attempt that should be blocked is given.
const BLOCKED: Duration = Duration::from_secs(3);
/// The comments of nett's two rules in the `FORWARD` chain.
const COMMENTS: [&str; 2] = [
    "nett: forwarding through this smart gateway",
    "nett: replies through this smart gateway",
];
/// The host's last byte on the home LAN, IPv4 and IPv6.
const HOST: u8 = 50;
/// The last byte of the host's second IPv4 address, which g does not advertise, and the port g
/// publishes to it.
const PUBLISHED: u8 = 51;
const PUBLISHED_PORT: u16 = 9090;
/// A transfer through g, and the least it must reach: a transfer whose coalesced packets the host
/// refuses crawls along on what TCP sends again one by one.
const TRANSFER: u64 = 64 << 20;
const TRANSFER_PORT: u16 = 5201;
const TRANSFER_MBPS: u64 = 50;
/// The port on m that g's container connects to.
const M_PORT: u16 = 7070;

pub fn gateway(topology: &Path, nett: &Path, out: &Path) -> anyhow::Result<Report> {
    let topo = Topology::load(topology)?;
    let underlay = Underlay::plan(&topo)?;
    let net = |name: &str| {
        underlay
            .node(name)
            .cloned()
            .with_context(|| format!("the gateway scenario needs a node `{name}`"))
    };
    let (net_h, net_g, net_l) = (net("h")?, net("g")?, net("l")?);
    let (ns_h, ns_g, ns_l, ns_m, ns_n) = (
        net_h.netns.clone(),
        net_g.netns.clone(),
        net_l.netns.clone(),
        net("m")?.netns,
        net("n")?.netns,
    );
    let hub_ip = net_h.public_ipv4.unwrap_or(net_h.ipv4);
    let home = net_g
        .switch_ns
        .strip_prefix("nl-")
        .context("g is behind a router")?
        .to_owned();
    // The home LAN: IPv4 from the router, and a ULA prefix the scenario adds
    let lan_v4 = |last: u8| {
        let o = net_g.ipv4.octets();
        Ipv4Addr::new(o[0], o[1], o[2], last)
    };
    let lan_v6 = |last: u8| Ipv6Addr::new(0xfd31, 1, 0, 0, 0, 0, 0, u16::from(last));
    let last = |a: Ipv4Addr| a.octets()[3];
    let (host_v4, host_v6) = (lan_v4(HOST), lan_v6(HOST));
    let published = lan_v4(PUBLISHED);
    let (g_v4, g_v6) = (net_g.ipv4, lan_v6(last(net_g.ipv4)));
    underlay.down()?;
    let mut report = Report::new("gateway");
    std::fs::create_dir_all(out).with_context(|| format!("creating {}", out.display()))?;
    let mut lab = Lab::bring_up(underlay, &topo)?;

    // The host on the home LAN, and the ULA prefix on g and l
    add_netns(LAN_HOST_NETNS)?;
    attach(LAN_HOST_NETNS, &netns(&home), "v-lanhost", "lan")?;
    for args in [
        vec!["addr", "add", &format!("{host_v4}/24"), "dev", "eth0"],
        vec!["addr", "add", &format!("{published}/24"), "dev", "eth0"],
        vec![
            "-6",
            "addr",
            "add",
            &format!("{host_v6}/64"),
            "dev",
            "eth0",
            "nodad",
        ],
        vec!["route", "add", "default", "via", &lan_v4(1).to_string()],
    ] {
        run_in(LAN_HOST_NETNS, "ip", args)?;
    }
    for (ns, v4) in [(&ns_g, net_g.ipv4), (&ns_l, net_l.ipv4)] {
        let v6 = format!("{}/64", lan_v6(last(v4)));
        run_in(ns, "ip", ["-6", "addr", "add", &v6, "dev", "eth0", "nodad"])?;
    }
    // g forwards, and drops forwarded traffic by default, as a Docker host does
    run_in(&ns_g, "sysctl", ["-w", "net.ipv4.ip_forward=1"])?;
    run_in(&ns_g, "sysctl", ["-w", "net.ipv6.conf.all.forwarding=1"])?;
    for family in ["ip", "ip6"] {
        run_in(&ns_g, "nft", ["add", "table", family, "filter"])?;
        run_in(
            &ns_g,
            "nft",
            [&format!(
                "add chain {family} filter FORWARD {{ type filter hook forward priority 0 ; policy drop ; }}"
            )],
        )?;
    }
    // A port g publishes, as Docker publishes a container's: translated to an address the routes
    // do not cover, and masqueraded, since the host, unlike a container, has no route back to g
    for rule in [
        "add table ip published".to_owned(),
        "add chain ip published pre { type nat hook prerouting priority -100 ; }".to_owned(),
        format!(
            "add rule ip published pre iifname nett0 tcp dport {PUBLISHED_PORT} dnat to {published}:8080"
        ),
        "add chain ip published post { type nat hook postrouting priority 100 ; }".to_owned(),
        format!("add rule ip published post ip daddr {published} masquerade"),
    ] {
        run_in(&ns_g, "nft", [&rule])?;
    }
    // A container on g, whose `FORWARD` chains accept what leaves its bridge as Docker's do, and
    // one on m
    let containers = [
        (&ns_g, CONTAINER_NETNS[0], 1),
        (&ns_m, CONTAINER_NETNS[1], 2),
    ];
    for (node, ns, subnet) in containers {
        container(node, ns, subnet)?;
    }
    // Written through iptables, as Docker writes them, so iptables still reads the chain
    for rule in [
        "-A FORWARD -i ctr0 -j ACCEPT",
        "-A FORWARD -o ctr0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
    ] {
        run_in(&ns_g, "iptables", rule.split(' '))?;
    }
    // m forwards for its container; it already routes the host's IPv6 address elsewhere, as another
    // program might
    run_in(&ns_m, "sysctl", ["-w", "net.ipv4.ip_forward=1"])?;
    run_in(&ns_m, "ip", ["link", "add", "dummy0", "type", "dummy"])?;
    run_in(&ns_m, "ip", ["link", "set", "dummy0", "up"])?;
    let held = format!("{host_v6}/128");
    run_in(&ns_m, "ip", ["-6", "route", "add", &held, "dev", "dummy0"])?;

    let h = HubLab::linked(nett, out, &ns_h, hub_ip, &["g", "l", "m", "n"])?;
    let mut nodes = Vec::new();
    for (name, ns, public) in [
        ("g", &ns_g, false),
        ("l", &ns_l, false),
        ("m", &ns_m, true),
        ("n", &ns_n, true),
    ] {
        let userspace = topo.node(name).is_some_and(|n| n.userspace);
        nodes.push(h.join(&mut lab, out, name, ns, public, userspace)?);
    }
    let g = &nodes[0];

    let logs = [
        ("v4-8080", SocketAddr::new(IpAddr::V4(host_v4), 8080)),
        ("v4-2222", SocketAddr::new(IpAddr::V4(host_v4), 2222)),
        ("v6-8080", SocketAddr::new(IpAddr::V6(host_v6), 8080)),
        ("published", SocketAddr::new(IpAddr::V4(published), 8080)),
    ]
    .map(|(tag, at)| (at, out.join(format!("accept-host-{tag}.txt"))));
    for (at, log) in &logs {
        lab.helper_in(
            LAN_HOST_NETNS,
            &[
                "accept-log",
                "--listen",
                &at.to_string(),
                "--out",
                &log.to_string_lossy(),
            ],
            &log.with_extension("log"),
        )?;
    }
    let m_log = out.join("accept-m.txt");
    lab.helper_in(
        &ns_m,
        &[
            "accept-log",
            "--listen",
            &SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), M_PORT).to_string(),
            "--out",
            &m_log.to_string_lossy(),
        ],
        &m_log.with_extension("log"),
    )?;
    let seen = |i: usize| -> Vec<String> {
        std::fs::read_to_string(&logs[i].1)
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    };

    let routes = h.site_cmd(&[
        "routes",
        "g",
        &format!("{host_v4}/32"),
        &format!("{host_v6}/128"),
        "--yes",
    ]);
    report.check(
        "routes:advertised",
        routes.is_ok(),
        routes.unwrap_or_else(|e| format!("{e:#}")),
    );
    let published_port = format!("{PUBLISHED_PORT}/tcp");
    let m_port = format!("{M_PORT}/tcp");
    for (from, to, ports) in [
        ("m", "g.routes", Some("8080/tcp")),
        ("l", "g.routes", None),
        ("n", "g", Some("22/tcp")),
        ("m", "g", Some(published_port.as_str())),
        ("g", "m", Some(m_port.as_str())),
    ] {
        let mut args = vec!["allow", from, to];
        args.extend(ports);
        args.push("--yes");
        let allowed = h.site_cmd(&args);
        report.check(
            &format!("allow:{from}-to-{to}"),
            allowed.is_ok(),
            allowed.unwrap_or_else(|e| format!("{e:#}")),
        );
    }
    let configs = out.join("devices");
    std::fs::remove_dir_all(&configs).ok();
    std::fs::create_dir_all(&configs)?;
    let configs_arg = configs.to_string_lossy().into_owned();
    let relayed = h.site_cmd(&["relay", "m", "--no-tls", "--yes"]);
    report.check(
        "relay:on-m",
        relayed.is_ok(),
        relayed.unwrap_or_else(|e| format!("{e:#}")),
    );
    let mut added = Err(anyhow::anyhow!("not tried"));
    until(REACH, || {
        // The site needs m's address, which the Hub learns once m connects
        added = h.site_cmd(&["device", "add", "phone", "--out", &configs_arg, "--yes"]);
        added.is_ok()
    });
    report.check(
        "device:phone:added",
        added.is_ok(),
        added.unwrap_or_else(|e| format!("{e:#}")),
    );
    let allowed = h.site_cmd(&["allow", "phone", "g.routes", "--yes"]);
    report.check(
        "allow:phone-to-g.routes",
        allowed.is_ok(),
        allowed.unwrap_or_else(|e| format!("{e:#}")),
    );
    let phone_ns = DEVICE_NETNS[0];
    add_netns(phone_ns)?;
    attach(phone_ns, INET_NETNS, "v-dev0", "br0")?;
    run(
        "ip",
        [
            "-n",
            phone_ns,
            "addr",
            "add",
            "198.51.100.90/24",
            "dev",
            "eth0",
        ],
    )?;
    wireguard_device(phone_ns, &configs.join("phone.conf"), out)?;

    let chain = |family: &str| run_in(&ns_g, "nft", ["list", "chain", family, "filter", "FORWARD"]);
    let both = || {
        ["ip", "ip6"]
            .iter()
            .all(|f| chain(f).is_ok_and(|c| COMMENTS.iter().all(|m| c.contains(m))))
    };
    report.check(
        "forward-chain:accept-added",
        until(RETRY, both),
        chain("ip")
            .unwrap_or_else(|e| format!("{e:#}"))
            .replace('\n', "; "),
    );
    let iptables = run_in(&ns_g, "iptables", ["-S", "FORWARD"]);
    report.check(
        "forward-chain:iptables-reads-it",
        iptables.as_ref().is_ok_and(|o| {
            o.lines()
                .any(|l| l.starts_with("-A FORWARD -i nett0 ") && !l.contains(" -o "))
                && o.lines().any(|l| {
                    l.starts_with("-A FORWARD -o nett0 ")
                        && l.contains("-m conntrack --ctstate RELATED,ESTABLISHED ")
                })
        }),
        iptables.map_or_else(|e| format!("{e:#}"), |o| o.replace('\n', "; ")),
    );

    let me = std::env::current_exe().context("locating nett-lab")?;
    let connect = |netns: &str, to: SocketAddr, secs: u64| -> String {
        run_in(
            netns,
            &me.to_string_lossy(),
            [
                "connect",
                "--to",
                to.to_string().as_str(),
                "--duration",
                secs.to_string().as_str(),
            ],
        )
        .map_or_else(|e| format!("error {e:#}"), |o| o.trim().to_owned())
    };
    let reaches =
        |netns: &str, to: SocketAddr| until(REACH, || connect(netns, to, 2) == "connected");
    let only = |i: usize, from: IpAddr| {
        let lines = seen(i);
        !lines.is_empty() && lines.iter().all(|l| *l == from.to_string())
    };

    // m through g, over IPv4: the rule's port only, from g's LAN address
    report.check(
        "m:reaches-the-host",
        reaches(&ns_m, logs[0].0),
        format!("m connects to {}", logs[0].0),
    );
    report.check(
        "m:the-host-sees-g",
        only(0, IpAddr::V4(g_v4)),
        format!("the host saw {:?}", seen(0)),
    );
    let other = connect(&ns_m, logs[1].0, BLOCKED.as_secs());
    report.check(
        "m:other-port-blocked",
        other.starts_with("blocked") && seen(1).is_empty(),
        format!("m to {}: {other}; the host saw {:?}", logs[1].0, seen(1)),
    );

    // m to the port g publishes: forwarded out of nett0 to an address outside the routes
    let to_published = SocketAddr::new(IpAddr::V4(g.mesh_ipv4), PUBLISHED_PORT);
    report.check(
        "m:reaches-a-port-g-publishes",
        reaches(&ns_m, to_published) && only(3, IpAddr::V4(g_v4)),
        format!("m connects to {to_published}; the host saw {:?}", seen(3)),
    );

    // Each gateway's container to a port on the other: the replies arrive on nett0 to be forwarded
    // to the container, past the gateway's own forwarding chain
    let to_m = SocketAddr::new(IpAddr::V4(nodes[2].mesh_ipv4), M_PORT);
    for (who, ns, to) in [
        ("g", CONTAINER_NETNS[0], to_m),
        ("m", CONTAINER_NETNS[1], to_published),
    ] {
        report.check(
            &format!("{who}:its-container-reaches-a-member"),
            reaches(ns, to),
            format!("the container on {who} to {to}: {}", connect(ns, to, 2)),
        );
    }

    // phone through g, over m's relay: its rule names every port
    for i in [0, 1] {
        report.check(
            &format!("phone:reaches-the-host:{}", logs[i].0.port()),
            reaches(phone_ns, logs[i].0),
            format!("phone connects to {}", logs[i].0),
        );
    }
    report.check(
        "phone:the-host-sees-g",
        only(0, IpAddr::V4(g_v4)) && only(1, IpAddr::V4(g_v4)),
        format!("the host saw {:?} and {:?}", seen(0), seen(1)),
    );

    run_in(&ns_g, "ethtool", ["-K", "eth0", "tx", "off"])?;
    let to = SocketAddr::new(IpAddr::V4(host_v4), TRANSFER_PORT);
    let moved = bulk_between(&mut lab, phone_ns, LAN_HOST_NETNS, to, TRANSFER, out);
    report.check(
        "phone:a-transfer-reaches-the-host",
        moved
            .as_ref()
            .is_ok_and(|r| r.complete() && r.mbps() >= TRANSFER_MBPS),
        moved.map_or_else(
            |e| format!("{e:#}"),
            |r| format!("{r:?}; {} Mbit/s", r.mbps()),
        ),
    );
    run_in(&ns_g, "ethtool", ["-K", "eth0", "tx", "on"])?;

    // m's own route to the host's IPv6 address stays; once it goes, nett's takes its place
    let m_route = run_in(&ns_m, "ip", ["-6", "route", "show", &held]).unwrap_or_default();
    report.check(
        "m:the-systems-route-stays",
        m_route.contains("dummy0") && !m_route.contains("nett0"),
        m_route.trim().replace('\n', "; "),
    );
    // Already gone where nett took the route over, which the check above reports
    run_in(&ns_m, "ip", ["-6", "route", "del", &held, "dev", "dummy0"]).ok();
    let mesh_route = || {
        run_in(&ns_m, "ip", ["-6", "route", "show", "dev", "nett0"])
            .is_ok_and(|r| r.contains(&host_v6.to_string()))
    };
    report.check(
        "m:takes-up-the-route-once-free",
        until(ROUTES, mesh_route),
        run_in(&ns_m, "ip", ["-6", "route", "show", "dev", "nett0"])
            .unwrap_or_default()
            .replace('\n', "; "),
    );
    report.check(
        "m:reaches-the-host-over-ipv6",
        reaches(&ns_m, logs[2].0),
        format!("m connects to {}", logs[2].0),
    );
    report.check(
        "m:the-host-sees-g-over-ipv6",
        only(2, IpAddr::V6(g_v6)),
        format!("the host saw {:?}", seen(2)),
    );

    // n: no rule to the host, so no route; one added by hand ends at g. Its tunnel to g works: g's
    // port 22, which the rule allows, refuses
    let g_ssh = SocketAddr::new(IpAddr::V4(g.mesh_ipv4), 22);
    report.check(
        "n:reaches-g",
        until(REACH, || {
            connect(&ns_n, g_ssh, 2) == "blocked ConnectionRefused"
        }),
        format!("n to {g_ssh}: {}", connect(&ns_n, g_ssh, 2)),
    );
    let n_routes = run_in(&ns_n, "ip", ["route", "show", "dev", "nett0"]).unwrap_or_default();
    report.check(
        "n:no-route-to-the-host",
        !n_routes.contains(&host_v4.to_string()),
        n_routes.trim().replace('\n', "; "),
    );
    let before = seen(0).len();
    // Already there where n routes the host, which the check above reports
    run_in(
        &ns_n,
        "ip",
        ["route", "add", &format!("{host_v4}/32"), "dev", "nett0"],
    )
    .ok();
    let forged = connect(&ns_n, logs[0].0, BLOCKED.as_secs());
    report.check(
        "n:forged-route-dropped-at-g",
        forged == "blocked TimedOut" && seen(0).len() == before,
        format!("n to {}: {forged}; the host saw {:?}", logs[0].0, seen(0)),
    );

    // l, on the LAN: reaches the host there, with its own address
    let lan_route =
        || run_in(&ns_l, "ip", ["route", "get", &host_v4.to_string()]).unwrap_or_default();
    let l_mesh = run_in(&ns_l, "ip", ["route", "show", "dev", "nett0"]).unwrap_or_default();
    report.check(
        "l:keeps-its-lan",
        lan_route().contains("dev eth0") && !l_mesh.contains(&host_v4.to_string()),
        format!(
            "route get: {}; on nett0: {}",
            lan_route().trim(),
            l_mesh.trim().replace('\n', "; ")
        ),
    );
    let direct = connect(&ns_l, logs[0].0, BLOCKED.as_secs());
    report.check(
        "l:reaches-the-host-on-the-lan",
        direct == "connected" && seen(0).last() == Some(&net_l.ipv4.to_string()),
        format!("l to {}: {direct}; the host saw {:?}", logs[0].0, seen(0)),
    );

    // Forwarding turned off: g lists it at its next check
    let status = || nett_status(nett, g);
    run_in(&ns_g, "sysctl", ["-w", "net.ipv4.ip_forward=0"])?;
    let problem = until(RETRY, || {
        status().is_ok_and(|s| {
            s.problems
                .iter()
                .any(|p| p.reason.contains("advertises routes but does not forward"))
        })
    });
    report.check(
        "forwarding-off:listed",
        problem,
        "g lists IPv4 forwarding off",
    );
    run_in(&ns_g, "sysctl", ["-w", "net.ipv4.ip_forward=1"])?;
    let recovered = until(RETRY, || {
        status().is_ok_and(|s| {
            !s.problems
                .iter()
                .any(|p| p.reason.contains("does not forward"))
        })
    });
    report.check(
        "forwarding-on:recovered",
        recovered,
        "the problem goes once forwarding is back on",
    );

    // The routes removed: nothing reaches the host through g, and g's forwarding goes
    let removed = h.site_cmd(&["routes", "g", "--none", "--yes"]);
    report.check(
        "routes:removed",
        removed.is_ok(),
        removed.unwrap_or_else(|e| format!("{e:#}")),
    );
    let stopped = until(RETRY, || {
        connect(&ns_m, logs[0].0, 2).starts_with("blocked")
    });
    report.check("m:stopped", stopped, "m no longer reaches the host");
    let gone = until(RETRY, || {
        ["ip", "ip6"]
            .iter()
            .all(|f| chain(f).is_ok_and(|c| !COMMENTS.iter().any(|m| c.contains(m))))
            && run_in(&ns_g, "nft", ["list", "tables"]).is_ok_and(|t| !t.contains("nett_ingress"))
    });
    report.check(
        "forward-chain:accept-removed",
        gone,
        chain("ip")
            .unwrap_or_else(|e| format!("{e:#}"))
            .replace('\n', "; "),
    );
    let connected = run_in(&ns_l, "ip", ["route", "show", "proto", "kernel"]).unwrap_or_default();
    report.check(
        "l:lan-route-kept",
        lan_route().contains("dev eth0") && connected.contains("dev eth0"),
        format!(
            "route get: {}; connected: {}",
            lan_route().trim(),
            connected.trim().replace('\n', "; ")
        ),
    );

    drop(lab);
    Ok(report)
}

/// A container on the node in `node_ns`, as Docker runs one on a bridge network: its own namespace
/// behind a veth, a default route through the node, and the node masquerading what it sends out of
/// any other interface, `nett0` included.
fn container(node_ns: &str, ns: &str, subnet: u8) -> anyhow::Result<()> {
    let gateway = Ipv4Addr::new(172, 30, subnet, 1);
    let addr = Ipv4Addr::new(172, 30, subnet, 2);
    add_netns(ns)?;
    run(
        "ip",
        [
            "link", "add", "ctr0", "netns", node_ns, "type", "veth", "peer", "name", "eth0",
            "netns", ns,
        ],
    )?;
    for (netns, args) in [
        (node_ns, format!("addr add {gateway}/24 dev ctr0")),
        (node_ns, "link set ctr0 up".to_owned()),
        (ns, format!("addr add {addr}/24 dev eth0")),
        (ns, "link set eth0 up".to_owned()),
        (ns, format!("route add default via {gateway}")),
    ] {
        run_in(netns, "ip", args.split(' '))?;
    }
    for rule in [
        "add table ip containers".to_owned(),
        "add chain ip containers post { type nat hook postrouting priority 100 ; }".to_owned(),
        format!("add rule ip containers post ip saddr {addr} oifname != ctr0 masquerade"),
    ] {
        run_in(node_ns, "nft", [&rule])?;
    }
    Ok(())
}
