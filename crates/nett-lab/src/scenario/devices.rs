//! Devices end to end with machines (design/devices.md): h runs the Hub and the site, g is the public
//! member whose relay the devices use, m a member behind NAT with services. Two namespaces on the
//! public network act as devices with plain `wg` and the exported configuration. g's namespace has a
//! `filter FORWARD` chain that drops forwarded traffic, as Docker sets it, holding the rule a release
//! up to 0.15 added for devices. Checks:
//!
//! - nett removes that rule from the `FORWARD` chain; nothing is forwarded for devices there;
//! - without a rule, work reaches neither m nor g; with one to a port of m, that port and nothing
//!   else;
//! - phone, with a rule to every port of m, reaches both of m's services, and not g, though g's
//!   status, like m's, lists it with a handshake;
//! - m connects to work, which a rule allows, and neither m nor g, the machines phone is linked
//!   with, to phone;
//! - g, which a rule lets reach m from its own address, does not from phone's: it cannot act as the
//!   device;
//! - phone, added with `--dns m`, resolves m's name, work's name and a name outside the mesh, which m
//!   forwards to the server its resolv.conf names (a helper in h); m does not resolve that name for
//!   itself;
//! - a transfer from phone to m goes on when phone changes its address, and when g's daemon, and
//!   with it the relay, restarts;
//! - after `nett site device remove phone`, phone no longer reaches m, and work still does.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::Context as _;
use nett_core::time::now_ms;

use super::hub::HubLab;
use super::{Lab, Report, nett_status};
use crate::cmd::{run, run_in};
use crate::measure::{tcp_longest_stall, tcp_stats};
use crate::net::{DEVICE_NETNS, INET_NETNS, Underlay, add_netns, attach};
use crate::topology::Topology;

/// Upper bound for a device's first connection to a machine: the machine gets the device's peer with
/// the change.
const REACH: Duration = Duration::from_secs(45);
/// How long a connection attempt that should be blocked is given.
const BLOCKED: Duration = Duration::from_secs(3);
/// The comment of the rule a release up to 0.15 added to the `FORWARD` chain for devices.
const OLD_COMMENT: &str = "nett: devices through this mobile gateway";
/// The services on m: work's rule names the first.
const M_PORTS: [u16; 2] = [8080, 2222];
/// The port phone sends its transfer to, on m.
const TRANSFER_PORT: u16 = 5201;
/// How long the transfer is watched after each disturbance: well past the 15 seconds after which the
/// device would handshake again, the only way back without a relay that follows it.
const WATCH: Duration = Duration::from_secs(20);
/// The longest stall of the transfer, which the sender's retransmission timer adds to.
const STALL_MS: u64 = 3000;
/// phone's last byte on the public network before and after it changes networks.
const PHONE_HOSTS: [u8; 2] = [90, 95];
/// A name outside the mesh, and what the server m forwards to answers for it.
const OUTSIDE_NAME: &str = "outside.example.com";
const OUTSIDE_ANSWER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 53);
/// How long a name gets to resolve as expected: m learns its devices with the change.
const RESOLVE: Duration = Duration::from_secs(15);

pub fn devices(topology: &Path, nett: &Path, out: &Path) -> anyhow::Result<Report> {
    let topo = Topology::load(topology)?;
    let underlay = Underlay::plan(&topo)?;
    let mut namespaces = std::collections::BTreeMap::new();
    for name in ["h", "g", "m"] {
        let net = underlay
            .node(name)
            .with_context(|| format!("the devices scenario needs a node `{name}`"))?;
        namespaces.insert(name, net.netns.clone());
    }
    let ns = |name: &str| -> anyhow::Result<String> {
        namespaces.get(name).cloned().context("planned node")
    };
    let (ns_h, ns_g, ns_m) = (ns("h")?, ns("g")?, ns("m")?);
    let net_h = underlay.node("h").context("planned node")?;
    let hub_ip = net_h.public_ipv4.unwrap_or(net_h.ipv4);
    underlay.down()?;
    let mut report = Report::new("devices");
    std::fs::create_dir_all(out).with_context(|| format!("creating {}", out.display()))?;
    let mut lab = Lab::bring_up(underlay, &topo)?;

    // g drops forwarded traffic, as a Docker host does, and has the rule an older release left there
    run_in(&ns_g, "nft", ["add", "table", "ip", "filter"])?;
    run_in(
        &ns_g,
        "nft",
        ["add chain ip filter FORWARD { type filter hook forward priority 0 ; policy drop ; }"],
    )?;
    run_in(
        &ns_g,
        "nft",
        [&format!(
            "add rule ip filter FORWARD iifname nett0 oifname nett0 accept comment \"{OLD_COMMENT}\""
        )],
    )?;
    let chain = || run_in(&ns_g, "nft", ["list", "chain", "ip", "filter", "FORWARD"]);
    anyhow::ensure!(chain()?.contains(OLD_COMMENT), "the older release's rule");

    // The site and the Hub in h; g and m join through the Hub
    let h = HubLab::linked(nett, out, &ns_h, hub_ip, &["g", "m"])?;
    // The DNS server outside the mesh, in h, which m's resolv.conf names
    lab.helper_in(
        &ns_h,
        &[
            "dns-answer",
            "--listen",
            "0.0.0.0:53",
            "--answer",
            &OUTSIDE_ANSWER.to_string(),
        ],
        &out.join("dns-answer.log"),
    )?;
    let _resolv_conf = NetnsResolvConf::write(&ns_m, hub_ip)?;
    let mut nodes = Vec::new();
    for (name, public) in [("g", true), ("m", false)] {
        let userspace = topo.node(name).is_some_and(|n| n.userspace);
        nodes.push(h.join(&mut lab, out, name, &ns(name)?, public, userspace)?);
    }
    let (g, m) = (&nodes[0], &nodes[1]);
    let accept = |lab: &mut Lab, netns: &str, name: &str, port: u16| {
        let file = out.join(format!("accept-{name}-{port}.txt"));
        lab.helper_in(
            netns,
            &[
                "accept-log",
                "--listen",
                &format!("0.0.0.0:{port}"),
                "--out",
                &file.to_string_lossy(),
            ],
            &file.with_extension("log"),
        )
    };
    for port in M_PORTS {
        accept(&mut lab, &ns_m, "m", port)?;
    }
    let gone = until(REACH, || chain().is_ok_and(|c| !c.contains(OLD_COMMENT)));
    report.check(
        "forward-chain:the-old-rule-goes",
        gone,
        chain()
            .unwrap_or_else(|e| format!("{e:#}"))
            .replace('\n', "; "),
    );
    let relayed = h.site_cmd(&["relay", "g", "--no-tls", "--yes"]);
    report.check(
        "relay:on-g",
        relayed.is_ok(),
        relayed.unwrap_or_else(|e| format!("{e:#}")),
    );

    let configs = out.join("devices");
    std::fs::remove_dir_all(&configs).ok();
    std::fs::create_dir_all(&configs)?;
    let configs_arg = configs.to_string_lossy().into_owned();
    for (name, dns) in [("phone", Some("m")), ("work", None)] {
        let mut args = vec!["device", "add", name, "--out", &configs_arg, "--yes"];
        args.extend(dns.iter().flat_map(|m| ["--dns", m]));
        let deadline = Instant::now() + REACH;
        let added = loop {
            match h.site_cmd(&args) {
                Ok(o) => break Ok(o),
                // The site needs g's address, which the Hub learns once g connects
                Err(e)
                    if Instant::now() < deadline
                        && format!("{e:#}").contains("no known public address") =>
                {
                    std::thread::sleep(Duration::from_secs(1));
                }
                Err(e) => break Err(e),
            }
        };
        report.check(
            &format!("device:{name}:added"),
            added.as_ref().is_ok_and(|o| {
                o.contains(&format!("+ {name} (device)")) && o.contains("through the relay on g")
            }),
            added
                .as_ref()
                .map_or_else(|e| format!("{e:#}"), Clone::clone),
        );
    }
    // The devices: plain WireGuard from the exported configurations
    let mut addresses = Vec::new();
    for (i, name) in ["phone", "work"].into_iter().enumerate() {
        let conf = configs.join(format!("{name}.conf"));
        if !conf.exists() {
            report.check(
                &format!("device:{name}:configuration"),
                false,
                format!("{} was not written", conf.display()),
            );
            return Ok(report);
        }
        let netns = DEVICE_NETNS[i];
        add_netns(netns)?;
        attach(netns, INET_NETNS, &format!("v-dev{i}"), "br0")?;
        run(
            "ip",
            [
                "-n",
                netns,
                "addr",
                "add",
                &format!("198.51.100.{}/24", PHONE_HOSTS[0] + u8::try_from(i)?),
                "dev",
                "eth0",
            ],
        )?;
        addresses.push(wireguard_device(netns, &conf, out)?);
    }
    let (phone_ns, work_ns) = (DEVICE_NETNS[0], DEVICE_NETNS[1]);
    for (ns, name) in [(phone_ns, "phone"), (work_ns, "work")] {
        accept(&mut lab, ns, name, 2222)?;
    }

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
    let ping = |netns: &str, args: &[&str]| {
        run_in(netns, "ping", [&["-c", "2", "-W", "2"], args].concat()).map_or_else(
            |e| Err(format!("{e:#}").replace('\n', "; ")),
            |o| Ok(o.lines().last().unwrap_or_default().to_owned()),
        )
    };
    let blocked = |report: &mut Report, check: &str, netns: &str, to: SocketAddr| {
        let got = connect(netns, to, BLOCKED.as_secs());
        report.check(check, got.starts_with("blocked"), format!("{to}: {got}"));
    };
    let m_at = M_PORTS.map(|port| SocketAddr::new(m.mesh_ipv4.into(), port));
    let device_at = |i: usize| SocketAddr::new(addresses[i].into(), 2222);
    let (g_ip, m_ip) = (g.mesh_ipv4.to_string(), m.mesh_ipv4.to_string());
    let handshakes = |node: &super::LabNode| {
        nett_status(nett, node).map(|s| {
            s.devices
                .iter()
                .filter(|d| d.last_handshake.is_some())
                .count()
        })
    };

    // Connected, and without a rule: g's status shows each device's handshake, and nothing answers
    let connected = until(REACH, || handshakes(g).is_ok_and(|n| n == 2));
    report.check(
        "g:status-lists-the-devices",
        connected,
        format!("{:?}", handshakes(g)),
    );
    blocked(&mut report, "work:no-rule:m-blocked", work_ns, m_at[0]);
    let to_g = ping(work_ns, &[&g_ip]);
    report.check("work:no-rule:g-blocked", to_g.is_err(), format!("{to_g:?}"));

    for rule in [
        ["phone", "m", ""],
        ["work", "m", "8080/tcp"],
        ["m", "work", "2222/tcp"],
        ["g", "m", ""],
    ] {
        let mut args = vec!["allow"];
        args.extend(rule.iter().filter(|w| !w.is_empty()));
        args.push("--yes");
        let allowed = h.site_cmd(&args);
        report.check(
            &format!("allow:{}-to-{}", rule[0], rule[1]),
            allowed.is_ok(),
            allowed.unwrap_or_else(|e| format!("{e:#}")),
        );
    }
    for (port, to) in M_PORTS.iter().zip(m_at) {
        report.check(
            &format!("phone:reaches-m:{port}"),
            reaches(phone_ns, to),
            format!("phone connects to {to}"),
        );
    }
    let to_g = ping(phone_ns, &[&g_ip]);
    report.check("phone:g-blocked", to_g.is_err(), format!("{to_g:?}"));
    report.check(
        "work:reaches-allowed-port",
        reaches(work_ns, m_at[0]),
        format!("work connects to {}", m_at[0]),
    );
    blocked(&mut report, "work:other-port-blocked", work_ns, m_at[1]);
    report.check(
        "m:reaches-work",
        reaches(&ns_m, device_at(1)),
        format!("m connects to {}", device_at(1)),
    );
    blocked(&mut report, "m:phone-blocked", &ns_m, device_at(0));
    blocked(&mut report, "g:phone-blocked", &ns_g, device_at(0));
    report.check(
        "m:status-lists-the-devices",
        handshakes(m).is_ok_and(|n| n == 2),
        format!("{:?}", handshakes(m)),
    );

    // Names through m (design/names-and-diagnostics.md section 2.1)
    let m_dns = SocketAddr::new(m.mesh_ipv4.into(), 53);
    let resolve = |netns: &str, name: &str| -> String {
        run_in(
            netns,
            &me.to_string_lossy(),
            ["resolve", "--to", &m_dns.to_string(), "--name", name],
        )
        .map_or_else(|e| format!("error {e:#}"), |o| o.trim().to_owned())
    };
    for (name, want) in [
        ("m.nett.internal", format!("answer {}", m.mesh_ipv4)),
        ("work.nett.internal", format!("answer {}", addresses[1])),
        (OUTSIDE_NAME, format!("answer {OUTSIDE_ANSWER}")),
    ] {
        let mut got = String::new();
        let ok = until(RESOLVE, || {
            got = resolve(phone_ns, name);
            got == want
        });
        report.check(
            &format!("names:phone-resolves:{name}"),
            ok,
            format!("phone asks m for {name}: {got}"),
        );
    }
    let own = resolve(&ns_m, OUTSIDE_NAME);
    report.check(
        "names:only-devices-forwarded",
        own == "rcode 5",
        format!("m asks itself for {OUTSIDE_NAME}: {own}"),
    );

    // A transfer from phone to m, through a change of networks and a restart of the relay
    let transfer = out.join("transfer.txt");
    let transfer_to = SocketAddr::new(m.mesh_ipv4.into(), TRANSFER_PORT).to_string();
    lab.helper_in(
        &ns_m,
        &[
            "tcp-sink",
            "--listen",
            &transfer_to,
            "--out",
            &transfer.to_string_lossy(),
        ],
        &out.join("tcp-sink.log"),
    )?;
    lab.helper_in(
        phone_ns,
        &["tcp-source", "--to", &transfer_to],
        &out.join("tcp-source.log"),
    )?;
    let running = until(REACH, || {
        tcp_longest_stall(&transfer, now_ms().saturating_sub(1000), now_ms())
            .is_ok_and(|stall| stall < 500)
    });
    report.check("transfer:runs", running, format!("phone to {transfer_to}"));
    let went_on = |report: &mut Report, check: &str, from_ms: u64| -> anyhow::Result<()> {
        std::thread::sleep(WATCH);
        let to_ms = now_ms();
        let stall = tcp_longest_stall(&transfer, from_ms, to_ms)?;
        let ended = tcp_stats(&transfer, from_ms, to_ms)?.ended;
        report.check(
            check,
            stall <= STALL_MS && ended.is_none(),
            format!("longest stall {stall} ms; ended: {ended:?}"),
        );
        Ok(())
    };
    let moved = now_ms();
    let [before, after] = PHONE_HOSTS.map(|host| format!("198.51.100.{host}/24"));
    run_in(phone_ns, "ip", ["addr", "del", &before, "dev", "eth0"])?;
    run_in(phone_ns, "ip", ["addr", "add", &after, "dev", "eth0"])?;
    went_on(&mut report, "transfer:phone-changes-networks", moved)?;
    let restarted = now_ms();
    lab.restart_relay(g, nett)?;
    went_on(&mut report, "transfer:the-relay-restarts", restarted)?;

    // g sends from phone's address, which the rules let reach m: m takes it only from phone's key
    let phone_ip = addresses[0].to_string();
    let own = until(REACH, || ping(&ns_g, &[&m_ip]).is_ok());
    report.check("g:reaches-m-as-itself", own, format!("g pings {m_ip}"));
    run_in(&ns_g, "ip", ["addr", "add", &phone_ip, "dev", "lo"])?;
    let forged = ping(&ns_g, &["-I", &phone_ip, &m_ip]);
    run_in(&ns_g, "ip", ["addr", "del", &phone_ip, "dev", "lo"])?;
    // ping exits with 1 when nothing answered, and with 2 when it could not send
    report.check(
        "g:cannot-send-as-phone",
        forged.as_ref().is_err_and(|e| e.contains("exit status: 1")),
        format!("{forged:?}"),
    );
    let itself = ping(phone_ns, &[&m_ip]);
    report.check(
        "phone:reaches-m-meanwhile",
        itself.is_ok(),
        format!("{itself:?}"),
    );

    let removed = h.site_cmd(&["device", "remove", "phone", "--yes"]);
    report.check(
        "phone:removed",
        removed.is_ok(),
        removed.unwrap_or_else(|e| format!("{e:#}")),
    );
    let stopped = until(REACH, || {
        connect(phone_ns, m_at[0], 2).starts_with("blocked")
    });
    report.check("phone:stopped", stopped, "phone no longer reaches m");
    report.check(
        "work:still-reaches-m",
        reaches(work_ns, m_at[0]),
        format!("work connects to {}", m_at[0]),
    );

    // The device namespaces go with the lab's other namespaces when it is dropped
    drop(lab);
    Ok(report)
}

/// m's `/etc/resolv.conf` as `ip netns exec` shows it to what it starts in m's namespace: the server
/// m forwards its devices' queries to. Removed when dropped.
struct NetnsResolvConf(PathBuf);

impl NetnsResolvConf {
    fn write(netns: &str, server: Ipv4Addr) -> anyhow::Result<Self> {
        let dir = Path::new("/etc/netns").join(netns);
        std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
        let guard = Self(dir);
        std::fs::write(
            guard.0.join("resolv.conf"),
            format!("nameserver {server}\n"),
        )
        .context("writing resolv.conf")?;
        Ok(guard)
    }
}

impl Drop for NetnsResolvConf {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).ok();
    }
}

/// Sets up `wg0` in `netns` from an exported WireGuard configuration, as wg-quick does, and returns
/// the device's IPv4 address.
pub(super) fn wireguard_device(netns: &str, conf: &Path, out: &Path) -> anyhow::Result<Ipv4Addr> {
    let text =
        std::fs::read_to_string(conf).with_context(|| format!("reading {}", conf.display()))?;
    let fields = |key: &str| -> Vec<&str> {
        let key = format!("{key} = ");
        text.lines().filter_map(|l| l.strip_prefix(&key)).collect()
    };
    let address: Ipv4Addr = fields("Address")
        .first()
        .and_then(|a| a.split(['/', ',']).next())
        .context("an IPv4 address")?
        .parse()?;
    // `wg` takes the file without the lines only wg-quick knows
    let own: Vec<&str> = text
        .lines()
        .filter(|l| !["Address", "MTU", "DNS"].iter().any(|k| l.starts_with(k)))
        .collect();
    let wg_conf: PathBuf = out.join(format!("{netns}.wg"));
    std::fs::write(&wg_conf, own.join("\n") + "\n")?;
    run(
        "ip",
        ["-n", netns, "link", "add", "wg0", "type", "wireguard"],
    )?;
    run_in(netns, "wg", ["setconf", "wg0", &wg_conf.to_string_lossy()])?;
    run(
        "ip",
        [
            "-n",
            netns,
            "addr",
            "add",
            &format!("{address}/32"),
            "dev",
            "wg0",
        ],
    )?;
    run(
        "ip",
        ["-n", netns, "link", "set", "wg0", "mtu", "1280", "up"],
    )?;
    for prefix in fields("AllowedIPs").iter().flat_map(|l| l.split(", ")) {
        if prefix.contains('.') {
            run("ip", ["-n", netns, "route", "add", prefix, "dev", "wg0"])?;
        }
    }
    Ok(address)
}

/// Whether `ok` holds within `limit`, checked every half second.
pub(super) fn until(limit: Duration, mut ok: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + limit;
    loop {
        if ok() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}
