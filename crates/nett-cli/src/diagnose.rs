//! `nett whois`, `nett ping` and `nett doctor` (design/names-and-diagnostics.md sections 4–6): who an
//! address belongs to, whether a peer answers and over which path, and what is wrong on this machine
//! with what to do about it. They only read: nothing on the machine changes.

use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs as _, UdpSocket};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context as _, bail};
use lexopt::ValueExt as _;
use nett_mesh::status::{
    self, CandidateStateDoc, PathKindDoc, PeerState, PeerStatus, StatusDoc, WhoisKind,
};

pub const WHOIS_USAGE: &str = "usage: nett whois <address> [--json] [--socket <path>]\n\n\
Who a mesh, Edge or routed address belongs to, from what this machine has verified.";
pub const PING_USAGE: &str = "usage: nett ping <peer or address> [-c <count>] [--socket <path>]\n\n\
Has every path to the peer probed at once, then sends probes through the tunnel and shows each\n\
reply's round-trip time and the path it took.";
pub const DOCTOR_USAGE: &str = "usage: nett doctor [--socket <path>]\n\n\
Checks this machine and says what to do about each problem. Run it with sudo.";

/// How long `nett ping` waits for each reply, and the time between probes.
const PING_WAIT: Duration = Duration::from_secs(2);
const PING_EVERY: Duration = Duration::from_secs(1);
/// nett-relay asks for its ports again and again (`nett_mesh::helper::FETCH_INTERVAL`); it counts as
/// running when it asked within this long.
const RELAY_FRESH_SECS: i64 = 60;

pub fn whois(mut parser: lexopt::Parser) -> anyhow::Result<()> {
    let (mut address, mut json) = (None, false);
    let mut socket = PathBuf::from(status::DEFAULT_SOCKET);
    while let Some(arg) = parser.next()? {
        match arg {
            lexopt::Arg::Long("json") => json = true,
            lexopt::Arg::Long("socket") => socket = PathBuf::from(parser.value()?),
            lexopt::Arg::Value(v) if address.is_none() => address = Some(v.string()?),
            _ => bail!("{WHOIS_USAGE}"),
        }
    }
    let address: IpAddr = address
        .context(WHOIS_USAGE)?
        .parse()
        .context("an IPv4 or IPv6 address")?;
    let who = status::whois(&socket, address).map_err(|e| crate::status::explain(e, &socket))?;
    if json {
        outln!("{}", serde_json::to_string_pretty(&who)?);
        return Ok(());
    }
    // The name is a label; the node ID is the identity (mesh.md section 11)
    let node = who
        .node
        .as_ref()
        .map(|n| crate::status::labelled(n.name.as_ref().map(|n| n.as_str()), n.id.as_str()));
    let roles: Vec<String> = who
        .roles
        .iter()
        .filter_map(|r| serde_json::to_value(r).ok()?.as_str().map(str::to_owned))
        .collect();
    let line = match (who.kind, node) {
        (WhoisKind::Member, Some(node)) => format!("{address} is {node}"),
        (WhoisKind::Edge, Some(node)) => format!("{address} is the Edge address of {node}"),
        (WhoisKind::Route, Some(node)) => format!(
            "{address} is behind {node}, in the prefix {} it advertises",
            who.prefix.map_or_else(|| "-".to_owned(), |p| p.to_string())
        ),
        (WhoisKind::Device, Some(node)) => {
            let device = who.device.as_ref().map_or_else(
                || "a device".to_owned(),
                |d| {
                    crate::status::labelled(
                        d.name.as_ref().map(|n| n.as_str()),
                        d.credential.as_str(),
                    )
                },
            );
            format!("{address} is device {device}, through the relay on {node}")
        }
        _ => format!("{address} belongs to no member this machine has verified"),
    };
    outln!("{line}");
    if !who.mesh.is_empty() {
        outln!("  mesh   {}", crate::status::addresses(&who.mesh));
    }
    if !roles.is_empty() {
        outln!("  roles  {}", roles.join(", "));
    }
    Ok(())
}

pub fn ping(mut parser: lexopt::Parser) -> anyhow::Result<()> {
    let (mut target, mut count) = (None, 4u32);
    let mut socket = PathBuf::from(status::DEFAULT_SOCKET);
    while let Some(arg) = parser.next()? {
        match arg {
            lexopt::Arg::Short('c') | lexopt::Arg::Long("count") => {
                count = parser.value()?.parse().context("-c takes a number")?;
            }
            lexopt::Arg::Long("socket") => socket = PathBuf::from(parser.value()?),
            lexopt::Arg::Value(v) if target.is_none() => target = Some(v.string()?),
            _ => bail!("{PING_USAGE}"),
        }
    }
    let target = target.context(PING_USAGE)?;
    // The status gives names and paths when this user may read it; the probes need no privileges
    let doc = status::query(&socket).ok();
    let (address, label) = resolve(&target, doc.as_ref())?;
    let peer_id = doc
        .as_ref()
        .and_then(|d| d.peers.iter().find(|p| p.mesh.contains(&address)))
        .map(|p| p.id.clone());
    let udp = UdpSocket::bind(if address.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })
    .context("opening a UDP socket")?;
    udp.set_read_timeout(Some(PING_WAIT))?;
    let to = SocketAddr::new(address, nett_mesh::probe::TUNNEL_PROBE_PORT);
    outln!("PING {label} ({address}) through the tunnel");
    let mut rtts = Vec::new();
    let seed = (std::process::id() & 0xffff) << 16;
    for i in 0..count {
        let seq = seed | i;
        // Every path to the peer is probed now, as `tailscale ping` does, so a path that just started
        // working is taken during the ping (design/status.md section 4.3); a mesh that does not
        // know the request leaves the paths to their schedule
        if let Some(id) = &peer_id {
            let _ = status::probe(&socket, id);
        }
        let sent = Instant::now();
        udp.send_to(&nett_mesh::probe::encode_tunnel_probe(seq), to)
            .with_context(|| format!("sending to {to}; is {label} reachable through nett0?"))?;
        match wait_reply(&udp, seq, sent) {
            Some(rtt) => {
                let path = peer_id
                    .as_ref()
                    .and_then(|id| current_path(&socket, id))
                    .map(|p| format!(", via {p}"))
                    .unwrap_or_default();
                outln!(
                    "reply from {label}: {:.1} ms{path}",
                    rtt.as_secs_f64() * 1000.0
                );
                rtts.push(rtt);
            }
            None => outln!("no reply from {label} within {} s", PING_WAIT.as_secs()),
        }
        if i + 1 < count {
            std::thread::sleep(PING_EVERY.saturating_sub(sent.elapsed()));
        }
    }
    out!("{}", ping_summary(count, &rtts));
    if let Some(note) = doc
        .as_ref()
        .and_then(|d| d.peers.iter().find(|p| p.mesh.contains(&address)))
        .filter(|p| p.state == PeerState::NoPath)
        .map(|_| "no access rule connects this machine and the peer; the probes test the tunnel only")
    {
        outln!("{note}");
    }
    if rtts.is_empty() {
        std::process::exit(1);
    }
    Ok(())
}

/// The address to probe: an address as given, a peer's name from the status, or the name through the
/// system resolver (`<name>.nett.internal`).
fn resolve(target: &str, doc: Option<&StatusDoc>) -> anyhow::Result<(IpAddr, String)> {
    if let Ok(ip) = target.parse::<IpAddr>() {
        let label = doc
            .and_then(|d| d.peers.iter().find(|p| p.mesh.contains(&ip)))
            .map_or_else(|| ip.to_string(), crate::status::peer_label);
        return Ok((ip, label));
    }
    let short = target
        .strip_suffix(&format!(".{}", nett_mesh::dns::SUFFIX))
        .unwrap_or(target);
    if let Some(doc) = doc {
        let peer = &doc.peers[crate::status::find_peer(doc, short)?];
        let ip = peer
            .mesh
            .iter()
            .copied()
            .find(IpAddr::is_ipv4)
            .context("the peer has no mesh address")?;
        return Ok((ip, short.to_owned()));
    }
    let name = format!("{short}.{}:0", nett_mesh::dns::SUFFIX);
    let ip = name
        .to_socket_addrs()
        .ok()
        .and_then(|mut a| a.next())
        .map(|a| a.ip())
        .with_context(|| {
            format!("{short}: not an address, and {name} does not resolve; `nett status` lists the peers")
        })?;
    Ok((ip, short.to_owned()))
}

fn wait_reply(udp: &UdpSocket, seq: u32, sent: Instant) -> Option<Duration> {
    let mut buf = [0u8; 512];
    while sent.elapsed() < PING_WAIT {
        match udp.recv_from(&mut buf) {
            Ok((len, _)) => {
                if nett_mesh::probe::decode_tunnel_reply(&buf[..len]).is_some_and(|(s, _)| s == seq)
                {
                    return Some(sent.elapsed());
                }
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                return None;
            }
            Err(_) => return None,
        }
    }
    None
}

fn current_path(socket: &Path, id: &nett_core::id::NodeId) -> Option<String> {
    let doc = status::query(socket).ok()?;
    let peer = doc.peers.iter().find(|p| &p.id == id)?;
    peer.path.as_ref().map(crate::status::path_label)
}

fn ping_summary(sent: u32, rtts: &[Duration]) -> String {
    let received = rtts.len();
    let lost = f64::from(sent - u32::try_from(received).unwrap_or(sent)) / f64::from(sent.max(1));
    let mut out = format!(
        "{sent} sent, {received} received, {:.0}% lost\n",
        lost * 100.0
    );
    if !rtts.is_empty() {
        let ms: Vec<f64> = rtts.iter().map(|d| d.as_secs_f64() * 1000.0).collect();
        let min = ms.iter().copied().fold(f64::INFINITY, f64::min);
        let max = ms.iter().copied().fold(0.0, f64::max);
        let avg = ms.iter().sum::<f64>() / ms.len() as f64;
        out.push_str(&format!(
            "round trip min/avg/max {min:.1}/{avg:.1}/{max:.1} ms\n"
        ));
    }
    out
}

/// One finding of `nett doctor`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub level: Level,
    pub what: String,
    pub found: String,
    /// What to do; empty when nothing is wrong.
    pub advice: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Ok,
    Warning,
    Problem,
}

impl Finding {
    fn ok(what: &str, found: impl Into<String>) -> Self {
        Self {
            level: Level::Ok,
            what: what.to_owned(),
            found: found.into(),
            advice: String::new(),
        }
    }

    fn warn(what: &str, found: impl Into<String>, advice: impl Into<String>) -> Self {
        Self {
            level: Level::Warning,
            what: what.to_owned(),
            found: found.into(),
            advice: advice.into(),
        }
    }

    fn problem(what: &str, found: impl Into<String>, advice: impl Into<String>) -> Self {
        Self {
            level: Level::Problem,
            what: what.to_owned(),
            found: found.into(),
            advice: advice.into(),
        }
    }
}

pub fn doctor(mut parser: lexopt::Parser) -> anyhow::Result<()> {
    let mut socket = PathBuf::from(status::DEFAULT_SOCKET);
    while let Some(arg) = parser.next()? {
        match arg {
            lexopt::Arg::Long("socket") => socket = PathBuf::from(parser.value()?),
            _ => bail!("{DOCTOR_USAGE}"),
        }
    }
    let mut findings = Vec::new();
    let mut proxied = None;
    match status::query(&socket) {
        Ok(doc) => {
            findings.extend(check_status(&doc, nett_trust::encoding::Timestamp::now()));
            findings.push(check_names(&doc));
            proxied = doc.relay.as_ref().and_then(|r| r.proxied);
        }
        Err(e) => findings.push(Finding::problem(
            "nett service",
            crate::status::explain(e, &socket).to_string(),
            service_log_hint("nett", nett_node::platform::macos::LABEL),
        )),
    }
    findings.extend(check_install(Path::new(crate::node::DEFAULT_DIR)));
    if cfg!(target_os = "linux") {
        findings.extend(check_host_firewall(proxied));
    }
    out!("{}", report(&findings));
    if findings.iter().any(|f| f.level == Level::Problem) {
        std::process::exit(1);
    }
    Ok(())
}

/// What the status itself says (design/names-and-diagnostics.md section 6).
pub fn check_status(doc: &StatusDoc, now: nett_trust::encoding::Timestamp) -> Vec<Finding> {
    let mut out = Vec::new();
    if doc.node.admitted {
        out.push(Finding::ok(
            "nett service",
            format!(
                "nett {}, {} peers, {} connected",
                doc.version,
                doc.peers.len(),
                doc.peers
                    .iter()
                    .filter(|p| p.state == PeerState::Connected)
                    .count()
            ),
        ));
    } else {
        out.push(Finding::problem(
            "admission",
            "this machine is not an admitted member",
            "check that the site has this machine and that its desired state was delivered: \
             `nett site status` on the computer that holds the site",
        ));
    }
    for p in &doc.problems {
        out.push(Finding::problem(
            "desired state",
            crate::status::problem_text(p),
            "`nett status` lists the problems with their time",
        ));
    }
    for peer in &doc.peers {
        if let Some(f) = check_peer(peer) {
            out.push(f);
        }
    }
    if !doc.node.clock_trusted {
        out.push(Finding::warn(
            "clock",
            "the clock is not synchronized",
            "enable time synchronization (for example systemd-timesyncd or chrony); two dial-only \
             machines meet on a relay by the clock when their path breaks",
        ));
    }
    if let Some(relay) = &doc.relay {
        // Only a relay that serves TLS or QUIC has nett-relay in front of it (ADR 0032, ADR 0042)
        let served = (relay.tls_port.is_none() && relay.quic_port.is_none())
            || relay
                .fetched_at
                .is_some_and(|t| now.unix_seconds() - t.unix_seconds() <= RELAY_FRESH_SECS);
        if served {
            out.push(Finding::ok(
                "relay",
                format!("{} links, {} members", relay.links, relay.members),
            ));
        } else {
            out.push(Finding::problem(
                "relay",
                "nett-relay has not asked for its ports in the last minute",
                service_log_hint("nett-relay", "-"),
            ));
        }
    }
    out
}

fn check_peer(peer: &PeerStatus) -> Option<Finding> {
    let label = crate::status::peer_label(peer);
    let what = format!("peer {label}");
    match peer.state {
        PeerState::Unreachable | PeerState::Connecting => {}
        _ => return None,
    }
    let path = peer
        .path
        .as_ref()
        .map_or_else(|| "-".to_owned(), crate::status::path_label);
    let failing = |kinds: &[PathKindDoc]| {
        let of_kind: Vec<_> = peer
            .candidates
            .iter()
            .filter(|c| kinds.contains(&c.kind))
            .collect();
        !of_kind.is_empty()
            && of_kind.iter().all(|c| {
                matches!(
                    c.state,
                    CandidateStateDoc::Failing | CandidateStateDoc::Blocked
                )
            })
    };
    let advice = if failing(&[
        PathKindDoc::Relay,
        PathKindDoc::RelayObfs,
        PathKindDoc::RelayQuic,
        PathKindDoc::RelayTls,
    ]) && failing(&[
        PathKindDoc::Direct,
        PathKindDoc::DirectObfs,
        PathKindDoc::Lan,
    ]) {
        "every path fails: check that this machine can send UDP at all, and that the relays' ports \
         (UDP 41822, the obfuscated UDP port, TCP 443 or the ones set with nett site relay) are open"
            .to_owned()
    } else if failing(&[PathKindDoc::Direct]) {
        format!(
            "the direct path fails: check that {label}'s WireGuard port (UDP 41820 unless set) is \
             open in its firewall and its cloud's security group"
        )
    } else if failing(&[PathKindDoc::DirectObfs]) {
        format!(
            "the obfuscated path fails: check that {label}'s obfuscated port is open in its \
             firewall and its cloud's security group"
        )
    } else if failing(&[PathKindDoc::Relay]) {
        "the UDP relays fail: check that their relay port (UDP 41822 unless set) is open".to_owned()
    } else {
        format!("`nett status {label}` shows its candidates and recent switches")
    };
    let state = if peer.state == PeerState::Connecting {
        "never answered"
    } else {
        "unreachable"
    };
    Some(Finding::problem(
        &what,
        format!("{state}, path {path}"),
        advice,
    ))
}

/// The responder answers this machine's own name, and the system resolver sends the suffix to it.
fn check_names(doc: &StatusDoc) -> Finding {
    let Some(name) = &doc.node.name else {
        return Finding::ok("names", "this machine has no name in the site");
    };
    let full = format!("{name}.{}", nett_mesh::dns::SUFFIX);
    let resolved = format!("{full}:0")
        .to_socket_addrs()
        .ok()
        .and_then(|mut a| a.next());
    if let Some(a) = resolved
        && doc.node.mesh.contains(&a.ip())
    {
        return Finding::ok("names", format!("{full} resolves to {}", a.ip()));
    }
    let responder = doc.node.mesh.iter().find(|a| a.is_ipv4()).map(|a| {
        let at = SocketAddr::new(*a, nett_mesh::dns::PORT);
        (
            at,
            nett_mesh::dns::lookup_ipv4(at, &full, Duration::from_secs(2)),
        )
    });
    let platform = if cfg!(target_os = "linux") {
        Platform::Linux(linux_resolver())
    } else {
        Platform::MacOs
    };
    names_finding(doc, &full, responder, platform)
}

/// Where the system resolver sends names under nett.internal (design/names-and-diagnostics.md
/// section 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Platform {
    MacOs,
    Linux(Resolver),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Resolver {
    /// No systemd-resolved: nothing routes the suffix.
    Absent,
    /// Programs ask systemd-resolved through its stub, which routes the suffix to `nett0`.
    Stub,
    /// systemd-resolved runs, but /etc/resolv.conf names the upstream servers: programs ask them
    /// directly and never see the routing on `nett0`.
    Bypassed,
}

fn linux_resolver() -> Resolver {
    if !Path::new("/run/systemd/resolve").exists() {
        return Resolver::Absent;
    }
    let conf = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    if uses_stub(&conf) {
        Resolver::Stub
    } else {
        Resolver::Bypassed
    }
}

fn uses_stub(resolv_conf: &str) -> bool {
    resolv_conf.lines().any(|l| {
        let mut words = l.split_whitespace();
        words.next() == Some("nameserver") && words.next() == Some("127.0.0.53")
    })
}

/// The names finding once the system resolver did not resolve this machine's own name; `responder`
/// is the responder's address and what it answered for that name.
fn names_finding(
    doc: &StatusDoc,
    full: &str,
    responder: Option<(SocketAddr, Option<std::net::Ipv4Addr>)>,
    platform: Platform,
) -> Finding {
    if doc
        .problems
        .iter()
        .any(|p| p.kind == status::ProblemKind::Names)
    {
        return Finding::problem(
            "names",
            "the DNS responder is not running",
            "see the names problem above",
        );
    }
    if let Some((at, answer)) = responder
        && answer.map(IpAddr::V4) != Some(at.ip())
    {
        return Finding::problem(
            "names",
            format!("the DNS responder on {} does not answer {full}", at.ip()),
            "no name under nett.internal resolves on this machine; the nett service's log may \
             say why",
        );
    }
    let found = format!("{full} does not resolve through the system resolver");
    match platform {
        Platform::MacOs => Finding::warn(
            "names",
            found,
            "restart the nett service: it writes /etc/resolver/nett.internal",
        ),
        Platform::Linux(Resolver::Stub) => Finding::warn(
            "names",
            found,
            "restart the nett service: it routes nett.internal to nett0 through systemd-resolved",
        ),
        Platform::Linux(Resolver::Absent) => Finding::warn(
            "names",
            found,
            "without systemd-resolved nothing routes nett.internal: use \
             `dig @<mesh address> <name>.nett.internal` or the mesh address",
        ),
        Platform::Linux(Resolver::Bypassed) => Finding::warn(
            "names",
            format!(
                "{found}: /etc/resolv.conf names the upstream servers, so programs ask them \
                 directly and skip systemd-resolved, which routes nett.internal to nett0 \
                 (`resolvectl query {full}` answers)"
            ),
            "point /etc/resolv.conf at the stub to resolve these names in every program: \
             `sudo ln -sf ../run/systemd/resolve/stub-resolv.conf /etc/resolv.conf` (all \
             queries then go through systemd-resolved)",
        ),
    }
}

/// Leftovers that keep an older setup running, and upgrades that failed.
fn check_install(dir: &Path) -> Vec<Finding> {
    let mut out = Vec::new();
    if cfg!(target_os = "linux") {
        let overrides: Vec<String> = ["nett", "nett-relay"]
            .iter()
            .map(|u| format!("/etc/systemd/system/{u}.service"))
            .filter(|p| Path::new(p).exists())
            .collect();
        if !overrides.is_empty() {
            out.push(Finding::problem(
                "units",
                format!("{} overrides nett's unit", overrides.join(" and ")),
                "move it away (for example to /root), run `systemctl daemon-reload`, then \
                 `sudo nett install`",
            ));
        }
    }
    if let Some((version, reason)) = nett_node::upgrade_state::last_failure(dir) {
        out.push(Finding::warn(
            "upgrade",
            format!("version {version} was not installed: {reason}"),
            "the next higher release is tried on its own; the reason above says what to fix",
        ));
    }
    out
}

/// A host firewall that drops what nett lets in (design/names-and-diagnostics.md section 6): ufw
/// that denies incoming connections and has no rule for `nett0`, or none that lets a reverse proxy
/// in a container reach `proxied`, the address nett-relay listens on behind it.
pub fn check_host_firewall(proxied: Option<SocketAddr>) -> Vec<Finding> {
    let read = |path: &str| std::fs::read_to_string(path).unwrap_or_default();
    if !ufw_denies_incoming(&read("/etc/ufw/ufw.conf"), &read("/etc/default/ufw")) {
        return Vec::new();
    }
    let established = |addr| {
        ["/proc/net/tcp", "/proc/net/tcp6"]
            .iter()
            .any(|path| established_to(addr, &read(path)))
    };
    ufw_findings(
        ufw_rules(|path| std::fs::read_to_string(path)).as_deref(),
        proxied,
        established,
    )
}

/// ufw's user rules, read with `read`; `None` when a file of them exists that cannot be read, as
/// only root reads them. A missing file holds no rules.
fn ufw_rules(read: impl Fn(&str) -> std::io::Result<String>) -> Option<String> {
    ["/etc/ufw/user.rules", "/etc/ufw/user6.rules"]
        .iter()
        .map(|path| match read(path) {
            Ok(text) => Some(text),
            Err(e) if e.kind() == ErrorKind::NotFound => Some(String::new()),
            Err(_) => None,
        })
        .collect::<Option<Vec<String>>>()
        .map(|files| files.join("\n"))
}

fn ufw_denies_incoming(conf: &str, defaults: &str) -> bool {
    let enabled = conf.lines().any(|l| l.trim() == "ENABLED=yes");
    let denies = defaults
        .lines()
        .find_map(|l| l.trim().strip_prefix("DEFAULT_INPUT_POLICY="))
        .is_some_and(|v| matches!(v.trim_matches('"'), "DROP" | "REJECT"));
    enabled && denies
}

/// What ufw, which denies incoming connections, drops of what nett lets in; `rules` is `None` when
/// this user cannot read them. `established` says whether a connection to an address is open.
fn ufw_findings(
    rules: Option<&str>,
    proxied: Option<SocketAddr>,
    established: impl Fn(SocketAddr) -> bool,
) -> Vec<Finding> {
    let Some(rules) = rules else {
        return vec![Finding::ok(
            "host firewall",
            "ufw denies incoming connections, and only root reads its rules: `sudo nett doctor` \
             checks them",
        )];
    };
    let accepts: Vec<UfwRule> = rules.lines().filter_map(UfwRule::accepting).collect();
    let mut out = Vec::new();
    if !accepts.iter().any(|r| r.interface == Some("nett0")) {
        out.push(Finding::problem(
            "host firewall",
            "ufw denies incoming connections and has no rule for nett0: it drops what the mesh \
             lets in, so other machines see this one as unreachable",
            "run `sudo ufw allow in on nett0`; nett filters nett0 itself, so this opens nothing \
             the access rules do not allow",
        ));
    }
    // A proxy on the host comes over the loopback interface, which ufw accepts; one in a container
    // comes from its bridge, and a connection it keeps open shows it gets through
    if let Some(addr) = proxied.filter(|a| !a.ip().is_loopback())
        && !accepts.iter().any(|r| r.lets_tcp_reach(addr))
        && !established(addr)
    {
        out.push(Finding::warn(
            "host firewall",
            format!(
                "ufw denies incoming connections and no rule lets TCP reach {addr}, where \
                 nett-relay listens for the reverse proxy, and no connection reaches it: ufw drops \
                 a proxy in a container, which comes in from the container's network"
            ),
            format!(
                "allow the proxy's container network, whose subnet `docker network inspect \
                 <network>` shows: `sudo ufw allow from <subnet> to {} port {} proto tcp`; a proxy \
                 on the host itself is not affected",
                addr.ip(),
                addr.port()
            ),
        ));
    }
    out
}

/// One rule of ufw's user chains that accepts, as ufw writes it to `user.rules` and `user6.rules`.
struct UfwRule<'a> {
    protocol: Option<&'a str>,
    interface: Option<&'a str>,
    destination: Option<&'a str>,
    ports: Option<&'a str>,
}

impl<'a> UfwRule<'a> {
    fn accepting(line: &'a str) -> Option<Self> {
        let rule = line
            .strip_prefix("-A ufw-user-input ")
            .or_else(|| line.strip_prefix("-A ufw6-user-input "))?;
        let words: Vec<&'a str> = rule.split_whitespace().collect();
        let value = |flag: &str| words.windows(2).find(|w| w[0] == flag).map(|w| w[1]);
        matches!(value("-j"), Some("ACCEPT" | "ufw-user-limit-accept")).then(|| Self {
            protocol: value("-p"),
            interface: value("-i"),
            destination: value("-d"),
            ports: value("--dport").or_else(|| value("--dports")),
        })
    }

    fn lets_tcp_reach(&self, addr: SocketAddr) -> bool {
        let port = addr.port();
        self.protocol.is_none_or(|p| p == "tcp")
            && self.interface.is_none_or(|i| i != "nett0")
            && self.destination.is_none_or(|d| {
                d.parse::<IpAddr>().map_or_else(
                    |_| {
                        d.parse::<nett_core::prefix::IpPrefix>()
                            .is_ok_and(|p| p.contains(addr.ip()))
                    },
                    |a| a == addr.ip(),
                )
            })
            && self.ports.is_none_or(|list| {
                list.split(',').any(|range| {
                    let (first, last) = range.split_once(':').unwrap_or((range, range));
                    matches!((first.parse::<u16>(), last.parse::<u16>()),
                        (Ok(first), Ok(last)) if (first..=last).contains(&port))
                })
            })
    }
}

/// Whether `table`, the text of `/proc/net/tcp` or `/proc/net/tcp6`, lists an established
/// connection to `addr`.
fn established_to(addr: SocketAddr, table: &str) -> bool {
    table.lines().skip(1).any(|line| {
        let words: Vec<&str> = line.split_whitespace().collect();
        words.get(3) == Some(&"01") && words.get(1).and_then(|w| kernel_address(w)) == Some(addr)
    })
}

/// An address as Linux writes it to `/proc/net/tcp`: each 32-bit word of the address as the kernel
/// holds it, in network order, printed as a number, so its bytes read back in native order.
fn kernel_address(text: &str) -> Option<SocketAddr> {
    let (ip, port) = text.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    if ip.len() != 8 && ip.len() != 32 {
        return None;
    }
    let bytes: Vec<u8> = (0..ip.len() / 8)
        .map(|i| {
            ip.get(i * 8..i * 8 + 8)
                .and_then(|w| u32::from_str_radix(w, 16).ok())
        })
        .collect::<Option<Vec<u32>>>()?
        .into_iter()
        .flat_map(u32::to_ne_bytes)
        .collect();
    let ip = match <[u8; 4]>::try_from(bytes.as_slice()) {
        Ok(v4) => IpAddr::from(v4),
        Err(_) => IpAddr::from(<[u8; 16]>::try_from(bytes.as_slice()).ok()?),
    };
    Some(SocketAddr::new(ip, port))
}

fn service_log_hint(systemd: &str, launchd: &str) -> String {
    if cfg!(target_os = "macos") && launchd != "-" {
        format!(
            "see `sudo launchctl print system/{launchd}` and `{}`",
            nett_node::platform::macos::log_command("1h")
        )
    } else {
        format!("see `journalctl -u {systemd}` and `systemctl status {systemd}`")
    }
}

/// The findings, one line each, worst first, with advice under the ones that are not ok.
pub fn report(findings: &[Finding]) -> String {
    let mut sorted: Vec<&Finding> = findings.iter().collect();
    sorted.sort_by_key(|f| std::cmp::Reverse(f.level));
    let width = sorted.iter().map(|f| f.what.len()).max().unwrap_or(0);
    let mut out = String::new();
    for f in &sorted {
        let word = match f.level {
            Level::Ok => "ok",
            Level::Warning => "warning",
            Level::Problem => "problem",
        };
        out.push_str(&format!("{word:<8} {:<width$}  {}\n", f.what, f.found));
        if !f.advice.is_empty() {
            out.push_str(&format!("{:<8} {:<width$}  → {}\n", "", "", f.advice));
        }
    }
    let problems = findings
        .iter()
        .filter(|f| f.level == Level::Problem)
        .count();
    out.push_str(&match problems {
        0 => "No problems found.\n".to_owned(),
        1 => "1 problem found.\n".to_owned(),
        n => format!("{n} problems found.\n"),
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_responder_that_does_not_answer_its_own_name_is_a_problem() {
        let doc = doc();
        let at: SocketAddr = "100.88.0.4:53".parse().expect("addr");
        let silent = names_finding(&doc, "mac.nett.internal", Some((at, None)), Platform::MacOs);
        assert_eq!(silent.level, Level::Problem);
        assert!(silent.found.contains("does not answer"), "{}", silent.found);
        let answering = names_finding(
            &doc,
            "mac.nett.internal",
            Some((at, Some("100.88.0.4".parse().expect("ip")))),
            Platform::MacOs,
        );
        assert_eq!(answering.level, Level::Warning);
        assert!(
            answering.found.contains("system resolver"),
            "{}",
            answering.found
        );
    }

    #[test]
    fn a_resolv_conf_past_systemd_resolved_is_named() {
        assert!(uses_stub(
            "# managed by systemd\nnameserver 127.0.0.53\noptions edns0\n"
        ));
        assert!(!uses_stub(
            "nameserver 10.27.255.1\nnameserver 8.8.8.8\nsearch .\n"
        ));
        let doc = doc();
        let at: SocketAddr = "100.88.0.4:53".parse().expect("addr");
        let answered = Some((at, Some("100.88.0.4".parse().expect("ip"))));
        let bypassed = names_finding(
            &doc,
            "box.nett.internal",
            answered,
            Platform::Linux(Resolver::Bypassed),
        );
        assert_eq!(bypassed.level, Level::Warning);
        assert!(
            bypassed.found.contains("/etc/resolv.conf"),
            "{}",
            bypassed.found
        );
        assert!(
            bypassed.advice.contains("stub-resolv.conf"),
            "{}",
            bypassed.advice
        );
        let stub = names_finding(
            &doc,
            "box.nett.internal",
            answered,
            Platform::Linux(Resolver::Stub),
        );
        assert!(
            stub.advice.contains("restart the nett service"),
            "{}",
            stub.advice
        );
    }

    const SSH_ONLY: &str = "*filter\n-A ufw-user-input -p tcp --dport 22 -j ACCEPT -m comment \
                            --comment 'dapp_OpenSSH'\nCOMMIT\n";
    const NETT0: &str = "### tuple ### allow any any 0.0.0.0/0 any 0.0.0.0/0 in_nett0\n\
                         -A ufw-user-input -i nett0 -j ACCEPT\n";

    fn levels(findings: &[Finding]) -> Vec<Level> {
        findings.iter().map(|f| f.level).collect()
    }

    #[test]
    fn ufw_that_denies_incoming_drops_the_mesh_until_nett0_is_allowed() {
        let on = "# /etc/ufw/ufw.conf\nENABLED=yes\nLOGLEVEL=low\n";
        let deny = "IPV6=yes\nDEFAULT_INPUT_POLICY=\"DROP\"\nDEFAULT_OUTPUT_POLICY=\"ACCEPT\"\n";
        assert!(ufw_denies_incoming(on, deny));
        assert!(!ufw_denies_incoming("ENABLED=no\n", deny));
        assert!(!ufw_denies_incoming(
            on,
            "DEFAULT_INPUT_POLICY=\"ACCEPT\"\n"
        ));
        // No ufw on this machine
        assert!(!ufw_denies_incoming("", ""));

        let none = |_| false;
        let dropped = ufw_findings(Some(SSH_ONLY), None, none);
        assert_eq!(levels(&dropped), [Level::Problem]);
        assert!(dropped[0].advice.contains("ufw allow in on nett0"));
        assert!(ufw_findings(Some(&format!("{SSH_ONLY}{NETT0}")), None, none).is_empty());
        // ufw writes the IPv6 rules to user6.rules, in chains of their own
        let v6 = "-A ufw6-user-input -i nett0 -j ACCEPT\n";
        assert!(ufw_findings(Some(&format!("{SSH_ONLY}{v6}")), None, none).is_empty());
    }

    /// Only root reads ufw's rules: run as another user, the check cannot see the rule for nett0
    /// and says so, rather than reporting the mesh dropped.
    #[test]
    fn ufw_rules_this_user_cannot_read_are_not_judged() {
        let denied = |_: &str| Err(std::io::Error::from(ErrorKind::PermissionDenied));
        let rules = ufw_rules(denied);
        assert_eq!(rules, None);
        let missing = |_: &str| Err(std::io::Error::from(ErrorKind::NotFound));
        assert_eq!(ufw_rules(missing).as_deref(), Some("\n"));
        let findings = ufw_findings(rules.as_deref(), "100.88.0.1:41823".parse().ok(), |_| false);
        assert_eq!(levels(&findings), [Level::Ok]);
        assert!(
            findings[0].found.contains("sudo nett doctor"),
            "{findings:?}"
        );
    }

    /// A reverse proxy in a container reaches the address nett-relay listens on behind it as
    /// incoming traffic: ufw drops it unless a rule lets TCP reach that address, or a connection
    /// shows the proxy gets through.
    #[test]
    fn ufw_that_drops_the_proxy_before_a_relay_is_named() {
        let at: SocketAddr = "100.88.0.1:41823".parse().expect("addr");
        let rules = |extra: &str| format!("{SSH_ONLY}{NETT0}{extra}");
        let check = |extra: &str| levels(&ufw_findings(Some(&rules(extra)), Some(at), |_| false));

        let dropped = ufw_findings(Some(&rules("")), Some(at), |_| false);
        assert_eq!(levels(&dropped), [Level::Warning]);
        assert!(dropped[0].found.contains("100.88.0.1:41823"), "{dropped:?}");
        assert!(
            dropped[0]
                .advice
                .contains("ufw allow from <subnet> to 100.88.0.1 port 41823 proto tcp"),
            "{dropped:?}"
        );
        // The rule `ufw allow from 172.18.0.0/16 to 100.88.0.1 port 41823 proto tcp` writes
        for allows in [
            "-A ufw-user-input -p tcp -d 100.88.0.1 --dport 41823 -s 172.18.0.0/16 -j ACCEPT\n",
            "-A ufw-user-input -s 172.18.0.0/16 -j ACCEPT\n",
            "-A ufw-user-input -p tcp -d 100.88.0.0/16 -m multiport --dports 80,443,41800:41900 \
             -j ACCEPT\n",
            "-A ufw-user-input -p tcp --dport 41823 -j ufw-user-limit-accept\n",
        ] {
            assert!(check(allows).is_empty(), "{allows}");
        }
        for misses in [
            "-A ufw-user-input -p udp --dport 41823 -j ACCEPT\n",
            "-A ufw-user-input -i nett0 -p tcp --dport 41823 -j ACCEPT\n",
            "-A ufw-user-input -p tcp -d 100.88.0.2 --dport 41823 -j ACCEPT\n",
            "-A ufw-user-input -p tcp --dport 41824 -j ACCEPT\n",
            "-A ufw-user-input -p tcp --dport 41823 -j DROP\n",
        ] {
            assert_eq!(check(misses), [Level::Warning], "{misses}");
        }
        // A connection the proxy keeps open shows it gets through, as one on the host does
        assert!(ufw_findings(Some(&rules("")), Some(at), |a| a == at).is_empty());
        // ufw accepts the loopback interface
        let local = "127.0.0.1:9000".parse().ok();
        assert!(ufw_findings(Some(&rules("")), local, |_| false).is_empty());
    }

    /// `/proc/net/tcp` as Linux writes it on a little-endian machine: each address is the 32-bit
    /// words the kernel holds in network order, printed as numbers.
    #[cfg(target_endian = "little")]
    #[test]
    fn an_established_connection_is_read_from_the_kernel_table() {
        let table = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   \
                     uid  timeout inode\n   \
                     0: 01005864:A35F 00000000:0000 0A 00000000:00000000 00:00000000 00000000     \
                     0        0 4101 1 0000000000000000 100 0 0 10 0\n   \
                     1: 01005864:A35F 040012AC:EC7C 01 00000000:00000000 02:000AF7CB 00000000     \
                     0        0 4102 2 0000000000000000 20 4 30 10 -1\n";
        let relay: SocketAddr = "100.88.0.1:41823".parse().expect("addr");
        assert!(established_to(relay, table));
        // Listening is not established
        let listening_only: String = table.lines().take(2).collect::<Vec<_>>().join("\n");
        assert!(!established_to(relay, &listening_only));
        assert!(!established_to(
            "100.88.0.2:41823".parse().expect("addr"),
            table
        ));
        // fd00::1, port 41823
        let v6 = "  sl  local_address                         remote_address                        \
                  st\n   \
                  0: 000000FD000000000000000001000000:A35F 000000FD000000000000000002000000:D431 01\n";
        assert!(established_to("[fd00::1]:41823".parse().expect("addr"), v6));
        assert!(!established_to(relay, v6));
    }

    fn doc() -> StatusDoc {
        serde_json::from_value(serde_json::json!({
            "v": 1, "version": "0.2.0",
            "node": {"id": "node_01J00000000000000000000001", "name": "mac", "admitted": true,
                "mesh": ["100.88.0.4", "fd00:88::4"], "edge": [], "routes": [], "reachability": "dial-only",
                "dataplane": "userspace", "listen_port": 53557, "nat": null, "clock_trusted": true,
                "started_at": "2026-11-11T00:00:00Z"},
            "config": {"applied_at": null, "access_rules_version": 3},
            "peers": [{
                "id": "node_01J00000000000000000000002", "name": "nas", "mesh": ["100.88.0.6"],
                "edge": [], "routes": [], "state": "unreachable", "role": "decider",
                "path": {"kind": "relay", "relay": {"id": "node_01J00000000000000000000003", "name": "edge-vps"},
                         "endpoint": "198.51.100.1:41822", "punched": false, "since": null, "reason": null},
                "rtt_ms": null, "loss": null, "jitter_ms": null, "last_handshake": null,
                "last_received": null, "rx_bytes": 0, "tx_bytes": 0,
                "candidates": [
                    {"kind": "relay", "relay": {"id": "node_01J00000000000000000000003", "name": "edge-vps"},
                     "endpoint": "198.51.100.1:41822", "punched": false, "rtt_ms": null, "loss": null,
                     "state": "failing"},
                    {"kind": "direct", "relay": null, "endpoint": "203.0.113.6:41820", "punched": false,
                     "rtt_ms": null, "loss": null, "state": "failing"}]
            }],
            "problems": [], "events": []
        }))
        .expect("status")
    }

    #[test]
    fn an_unreachable_peer_is_a_problem_with_its_likely_cause() {
        let findings = check_status(&doc(), nett_trust::encoding::Timestamp::now());
        let peer = findings
            .iter()
            .find(|f| f.what == "peer nas")
            .expect("the peer is checked");
        assert_eq!(peer.level, Level::Problem);
        assert!(
            peer.found.contains("unreachable, path relay edge-vps"),
            "{}",
            peer.found
        );
        assert!(peer.advice.contains("every path fails"), "{}", peer.advice);
        let text = report(&findings);
        assert!(text.starts_with("problem"), "worst first: {text}");
        assert!(text.ends_with("1 problem found.\n"), "{text}");
    }

    #[test]
    fn a_healthy_status_has_no_problems() {
        let mut d = doc();
        d.peers[0].state = PeerState::Connected;
        let findings = check_status(&d, nett_trust::encoding::Timestamp::now());
        assert!(
            findings.iter().all(|f| f.level == Level::Ok),
            "{findings:?}"
        );
        assert!(report(&findings).ends_with("No problems found.\n"));
    }

    #[test]
    fn a_stale_relay_and_an_unsynchronized_clock_are_reported() {
        let mut d = doc();
        d.peers.clear();
        d.node.clock_trusted = false;
        d.relay = Some(status::RelayStatus {
            port: 41822,
            tls_port: Some(443),
            proxied: None,
            quic_port: None,
            members: 2,
            links: 1,
            fingerprint: None,
            fetched_at: Some(nett_trust::encoding::Timestamp::from_unix_seconds(1)),
        });
        let findings = check_status(&d, nett_trust::encoding::Timestamp::now());
        let level = |what: &str| findings.iter().find(|f| f.what == what).map(|f| f.level);
        assert_eq!(level("relay"), Some(Level::Problem));
        assert_eq!(level("clock"), Some(Level::Warning));
    }

    /// nett-relay is the relay's TLS entry: without a TLS port it has nothing to ask for, and the
    /// daemon relays over UDP by itself.
    #[test]
    fn a_relay_without_tls_needs_no_nett_relay() {
        let mut d = doc();
        d.relay = Some(status::RelayStatus {
            port: 41822,
            tls_port: None,
            proxied: None,
            quic_port: None,
            members: 2,
            links: 1,
            fingerprint: None,
            fetched_at: None,
        });
        let findings = check_status(&d, nett_trust::encoding::Timestamp::now());
        let relay = findings.iter().find(|f| f.what == "relay").expect("relay");
        assert_eq!(
            (relay.level, &*relay.found),
            (Level::Ok, "1 links, 2 members")
        );
    }

    #[test]
    fn doctor_reports_the_highest_failed_upgrade_by_version() {
        let dir = tempfile::tempdir().expect("temp");
        std::fs::write(
            dir.path().join("upgrade.json"),
            br#"{"failed":{"0.9.0":"earlier","0.10.0":"later"}}"#,
        )
        .expect("failed");
        let finding = check_install(dir.path())
            .into_iter()
            .find(|f| f.what == "upgrade")
            .expect("upgrade");
        assert_eq!(finding.found, "version 0.10.0 was not installed: later");
    }

    #[test]
    fn the_ping_summary_counts_losses() {
        let text = ping_summary(
            4,
            &[
                Duration::from_millis(10),
                Duration::from_millis(30),
                Duration::from_millis(20),
            ],
        );
        assert_eq!(
            text,
            "4 sent, 3 received, 25% lost\nround trip min/avg/max 10.0/20.0/30.0 ms\n"
        );
        assert_eq!(ping_summary(2, &[]), "2 sent, 0 received, 100% lost\n");
    }
}
