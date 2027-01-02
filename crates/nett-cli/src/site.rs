//! `nett site`: the signing tool on the user's own computer (design/site.md). The site directory
//! (default `~/.config/nett`) holds the recovery key `recovery.key` and this computer's signing key
//! `signer.key` (permissions `0600`, read only when signing) and the site state `state.json`, with
//! a Hub a copy of the one the Hub holds; every modifying command lists what will be signed, signs
//! after confirmation, and rewrites `nodes/<machine>/desired.json` for machines whose desired state
//! changed. The site model, signing and composition live in `nett-site`; this module is only the
//! command line.

use std::ffi::OsString;
use std::io::{BufRead as _, IsTerminal as _, Write as _};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, bail, ensure};
use lexopt::ValueExt as _;
use nett_core::id::NodeId;
use nett_core::name::NodeName;
use nett_core::prefix::IpPrefix;
use nett_core::transport::{CertFingerprint, DomainName};
use nett_mesh::config::{
    AliasTarget, DesiredMeshDoc, PathChoice, PathTransport, PathWay, Reachability,
};
use nett_site::changes::{alias_text, describe, path_kind, ports_text};
use nett_site::compose::{connections, desired};
use nett_site::dir::{
    NODES_DIR, SiteDir, new_device_ids, new_node_id, new_obfs_padding, new_obfs_port, new_relay_key,
};
use nett_site::ops::{AliasTo, MachineChange, MachineOptions, NewDevice};
use nett_site::sign::{sign, sign_changed};
use nett_site::state::{
    DEFAULT_RELAY_PORT, DEFAULT_RELAY_QUIC_PORT, DEFAULT_RELAY_TLS_PORT, NodeKeys, RelayProxy,
    RelayRole, RuleId, Selector, State,
};
use nett_site::updates::{Applied, Updates};
use nett_trust::encoding::Timestamp;
use nett_trust::payload::{PortRange, ServedPort};
use nett_trust::signing::{EnrollmentKeyPair, PayloadSigner, RecoveryKeyPair};

use crate::hub::SiteHub;
use crate::layout::{key_values, table};

mod signer;

const DEFAULT_ORIGIN: &str = "https://nett.invalid";

pub const USAGE: &str = "usage: nett site <command> [--dir <site>]

  init [--origin https://<host>]       create a site: recovery key and mesh prefixes
  link <link code>                     link the site to a Hub; printed by `nett-hub init`, or
                                       by `nett site signer add` for another signing computer
  signer key                           create this computer's signing key and print the line
                                       that adds it
  signer add <name> [<key>] [--recovery <file>]
                                       let another computer sign the site, or this one when no
                                       key is given; prints the link code for the other computer.
                                       Needs a Hub and the recovery key
  signer remove <name> [--recovery <file>]
                                       stop a computer signing: what it signed is signed again
                                       with the recovery key, and its site token ends
  signer link <name>                   a new link code for a signing computer that has not
                                       linked yet
  signers [--json]                     list the signing computers
  recovery-key [--recovery <file>]     replace the recovery key and sign everything again, for
                                       example when it leaked, or for post-quantum keys on a
                                       site made before 0.20. Needs the present recovery key
  backup-key                           replace the key the Hub's backups are sealed to, for
                                       example when it leaked; keep the new one offline
  add <name> [--keys \"<mesh key> <identity key>\"] [--public] [--ipv4 <address>]
             [--ipv6 <address>] [--port <port>]
                                       add a machine. With a Hub it prints the one line that
                                       joins the new machine, and the Hub learns the address
                                       of a --public machine; without one, --keys is the line
                                       printed on it by `nett keys` or `sudo nett install`
  set <name> [--public | --dial-only] [--ipv4 <address>|none] [--ipv6 <address>|none]
             [--port <port>|default] [--obfs [--obfs-port <udp port>] | --no-obfs]
                                       change how other machines reach it. --obfs gives a
                                       public machine an obfuscated UDP port beside its
                                       WireGuard port, on a random port unless given, for
                                       networks that block WireGuard
  relay <name> [--port <udp port>] [--tls <tcp port> | --no-tls] [--fingerprint <sha256:…>]
             [--domain <name>|none [--listen <address:port>]]
             [--quic [--quic-port <udp port>] | --no-quic]
             [--obfs [--obfs-port <udp port>] | --no-obfs]
                                       run a relay on this public Linux machine (UDP 41822 and
                                       TLS 443 unless given); --off stops it. Without a Hub, give
                                       the TLS fingerprint `nett status` shows on the machine.
                                       --domain puts its TLS behind the machine's reverse proxy,
                                       which serves the relay under that name and forwards it to
                                       nett-relay on the machine's mesh address, TCP 41823, or on
                                       --listen. --quic also offers QUIC over UDP (port 443 unless
                                       given). --obfs also offers obfuscated UDP, on a random port
                                       unless given, for networks that block WireGuard
  remove <name>                        remove a machine; rules that name it go with it
  invite <name>                        with a Hub: print the command that connects it to the Hub
                                       (a new token for a machine that has not joined yet);
                                       without: sign its node policy again, rewrite its desired state
  edge <name> <prefix>... | --none     the Edge containers on this machine
  routes <name> <prefix>... | --none   the routes this machine advertises
  serve <name> <port>/tcp... | --none  forward these ports on its mesh address to the same port
                                       on 127.0.0.1, for services that listen only there; access
                                       rules decide who reaches them, and the service sees every
                                       connection come from 127.0.0.1
  upgrade [<name>...] [--hub]          have the Hub check for a release and approve it: for the Hub
                                       and every machine, for the machines named, or with --hub for
                                       the Hub; nothing upgrades before it is approved
  path <machine> <machine> [--direct | --relay <machine>] [--transport udp|obfs|quic|tls]
                                       the path these two use while it works, instead of the one
                                       measurement picks: directly or through a machine's relay,
                                       over plain UDP, obfuscated UDP, QUIC or TLS, or both. When
                                       it fails they use another and return once it works again
  path <machine> <machine> --auto      leave the path to measurement again
  paths [--json]                       list the chosen paths
  alias <name> <machine> | <address> | --none
                                       the name <name>.nett.internal for a machine, or for an
                                       address inside the routes a machine advertises
  aliases [--json]                     list the aliases
  device add <name> [--relay <machine>] [--dns <machine>] [--out <dir>]
                                       add a phone or computer that runs no nett, and write its
                                       WireGuard configuration. It connects to each machine
                                       through the relay on --relay, by default the one other
                                       devices use or the site's only one, and reaches what
                                       rules allow. --dns names the machine it uses as its DNS
                                       server, for names under nett.internal
  device peers <name>                  print the peers of its WireGuard configuration as they are
                                       now, with their preshared keys, for machines and routes
                                       added since it was exported
  device remove <name>                 revoke a device; rules that name it go with it
  devices [--json]                     list the devices
  allow <from> <to> [<ports>] [--note <text>]
                                       allow connections: <machine>, <machine>.edge,
                                       <machine>.routes or a device, several joined by commas;
                                       ports such as 22/tcp or 60000-61000/udp, all ports when
                                       left out
  rules [--json]                       list the access rules
  rules remove <id>                    remove an access rule, for example r2
  status [<name>] [--json]             list the machines and their connections; with a Hub, also
                                       whether each one is online and applied the latest change
  top                                  the machines and the links between them, live through the
                                       Hub: state, path, traffic, round-trip time and loss

Changes are listed before they are signed; --yes signs without asking (needed when not on a terminal).
With a Hub, signed changes are pushed to it and reach the machines from there.
The site directory defaults to $XDG_CONFIG_HOME/nett, or ~/.config/nett when it is not set.";

/// One modification: made on a copy of the site state, and made again on the Hub's site when
/// another computer pushed first.
type Change<'a> = Box<dyn Fn(&mut State) -> anyhow::Result<()> + 'a>;
/// What to do once the change is saved, or after a successful push (print the one line to run on the
/// new machine).
type After<'a> = &'a dyn Fn(&State) -> anyhow::Result<()>;

pub fn run(mut parser: lexopt::Parser) -> anyhow::Result<()> {
    let mut words: Vec<String> = Vec::new();
    let mut dir = None;
    let mut origin = None;
    let (mut yes, mut json, mut none) = (false, false, false);
    let mut public = None;
    let (mut ipv4, mut ipv6, mut port): (Option<String>, Option<String>, Option<String>) =
        (None, None, None);
    let (mut keys, mut note) = (None, None);
    let (mut tls, mut no_tls, mut off, mut fingerprint) = (None::<String>, false, false, None);
    let (mut domain, mut listen) = (None::<String>, None::<String>);
    let (mut obfs, mut no_obfs, mut obfs_port) = (false, false, None::<String>);
    let (mut quic, mut no_quic, mut quic_port) = (false, false, None::<String>);
    let (mut relay, mut dns, mut out) = (None::<String>, None::<String>, None::<PathBuf>);
    let (mut direct, mut auto, mut transport) = (false, false, None::<String>);
    let mut hub_only = false;
    let mut recovery = None::<PathBuf>;
    while let Some(arg) = parser.next()? {
        match arg {
            lexopt::Arg::Value(v) => words.push(v.string()?),
            lexopt::Arg::Long("dir") => dir = Some(PathBuf::from(parser.value()?)),
            lexopt::Arg::Long("origin") => origin = Some(parser.value()?.string()?),
            lexopt::Arg::Long("yes") => yes = true,
            lexopt::Arg::Long("json") => json = true,
            lexopt::Arg::Long("none") => none = true,
            lexopt::Arg::Long("public") => public = Some(true),
            lexopt::Arg::Long("dial-only") => public = Some(false),
            lexopt::Arg::Long("ipv4") => ipv4 = Some(parser.value()?.string()?),
            lexopt::Arg::Long("ipv6") => ipv6 = Some(parser.value()?.string()?),
            lexopt::Arg::Long("port") => port = Some(parser.value()?.string()?),
            lexopt::Arg::Long("keys") => keys = Some(parser.value()?.string()?),
            lexopt::Arg::Long("note") => note = Some(parser.value()?.string()?),
            lexopt::Arg::Long("tls") => tls = Some(parser.value()?.string()?),
            lexopt::Arg::Long("no-tls") => no_tls = true,
            lexopt::Arg::Long("obfs") => obfs = true,
            lexopt::Arg::Long("no-obfs") => no_obfs = true,
            lexopt::Arg::Long("obfs-port") => obfs_port = Some(parser.value()?.string()?),
            lexopt::Arg::Long("quic") => quic = true,
            lexopt::Arg::Long("no-quic") => no_quic = true,
            lexopt::Arg::Long("quic-port") => quic_port = Some(parser.value()?.string()?),
            lexopt::Arg::Long("off") => off = true,
            lexopt::Arg::Long("fingerprint") => fingerprint = Some(parser.value()?.string()?),
            lexopt::Arg::Long("domain") => domain = Some(parser.value()?.string()?),
            lexopt::Arg::Long("listen") => listen = Some(parser.value()?.string()?),
            lexopt::Arg::Long("relay") => relay = Some(parser.value()?.string()?),
            lexopt::Arg::Long("dns") => dns = Some(parser.value()?.string()?),
            lexopt::Arg::Long("out") => out = Some(PathBuf::from(parser.value()?)),
            lexopt::Arg::Long("direct") => direct = true,
            lexopt::Arg::Long("auto") => auto = true,
            lexopt::Arg::Long("transport") => transport = Some(parser.value()?.string()?),
            lexopt::Arg::Long("hub") => hub_only = true,
            lexopt::Arg::Long("recovery") => recovery = Some(PathBuf::from(parser.value()?)),
            other => return Err(other.unexpected().into()),
        }
    }
    let dir = match dir {
        Some(dir) => dir,
        None => default_dir()?,
    };
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    let machine = |s: &str| -> anyhow::Result<NodeName> { Ok(s.parse()?) };
    // When linked to a Hub, every command first fetches what happened on the Hub side
    // (design/hub.md section 4)
    if !matches!(words.as_slice(), ["init"] | ["link", _] | ["signer", "key"])
        && let Some(hub) = SiteHub::load(&dir)?
    {
        sync(&SiteDir::open(&dir)?, &hub, json, yes)?;
    }
    let recovery = recovery.as_deref();
    let change: Change = match words.as_slice() {
        ["init"] => return init(&dir, origin.as_deref().unwrap_or(DEFAULT_ORIGIN)),
        ["link", code] => return crate::hub::link(&dir, code),
        ["signer", "key"] => return signer::key(&dir),
        ["signer", "add", name] => {
            return signer::add(&dir, machine(name)?, None, recovery, yes);
        }
        ["signer", "add", name, key] => {
            return signer::add(&dir, machine(name)?, Some(key), recovery, yes);
        }
        ["signer", "remove", name] => {
            return signer::remove(&dir, machine(name)?, recovery, yes);
        }
        ["signer", "link", name] => return signer::link(&dir, &machine(name)?),
        ["signers"] => return signer::list(&dir, json),
        ["recovery-key"] => return signer::replace(&dir, recovery, yes),
        ["backup-key"] => return backup_key(&dir, yes),
        ["status"] => return status(&dir, None, json),
        ["status", name] => return status(&dir, Some(&machine(name)?), json),
        ["top"] => return crate::top::site(&dir),
        ["rules"] => return rules(&dir, json),
        ["devices"] => return devices(&dir, json),
        ["aliases"] => return aliases(&dir, json),
        ["paths"] => return paths(&dir, json),
        ["device", "add", name] => {
            let relay = relay.as_deref().map(machine).transpose()?;
            let dns = dns.as_deref().map(machine).transpose()?;
            let out = out.unwrap_or_else(|| PathBuf::from("."));
            return device_add(&dir, machine(name)?, relay, dns, &out, yes);
        }
        ["device", "peers", name] => {
            let state = SiteDir::open(&dir)?.load()?;
            let peers = crate::device::peers(&state, &machine(name)?)?;
            out!("{}", crate::device::peer_sections(&peers).as_str());
            return Ok(());
        }
        ["alias", name, rest @ ..] if rest.len() == usize::from(!none) => {
            let name = machine(name)?;
            let to = match rest.first() {
                None => None,
                Some(t) => Some(match t.parse::<IpAddr>() {
                    Ok(ip) => AliasTo::Address(ip),
                    Err(_) => AliasTo::Machine(machine(t)?),
                }),
            };
            Box::new(move |s| Ok(s.set_alias(name.clone(), to.clone())?))
        }
        ["path", a, b] => {
            let (a, b) = (machine(a)?, machine(b)?);
            let relay = relay.as_deref().map(machine).transpose()?;
            let transport = transport
                .as_deref()
                .map(path_transport)
                .transpose()
                .context("--transport")?;
            let given = direct || relay.is_some() || transport.is_some();
            ensure!(
                auto != given,
                "choose a path with --direct or --relay <machine>, with --transport, or with both; \
                 --auto alone leaves it to measurement"
            );
            ensure!(
                !direct || relay.is_none(),
                "--direct and --relay do not go together"
            );
            Box::new(move |s| {
                let way = match &relay {
                    Some(r) => Some(PathWay::Relay(s.machine(r)?.node_id.clone())),
                    None => direct.then_some(PathWay::Direct),
                };
                let choice = given.then_some(PathChoice { way, transport });
                Ok(s.choose_path(&a, &b, choice)?)
            })
        }
        ["device", "remove", name] => {
            let name = machine(name)?;
            Box::new(move |s| Ok(s.remove_device(&name)?))
        }

        ["invite", name] => return invite(&dir, &machine(name)?, yes),
        ["upgrade", names @ ..] => {
            let names = names
                .iter()
                .map(|n| machine(n))
                .collect::<anyhow::Result<Vec<_>>>()?;
            return upgrade(&dir, names, hub_only, yes);
        }
        ["add", name] => {
            let name = machine(name)?;
            let opts = MachineOptions {
                public: public.unwrap_or(false),
                ipv4: ipv4
                    .as_deref()
                    .map(str::parse)
                    .transpose()
                    .context("--ipv4")?,
                ipv6: ipv6
                    .as_deref()
                    .map(str::parse)
                    .transpose()
                    .context("--ipv6")?,
                port: port
                    .as_deref()
                    .map(str::parse)
                    .transpose()
                    .context("--port")?,
                keys: keys.as_deref().map(str::parse::<NodeKeys>).transpose()?,
            };
            let id = new_node_id()?;
            if opts.keys.is_none() {
                // Linked to a Hub: sign the node policy; the new machine joins through the Hub
                // (design/hub.md sections 3.3 and 6)
                let Some(hub) = SiteHub::load(&dir)? else {
                    bail!(
                        "--keys is needed: run `nett keys` or `sudo nett install` on the machine and \
                         pass the line it prints; with a Hub (`nett site link`), new machines join \
                         without it"
                    );
                };
                return enroll(
                    &dir,
                    &hub,
                    yes,
                    &name.clone(),
                    Box::new(move |s| Ok(s.add(name.clone(), opts.clone(), id.clone())?)),
                );
            }
            Box::new(move |s| Ok(s.add(name.clone(), opts.clone(), id.clone())?))
        }
        ["set", name] => {
            let name = machine(name)?;
            let change = MachineChange {
                reachability: public.map(|p| {
                    if p {
                        Reachability::Public
                    } else {
                        Reachability::DialOnly
                    }
                }),
                ipv4: ipv4
                    .map(|v| (v != "none").then(|| v.parse()).transpose())
                    .transpose()
                    .context("--ipv4")?,
                ipv6: ipv6
                    .map(|v| (v != "none").then(|| v.parse()).transpose())
                    .transpose()
                    .context("--ipv6")?,
                port: port
                    .map(|p| (p != "default").then(|| p.parse()).transpose())
                    .transpose()
                    .context("--port")?,
            };
            if no_obfs && (obfs || obfs_port.is_some()) {
                bail!("--obfs and --no-obfs do not go together");
            }
            let obfs_port: Option<u16> = obfs_port
                .as_deref()
                .map(str::parse)
                .transpose()
                .context("--obfs-port")?;
            let enabling_obfs = obfs || obfs_port.is_some();
            let (key, padding) = (new_relay_key()?, new_obfs_padding()?);
            Box::new(move |s| {
                // The port goes before a change to dial-only, and comes after one to public
                if no_obfs {
                    s.set_obfs(&name, None, key, padding)?;
                }
                s.set(&name, change.clone())?;
                if enabling_obfs {
                    let machine = s.machine(&name)?;
                    let port = match obfs_port.or(machine.obfs_port) {
                        Some(p) => p,
                        None => new_obfs_port(|p| machine.obfs_port_free(s.listen_port, p))?,
                    };
                    s.set_obfs(&name, Some(port), key, padding)?;
                }
                Ok(())
            })
        }
        ["relay", name] => {
            let name = machine(name)?;
            if off
                && (port.is_some()
                    || tls.is_some()
                    || no_tls
                    || fingerprint.is_some()
                    || domain.is_some()
                    || listen.is_some()
                    || obfs
                    || no_obfs
                    || obfs_port.is_some()
                    || quic
                    || no_quic
                    || quic_port.is_some())
            {
                bail!("--off takes no other options");
            }
            if no_tls && tls.is_some() {
                bail!("--tls and --no-tls do not go together");
            }
            if no_quic && (quic || quic_port.is_some()) {
                bail!("--quic and --no-quic do not go together");
            }
            // `none` goes back to serving TLS itself; names are case-insensitive
            let domain: Option<Option<DomainName>> = domain
                .map(|d| match d.as_str() {
                    "none" => Ok(None),
                    d => d.to_ascii_lowercase().parse().map(Some),
                })
                .transpose()
                .context("--domain")?;
            let listen: Option<SocketAddr> = listen
                .as_deref()
                .map(str::parse)
                .transpose()
                .context("--listen takes an address and port, such as 127.0.0.1:41823")?;
            let enabling_quic = quic || quic_port.is_some();
            if matches!(domain, Some(Some(_)))
                && (no_tls || (fingerprint.is_some() && !enabling_quic))
            {
                bail!(
                    "a relay behind a reverse proxy serves TLS through it and is checked by its \
                     domain: --domain goes with neither --no-tls nor --fingerprint"
                );
            }
            if matches!(domain, Some(None)) && listen.is_some() {
                bail!(
                    "--listen is where nett-relay listens for a reverse proxy; drop it with --domain none"
                );
            }
            if no_obfs && (obfs || obfs_port.is_some()) {
                bail!("--obfs and --no-obfs do not go together");
            }
            let obfs_port: Option<u16> = obfs_port
                .as_deref()
                .map(str::parse)
                .transpose()
                .context("--obfs-port")?;
            let quic_port: Option<u16> = quic_port
                .as_deref()
                .map(str::parse)
                .transpose()
                .context("--quic-port")?;
            let enabling_obfs = obfs || obfs_port.is_some();
            let padding = new_obfs_padding()?;
            let port: Option<u16> = port
                .as_deref()
                .map(str::parse)
                .transpose()
                .context("--port")?;
            let tls: Option<u16> = tls
                .as_deref()
                .map(str::parse)
                .transpose()
                .context("--tls")?;
            let fingerprint: Option<CertFingerprint> = fingerprint
                .as_deref()
                .map(str::parse)
                .transpose()
                .context("--fingerprint")?;
            if enabling_quic {
                match SiteHub::load(&dir)? {
                    Some(hub) => crate::hub::require_release(
                        &hub,
                        &SiteDir::open(&dir)?.load()?,
                        crate::hub::QUIC_SINCE,
                        "QUIC on a relay",
                    )?,
                    None => outln!(
                        "Every machine needs nett 0.{} or later before it gets this change: an \
                         earlier release refuses it.",
                        crate::hub::QUIC_SINCE
                    ),
                }
            }
            let key = new_relay_key()?;
            let shown = name.clone();
            let change: Change = Box::new(move |s| {
                let role = if off {
                    None
                } else {
                    // Options not given keep the relay's current value, or the default
                    let machine = s.machine(&name)?;
                    let now = machine.relay.as_ref();
                    let port = port.or(now.map(|r| r.port)).unwrap_or(DEFAULT_RELAY_PORT);
                    let obfs_port = if no_obfs {
                        None
                    } else if enabling_obfs {
                        match obfs_port.or(now.and_then(|r| r.obfs_port)) {
                            Some(p) => Some(p),
                            None => Some(new_obfs_port(|p| {
                                machine.relay_obfs_port_free(s.listen_port, port, p)
                            })?),
                        }
                    } else {
                        now.and_then(|r| r.obfs_port)
                    };
                    let proxy = match (domain.clone(), now.and_then(|r| r.proxy.as_ref())) {
                        (Some(None), _) => None,
                        (Some(Some(domain)), current) => Some(RelayProxy {
                            domain,
                            listen: listen.or(current.and_then(|p| p.listen)),
                        }),
                        (None, Some(current)) => Some(RelayProxy {
                            domain: current.domain.clone(),
                            listen: listen.or(current.listen),
                        }),
                        (None, None) if listen.is_some() => bail!(
                            "--listen is where nett-relay listens for a reverse proxy; give the \
                             relay's --domain too"
                        ),
                        (None, None) => None,
                    };
                    // A relay that moves behind a proxy takes the proxy's usual port, not the
                    // one it served TLS on beside it
                    let entering = proxy.is_some() && now.is_none_or(|r| r.proxy.is_none());
                    let quic_port = if no_quic {
                        None
                    } else if enabling_quic {
                        quic_port
                            .or(now.and_then(|r| r.quic_port))
                            .or(Some(DEFAULT_RELAY_QUIC_PORT))
                    } else {
                        now.and_then(|r| r.quic_port)
                    };
                    Some(RelayRole {
                        port,
                        tls_port: if no_tls {
                            None
                        } else if entering {
                            tls.or(Some(DEFAULT_RELAY_TLS_PORT))
                        } else {
                            tls.or(now.map_or(Some(DEFAULT_RELAY_TLS_PORT), |r| r.tls_port))
                        },
                        // Behind a proxy without QUIC, members check the proxy's domain only
                        fingerprint: fingerprint
                            .or(now.and_then(|r| r.fingerprint))
                            .filter(|_| proxy.is_none() || quic_port.is_some()),
                        proxy,
                        obfs_port,
                        quic_port,
                    })
                };
                Ok(s.set_relay(&name, role, key, padding)?)
            });
            let show = |state: &State| -> anyhow::Result<()> {
                if let Some(block) = proxy_block(state, &shown) {
                    outln!("{block}");
                }
                Ok(())
            };
            return modify(
                &dir,
                yes,
                change,
                Steps {
                    saved: Some(&show),
                    ..Steps::default()
                },
            );
        }
        ["remove", name] => {
            let name = machine(name)?;
            Box::new(move |s| Ok(s.remove(&name)?))
        }
        ["edge", name, prefixes @ ..] => {
            let name = machine(name)?;
            let containers = list_or_none(prefixes, none, "edge")?;
            Box::new(move |s| Ok(s.set_edge(&name, containers.clone())?))
        }
        ["routes", name, prefixes @ ..] => {
            let name = machine(name)?;
            let routes = list_or_none(prefixes, none, "routes")?.unwrap_or_default();
            Box::new(move |s| Ok(s.set_routes(&name, routes.clone())?))
        }
        ["serve", name, ports @ ..] => {
            let name = machine(name)?;
            let ports = served_ports(ports, none)?;
            Box::new(move |s| Ok(s.set_serve(&name, ports.clone())?))
        }
        ["allow", from, to, rest @ ..] if rest.len() <= 1 => {
            let split = |s: &str| s.split(',').map(str::to_owned).collect::<Vec<_>>();
            let (from, to) = (split(from), split(to));
            let ports = rest.first().map_or(Ok(Vec::new()), |p| parse_ports(p))?;
            Box::new(move |s| {
                s.allow(&from, &to, ports.clone(), note.clone())?;
                Ok(())
            })
        }
        ["rules", "remove", id] => {
            let id: RuleId = id.parse()?;
            Box::new(move |s| Ok(s.remove_rule(id)?))
        }
        _ => bail!(USAGE),
    };
    modify(&dir, yes, change, Steps::default())
}

/// The site block the reverse proxy in front of a machine's relay needs (design/site.md section
/// 4.1), for Caddy, once the relay sits behind one.
fn proxy_block(state: &State, name: &NodeName) -> Option<String> {
    let m = state.machine(name).ok()?;
    let proxy = m.relay.as_ref()?.proxy.as_ref()?;
    let listen = m.relay_proxied()?;
    Some(format!(
        "The reverse proxy on {name} forwards {domain} to nett-relay, for example in Caddy:\n  \
         {domain} {{\n      reverse_proxy {listen}\n  }}",
        domain = proxy.domain
    ))
}

/// `nett site upgrade` (design/release.md section 7, ADR 0027): has the Hub check for a release, then
/// approves the one it holds for the Hub and every machine, for the named machines, or with `--hub` for the Hub alone. The
/// approval signs nothing and changes no desired state, so it is pushed without waiting for the
/// machines: the Hub may be on its way to the new version already.
fn upgrade(dir: &Path, names: Vec<NodeName>, hub_only: bool, yes: bool) -> anyhow::Result<()> {
    let Some(hub) = SiteHub::load(dir)? else {
        bail!(
            "upgrades go through the Hub; without one, run the install script and `sudo nett \
             install` on each machine"
        );
    };
    // A mistyped name is found before the wait, and the site directory is free during it
    {
        let state = SiteDir::open(dir)?.load()?;
        for name in &names {
            state.machine(name)?;
        }
    }
    let unchecked = crate::hub::check_releases(&hub)?;
    let plan = crate::hub::upgrade_plan(&hub, unchecked.as_deref())?;
    let release = plan.release;
    if let Some(why) = unchecked {
        outln!("{why}. The release it holds is {release}.");
    }
    let site = SiteDir::open(dir)?;
    let old = site.load()?;
    let all = names.is_empty() && !hub_only;
    let named = if all {
        old.machines.keys().cloned().collect()
    } else {
        names
    };
    for name in &named {
        old.machine(name)?;
    }
    let behind: Vec<NodeName> = named
        .into_iter()
        .filter(|n| plan.behind(n.as_str()))
        .collect();
    let hub_too = (all || hub_only) && plan.hub_behind();
    if behind.is_empty() && !hub_too {
        outln!("Nothing to approve: they run {release} already.");
        return Ok(());
    }
    let mut new = old.clone();
    new.approve_upgrade(release, &behind, hub_too)?;
    let lines = describe(&old, &new);
    if lines.is_empty() {
        outln!(
            "The upgrade to {release} is approved already; `nett site status` shows how far it got."
        );
        return Ok(());
    }
    for line in &lines {
        outln!("{line}");
    }
    outln!("Release notes: https://github.com/gotry-io/nett/releases/tag/v{release}");
    confirm(yes, "Approve and push?")?;
    let key = site.key(&new.trust_anchors)?;
    crate::hub::push(&hub, &site, &new, &key)
        .context("the Hub did not take the approval, so nothing was approved")?;
    write_files(&site, &old, &new, &outputs(&new)?)?;
    if hub_too {
        outln!(
            "Pushed. The Hub upgrades to {release} now, then the machines approved with it; \
             `nett site status` shows their versions."
        );
    } else {
        outln!(
            "Pushed. The approved machines upgrade to {release} now; `nett site status` shows \
             their versions."
        );
    }
    Ok(())
}

/// `nett site backup-key` (design/hub.md section 8.2): the new key is on disk before the push and
/// takes its place once the Hub has accepted it, so a command that failed in between is run again
/// and goes on with the same key.
fn backup_key(dir: &Path, yes: bool) -> anyhow::Result<()> {
    let Some(hub) = SiteHub::load(dir)? else {
        bail!("only the Hub makes backups, and this site is not linked to one");
    };
    crate::hub::require_backup_kind(&hub, "upgrade it first with `nett site upgrade --hub`")?;
    let (key, accepted) = {
        let site = SiteDir::open(dir)?;
        let key = site.next_backup_key()?;
        let accepted = site.load()?.backup_key.as_ref() == Some(&key);
        (key, accepted)
    };
    let replaced = |_: &State| {
        let kept = nett_site::dir::replace_backup_key(dir)?;
        outln!(
            "The new key is in {}: put a copy where you keep the old one offline. Keep the old one \
             too for now: a machine's copy of the backup opens only with it until the machine has \
             fetched the next one, within 6 hours while it is connected.",
            dir.join(nett_site::dir::BACKUP_FILE).display()
        );
        if kept {
            outln!(
                "Keys replaced on this computer are in {}.",
                dir.join(nett_site::dir::PREVIOUS_BACKUP_FILE).display()
            );
        }
        Ok(())
    };
    if accepted {
        return replaced(&SiteDir::open(dir)?.load()?);
    }
    modify(
        dir,
        yes,
        Box::new(move |s| {
            s.backup_key = Some(key.clone());
            Ok(())
        }),
        Steps {
            saved: Some(&replaced),
            ..Steps::default()
        },
    )
}

/// `nett site device add` (design/devices.md section 3): the key pair is generated here, the
/// configuration is written once the signed change is saved, and the private key is kept nowhere
/// else.
fn device_add(
    dir: &Path,
    name: NodeName,
    relay: Option<NodeName>,
    dns: Option<NodeName>,
    out: &Path,
    yes: bool,
) -> anyhow::Result<()> {
    let files = crate::device::Files::new(out, &name)?;
    let key = nett_mesh::key::PrivateKey::generate()?;
    let (device_id, credential_id) = new_device_ids()?;
    let new = NewDevice {
        device_id,
        credential_id,
        public_key: key.public_key(),
        relay,
        dns: dns.clone(),
    };
    // The configuration can be written: checked before anything is signed
    let mut trial = SiteDir::open(dir)?.load()?;
    trial.add_device(name.clone(), new.clone())?;
    crate::device::peers(&trial, &name)?;
    let target = name.clone();
    let width = std::io::stdout()
        .is_terminal()
        .then(|| ratatui::crossterm::terminal::size().map_or(80, |(columns, _)| columns));
    let saved =
        |state: &State| crate::device::export(state, &name, &key, dns.as_ref(), &files, width);
    modify(
        dir,
        yes,
        Box::new(move |s| {
            s.add_device(target.clone(), new.clone())?;
            Ok(())
        }),
        Steps {
            saved: Some(&saved),
            ..Steps::default()
        },
    )
}

fn devices(dir: &Path, json: bool) -> anyhow::Result<()> {
    let state = SiteDir::open(dir)?.load()?;
    if json {
        let list: Vec<serde_json::Value> = state
            .devices
            .iter()
            .map(|(name, d)| {
                serde_json::json!({
                    "name": name,
                    "device_id": d.device_id,
                    "credential_id": d.credential.id,
                    "addresses": d.credential.addresses,
                    "relay": state.name_of(&d.relay),
                    "reaches": reached_by_device(&state, &d.device_id),
                })
            })
            .collect();
        outln!("{}", serde_json::to_string_pretty(&list)?);
        return Ok(());
    }
    if state.devices.is_empty() {
        outln!("No devices. `nett site device add <name>` adds one.");
        return Ok(());
    }
    let mut rows = vec![["NAME", "ADDRESS", "RELAY", "REACHES"].map(String::from)];
    for (name, d) in &state.devices {
        let reaches = reached_by_device(&state, &d.device_id);
        rows.push([
            name.to_string(),
            d.credential.addresses.ipv4.to_string(),
            state
                .name_of(&d.relay)
                .map_or_else(|| d.relay.to_string(), ToString::to_string),
            if reaches.is_empty() {
                "-".to_owned()
            } else {
                reaches.join(", ")
            },
        ]);
    }
    out!("{}", table(&rows));
    Ok(())
}

/// What the rules let a device connect to, each once: machines, their Edges and their routes.
fn reached_by_device(state: &State, device: &nett_core::id::DeviceId) -> Vec<String> {
    let mut out = Vec::new();
    for rule in state.rules.values() {
        if rule.from.iter().any(|s| s.device() == Some(device)) {
            for text in rule.to.iter().map(|s| state.selector_text(s)) {
                if !out.contains(&text) {
                    out.push(text);
                }
            }
        }
    }
    out
}

fn path_transport(text: &str) -> anyhow::Result<PathTransport> {
    [
        PathTransport::Udp,
        PathTransport::Obfs,
        PathTransport::Quic,
        PathTransport::Tls,
    ]
    .into_iter()
    .find(|t| t.label() == text)
    .with_context(|| format!("`{text}` is not udp, obfs, quic or tls"))
}

/// `nett site paths`: the paths the user chose (design/mesh.md section 8.6).
fn paths(dir: &Path, json: bool) -> anyhow::Result<()> {
    let state = SiteDir::open(dir)?.load()?;
    let pairs = state.path_choices.iter().map(|c| {
        let mut names = [
            state.node_label(&c.between.0),
            state.node_label(&c.between.1),
        ];
        names.sort();
        (names, &c.choice)
    });
    if json {
        let list: Vec<serde_json::Value> = pairs
            .map(|(machines, choice)| {
                let relay = match &choice.way {
                    Some(PathWay::Relay(id)) => Some(state.node_label(id)),
                    _ => None,
                };
                serde_json::json!({
                    "machines": machines,
                    "direct": choice.way == Some(PathWay::Direct),
                    "relay": relay,
                    "transport": choice.transport,
                })
            })
            .collect();
        outln!("{}", serde_json::to_string_pretty(&list)?);
        return Ok(());
    }
    if state.path_choices.is_empty() {
        outln!(
            "No chosen paths: measurement picks each one. `nett site path <machine> <machine> \
             --relay <machine>` chooses one."
        );
        return Ok(());
    }
    let mut rows: Vec<[String; 2]> = pairs
        .map(|(names, choice)| [names.join(" - "), choice.text(|id| state.node_label(id))])
        .collect();
    rows.sort();
    rows.insert(0, ["CONNECTION", "CHOSEN PATH"].map(String::from));
    out!("{}", table(&rows));
    Ok(())
}

fn aliases(dir: &Path, json: bool) -> anyhow::Result<()> {
    let state = SiteDir::open(dir)?.load()?;
    let target = |t: &AliasTarget| match t {
        AliasTarget::Node(id) => (state.name_of(id), None),
        AliasTarget::Address(ip) => (state.routed_by(*ip), Some(*ip)),
    };
    if json {
        let list: Vec<serde_json::Value> = state
            .aliases
            .iter()
            .map(|(name, t)| {
                let (machine, address) = target(t);
                serde_json::json!({
                    "name": name,
                    "fqdn": format!("{name}.{}", nett_mesh::dns::SUFFIX),
                    "machine": machine,
                    "address": address,
                })
            })
            .collect();
        outln!("{}", serde_json::to_string_pretty(&list)?);
        return Ok(());
    }
    if state.aliases.is_empty() {
        outln!("No aliases. `nett site alias <name> <machine>` adds one.");
        return Ok(());
    }
    let mut rows = vec![["NAME", "POINTS AT"].map(String::from)];
    for (name, t) in &state.aliases {
        rows.push([
            format!("{name}.{}", nett_mesh::dns::SUFFIX),
            alias_text(&state, t),
        ]);
    }
    out!("{}", table(&rows));
    Ok(())
}

/// Brings the site up to the one the Hub holds, then fetches what happened on the Hub side and
/// records it (design/hub.md section 4): machines that joined have their public keys and admission
/// material recorded, machines that left are removed, their rules are cleaned up and re-signed with
/// a new version (narrowing), and learned public addresses are recorded. These are only recording
/// and narrowing, so no confirmation is needed. Skipped when the Hub is away: commands that read
/// the site read this computer's copy, and a change reports that it needs the Hub.
fn sync(site: &SiteDir, hub: &SiteHub, json: bool, yes: bool) -> anyhow::Result<()> {
    // With --json the report goes to standard error, so that standard output stays JSON
    let say = |line: String| {
        if json {
            errln!("{line}");
        } else {
            outln!("{line}");
        }
    };
    match crate::hub::fetch_site(hub, site) {
        Ok(None) => {}
        // Recording the Hub's events pushes the copy they are recorded in: it waits until the copy
        // has been pushed
        Ok(Some(behind)) => {
            if !push_back(site, hub, &behind, json, yes, &say)? {
                return Ok(());
            }
        }
        Err(e) if crate::hub::hub_failed(&e) => return Ok(()),
        Err(e) => return Err(e),
    }
    let Ok(updates) = crate::hub::fetch_updates(hub) else {
        return Ok(());
    };
    let stored = site.load()?;
    let Some((next, applied)) = record(site, &stored, &updates, Timestamp::now())? else {
        // The Hub has no site yet: this copy becomes its revision 1 (design/hub.md section 4)
        if site.copy_revision()? == 0 {
            let key = site.key(&stored.trust_anchors)?;
            if let Err(e) = crate::hub::push(hub, site, &stored, &key) {
                say(format!("(pushing the site to the Hub failed: {e:#})"));
            }
        }
        return Ok(());
    };
    say("From the Hub:".to_owned());
    for name in &applied.joined {
        say(format!("  + {name} joined through the Hub"));
    }
    for name in &applied.left {
        say(format!(
            "  - {name} left the site (`nett leave` on the machine)"
        ));
    }
    for line in describe(&stored, &next) {
        say(format!("  {line}"));
    }
    let key = site.key(&next.trust_anchors)?;
    // Until the Hub takes it, the Hub keeps the events, and the next command records them again
    match crate::hub::push(hub, site, &next, &key) {
        Ok(_) => {
            write_files(site, &stored, &next, &outputs(&next)?)?;
        }
        Err(e) => say(format!("  (pushing this to the Hub failed: {e:#})")),
    }
    say(String::new());
    Ok(())
}

/// A Hub restored from a backup lacks what was signed since (design/hub.md section 8.2): lists what
/// this computer's copy brings back and pushes it once confirmed. It asks because the restored Hub
/// takes one copy only, which has to be the latest of those the signing computers hold. A command
/// that cannot ask says so and goes on with the copy. Returns whether the Hub took it.
fn push_back(
    site: &SiteDir,
    hub: &SiteHub,
    behind: &crate::hub::Behind,
    json: bool,
    yes: bool,
    say: &impl Fn(String),
) -> anyhow::Result<bool> {
    let copy = site.load()?;
    say(format!(
        "The Hub was restored from a backup with revision {} of the site; the copy here is revision \
         {}. Since the backup:",
        behind.revision,
        site.copy_revision()?
    ));
    for line in describe(&behind.state, &copy) {
        say(format!("  {line}"));
    }
    if copy.trust_anchors.signers.len() > 1 {
        say(
            "Several computers sign this site, and the Hub takes the copy of one: push from the \
             computer that made the latest change."
                .to_owned(),
        );
    }
    if !yes && (json || !std::io::stdin().is_terminal()) {
        say(
            "Nothing was pushed: run `nett site status` in a terminal, or with --yes, to push it \
             back.\n"
                .to_owned(),
        );
        return Ok(false);
    }
    let key = site.key(&copy.trust_anchors)?;
    confirm(yes, "Push it back to the Hub?")?;
    let pushed = crate::hub::push(hub, site, &copy, &key);
    say(match &pushed {
        Ok(_) => "Pushed.\n".to_owned(),
        Err(e) => format!("(pushing this to the Hub failed: {e:#})\n"),
    });
    Ok(pushed.is_ok())
}

/// The site state with the Hub's events recorded, and what they were; `None` when the site already
/// has them. Only what the events changed is signed: narrowing, and the keys of a machine that joined
/// with a token this site signed. This runs before commands that ask nothing, so a node policy close
/// to expiry waits for a modifying command (design/site.md section 7).
fn record(
    site: &SiteDir,
    stored: &State,
    updates: &Updates,
    now: Timestamp,
) -> anyhow::Result<Option<(State, Applied)>> {
    let mut next = stored.clone();
    let applied = updates
        .apply(&mut next)
        .context("recording what happened on the Hub")?;
    if next == *stored {
        return Ok(None);
    }
    sign_changed(&mut next, &site.key(&stored.trust_anchors)?, now)?;
    Ok(Some((next, applied)))
}

/// The desired state of every machine; if composition fails (the generated desired state is not
/// accepted by the mesh), the whole command fails.
fn outputs(state: &State) -> anyhow::Result<Vec<(NodeName, DesiredMeshDoc)>> {
    let mut outputs = Vec::new();
    for name in state.machines.keys() {
        if let Some(doc) = desired(state, name)? {
            outputs.push((name.clone(), doc));
        }
    }
    Ok(outputs)
}

/// Saves the site state of a site without a Hub and writes its machines' files as
/// [`write_files`] does.
fn save_with_outputs(
    site: &SiteDir,
    old: &State,
    new: &State,
    outputs: &[(NodeName, DesiredMeshDoc)],
) -> anyhow::Result<Vec<NodeName>> {
    let written = write_files(site, old, new, outputs)?;
    site.save(new)?;
    Ok(written)
}

/// Rewrites each machine's desired state file and deletes the files of removed machines. Returns
/// the machines whose files were written.
fn write_files(
    site: &SiteDir,
    old: &State,
    new: &State,
    outputs: &[(NodeName, DesiredMeshDoc)],
) -> anyhow::Result<Vec<NodeName>> {
    let written = write_outputs(site, outputs)?;
    for name in old
        .machines
        .keys()
        .filter(|n| !new.machines.contains_key(*n))
    {
        site.remove_desired(name)?;
    }
    Ok(written)
}

/// Lets a machine join through the Hub: after `change`, gives it a new enrollment key
/// (design/hub.md section 6), signs, pushes, then prints the one line to run on the new machine.
/// The enrollment private key appears only in this line.
fn enroll(
    dir: &Path,
    hub: &SiteHub,
    yes: bool,
    name: &NodeName,
    change: Change<'_>,
) -> anyhow::Result<()> {
    let kind = SiteDir::open(dir)?.load()?.trust_anchors.kind();
    let key = EnrollmentKeyPair::generate(kind).map_err(|e| anyhow::anyhow!("{e}"))?;
    let public_key = key.public_key();
    let expires_at = Timestamp::now().unix_seconds() + crate::hub::ENROLL_VALIDITY_SECS;
    let target = name.clone();
    let after = |state: &State| -> anyhow::Result<()> {
        let token = crate::hub::enrollment_token(hub, state, name, &key)?;
        crate::hub::print_enrollment(name, &token);
        Ok(())
    };
    modify(
        dir,
        yes,
        Box::new(move |s| {
            change(s)?;
            // Another computer may have replaced the recovery key since
            ensure!(
                s.trust_anchors.kind() == kind,
                "the site got other keys meanwhile; run the command again"
            );
            Ok(s.await_enrollment(&target, public_key, expires_at)?)
        }),
        Steps {
            after: Some(&after),
            ..Steps::default()
        },
    )
}

fn list_or_none(items: &[&str], none: bool, what: &str) -> anyhow::Result<Option<Vec<IpPrefix>>> {
    match (items.is_empty(), none) {
        (true, true) => Ok(None),
        (false, false) => Ok(Some(
            items
                .iter()
                .map(|p| p.parse().with_context(|| format!("`{p}` is not a prefix")))
                .collect::<anyhow::Result<_>>()?,
        )),
        _ => bail!("nett site {what} takes prefixes, or --none to remove them"),
    }
}

/// What a modifying command does besides its change.
#[derive(Default)]
pub(crate) struct Steps<'a> {
    /// Machines whose node policy is signed again even if nothing changed (`invite`).
    pub force: &'a [NodeId],
    /// Runs once the change is saved; with a Hub, once the Hub took it.
    pub saved: Option<After<'a>>,
    /// With a Hub, runs after the machines confirmed.
    pub after: Option<After<'a>>,
    pub signs: Signs<'a>,
}

/// The key a modifying command signs with.
#[derive(Default)]
pub(crate) enum Signs<'a> {
    /// This computer's own, or the recovery key when it has none.
    #[default]
    Usual,
    /// The recovery key, as a change of the trust anchor list needs (design/auth.md section 11.2).
    Recovery(&'a RecoveryKeyPair),
    /// The new recovery key, once the change has the present one sign the handover to it.
    Handover(&'a RecoveryKeyPair),
}

/// How often a command starts again from the Hub's site when another computer pushed first.
const RESTARTS: usize = 3;

/// One modifying command (design/site.md section 7): modify, sign, list the changes, confirm,
/// then, with a Hub, push and wait for the machines, and without one save the site state; write the
/// desired state files. A push the Hub refuses because another computer pushed first starts the
/// command again from the site the Hub holds (design/hub.md section 4).
pub(crate) fn modify(
    dir: &Path,
    yes: bool,
    change: Change<'_>,
    steps: Steps<'_>,
) -> anyhow::Result<()> {
    let site = SiteDir::open(dir)?;
    signer::settle(&site, &site.load()?.trust_anchors)?;
    let hub = SiteHub::load(dir)?;
    let mut restarts = 0;
    loop {
        match modify_once(&site, hub.as_ref(), yes, &change, &steps) {
            Err(e)
                if restarts < RESTARTS
                    && e.downcast_ref::<crate::hub::SiteChanged>().is_some()
                    && let Some(hub) = &hub =>
            {
                restarts += 1;
                outln!(
                    "Another computer changed the site meanwhile; starting again from the Hub's."
                );
                sync(&site, hub, false, yes)?;
            }
            other => return other,
        }
    }
}

fn modify_once(
    site: &SiteDir,
    hub: Option<&SiteHub>,
    yes: bool,
    change: &Change<'_>,
    steps: &Steps<'_>,
) -> anyhow::Result<()> {
    let old = site.load()?;
    let mut new = old.clone();
    change(&mut new)?;
    // Without a Hub, nobody can tell the site a public address (design/site.md section 4)
    if hub.is_none()
        && let Some(name) = new.unknown_public_addresses().first()
    {
        bail!("public machine `{name}` needs --ipv4 or --ipv6: other members dial it there");
    }
    let own;
    let (key, question): (&dyn PayloadSigner, _) = match steps.signs {
        Signs::Recovery(recovery) => (recovery, "Sign with the recovery key"),
        Signs::Handover(next) => (next, "Sign with both recovery keys"),
        Signs::Usual => {
            own = site.key(&old.trust_anchors)?;
            (&own, "Sign")
        }
    };
    sign(&mut new, key, Timestamp::now(), steps.force)?;
    let lines = describe(&old, &new);
    let outputs = outputs(&new)?;
    if lines.is_empty() {
        // Nothing to sign: only fill in missing or inconsistent desired state files
        let written = write_outputs(site, &outputs)?;
        if written.is_empty() {
            outln!("Nothing changed.");
        }
        if hub.is_none() {
            print_written(site, &written);
        }
        return Ok(());
    }
    for line in &lines {
        outln!("{line}");
    }
    let and_push = if hub.is_some() { " and push" } else { "" };
    confirm(yes, &format!("{question}{and_push}?"))?;
    let Some(hub) = hub else {
        let written = save_with_outputs(site, &old, &new, &outputs)?;
        site.settle_keys(&new.trust_anchors)?;
        if let Some(saved) = steps.saved {
            saved(&new)?;
        }
        print_written(site, &written);
        return Ok(());
    };
    // With a Hub, a change is made once the Hub takes it (design/hub.md section 3.2)
    let generation = match crate::hub::push(hub, site, &new, key) {
        Ok(generation) => generation,
        Err(e) if e.downcast_ref::<crate::hub::SiteChanged>().is_some() => return Err(e),
        Err(e) => {
            return Err(e.context(
                "the Hub did not take the change, so nothing was changed; a change needs the Hub",
            ));
        }
    };
    site.settle_keys(&new.trust_anchors)?;
    let written = write_files(site, &old, &new, &outputs)?;
    if let Some(saved) = steps.saved {
        saved(&new)?;
    }
    let (status, failed) = crate::hub::wait(hub, &new, generation)?;
    // Machines that have not connected to the Hub yet are still applied from files
    let offline: Vec<NodeName> = written
        .into_iter()
        .filter(|n| {
            status
                .machines
                .iter()
                .any(|m| m.name == n.as_str() && m.last_seen.is_none())
        })
        .collect();
    print_written(site, &offline);
    if let Some(after) = steps.after {
        after(&new)?;
    }
    ensure!(!failed, "some machines did not apply the change cleanly");
    Ok(())
}

fn write_outputs(
    site: &SiteDir,
    outputs: &[(NodeName, DesiredMeshDoc)],
) -> anyhow::Result<Vec<NodeName>> {
    let mut written = Vec::new();
    for (name, doc) in outputs {
        if site.write_desired(name, doc)? {
            written.push(name.clone());
        }
    }
    Ok(written)
}

/// Machines whose desired state changed and how to apply it (design/local-signing.md section 5).
fn print_written(site: &SiteDir, written: &[NodeName]) {
    if written.is_empty() {
        return;
    }
    let names: Vec<String> = written.iter().map(ToString::to_string).collect();
    outln!(
        "Wrote the desired state for {} in {}/<machine>/desired.json.
The files contain no private keys. To apply one on its machine:
  Linux      copy it to /etc/nett/desired.json, then run `sudo nett reload`
  macOS      sudo nett install, or with --config <desired.json> when the site is elsewhere",
        names.join(", "),
        site.path().join(NODES_DIR).display()
    );
}

/// Confirmation before signing: `--yes` is required when not on a terminal.
fn confirm(yes: bool, question: &str) -> anyhow::Result<()> {
    if yes {
        return Ok(());
    }
    ensure!(
        std::io::stdin().is_terminal(),
        "not signing: this is not a terminal; pass --yes to sign without asking"
    );
    out!("{question} [y/N] ");
    std::io::stdout().flush().ok();
    let mut answer = String::new();
    std::io::stdin().lock().read_line(&mut answer)?;
    ensure!(
        matches!(answer.trim(), "y" | "Y" | "yes"),
        "nothing was signed or changed"
    );
    Ok(())
}

fn init(dir: &Path, origin: &str) -> anyhow::Result<()> {
    SiteDir::init(dir, origin)?;
    outln!(
        "Created a site in {}.
{} signs everything in this network. Back it up offline now:
without it, every machine has to leave and join again.

Next, for each machine:
  1. On the machine, create its keys:
       macOS  sudo nett install
       Linux  sudo nett keys --dir /etc/nett
  2. Here: nett site add <name> --keys \"<the printed line>\"
     (with --public --ipv4 <address> when other machines connect to it)
  3. Allow what may connect: nett site allow <from> <to> <ports>",
        dir.display(),
        nett_site::dir::RECOVERY_FILE
    );
    Ok(())
}

/// `nett site invite` (no Hub): re-signs this machine's node policy and rewrites its desired state
/// (design/site.md section 3).
fn invite(dir: &Path, name: &NodeName, yes: bool) -> anyhow::Result<()> {
    if let Some(hub) = SiteHub::load(dir)? {
        let state = SiteDir::open(dir)?.load()?;
        if state.machine(name)?.keys.is_none() {
            // Not enrolled yet: switch to a new enrollment key, and the old token is invalidated
            // (design/hub.md section 3.3)
            return enroll(dir, &hub, yes, name, Box::new(|_| Ok(())));
        }
        // A machine that is already a member connects to the Hub with its own identity key and
        // receives its desired state from there (design/hub.md section 3.5)
        let token = crate::hub::join_token(&hub, &state, name)?;
        outln!("{name} is already a member. On {name}, run:\n  sudo nett install {token}");
        return Ok(());
    }
    let node = {
        let site = SiteDir::open(dir)?;
        site.load()?.machine(name)?.node_id.clone()
    };
    modify(
        dir,
        yes,
        Box::new(|_| Ok(())),
        Steps {
            force: &[node],
            ..Steps::default()
        },
    )
}

fn status(dir: &Path, machine: Option<&NodeName>, json: bool) -> anyhow::Result<()> {
    let state = SiteDir::open(dir)?.load()?;
    match SiteHub::load(dir)? {
        Some(hub) => match crate::hub::status(&hub, &state, machine, json) {
            Ok(()) => return Ok(()),
            // Without the Hub, the machines in the site are still listed
            Err(e) if machine.is_none() => {
                errln!("No report from the Hub: {e:#}\nShowing the site only.\n")
            }
            Err(e) => return Err(e),
        },
        None if machine.is_some() => {
            bail!("the site is not linked to a Hub; run `nett status` on the machine to see it")
        }
        None => {}
    }
    if json {
        outln!("{}", serde_json::to_string_pretty(&state.machines)?);
        return Ok(());
    }
    let rules = match &state.access_rules {
        Some(r) => format!("access rules v{} ({} rules)", r.version, state.rules.len()),
        None => "no access rules".to_owned(),
    };
    out!(
        "{}",
        key_values(&[(
            "site",
            format!("{} machines, {rules}", state.machines.len())
        )])
    );
    if state.machines.is_empty() {
        outln!("\nNo machines. `nett site add <name> --keys \"…\"` adds one.");
        return Ok(());
    }
    let mut rows = vec![["MACHINE", "ADDRESS", "REACH", "EDGE", "ROUTES"].map(String::from)];
    for (name, m) in &state.machines {
        let reach = match m.reachability {
            Reachability::DialOnly => "dial-only".to_owned(),
            Reachability::Public => {
                let port = m
                    .listen_port(state.listen_port)
                    .unwrap_or(state.listen_port);
                let addrs: Vec<String> = [
                    m.ipv4.map(|a| format!("{a}:{port}")),
                    m.ipv6.map(|a| format!("[{a}]:{port}")),
                ]
                .into_iter()
                .flatten()
                .collect();
                format!("public {}", addrs.join(" "))
            }
        };
        let routes: Vec<String> = m.routes.iter().map(ToString::to_string).collect();
        rows.push([
            name.to_string(),
            m.mesh.ipv4.to_string(),
            reach,
            m.edge
                .as_ref()
                .map_or_else(|| "-".to_owned(), |e| e.addresses.ipv4.to_string()),
            if routes.is_empty() {
                "-".to_owned()
            } else {
                routes.join(", ")
            },
        ]);
    }
    outln!("\n{}", table(&rows).trim_end());
    let name = |id: &NodeId| {
        state
            .name_of(id)
            .map_or_else(|| id.to_string(), ToString::to_string)
    };
    let mut listed: Vec<[String; 2]> = connections(&state)
        .iter()
        .map(|(a, b)| {
            let mut names = [name(a), name(b)];
            names.sort();
            [
                format!("{} - {}", names[0], names[1]),
                path_kind(&state, a, b),
            ]
        })
        .collect();
    if !listed.is_empty() {
        listed.sort();
        let mut rows = vec![["CONNECTION", "PATH"].map(String::from)];
        rows.extend(listed);
        outln!("\n{}", table(&rows).trim_end());
    }
    Ok(())
}

fn rules(dir: &Path, json: bool) -> anyhow::Result<()> {
    let state = SiteDir::open(dir)?.load()?;
    if json {
        outln!("{}", serde_json::to_string_pretty(&state.rules)?);
        return Ok(());
    }
    if state.rules.is_empty() {
        outln!(
            "No access rules: no connection is allowed. `nett site allow <from> <to> <ports>` adds one."
        );
        return Ok(());
    }
    let side = |sel: &[Selector]| {
        sel.iter()
            .map(|s| state.selector_text(s))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut rows = vec![["ID", "FROM", "TO", "PORTS", "NOTE"].map(String::from)];
    for (id, r) in &state.rules {
        rows.push([
            id.to_string(),
            side(&r.from),
            side(&r.to),
            ports_text(&r.ports),
            r.note.clone().unwrap_or_default(),
        ]);
    }
    out!("{}", table(&rows));
    Ok(())
}

/// `22/tcp`, `3425/tcp,3430/tcp`, `60000-61000/udp`.
/// `nett site serve <machine> <port>/tcp... | --none` (design/site.md section 5.3).
fn served_ports(items: &[&str], none: bool) -> anyhow::Result<Vec<ServedPort>> {
    match (items.is_empty(), none) {
        (true, true) => Ok(Vec::new()),
        (false, false) => items
            .iter()
            .map(|item| {
                let port = item.strip_suffix("/tcp").with_context(|| {
                    format!("`{item}`: serve takes TCP ports, such as 8080/tcp")
                })?;
                let port: u16 = port.parse().with_context(|| format!("port `{item}`"))?;
                ensure!(port != 0, "port `{item}`: need 1 or more");
                Ok(ServedPort::tcp(port))
            })
            .collect(),
        _ => bail!("nett site serve takes ports such as 8080/tcp, or --none to remove them"),
    }
}

fn parse_ports(s: &str) -> anyhow::Result<Vec<PortRange>> {
    Ok(s.split(',').map(str::parse).collect::<Result<_, _>>()?)
}

/// Default location of the site directory (design/site.md section 3).
fn default_dir() -> anyhow::Result<PathBuf> {
    site_dir(
        std::env::var_os("XDG_CONFIG_HOME"),
        std::env::var_os("HOME"),
    )
}

/// Default site directory for a given `XDG_CONFIG_HOME` and home directory.
pub(crate) fn site_dir(xdg: Option<OsString>, home: Option<OsString>) -> anyhow::Result<PathBuf> {
    Ok(config_home(xdg, home)?.join("nett"))
}

/// `$XDG_CONFIG_HOME`, or `~/.config` when unset; per the XDG specification, a relative
/// `XDG_CONFIG_HOME` is ignored.
fn config_home(xdg: Option<OsString>, home: Option<OsString>) -> anyhow::Result<PathBuf> {
    if let Some(xdg) = xdg.map(PathBuf::from).filter(|p| p.is_absolute()) {
        return Ok(xdg);
    }
    let home = home
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .context("HOME is not set to an absolute path; give the site directory with --dir")?;
    Ok(home.join(".config"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::desired;
    use base64::engine::general_purpose::STANDARD;
    use nett_mesh::config::DESIRED_FILE;
    use nett_mesh::key::PrivateKey;
    use nett_site::sign::PAYLOAD_VALIDITY_SECS;
    use nett_site::state::Learned;
    use nett_site::updates::LearnedFor;
    use nett_trust::keys::X25519PublicKey;

    /// A directory removed with everything in it when the returned guard is dropped; keep the
    /// guard for as long as the path is used.
    fn temp_dir(name: &str) -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::Builder::new()
            .prefix(&format!("nett-cli-site-{name}-"))
            .tempdir()
            .expect("temp dir");
        let dir = tmp.path().join("site");
        (tmp, dir)
    }

    fn keys() -> (X25519PublicKey, String) {
        let (mesh, identity) = (
            PrivateKey::generate().expect("key"),
            PrivateKey::generate().expect("key"),
        );
        (
            mesh.public_key(),
            format!("{} {}", mesh.public_key(), identity.public_key()),
        )
    }

    /// Runs a `nett site` command with `--yes`.
    fn site(dir: &Path, args: &[&str]) -> anyhow::Result<()> {
        let mut argv: Vec<OsString> = args.iter().map(OsString::from).collect();
        argv.extend(["--dir".into(), dir.as_os_str().to_owned(), "--yes".into()]);
        run(lexopt::Parser::from_args(argv))
    }

    fn name(s: &str) -> NodeName {
        s.parse().expect("name")
    }

    /// Approvals are for the Hub to act on (design/release.md section 7): without one, the command
    /// says how machines are upgraded instead
    #[test]
    fn upgrades_are_approved_through_the_hub_only() {
        let (_tmp, dir) = temp_dir("upgrade");
        site(&dir, &["init"]).expect("init");
        let (_, mac) = keys();
        site(&dir, &["add", "mac", "--keys", &mac]).expect("add mac");
        let error = site(&dir, &["upgrade"]).expect_err("no Hub");
        assert!(
            error.to_string().contains("upgrades go through the Hub"),
            "{error:#}"
        );
    }

    /// A site with the public machine gw, which relays, and mac behind a NAT, without a Hub.
    fn device_site(test: &str) -> (tempfile::TempDir, PathBuf, PathBuf) {
        let (tmp, dir) = temp_dir(test);
        site(&dir, &["init"]).expect("init");
        let (_, gw) = keys();
        let address = ["--public", "--ipv4", "203.0.113.10"];
        site(
            &dir,
            &[&["add", "gw", "--keys", &gw], &address[..]].concat(),
        )
        .expect("add gw");
        let (_, mac) = keys();
        site(&dir, &["add", "mac", "--keys", &mac]).expect("add mac");
        let out = tmp.path().join("out");
        std::fs::create_dir(&out).expect("out");
        (tmp, dir, out)
    }

    fn loaded(dir: &Path) -> State {
        SiteDir::open(dir).expect("open").load().expect("load")
    }

    #[test]
    fn a_device_is_added_exported_and_removed() {
        let (_tmp, dir, out) = device_site("devices");
        let out_arg = out.to_str().expect("utf-8");
        let add = ["device", "add", "work", "--out", out_arg];
        // Devices connect through a relay; nothing is added or written without one
        assert!(site(&dir, &add).is_err());
        site(&dir, &["relay", "gw", "--no-tls"]).expect("relay");
        assert!(site(&dir, &[&add[..], &["--relay", "mac"]].concat()).is_err());
        assert!(loaded(&dir).devices.is_empty());
        assert_eq!(std::fs::read_dir(&out).expect("out").count(), 0);
        site(&dir, &add).expect("device add");

        let state = loaded(&dir);
        let work = &state.devices[&name("work")];
        assert!(state.rules.is_empty());
        let conf = std::fs::read_to_string(out.join("work.conf")).expect("conf");
        let private = conf
            .lines()
            .find_map(|l| l.strip_prefix("PrivateKey = "))
            .expect("private key line");
        use base64::Engine as _;
        let encode = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
        let bytes: [u8; 32] = base64::engine::general_purpose::STANDARD
            .decode(private)
            .expect("base64")
            .try_into()
            .expect("32 bytes");
        assert_eq!(
            PrivateKey::from_bytes(bytes).public_key(),
            work.credential.public_key
        );
        // A peer for each machine, at the relay's UDP port, the relay's machine first with the
        // keepalive
        let peers: Vec<&str> = conf.split("[Peer]\n").skip(1).collect();
        let machines = ["gw", "mac"].map(|n| &state.machines[&name(n)]);
        assert_eq!(peers.len(), machines.len());
        for (peer, m) in peers.iter().zip(machines) {
            let key = encode(m.keys.expect("joined").mesh.as_bytes());
            assert!(peer.contains(&format!("PublicKey = {key}\n")), "{peer}");
            assert!(peer.contains("Endpoint = 203.0.113.10:41822\n"));
            assert!(peer.contains(&format!("AllowedIPs = {}/32, ", m.mesh.ipv4)));
        }
        assert_eq!(conf.matches("PersistentKeepalive = 25").count(), 1);
        assert!(peers[0].contains("PersistentKeepalive"));
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(out.join("work.conf"))
            .expect("file")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        assert_eq!(
            std::fs::read_dir(&out).expect("out").count(),
            1,
            "the WireGuard configuration alone"
        );
        // The site keeps no private key
        let saved = std::fs::read_to_string(dir.join("state.json")).expect("state");
        assert!(!saved.contains(private));
        // The same name again is refused, as is writing over the exported file
        assert!(site(&dir, &add).is_err());

        // A route added later is in the peers printed now
        let before = crate::device::peers(&state, &name("work")).expect("peers");
        assert!(conf.ends_with(crate::device::peer_sections(&before).as_str()));
        site(&dir, &["routes", "mac", "192.0.2.0/24"]).expect("routes");
        let now = crate::device::peers(&loaded(&dir), &name("work")).expect("peers");
        assert!(crate::device::peer_sections(&now).contains(", 192.0.2.0/24\n"));
        site(&dir, &["device", "peers", "work"]).expect("peers");

        site(&dir, &["allow", "work", "mac", "8081/tcp"]).expect("allow");
        let linked = |n: &str| {
            let file = dir.join(NODES_DIR).join(n).join(DESIRED_FILE);
            let doc: DesiredMeshDoc =
                serde_json::from_slice(&std::fs::read(file).expect("desired")).expect("doc");
            doc.devices
                .into_iter()
                .filter_map(|d| d.preshared_key)
                .map(|k| STANDARD.encode(k.as_bytes()))
                .collect::<Vec<_>>()
        };
        // Each has the preshared key the device's configuration has for it, and no two the same
        let (gw, mac) = (linked("gw"), linked("mac"));
        assert_eq!((gw.len(), mac.len()), (1, 1));
        assert_ne!(gw, mac);
        for key in [&gw[0], &mac[0]] {
            assert!(conf.contains(&format!("\nPresharedKey = {key}\n")));
        }
        let state = loaded(&dir);
        assert_eq!(
            reached_by_device(&state, &state.devices[&name("work")].device_id),
            ["mac"]
        );
        site(&dir, &["devices"]).expect("list");
        // The relay's machine cannot go while a device uses it
        assert!(site(&dir, &["remove", "gw"]).is_err());
        site(&dir, &["device", "remove", "work"]).expect("remove");
        let state = loaded(&dir);
        assert!(state.devices.is_empty());
        assert!(state.rules.is_empty());
        assert_eq!(state.revoked_credentials.len(), 1);
    }

    #[test]
    fn a_device_with_dns_asks_that_machine() {
        let (_tmp, dir, out) = device_site("device-dns");
        site(&dir, &["relay", "gw", "--no-tls"]).expect("relay");
        let out_arg = out.to_str().expect("utf-8");
        site(
            &dir,
            &[
                "device", "add", "phone", "--relay", "gw", "--dns", "mac", "--out", out_arg,
            ],
        )
        .expect("device add");
        let state = loaded(&dir);
        let mac = state.machines[&name("mac")].mesh.ipv4;
        let conf = std::fs::read_to_string(out.join("phone.conf")).expect("conf");
        assert!(
            conf.contains(&format!("\nDNS = {mac}, nett.internal\n")),
            "{conf}"
        );
        assert_eq!(state.rules.len(), 1, "the rule to its DNS port");
    }

    #[test]
    fn aliases_are_added_listed_and_removed() {
        let (_tmp, dir) = temp_dir("aliases");
        site(&dir, &["init"]).expect("init");
        let (_, nas) = keys();
        site(&dir, &["add", "nas", "--keys", &nas]).expect("add nas");
        site(&dir, &["routes", "nas", "192.0.2.0/24"]).expect("routes");
        site(&dir, &["alias", "grafana", "nas"]).expect("machine alias");
        site(&dir, &["alias", "printer", "192.0.2.20"]).expect("address alias");
        assert!(site(&dir, &["alias", "outside", "198.51.100.1"]).is_err());
        // A target and --none do not go together, and one of them is needed
        assert!(site(&dir, &["alias", "grafana", "nas", "--none"]).is_err());
        assert!(site(&dir, &["alias", "grafana"]).is_err());
        let state = SiteDir::open(&dir).expect("open").load().expect("load");
        assert_eq!(state.aliases.len(), 2);
        let doc: DesiredMeshDoc = serde_json::from_slice(
            &std::fs::read(dir.join(NODES_DIR).join("nas").join(DESIRED_FILE)).expect("desired"),
        )
        .expect("doc");
        assert_eq!(doc.aliases, state.aliases);
        site(&dir, &["aliases"]).expect("list");
        site(&dir, &["alias", "grafana", "--none"]).expect("remove");
        let state = SiteDir::open(&dir).expect("open").load().expect("load");
        assert_eq!(state.aliases.len(), 1);
    }

    /// A relay moves behind the machine's reverse proxy and back (design/site.md section 4.1): the
    /// domain replaces the fingerprint and takes the proxy's port 443, --listen moves nett-relay,
    /// and the Caddy block names both.
    #[test]
    fn a_relay_moves_behind_a_reverse_proxy_and_back() {
        let (_tmp, dir) = temp_dir("relay-proxy");
        site(&dir, &["init"]).expect("init");
        let (_, vps) = keys();
        site(
            &dir,
            &[
                "add",
                "vps",
                "--public",
                "--ipv4",
                "203.0.113.10",
                "--keys",
                &vps,
            ],
        )
        .expect("add vps");
        let fingerprint = format!("sha256:{}", "ab".repeat(32));
        site(
            &dir,
            &[
                "relay",
                "vps",
                "--tls",
                "8443",
                "--fingerprint",
                &fingerprint,
            ],
        )
        .expect("relay serving TLS itself");
        let role = |dir: &Path| {
            let state = SiteDir::open(dir).expect("open").load().expect("load");
            let role = state
                .machine(&"vps".parse().expect("name"))
                .expect("vps")
                .relay
                .clone()
                .expect("relay");
            (state, role)
        };
        site(&dir, &["relay", "vps", "--domain", "Relay.Example.com"]).expect("behind the proxy");
        let (state, r) = role(&dir);
        assert_eq!(r.tls_port, Some(443));
        assert_eq!(r.fingerprint, None);
        let proxy = r.proxy.expect("proxy");
        assert_eq!(proxy.domain.as_str(), "relay.example.com");
        let mesh = state
            .machine(&"vps".parse().expect("name"))
            .expect("vps")
            .mesh
            .ipv4;
        assert_eq!(
            proxy_block(&state, &"vps".parse().expect("name")).expect("block"),
            format!(
                "The reverse proxy on vps forwards relay.example.com to nett-relay, for example \
                 in Caddy:\n  relay.example.com {{\n      reverse_proxy {mesh}:41823\n  }}"
            )
        );
        site(&dir, &["relay", "vps", "--listen", "127.0.0.1:9000"]).expect("listen");
        let (_, r) = role(&dir);
        assert_eq!(
            r.proxy.and_then(|p| p.listen),
            Some("127.0.0.1:9000".parse().expect("address"))
        );
        // Checked by its domain, never by a fingerprint; and never on a public address
        assert!(
            site(
                &dir,
                &[
                    "relay",
                    "vps",
                    "--domain",
                    "relay.example.com",
                    "--fingerprint",
                    &fingerprint
                ]
            )
            .is_err()
        );
        assert!(site(&dir, &["relay", "vps", "--listen", "203.0.113.10:9000"]).is_err());
        site(&dir, &["relay", "vps", "--domain", "none"]).expect("serving TLS itself again");
        let (_, r) = role(&dir);
        assert_eq!(r.proxy, None);
        assert!(site(&dir, &["relay", "vps", "--listen", "127.0.0.1:9000"]).is_err());
    }

    #[test]
    fn site_directory_defaults_to_the_xdg_config_home() {
        let os = |s: &str| Some(OsString::from(s));
        assert_eq!(
            config_home(os("/x/config"), os("/home/u")).expect("xdg"),
            Path::new("/x/config")
        );
        assert_eq!(
            config_home(None, os("/home/u")).expect("home"),
            Path::new("/home/u/.config")
        );
        // A relative XDG_CONFIG_HOME is ignored (XDG specification)
        assert_eq!(
            config_home(os("relative"), os("/home/u")).expect("home"),
            Path::new("/home/u/.config")
        );
        assert!(config_home(None, None).is_err());
    }

    #[test]
    fn commands_change_the_site_and_write_desired_states() {
        let (_dir_tmp, dir) = temp_dir("commands");
        site(&dir, &["init"]).expect("init");
        let (_, vps) = keys();
        let (mac_key, mac) = keys();
        site(
            &dir,
            &[
                "add",
                "vps",
                "--public",
                "--ipv4",
                "203.0.113.10",
                "--keys",
                &vps,
            ],
        )
        .expect("vps");
        site(&dir, &["add", "mac", "--keys", &mac]).expect("mac");
        site(&dir, &["routes", "mac", "172.30.0.10/32"]).expect("routes");
        site(
            &dir,
            &[
                "allow",
                "vps",
                "mac.routes",
                "22/tcp,8080/tcp",
                "--note",
                "ssh",
            ],
        )
        .expect("allow");
        let state = SiteDir::open(&dir).expect("open").load().expect("load");
        assert_eq!(state.rules.len(), 1);
        assert_eq!(state.rules[&RuleId(1)].ports.len(), 2);
        assert_eq!(state.access_rules.as_ref().map(|r| r.version), Some(1));
        // No --keys: no change
        // Without a Hub, both the public keys and the addresses of public machines must be given
        let e = site(&dir, &["add", "nas"]).expect_err("needs keys");
        assert!(e.to_string().contains("--keys is needed"), "{e}");
        let (_, line) = keys();
        let e = site(
            &dir,
            &["add", "relay", "--public", "--keys", &line, "--yes"],
        )
        .expect_err("needs an address");
        assert!(e.to_string().contains("needs --ipv4 or --ipv6"), "{e}");
        let mac_file = dir.join(NODES_DIR).join("mac").join(DESIRED_FILE);
        let bytes = std::fs::read(&mac_file).expect("written");
        assert_eq!(
            desired::check_for(&bytes, &mac_key).expect("mine"),
            state.machines[&name("mac")].node_id
        );
        // Serve TCP ports to loopback: written in order into the node policy, removed with --none
        let policy = |s: &State| s.machines[&name("mac")].policy.as_ref().map(|p| p.version);
        let unserved = policy(&state);
        site(&dir, &["serve", "mac", "8080/tcp", "3000/tcp"]).expect("serve");
        let state = SiteDir::open(&dir).expect("open").load().expect("load");
        assert_eq!(
            state.machines[&name("mac")].serve,
            [ServedPort::tcp(3000), ServedPort::tcp(8080)]
        );
        assert_eq!(policy(&state), unserved.map(|v| v + 1));
        for bad in [
            &["serve", "mac", "53/udp"][..],
            &["serve", "mac", "0/tcp"],
            &["serve", "mac"],
        ] {
            assert!(site(&dir, bad).is_err(), "{bad:?}");
        }
        site(&dir, &["serve", "mac", "--none"]).expect("no ports");
        let state = SiteDir::open(&dir).expect("open").load().expect("load");
        assert!(state.machines[&name("mac")].serve.is_empty());
        // Remove a prefix: the rules that reference it are deleted with it
        site(&dir, &["routes", "mac", "--none"]).expect("no routes");
        let state = SiteDir::open(&dir).expect("open").load().expect("load");
        assert!(state.rules.is_empty());
        assert_eq!(state.access_rules.as_ref().map(|r| r.version), Some(2));
        site(&dir, &["remove", "mac"]).expect("removed");
        assert!(!mac_file.exists());
        let state = SiteDir::open(&dir).expect("open").load().expect("load");
        assert_eq!(state.revoked.len(), 1);
        // invite re-signs the node policy
        let before = state.machines[&name("vps")]
            .policy
            .as_ref()
            .map(|p| p.version);
        site(&dir, &["invite", "vps"]).expect("invited");
        let state = SiteDir::open(&dir).expect("open").load().expect("load");
        assert_eq!(
            state.machines[&name("vps")]
                .policy
                .as_ref()
                .map(|p| p.version),
            before.map(|v| v + 1)
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn desired_state_must_belong_to_this_machine() {
        let (_dir_tmp, dir) = temp_dir("owner");
        site(&dir, &["init"]).expect("init");
        let (vps_key, vps) = keys();
        let (mac_key, mac) = keys();
        site(
            &dir,
            &[
                "add",
                "vps",
                "--public",
                "--ipv4",
                "203.0.113.10",
                "--keys",
                &vps,
            ],
        )
        .expect("vps");
        site(&dir, &["add", "mac", "--keys", &mac]).expect("mac");
        let mac_file =
            std::fs::read(dir.join(NODES_DIR).join("mac").join(DESIRED_FILE)).expect("out");
        assert!(desired::check_for(&mac_file, &mac_key).is_ok());
        // A file from another machine, or a file that is not a desired state, is rejected before
        // copying
        assert!(desired::check_for(&mac_file, &vps_key).is_err());
        assert!(desired::check_for(b"{}", &mac_key).is_err());

        // install without --config finds this machine's file in the site directory by mesh public
        // key; other entries are skipped
        std::fs::create_dir_all(dir.join(NODES_DIR).join("stray").join(DESIRED_FILE)).expect("dir");
        std::fs::create_dir_all(dir.join(NODES_DIR).join("junk")).expect("dir");
        std::fs::write(dir.join(NODES_DIR).join("junk").join(DESIRED_FILE), b"{}").expect("junk");
        let (path, bytes) = desired::find_for(&dir, &mac_key)
            .expect("search")
            .expect("found");
        assert_eq!(path, dir.join(NODES_DIR).join("mac").join(DESIRED_FILE));
        assert_eq!(bytes, mac_file);

        // Both service managers import an explicit file. Only macOS supplies a site to scan.
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            use crate::install::install_args;
            let machine = tempfile::tempdir().expect("machine");
            let dest = machine.path().to_str().expect("machine path");
            let args = install_args(lexopt::Parser::from_args(Vec::<String>::new())).expect("args");
            let empty = args.configure(dest, &mac_key, None).expect("no source");
            assert!(!empty.desired_changed && !empty.desired.exists());
            let auto = args
                .configure(dest, &mac_key, Some(&dir))
                .expect("site import");
            assert!(auto.desired_changed && !auto.linked);
            assert_eq!(std::fs::read(&auto.desired).expect("imported"), mac_file);
            let explicit = install_args(lexopt::Parser::from_args([
                "--config",
                path.to_str().expect("file"),
            ]))
            .expect("args");
            let same = explicit.configure(dest, &mac_key, None).expect("same file");
            assert!(!same.desired_changed);
            assert!(explicit.configure(dest, &vps_key, None).is_err());
            assert_eq!(std::fs::read(&auto.desired).expect("unchanged"), mac_file);
        }
        let (other, _) = keys();
        assert!(desired::find_for(&dir, &other).expect("search").is_none());
        // Both are for this machine (copies): no guessing, --config is required
        std::fs::create_dir_all(dir.join(NODES_DIR).join("copy")).expect("dir");
        std::fs::write(
            dir.join(NODES_DIR).join("copy").join(DESIRED_FILE),
            &mac_file,
        )
        .expect("copy");
        assert!(desired::find_for(&dir, &mac_key).is_err());
        assert!(
            desired::find_for(&dir.join("absent"), &mac_key)
                .expect("search")
                .is_none()
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Every command first records what happened on the Hub (design/hub.md section 4), the ones
    /// that only show the site too, and that signs what the recording changes and nothing else: a
    /// node policy close to expiry gets its new version from a modifying command, which lists it
    /// and asks first (design/site.md section 7)
    #[test]
    fn recording_the_hubs_events_signs_only_what_they_change() {
        let (_tmp, dir) = temp_dir("record");
        site(&dir, &["init"]).expect("init");
        let (_, vps) = keys();
        site(
            &dir,
            &[
                "add",
                "vps",
                "--keys",
                &vps,
                "--public",
                "--ipv4",
                "203.0.113.10",
            ],
        )
        .expect("add vps");
        for machine in ["mac", "nas"] {
            let (_, keys) = keys();
            site(&dir, &["add", machine, "--keys", &keys]).expect("add");
        }
        site(&dir, &["allow", "mac", "nas", "22/tcp"]).expect("allow");
        let site_dir = SiteDir::open(&dir).expect("open");
        let stored = site_dir.load().expect("load");
        let id = |machine: &str| stored.machines[&name(machine)].node_id.clone();
        let rules = |state: &State| state.access_rules.as_ref().map(|r| r.version);
        // Six days before the node policies expire
        let now = Timestamp::from_unix_seconds(
            Timestamp::now().unix_seconds() + PAYLOAD_VALIDITY_SECS - 6 * 24 * 3600,
        );

        // What the Hub learned about a machine is in no signed artifact
        let learned = Updates {
            learned: vec![LearnedFor {
                node_id: id("mac"),
                learned: Learned {
                    listen_port: Some(60796),
                    ..Learned::default()
                },
            }],
            ..Updates::default()
        };
        let (next, applied) = record(&site_dir, &stored, &learned, now)
            .expect("recorded")
            .expect("new to the site");
        assert_eq!(applied.learned, vec![name("mac")]);
        assert_eq!(
            describe(&stored, &next),
            vec!["~ mac: learned WireGuard port 60796".to_owned()]
        );
        for (machine, m) in &next.machines {
            assert!(m.policy == stored.machines[machine].policy, "{machine}");
        }
        assert_eq!(rules(&next), rules(&stored));
        // The site has it now: nothing to record
        assert!(
            record(&site_dir, &next, &learned, now)
                .expect("recorded")
                .is_none()
        );

        // A machine that left takes its rule out of the signed rule set: narrowing, signed with a
        // new version
        let left = Updates {
            left: vec![id("nas")],
            ..Updates::default()
        };
        let (next, applied) = record(&site_dir, &stored, &left, now)
            .expect("recorded")
            .expect("new to the site");
        assert_eq!(applied.left, vec![name("nas")]);
        assert!(rules(&next) > rules(&stored));
        for (machine, m) in &next.machines {
            assert!(m.policy == stored.machines[machine].policy, "{machine}");
        }
    }

    #[test]
    fn port_lists_preserve_their_order_boundaries_and_diagnostics() {
        let ports = parse_ports("1-65535/udp,80-80/tcp").expect("port list");
        assert_eq!(ports_text(&ports), "1-65535/udp, 80/tcp");
        assert_eq!(ports_text(&[]), "all ports");
        for (input, message) in [
            ("22", "port `22` must be <port>[-<port>]/<tcp|udp>"),
            ("22/TCP", "port `22/TCP`: protocol must be tcp or udp"),
            ("3-2/tcp", "port `3-2/tcp`: need 1 <= first <= last"),
            ("65536/tcp", "port `65536/tcp`"),
        ] {
            assert_eq!(
                parse_ports(input).expect_err("invalid").to_string(),
                message
            );
        }
    }

    #[test]
    fn ports_parse_strictly() {
        assert_eq!(parse_ports("22/tcp").expect("ok").len(), 1);
        assert_eq!(parse_ports("3425/tcp,3430/tcp").expect("ok").len(), 2);
        let range = parse_ports("60000-61000/udp").expect("ok");
        assert_eq!((range[0].first, range[0].last), (60000, 61000));
        for bad in ["22", "22/icmp", "0/tcp", "9-1/tcp", "x/tcp"] {
            assert!(parse_ports(bad).is_err(), "{bad}");
        }
    }
}
