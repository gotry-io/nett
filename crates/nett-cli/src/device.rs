//! What `nett site device add` exports (design/devices.md section 8): a standard WireGuard
//! configuration, written with mode `0600` without overwriting a file, and its QR code on a terminal.
//! The device's private key exists only in these, and in memory, where it is zeroed.

use std::fmt::Write as _;
use std::io::Write as _;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use nett_core::name::NodeName;
use nett_core::prefix::IpPrefix;
use nett_mesh::dataplane::MESH_MTU;
use nett_mesh::key::{PresharedKey, PrivateKey};
use nett_site::compose::{device_endpoint, device_key};
use nett_site::state::{Machine, State};
use nett_trust::payload::MeshAddresses;
use zeroize::Zeroizing;

/// Keepalive the device sends to its relay's machine, so the NAT in front of a phone keeps its
/// mapping, which every peer shares (design/devices.md section 8).
const KEEPALIVE_SECS: u16 = 25;
/// Room for one `[Peer]` section, so that the text with its key is not moved as it grows.
const SECTION_LEN: usize = 512;

/// The file the configuration goes into, refused when it exists already.
pub struct Files {
    pub wireguard: PathBuf,
}

impl Files {
    pub fn new(out: &Path, name: &NodeName) -> anyhow::Result<Self> {
        let wireguard = out.join(format!("{name}.conf"));
        if wireguard.exists() {
            bail!(
                "{} exists already; move it away or choose another directory with --out",
                wireguard.display()
            );
        }
        Ok(Self { wireguard })
    }
}

/// Writes the configuration of device `name`, already added to `state`, and prints where it went and,
/// on a terminal of `width` columns, its QR code. With `dns`, the device uses that machine as its DNS
/// server (design/devices.md section 3).
pub fn export(
    state: &State,
    name: &NodeName,
    key: &PrivateKey,
    dns: Option<&NodeName>,
    files: &Files,
    width: Option<u16>,
) -> anyhow::Result<()> {
    let device = state
        .devices
        .get(name)
        .with_context(|| format!("there is no device `{name}`"))?;
    let peers = peers(state, name)?;
    let wireguard = configuration(
        key,
        device.credential.addresses,
        dns.map(|d| state.machine(d))
            .transpose()?
            .map(|m| m.mesh.ipv4),
        &peers,
    );
    write_new(&files.wireguard, &wireguard)?;
    outln!(
        "Wrote {} (WireGuard), with a peer for {}.",
        files.wireguard.display(),
        match peers.len() {
            1 => "1 machine".to_owned(),
            n => format!("each of {n} machines"),
        }
    );
    outln!("It holds the device's private key, and nett keeps no copy: import it, then delete it.");
    outln!("{name} reaches what rules allow: nett site allow {name} <machine> <ports>");
    if let Some(width) = width {
        match qr(&wireguard) {
            Some(code) if code.columns <= usize::from(width) => out!("{}", code.text.as_str()),
            Some(code) => outln!(
                "The QR code needs a terminal {} columns wide; this one has {width}.",
                code.columns
            ),
            None => outln!("The configuration is too long for a QR code; import the file."),
        }
    }
    Ok(())
}

/// One machine as a peer in a device's configuration.
pub struct Peer {
    public_key: String,
    preshared_key: PresharedKey,
    endpoint: SocketAddr,
    allowed: Vec<IpPrefix>,
    keepalive: bool,
}

/// The peers of a device's configuration (design/devices.md section 8): every machine that has
/// joined, each through the device's relay, the relay's own machine first with the only keepalive.
/// The rules decide which of them answer, so the configuration stays valid when rules change.
pub fn peers(state: &State, device: &NodeName) -> anyhow::Result<Vec<Peer>> {
    let device = state
        .devices
        .get(device)
        .with_context(|| format!("there is no device `{device}`"))?;
    let name = state
        .name_of(&device.relay)
        .context("the machine whose relay the device uses is not in the site")?;
    let relay = state.machine(name)?;
    let Some(relay_key) = state.relay_key.as_ref().filter(|_| relay.relay.is_some()) else {
        bail!(
            "`{name}` runs no relay, which the device connects through: `nett site relay {name}` \
             runs one"
        );
    };
    if relay.keys.is_none() {
        bail!("`{name}` has not joined yet, so its key is not known");
    }
    let endpoint = device_endpoint(relay).with_context(|| {
        format!(
            "`{name}` has no known public address; give it with `nett site set {name} --ipv4 \
             <address>`"
        )
    })?;
    let others = state
        .machines
        .values()
        .filter(|m| m.node_id != relay.node_id);
    Ok(std::iter::once(relay)
        .chain(others)
        .filter_map(|m| {
            Some(Peer {
                public_key: STANDARD.encode(m.keys?.mesh.as_bytes()),
                preshared_key: device_key(relay_key, &device.credential.id, &m.node_id),
                endpoint,
                allowed: allowed_ips(m),
                keepalive: m.node_id == relay.node_id,
            })
        })
        .collect())
}

/// What a machine's sessions carry: its mesh address, its Edge address and the routes it advertises.
fn allowed_ips(m: &Machine) -> Vec<IpPrefix> {
    std::iter::once(m.mesh)
        .chain(m.edge.iter().map(|e| e.addresses))
        .flat_map(|a| [IpPrefix::host(a.ipv4.into()), IpPrefix::host(a.ipv6.into())])
        .chain(m.routes.iter().copied())
        .collect()
}

/// The `[Peer]` sections of `peers`, an empty line between them. They hold the preshared keys.
pub fn peer_sections(peers: &[Peer]) -> Zeroizing<String> {
    let mut text = Zeroizing::new(String::with_capacity(peers.len() * SECTION_LEN));
    for p in peers {
        if !text.is_empty() {
            text.push('\n');
        }
        let preshared_key = Zeroizing::new(STANDARD.encode(p.preshared_key.as_bytes()));
        let allowed: Vec<String> = p.allowed.iter().map(ToString::to_string).collect();
        writeln!(
            text,
            "[Peer]\nPublicKey = {}\nPresharedKey = {}\nEndpoint = {}\nAllowedIPs = {}",
            p.public_key,
            preshared_key.as_str(),
            p.endpoint,
            allowed.join(", ")
        )
        .ok();
        if p.keepalive {
            writeln!(text, "PersistentKeepalive = {KEEPALIVE_SECS}").ok();
        }
    }
    text
}

fn configuration(
    key: &PrivateKey,
    addresses: MeshAddresses,
    dns: Option<Ipv4Addr>,
    peers: &[Peer],
) -> Zeroizing<String> {
    let private_key = Zeroizing::new(STANDARD.encode(key.as_bytes()));
    Zeroizing::new(format!(
        "[Interface]\nPrivateKey = {}\nAddress = {}/32, {}/128\nMTU = {MESH_MTU}\n{}\n{}",
        private_key.as_str(),
        addresses.ipv4,
        addresses.ipv6,
        // An entry that is not an address is a search domain to WireGuard clients
        dns.map_or_else(String::new, |d| format!(
            "DNS = {d}, {}\n",
            nett_mesh::dns::SUFFIX
        )),
        peer_sections(peers).as_str(),
    ))
}

/// A new file with mode `0600`; fails when it exists.
fn write_new(path: &Path, text: &str) -> anyhow::Result<()> {
    let mut options = std::fs::File::options();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("creating {}", path.display()))?;
    file.write_all(text.as_bytes())
        .with_context(|| format!("writing {}", path.display()))
}

struct Code {
    text: Zeroizing<String>,
    columns: usize,
}

/// The QR code of `text` in half blocks, two modules per character cell; `None` when the text does
/// not fit one. Light modules are drawn, as `qrencode -t UTF8` does, for a terminal with light text
/// on a dark background.
fn qr(text: &str) -> Option<Code> {
    use qrcodegen::{QrCode, QrCodeEcc};
    const QUIET: i32 = 2;
    let code = QrCode::encode_text(text, QrCodeEcc::Low).ok()?;
    let size = code.size();
    let light = |x: i32, y: i32| {
        !(0..size).contains(&x) || !(0..size).contains(&y) || !code.get_module(x, y)
    };
    let mut out = Zeroizing::new(String::new());
    let mut y = -QUIET;
    while y < size + QUIET {
        for x in -QUIET..size + QUIET {
            out.push(match (light(x, y), light(x, y + 1)) {
                (true, true) => '█',
                (true, false) => '▀',
                (false, true) => '▄',
                (false, false) => ' ',
            });
        }
        out.push('\n');
        y += 2;
    }
    Some(Code {
        text: out,
        columns: usize::try_from(size + 2 * QUIET).ok()?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(k: u8, allowed: &[&str], keepalive: bool) -> Peer {
        Peer {
            public_key: STANDARD.encode([k; 32]),
            preshared_key: PresharedKey::from_bytes([k + 100; 32]),
            endpoint: "203.0.113.10:41822".parse().expect("endpoint"),
            allowed: allowed.iter().map(|p| p.parse().expect("prefix")).collect(),
            keepalive,
        }
    }

    fn config(dns: Option<&str>, peers: &[Peer]) -> Zeroizing<String> {
        configuration(
            &PrivateKey::from_bytes([7; 32]),
            MeshAddresses {
                ipv4: "100.88.0.9".parse().expect("ip"),
                ipv6: "fd00:88::9".parse().expect("ip"),
            },
            dns.map(|d| d.parse().expect("ip")),
            peers,
        )
    }

    #[test]
    fn the_configuration_has_a_peer_per_machine_and_one_keepalive() {
        let peers = [
            peer(1, &["100.88.0.2/32", "fd00:88::2/128"], true),
            peer(
                2,
                &["100.88.0.4/32", "fd00:88::4/128", "192.0.2.0/24"],
                false,
            ),
        ];
        let key = |k: u8| STANDARD.encode([k; 32]);
        let private = STANDARD.encode(PrivateKey::from_bytes([7; 32]).as_bytes());
        assert_eq!(
            config(None, &peers).as_str(),
            format!(
                "[Interface]\nPrivateKey = {private}\nAddress = 100.88.0.9/32, fd00:88::9/128\n\
                 MTU = 1280\n\n\
                 [Peer]\nPublicKey = {}\nPresharedKey = {}\nEndpoint = 203.0.113.10:41822\n\
                 AllowedIPs = 100.88.0.2/32, fd00:88::2/128\nPersistentKeepalive = 25\n\n\
                 [Peer]\nPublicKey = {}\nPresharedKey = {}\nEndpoint = 203.0.113.10:41822\n\
                 AllowedIPs = 100.88.0.4/32, fd00:88::4/128, 192.0.2.0/24\n",
                key(1),
                key(101),
                key(2),
                key(102)
            )
        );
    }

    #[test]
    fn with_dns_the_device_asks_that_machine() {
        let text = config(Some("100.88.0.4"), &[peer(1, &["100.88.0.2/32"], true)]);
        assert!(text.contains("MTU = 1280\nDNS = 100.88.0.4, nett.internal\n\n[Peer]\n"));
    }

    #[test]
    fn files_are_private_and_never_overwritten() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("x.conf");
        write_new(&path, "secret").expect("written");
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&path)
            .expect("exists")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        assert!(write_new(&path, "again").is_err());
        let name: NodeName = "x".parse().expect("name");
        assert!(Files::new(dir.path(), &name).is_err());
    }

    #[test]
    fn the_qr_code_is_square_with_a_quiet_zone() {
        let one = [peer(1, &["100.88.0.2/32", "fd00:88::2/128"], true)];
        let code = qr(&config(None, &one)).expect("fits");
        let lines: Vec<&str> = code.text.lines().collect();
        assert!(lines.iter().all(|l| l.chars().count() == code.columns));
        assert!(lines[0].chars().all(|c| c == '█'));

        // A site of some size no longer fits one
        let many: Vec<Peer> = (0..40)
            .map(|k| peer(k, &["100.88.0.2/32", "fd00:88::2/128"], k == 0))
            .collect();
        assert!(qr(&config(None, &many)).is_none());
    }
}
