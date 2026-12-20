//! A relay behind the machine's reverse proxy (design/prototype.md scenario 36, design/mesh.md
//! section 5.3): a stock Caddy holds r1's TCP 443 and forwards r1's domain to nett-relay, which
//! listens on r1's mesh address. With all of a's UDP blocked, a reaches b over TLS through Caddy
//! once Caddy serves a certificate for r1's domain, never while it serves one for another name, and
//! warns about that name once; a reload of Caddy closes the connection, and a is back on it within
//! the handshakes' round trips; when a's NAT router loses the connection without a word, a replaces
//! it within seconds. Given an idle
//! period, the pair then rests on that path and every nett process's memory is measured, with the
//! system's CA certificates loaded at each handshake as on a real machine.

use std::ffi::OsStr;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::Context as _;
use nett_core::time::now_ms;
use nett_core::transport::DomainName;
use nett_mesh::status::PathKindDoc;
use nett_site::state::DEFAULT_RELAY_PROXIED_PORT;

use super::wireguard_block::{candidates, wait_path};
use super::{
    Report, count, diagnose, idle_memory, mem_available_kib, nett_status, start_with,
    start_workload, switches_since, wait_for, write_report,
};
use crate::cmd::{run, run_in, spawn_in_env};
use crate::material::{self, LabNode};
use crate::measure::{probe_stats, tcp_stats};
use crate::net::Underlay;
use crate::topology::Topology;

/// Caddy's admin endpoint in r1's namespace, which `caddy reload` talks to.
const CADDY_ADMIN: &str = "localhost:2019";
/// The name on the certificate Caddy serves at first, which is not r1's domain.
const WRONG_NAME: &str = "other.example.com";
/// How long a is watched with all its UDP blocked and the wrong name on the certificate.
const WRONG_NAME_HOLD: Duration = Duration::from_secs(20);
/// How long a has to reach b over TLS once the certificate names r1's domain.
const ONTO_TLS: Duration = Duration::from_secs(30);
/// How long a has to connect again after a reload closed its connection.
const RECONNECT: Duration = Duration::from_secs(10);
/// The longest gap in the probe stream a reload of Caddy may cause: a connects again with its next
/// packet and the mesh sends the probe that authenticates the new connection at once (design/mesh.md
/// section 5.3), so the gap is the probe stream's interval and the handshakes' round trips, with the
/// margin a slower machine needs. Waiting for the mesh's own probes to find the path broken takes
/// two in-tunnel probes a second apart (section 8.2), longer than this.
const RELOAD_GAP_MS: u64 = 1000;
/// How long a has to replace a connection the router lost, and the longest gap that may cause: the
/// next probe of the relay is at most a few seconds away, its ping goes unanswered for 15 seconds
/// (design/mesh.md section 5.3), and the handshakes follow.
const REPLACED: Duration = Duration::from_secs(30);
const LOST_GAP_MS: u64 = 20_000;
/// The system's CA certificates on Debian and Ubuntu, which the CI runner and the lab image run.
const SYSTEM_CA_FILE: &str = "/etc/ssl/certs/ca-certificates.crt";

pub fn relay_proxy(
    topology: &Path,
    nett: &Path,
    out: &Path,
    idle: Option<Duration>,
) -> anyhow::Result<Report> {
    let topo = Topology::load(topology)?;
    let underlay = Underlay::plan(&topo)?;
    underlay.down()?;
    let available_before = mem_available_kib();
    let generated = material::generate(&topo, &underlay, out, false)?;
    let domain = material::relay_domain("r1")?;
    let dir = out.join("caddy");
    std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    let ca = TestCa::create(&dir)?;
    let right = ca.issue(&dir, "right", domain.as_str(), 1)?;
    let wrong = ca.issue(&dir, "wrong", WRONG_NAME, 2)?;
    // The members trust the test CA beside the system's own, as a machine trusts a public CA
    let trusted = ca.bundle(&dir)?;
    let mut lab = start_with(
        &topo,
        &generated,
        underlay,
        nett,
        |_| Vec::new(),
        &[("SSL_CERT_FILE", trusted.as_os_str())],
    )?;
    let mut report = Report::new("36-relay-proxy");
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
    let (a, b, r1) = (node("a")?, node("b")?, node("r1")?);
    let r1_ns = lab.underlay.node("r1").context("planned r1")?.netns.clone();
    let listen = SocketAddr::new(r1.mesh_ipv4.into(), DEFAULT_RELAY_PROXIED_PORT);

    let caddy = Caddy {
        netns: r1_ns.clone(),
        dir: dir.clone(),
        domain,
        upstream: listen,
    };
    let child = caddy.start(&wrong, &out.join("caddy.log"))?;
    lab.helpers.push(child);

    // nett-relay listens on r1's mesh address only, and r1 reports it
    let relay_pid = lab
        .relays
        .iter()
        .find(|(name, _)| name == "r1")
        .map(|(_, child)| child.id())
        .context("nett-relay on r1")?;
    let listening = wait_listening(&r1_ns, relay_pid);
    report.check(
        "nett-relay-listens-on-the-mesh-address-only",
        listening.as_ref().is_ok_and(|l| l == &[listen.to_string()]),
        format!("{listening:?}, expected [{listen}]"),
    );
    let reported = nett_status(nett, r1)
        .ok()
        .and_then(|s| s.relay)
        .and_then(|r| r.proxied);
    report.check(
        "r1-reports-the-address",
        reported == Some(listen),
        format!("{reported:?}"),
    );

    let (probe_file, tcp_file) = start_workload(&mut lab, "a", "b", b.mesh_ipv4.into(), out)?;
    let direct = wait_path(nett, a, b, Duration::from_secs(30), |k| {
        k == PathKindDoc::Direct
    });
    report.check(
        "starts-direct",
        direct.is_ok(),
        direct.err().map(|e| format!("{e:#}")).unwrap_or_default(),
    );

    // The wrong name on the certificate: the TLS path is never taken
    let fault_at = now_ms();
    crate::fault::block_udp_upstream(&lab.underlay, "a")?;
    std::thread::sleep(WRONG_NAME_HOLD);
    let onto_relay: Vec<_> = switches_since(a, fault_at)
        .into_iter()
        .filter(|(to, _)| to.starts_with("relay "))
        .collect();
    report.check(
        "wrong-name:never-onto-tls",
        onto_relay.is_empty(),
        format!("switches onto the relay {onto_relay:?}"),
    );
    let named: Vec<String> = log_lines(a)
        .into_iter()
        .filter(|l| l.contains("not valid for name") && l.contains(caddy.domain.as_str()))
        .collect();
    report.check(
        "wrong-name:reason-in-the-log",
        !named.is_empty(),
        named
            .first()
            .cloned()
            .unwrap_or_else(|| "no certificate name error in a's log".to_owned()),
    );
    // The mesh probes the relay every second meanwhile, and each probe makes a connect again: the
    // same reason is warned about once (design/mesh.md section 5.3)
    let warnings = named.iter().filter(|l| l.contains(" WARN ")).count();
    report.check(
        "wrong-name:warned-once",
        warnings == 1,
        format!("{warnings} warnings naming the certificate"),
    );

    // The right name: a reaches b through Caddy
    let reloaded_at = now_ms();
    caddy.reload(&right)?;
    let on_tls = wait_path(nett, a, b, ONTO_TLS, |k| k == PathKindDoc::RelayTls);
    report.check(
        "right-name:onto-tls",
        on_tls.is_ok(),
        format!(
            "after {} ms; {}",
            now_ms() - reloaded_at,
            on_tls
                .as_ref()
                .map(|s| candidates(s, b))
                .unwrap_or_else(|e| format!("{e:#}"))
        ),
    );

    // A reload closes the connection: a connects again with its next packet and stays on TLS
    std::thread::sleep(Duration::from_secs(3));
    let before = Connections::read(a);
    let reload_at = now_ms();
    caddy.reload(&right)?;
    let reconnected = wait_connections(a, RECONNECT, |now| {
        now.closed > before.closed && now.connected > before.connected
    });
    let back = wait_path(nett, a, b, RECONNECT, |k| k == PathKindDoc::RelayTls);
    std::thread::sleep(Duration::from_secs(3));
    let probes = probe_stats(&probe_file, reload_at, now_ms())?;
    report.check(
        "reload:connects-again",
        reconnected.is_ok() && back.is_ok() && probes.max_gap_ms < RELOAD_GAP_MS,
        format!(
            "before {before:?}; {reconnected:?}; longest probe gap {} ms; {}",
            probes.max_gap_ms,
            back.err().map(|e| format!("{e:#}")).unwrap_or_default()
        ),
    );

    // The router loses the connection and tells neither end: a notices by itself and connects again
    let before = Connections::read(a);
    let lost_at = now_ms();
    let lost = crate::fault::forget_connections(&lab.underlay, "a", 443)?;
    let replaced = wait_connections(a, REPLACED, |now| {
        now.closed > before.closed && now.connected > before.connected
    });
    let replaced_after = now_ms() - lost_at;
    std::thread::sleep(Duration::from_secs(5));
    let probes = probe_stats(&probe_file, lost_at, now_ms())?;
    let back = wait_path(nett, a, b, RECONNECT, |k| k == PathKindDoc::RelayTls);
    report.check(
        "lost-connection:replaced",
        replaced.is_ok() && back.is_ok() && probes.max_gap_ms < LOST_GAP_MS,
        format!(
            "a's ports {lost:?}; before {before:?}; {replaced:?} after {replaced_after} ms; longest \
             probe gap {} ms; {}",
            probes.max_gap_ms,
            back.err().map(|e| format!("{e:#}")).unwrap_or_default()
        ),
    );
    let after = Connections::read(a);

    let tcp = tcp_stats(&tcp_file, fault_at, now_ms())?;
    report.check(
        "long-connection-never-reset",
        tcp.ended.is_none(),
        format!("{tcp:?}"),
    );
    if let Some(idle) = idle {
        lab.stop_load();
        let on_tls = wait_path(nett, a, b, Duration::ZERO, |k| k == PathKindDoc::RelayTls);
        idle_memory(&lab, &mut report, idle, available_before);
        report.check(
            "idle:rested-on-tls",
            on_tls.is_ok() && Connections::read(a) == after,
            format!("{:?}; {on_tls:?}", Connections::read(a)),
        );
    }
    crate::fault::unblock_udp_upstream(&lab.underlay, "a")?;
    if !report.passed {
        report.record("diagnosis", diagnose(&lab, &generated.nodes));
    }
    write_report(out, &report)?;
    Ok(report)
}

/// A CA the members trust, standing in for a public one, and the certificates it issues.
struct TestCa {
    cert: PathBuf,
    key: PathBuf,
}

/// A certificate and its key, for Caddy.
struct Issued {
    cert: PathBuf,
    key: PathBuf,
}

impl TestCa {
    /// The CA certificates of this system, when it has them where Debian and Ubuntu keep them, and
    /// the test CA, in one file.
    fn bundle(&self, dir: &Path) -> anyhow::Result<PathBuf> {
        let mut text = std::fs::read_to_string(SYSTEM_CA_FILE).unwrap_or_default();
        text.push_str(
            &std::fs::read_to_string(&self.cert)
                .with_context(|| format!("reading {}", self.cert.display()))?,
        );
        let path = dir.join("trusted.pem");
        write(&path, &text)?;
        Ok(path)
    }

    fn create(dir: &Path) -> anyhow::Result<Self> {
        let config = dir.join("ca.cnf");
        write(
            &config,
            "[req]\ndistinguished_name = dn\nprompt = no\nx509_extensions = ca\n\
             [dn]\nCN = nett-lab test CA\n\
             [ca]\nbasicConstraints = critical,CA:TRUE\nkeyUsage = critical,keyCertSign,cRLSign\n\
             subjectKeyIdentifier = hash\n",
        )?;
        let (cert, key) = (dir.join("ca.pem"), dir.join("ca-key.pem"));
        run(
            "openssl",
            [
                "req",
                "-x509",
                "-config",
                &config.to_string_lossy(),
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-days",
                material::CERT_DAYS,
                "-keyout",
                &key.to_string_lossy(),
                "-out",
                &cert.to_string_lossy(),
            ],
        )?;
        Ok(Self { cert, key })
    }

    /// A server certificate for `name`, files named after `stem`.
    fn issue(&self, dir: &Path, stem: &str, name: &str, serial: u32) -> anyhow::Result<Issued> {
        let config = dir.join(format!("{stem}.cnf"));
        write(
            &config,
            &format!(
                "[req]\ndistinguished_name = dn\nprompt = no\n\
                 [dn]\nCN = {name}\n\
                 [leaf]\nbasicConstraints = critical,CA:FALSE\n\
                 keyUsage = critical,digitalSignature\nextendedKeyUsage = serverAuth\n\
                 subjectAltName = DNS:{name}\nauthorityKeyIdentifier = keyid\n"
            ),
        )?;
        let request = dir.join(format!("{stem}.csr"));
        let (cert, key) = (
            dir.join(format!("{stem}.pem")),
            dir.join(format!("{stem}-key.pem")),
        );
        run(
            "openssl",
            [
                "req",
                "-new",
                "-config",
                &config.to_string_lossy(),
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-keyout",
                &key.to_string_lossy(),
                "-out",
                &request.to_string_lossy(),
            ],
        )?;
        run(
            "openssl",
            [
                "x509",
                "-req",
                "-in",
                &request.to_string_lossy(),
                "-CA",
                &self.cert.to_string_lossy(),
                "-CAkey",
                &self.key.to_string_lossy(),
                "-set_serial",
                &serial.to_string(),
                "-days",
                material::CERT_DAYS,
                "-extfile",
                &config.to_string_lossy(),
                "-extensions",
                "leaf",
                "-out",
                &cert.to_string_lossy(),
            ],
        )?;
        Ok(Issued { cert, key })
    }
}

fn write(path: &Path, text: &str) -> anyhow::Result<()> {
    std::fs::write(path, text).with_context(|| format!("writing {}", path.display()))
}

/// Caddy in r1's namespace, as `nett site relay --domain` tells the user to configure it.
struct Caddy {
    netns: String,
    dir: PathBuf,
    domain: DomainName,
    upstream: SocketAddr,
}

impl Caddy {
    fn caddyfile(&self, cert: &Issued) -> anyhow::Result<PathBuf> {
        let path = self.dir.join("Caddyfile");
        write(
            &path,
            &format!(
                "{{\n\tadmin {CADDY_ADMIN}\n\tpersist_config off\n\tauto_https disable_redirects\n}}\n\n\
                 https://{domain} {{\n\ttls {cert} {key}\n\treverse_proxy {upstream}\n}}\n",
                domain = self.domain,
                cert = cert.cert.display(),
                key = cert.key.display(),
                upstream = self.upstream,
            ),
        )?;
        Ok(path)
    }

    /// Caddy keeps its data and configuration under the lab's directory.
    fn env(&self) -> [(&'static str, PathBuf); 2] {
        [
            ("XDG_DATA_HOME", self.dir.join("data")),
            ("XDG_CONFIG_HOME", self.dir.join("config")),
        ]
    }

    fn start(&self, cert: &Issued, log: &Path) -> anyhow::Result<std::process::Child> {
        let config = self.caddyfile(cert)?;
        let env = self.env();
        let env: Vec<(&str, &OsStr)> = env.iter().map(|(k, v)| (*k, v.as_os_str())).collect();
        let child = spawn_in_env(
            &self.netns,
            Path::new("caddy"),
            [
                "run",
                "--config",
                &config.to_string_lossy(),
                "--adapter",
                "caddyfile",
            ],
            &env,
            log,
        )?;
        let deadline = Instant::now() + Duration::from_secs(10);
        while run_in(&self.netns, "ss", ["-tlnH", "sport", "=", ":443"])?
            .trim()
            .is_empty()
        {
            anyhow::ensure!(
                Instant::now() < deadline,
                "Caddy is not listening on 443 after 10 s; see {}",
                log.display()
            );
            std::thread::sleep(Duration::from_millis(200));
        }
        Ok(child)
    }

    /// Loads the configuration again even when it is unchanged, as a user's `caddy reload`
    /// after editing another site does.
    fn reload(&self, cert: &Issued) -> anyhow::Result<()> {
        let config = self.caddyfile(cert)?;
        let mut args: Vec<std::ffi::OsString> = vec![
            "netns".into(),
            "exec".into(),
            self.netns.clone().into(),
            "env".into(),
        ];
        for (k, v) in self.env() {
            let mut pair = std::ffi::OsString::from(format!("{k}="));
            pair.push(v);
            args.push(pair);
        }
        args.extend(
            [
                "caddy",
                "reload",
                "--adapter",
                "caddyfile",
                "--address",
                CADDY_ADMIN,
                "--force",
                "--config",
            ]
            .map(Into::into),
        );
        args.push(config.into());
        run("ip", args).context("caddy reload")?;
        Ok(())
    }
}

/// The addresses process `pid` listens on for TCP in `netns`, once it listens on any.
fn wait_listening(netns: &str, pid: u32) -> anyhow::Result<Vec<String>> {
    let deadline = Instant::now() + Duration::from_secs(15);
    let owner = format!("pid={pid},");
    loop {
        let listening: Vec<String> = run_in(netns, "ss", ["-tlnpH"])?
            .lines()
            .filter(|l| l.contains(&owner))
            .filter_map(|l| l.split_whitespace().nth(3).map(str::to_owned))
            .collect();
        if !listening.is_empty() {
            return Ok(listening);
        }
        anyhow::ensure!(
            Instant::now() < deadline,
            "nett-relay (pid {pid}) listens on nothing after 15 s"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn log_lines(node: &LabNode) -> Vec<String> {
    std::fs::read_to_string(node.dir.join("nett.log"))
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect()
}

/// How many TLS relay connections a node's transport has made and seen closed, from its log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Connections {
    connected: usize,
    closed: usize,
}

impl Connections {
    fn read(node: &LabNode) -> Self {
        let lines = log_lines(node);
        let count = |text: &str| lines.iter().filter(|l| l.contains(text)).count();
        Self {
            connected: count("TLS relay connected"),
            closed: count("TLS relay connection closed"),
        }
    }
}

fn wait_connections(
    node: &LabNode,
    within: Duration,
    done: impl Fn(Connections) -> bool,
) -> anyhow::Result<Connections> {
    let deadline = Instant::now() + within;
    loop {
        let now = Connections::read(node);
        if done(now) {
            return Ok(now);
        }
        anyhow::ensure!(Instant::now() < deadline, "{now:?} after {within:?}");
        std::thread::sleep(Duration::from_millis(200));
    }
}
