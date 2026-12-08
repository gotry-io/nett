//! `nett resolver` (design/names-and-diagnostics.md section 3): run by the nett unit after the
//! service starts (`ExecStartPost=+`, with full privileges). It sends names under `nett.internal` to this
//! machine's DNS responder through systemd-resolved: on `nett0`, the mesh IPv4 as its DNS server, the
//! domain `nett.internal`, which also makes a name alone such as `nas` resolve, and no default
//! route. It never fails the unit: without systemd-resolved, or when `nett0` does not come up in
//! time, it says so and exits 0.

use std::net::IpAddr;
use std::path::Path;
use std::time::{Duration, Instant};

/// The interface whose addresses the mesh responder answers on.
const INTERFACE: &str = "nett0";
/// Fixed locations of resolvectl (hard rule 9).
const RESOLVECTL: [&str; 2] = ["/usr/bin/resolvectl", "/bin/resolvectl"];
/// How long it waits for the mesh to bring up its interface.
const WAIT: Duration = Duration::from_secs(15);

pub const USAGE: &str = "usage: nett resolver\n\n\
Run by the mesh service after it starts: points names under nett.internal at this machine's DNS\n\
responder through systemd-resolved, and does nothing without it.";

pub fn run(mut parser: lexopt::Parser) -> anyhow::Result<()> {
    if let Some(arg) = parser.next()? {
        return Err(arg.unexpected().into());
    }
    let Some(resolvectl) = RESOLVECTL.into_iter().find(|p| Path::new(p).exists()) else {
        outln!("systemd-resolved is not installed; names resolve with `dig @<mesh address>`");
        return Ok(());
    };
    if !Path::new("/run/systemd/resolve").exists() {
        outln!("systemd-resolved is not running; names resolve with `dig @<mesh address>`");
        return Ok(());
    }
    let deadline = Instant::now() + WAIT;
    let ipv4 = loop {
        let found = nett_mesh::lan::interface_ips(INTERFACE)
            .into_iter()
            .find(IpAddr::is_ipv4);
        if let Some(ip) = found {
            break ip;
        }
        if Instant::now() >= deadline {
            outln!("{INTERFACE} has no address yet; names under nett.internal are not routed");
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(200));
    };
    let ip = ipv4.to_string();
    let steps: [&[&str]; 3] = [
        &["dns", INTERFACE, &ip],
        // Without `~`, systemd-resolved both sends names under it here and searches it
        &["domain", INTERFACE, nett_mesh::dns::SUFFIX],
        // Older versions do not know this setting; the domain alone keeps other names away
        &["default-route", INTERFACE, "false"],
    ];
    for args in steps {
        match crate::install::run(resolvectl, args) {
            Ok(true) => {}
            Ok(false) => outln!("resolvectl {} did not succeed", args.join(" ")),
            Err(e) => outln!("resolvectl {}: {e:#}", args.join(" ")),
        }
    }
    outln!("names under nett.internal go to {ip} on {INTERFACE}");
    Ok(())
}
