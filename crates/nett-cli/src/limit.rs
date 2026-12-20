//! `nett block` and `nett unblock`: the limits set on this machine (design/mesh.md section 12.2, ADR
//! 0037). They write the limits file, have the running mesh read it, and check that it took effect.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, anyhow, bail, ensure};
use lexopt::ValueExt as _;
use nett_mesh::limits::{LIMITS_FILE, Limits, MAX_PORT_LIMITS};
use nett_mesh::status::{self, QueryError};
use nett_trust::payload::PortRange;

pub const BLOCK_USAGE: &str = "usage: sudo nett block [<port>/tcp|udp... | routes | all]\n\n\
Refuses new connections from the mesh to this machine, whatever the signed access rules allow. Only\n\
`sudo nett unblock` on this machine lifts it: neither the Hub nor a signature does.\n\n\
  <port>/tcp, <port>/udp   on this port, such as 22/tcp or 60000-61000/udp: to this machine, its\n\
                           containers and the networks it advertises\n\
  routes                   to the networks behind this machine\n\
  all                      every one of them\n\n\
Without arguments, lists what is refused. Connections already open stay open, and what this machine\n\
opens itself is not affected. What reaches it in another way, such as over its LAN, is not either.\n\n\
options: [--dir <directory>] [--socket <path>]";
pub const UNBLOCK_USAGE: &str = "usage: sudo nett unblock <port>/tcp|udp... | routes | all\n\n\
Lifts what `sudo nett block` refuses, as `sudo nett block` lists it; the signed access rules decide\n\
again.\n\n\
options: [--dir <directory>] [--socket <path>]";

struct Args {
    dir: PathBuf,
    socket: PathBuf,
    items: Vec<String>,
}

fn args(mut parser: lexopt::Parser) -> anyhow::Result<Args> {
    let mut args = Args {
        dir: PathBuf::from(crate::node::DEFAULT_DIR),
        socket: PathBuf::from(status::DEFAULT_SOCKET),
        items: Vec::new(),
    };
    while let Some(arg) = parser.next()? {
        match arg {
            lexopt::Arg::Value(v) => args.items.push(v.string()?),
            lexopt::Arg::Long("dir") => args.dir = PathBuf::from(parser.value()?),
            lexopt::Arg::Long("socket") => args.socket = PathBuf::from(parser.value()?),
            other => return Err(other.unexpected().into()),
        }
    }
    Ok(args)
}

pub fn block(parser: lexopt::Parser) -> anyhow::Result<()> {
    let args = args(parser)?;
    let current = read(&args.dir)?;
    if args.items.is_empty() {
        outln!("{}", listed(&current));
        return Ok(());
    }
    let wanted = with(current, &args.items)?;
    outln!("{}", set(&args, &wanted)?);
    Ok(())
}

pub fn unblock(parser: lexopt::Parser) -> anyhow::Result<()> {
    let args = args(parser)?;
    if args.items.is_empty() {
        bail!(UNBLOCK_USAGE);
    }
    let wanted = without(read(&args.dir)?, &args.items)?;
    outln!("{}", set(&args, &wanted)?);
    Ok(())
}

fn read(dir: &Path) -> anyhow::Result<Limits> {
    match std::fs::read_dir(dir) {
        Err(e) if e.kind() == ErrorKind::PermissionDenied => {
            bail!("permission denied for {}; run with sudo", dir.display())
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            bail!(
                "nett is not set up on this machine: there is no {}",
                dir.display()
            )
        }
        _ => {}
    }
    Limits::read(dir).map_err(|e| {
        anyhow!(
            "{e}; until it can be read nett refuses every new connection from the mesh when it \
             starts. Deleting {} lifts every limit",
            dir.join(LIMITS_FILE).display()
        )
    })
}

fn listed(limits: &Limits) -> String {
    if limits.is_empty() {
        "Nothing is refused on this machine: the signed access rules alone decide.".to_owned()
    } else {
        format!(
            "Refused from the mesh on this machine, whatever the signed access rules allow: {limits}"
        )
    }
}

fn port(item: &str) -> anyhow::Result<PortRange> {
    item.parse()
        .with_context(|| format!("`{item}` is neither a port, `routes` nor `all`"))
}

fn with(mut limits: Limits, items: &[String]) -> anyhow::Result<Limits> {
    for item in items {
        match item.as_str() {
            "all" => limits.all = true,
            "routes" => limits.routes = true,
            item => {
                let port = port(item)?;
                if !limits.ports.contains(&port) {
                    limits.ports.push(port);
                }
            }
        }
    }
    ensure!(
        limits.ports.len() <= MAX_PORT_LIMITS,
        "at most {MAX_PORT_LIMITS} ports and port ranges"
    );
    Ok(limits)
}

fn without(mut limits: Limits, items: &[String]) -> anyhow::Result<Limits> {
    for item in items {
        let was_set = match item.as_str() {
            "all" => std::mem::take(&mut limits.all),
            "routes" => std::mem::take(&mut limits.routes),
            item => {
                let port = port(item)?;
                let before = limits.ports.len();
                limits.ports.retain(|p| *p != port);
                limits.ports.len() < before
            }
        };
        // A range is lifted as it was set: lifting one port of it would leave two ranges
        ensure!(
            was_set,
            "`{item}` is not one of the limits; `sudo nett block` lists them"
        );
    }
    Ok(limits)
}

/// Writes the limits and has the running mesh take them; what it reports then is what counts.
fn set(args: &Args, limits: &Limits) -> anyhow::Result<String> {
    limits.write(&args.dir).map_err(|e| anyhow!(e))?;
    let mut text = listed(limits);
    match status::reload(&args.socket) {
        // Whether the desired state read with them is accepted is not this command's business
        Ok(_) => {}
        Err(QueryError::Connect { source, .. })
            if matches!(
                source.kind(),
                ErrorKind::NotFound | ErrorKind::ConnectionRefused
            ) =>
        {
            text.push_str("\nThe nett service is not running; this holds from its next start.");
            return Ok(text);
        }
        Err(e) => return Err(crate::status::explain(e, &args.socket)),
    }
    let now = status::query(&args.socket).map_err(|e| crate::status::explain(e, &args.socket))?;
    ensure!(
        now.node.limits == *limits,
        "the limits are written, but the running nett {} refuses {} instead; restart the nett \
         service, then check with `sudo nett status`",
        now.version,
        if now.node.limits.is_empty() {
            "nothing".to_owned()
        } else {
            now.node.limits.to_string()
        }
    );
    if !limits.is_empty() {
        text.push_str("\nConnections already open stay open.");
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn items(items: &[&str]) -> Vec<String> {
        items.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn limits_add_up_and_are_lifted_one_by_one() {
        let set = with(Limits::default(), &items(&["22/tcp", "routes"])).expect("limits");
        let set = with(set, &items(&["22/tcp", "60000-61000/udp"])).expect("limits");
        assert_eq!(set.to_string(), "22/tcp, 60000-61000/udp, routes");
        let left = without(set.clone(), &items(&["22/tcp", "routes"])).expect("lifted");
        assert_eq!(left.to_string(), "60000-61000/udp");
        // Lifting `all` brings the single limits back, not everything
        let all = with(left.clone(), &items(&["all"])).expect("limits");
        assert_eq!(all.to_string(), "everything");
        assert_eq!(without(all, &items(&["all"])).expect("lifted"), left);

        let err = without(set, &items(&["60000/udp"])).expect_err("inside a range");
        assert!(
            err.to_string().contains("is not one of the limits"),
            "{err}"
        );
        for bad in ["22", "ssh", "22/icmp", "0/tcp"] {
            assert!(with(Limits::default(), &items(&[bad])).is_err(), "{bad}");
        }
    }

    /// With the service stopped the limits are written for its next start, and the command says so
    #[test]
    fn limits_set_while_the_service_is_stopped_hold_from_its_start() {
        let dir = tempfile::tempdir().expect("temp dir");
        let args = Args {
            dir: dir.path().to_path_buf(),
            socket: dir.path().join("none.sock"),
            items: Vec::new(),
        };
        let limits = with(Limits::default(), &items(&["22/tcp"])).expect("limits");
        let text = set(&args, &limits).expect("written");
        assert!(
            text.contains("22/tcp") && text.contains("next start"),
            "{text}"
        );
        assert_eq!(read(dir.path()).expect("read"), limits);
        std::fs::write(dir.path().join(LIMITS_FILE), b"{").expect("write");
        let err = read(dir.path()).expect_err("unreadable").to_string();
        assert!(err.contains("lifts every limit"), "{err}");
    }
}
