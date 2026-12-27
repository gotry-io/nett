//! `nett trust`: what this machine has accepted (design/auth.md section 2), from its own trust store.
//! It asks neither the Hub nor the nett service, so it also answers when one of them is suspected.

use std::net::IpAddr;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail};
use nett_core::id::NodeId;
use nett_core::prefix::IpPrefix;
use nett_mesh::accepted::{Accepted, read};
use nett_mesh::limits::Limits;
use nett_mesh::store::{STATE_DIR, TRUST_FILE};
use nett_site::changes::ports_text;
use nett_trust::keys::KeyKind;
use nett_trust::payload::{MeshAddresses, Role, RuleAction};
use nett_trust::signed::Signer;
use serde_json::json;

use crate::layout::{key_values, table};
use crate::status::{addresses, labelled};

pub const USAGE: &str = "usage: sudo nett trust [--dir <directory>] [--json]\n\n\
Lists the signed members, access rules, routes, devices and revocations this machine has accepted,\n\
from its own trust store, and what `nett block` refuses here. Every signature is verified again, and\n\
neither the Hub nor the nett service is asked. Names of machines and devices come from the Hub and\n\
are not signed; node IDs, addresses, keys and rules are.";

pub fn run(mut parser: lexopt::Parser) -> anyhow::Result<()> {
    let mut dir = PathBuf::from(crate::node::DEFAULT_DIR);
    let mut json = false;
    while let Some(arg) = parser.next()? {
        match arg {
            lexopt::Arg::Long("dir") => dir = PathBuf::from(parser.value()?),
            lexopt::Arg::Long("json") => json = true,
            _ => bail!(USAGE),
        }
    }
    let state = dir.join(STATE_DIR);
    readable(&state)?;
    let Some(accepted) = read(&state).map_err(|e| anyhow!("the trust store: {e}"))? else {
        bail!(
            "this machine has accepted nothing yet: there is no trust store in {}",
            state.display()
        );
    };
    let limits = Limits::read(&dir);
    if json {
        let document = document(&accepted, &limits);
        outln!("{}", serde_json::to_string_pretty(&document)?);
    } else {
        out!("{}", text(&accepted, &limits));
    }
    Ok(())
}

/// The store is root's: says so instead of naming a file that cannot be read.
fn readable(state: &Path) -> anyhow::Result<()> {
    match std::fs::metadata(state.join(TRUST_FILE)) {
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            bail!("permission denied for {}; run with sudo", state.display())
        }
        _ => Ok(()),
    }
}

/// The name in the trust anchors, which the recovery key signs, with the key's ID.
fn signer_text(a: &Accepted, signer: &Signer) -> String {
    match signer {
        Signer::RecoveryKey(_) => "recovery key".to_owned(),
        Signer::Passkey(id) => format!("passkey {id}"),
        Signer::SigningKey(id) => a
            .anchors
            .signers
            .iter()
            .find(|s| s.id == *id)
            .map_or_else(|| id.to_string(), |s| s.name.to_string()),
    }
}

fn name(a: &Accepted, id: &NodeId) -> String {
    a.names
        .get(id)
        .map_or_else(|| id.to_string(), ToString::to_string)
}

fn pair(addresses: &MeshAddresses) -> [IpAddr; 2] {
    [IpAddr::V4(addresses.ipv4), IpAddr::V6(addresses.ipv6)]
}

/// What a prefix in a rule is: a machine, its Edge address, a device, or an address behind a machine.
fn target(a: &Accepted, prefix: &IpPrefix) -> String {
    let is = |addresses: &MeshAddresses| {
        pair(addresses)
            .iter()
            .any(|ip| IpPrefix::host(*ip) == *prefix)
    };
    for m in a.members.members().values() {
        if is(&m.addresses) {
            return name(a, &m.node_id);
        }
        if m.edge.as_ref().is_some_and(|e| is(&e.addresses)) {
            return format!("{}.edge", name(a, &m.node_id));
        }
    }
    if let Some(d) = a.devices.all().find(|d| is(&d.addresses)) {
        return d
            .name
            .as_ref()
            .map_or_else(|| d.credential_id.to_string(), ToString::to_string);
    }
    let behind = a
        .members
        .members()
        .keys()
        .find(|id| a.routes.of(id).iter().any(|route| route.overlaps(prefix)));
    match behind {
        Some(id) => format!("{prefix} behind {}", name(a, id)),
        None => prefix.to_string(),
    }
}

/// One side of a rule: the IPv4 and IPv6 address of one machine are one entry.
fn side(a: &Accepted, prefixes: &[IpPrefix]) -> String {
    let mut out: Vec<String> = Vec::new();
    for text in prefixes.iter().map(|p| target(a, p)) {
        if !out.contains(&text) {
            out.push(text);
        }
    }
    out.join(", ")
}

fn roles(a: &Accepted, m: &nett_trust::admission::Member) -> String {
    let mut out: Vec<String> = m
        .roles
        .iter()
        .map(|r| match r {
            Role::Relay => "relay".to_owned(),
            Role::Edge => "edge".to_owned(),
            Role::SubnetRouter => "routes".to_owned(),
        })
        .collect();
    if !m.serve.is_empty() {
        let ports: Vec<String> = m.serve.iter().map(ToString::to_string).collect();
        out.push(format!("serves {}", ports.join(" ")));
    }
    if m.node_id == a.node_id {
        out.push("this machine".to_owned());
    }
    if out.is_empty() {
        "-".to_owned()
    } else {
        out.join(", ")
    }
}

fn text(a: &Accepted, limits: &Result<Limits, String>) -> String {
    let mut out = String::new();
    let signers: Vec<String> = a
        .anchors
        .signers
        .iter()
        .map(|s| s.name.to_string())
        .collect();
    let mut head = vec![
        (
            "node",
            labelled(
                a.names.get(&a.node_id).map(|n| n.as_str()),
                a.node_id.as_str(),
            ),
        ),
        ("trust anchors", format!("v{}", a.anchors.version)),
        (
            "signed with",
            match a.anchors.kind() {
                KeyKind::Hybrid => "P-384 and SLH-DSA (post-quantum)",
                KeyKind::Earlier => "P-256",
            }
            .to_owned(),
        ),
    ];
    if !signers.is_empty() {
        head.push(("signers", signers.join(", ")));
    }
    if !a.anchors.passkeys.is_empty() {
        head.push(("passkeys", a.anchors.passkeys.len().to_string()));
    }
    out.push_str(&key_values(&head));

    out.push('\n');
    let mut rows = vec![
        [
            "MEMBER",
            "NODE ID",
            "ADDRESS",
            "ROLES",
            "POLICY",
            "SIGNED BY",
        ]
        .map(str::to_owned),
    ];
    for m in a.members.members().values() {
        rows.push([
            name(a, &m.node_id),
            m.node_id.to_string(),
            m.addresses.ipv4.to_string(),
            roles(a, m),
            format!("v{}", m.policy_version),
            signer_text(a, &m.signer),
        ]);
    }
    out.push_str(&table(&rows));

    out.push('\n');
    match a.access.in_effect() {
        None => out.push_str("No access rules: no connection is allowed.\n"),
        Some((set, signer)) => {
            out.push_str(&format!(
                "Access rules v{}, signed by {}\n",
                set.version,
                signer_text(a, signer)
            ));
            let mut rows = vec![["FROM", "TO", "PORTS", "ACTION"].map(str::to_owned)];
            for r in &set.rules {
                rows.push([
                    side(a, &r.from),
                    side(a, &r.to),
                    ports_text(&r.ports),
                    match r.action {
                        RuleAction::Allow => "allow",
                        RuleAction::Deny => "deny",
                    }
                    .to_owned(),
                ]);
            }
            if set.rules.is_empty() {
                out.push_str("No connection is allowed.\n");
            } else {
                out.push_str(&table(&rows));
            }
        }
    }
    match limits {
        Ok(limits) if limits.is_empty() => {}
        Ok(limits) => out.push_str(&format!(
            "Refused here whatever they allow, with `nett block`: {limits}\n"
        )),
        Err(e) => out.push_str(&format!("The limits set on this machine: {e}\n")),
    }

    let advertising: Vec<&NodeId> = a
        .members
        .members()
        .keys()
        .filter(|id| !a.routes.of(id).is_empty())
        .collect();
    if !advertising.is_empty() {
        out.push('\n');
        let mut rows = vec![["ROUTES", "BEHIND", "VERSION", "SIGNED BY"].map(str::to_owned)];
        for id in advertising {
            rows.push([
                a.routes
                    .of(id)
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", "),
                name(a, id),
                a.routes
                    .version(id)
                    .map_or_else(String::new, |v| format!("v{v}")),
                a.routes
                    .signer(id)
                    .map_or_else(String::new, |s| signer_text(a, s)),
            ]);
        }
        out.push_str(&table(&rows));
    }

    if a.devices.all().next().is_some() {
        out.push('\n');
        let mut rows = vec![["DEVICE", "CREDENTIAL", "ADDRESS", "SIGNED BY"].map(str::to_owned)];
        for d in a.devices.all() {
            rows.push([
                d.name
                    .as_ref()
                    .map_or_else(|| "-".to_owned(), ToString::to_string),
                d.credential_id.to_string(),
                addresses(&d.addrs()[..1]),
                signer_text(a, &d.signer),
            ]);
        }
        out.push_str(&table(&rows));
    }

    let revoked: Vec<String> = a
        .members
        .revoked()
        .iter()
        .map(ToString::to_string)
        .chain(
            a.members
                .revocations()
                .credentials()
                .iter()
                .map(ToString::to_string),
        )
        .collect();
    if !revoked.is_empty() {
        out.push_str("\nREVOKED\n");
        for id in revoked {
            out.push_str(&format!("{id}\n"));
        }
    }
    if !a.rejected.is_empty() {
        out.push_str("\nNOT ACCEPTED\n");
        for reason in &a.rejected {
            out.push_str(&format!("{reason}\n"));
        }
    }
    out
}

fn document(a: &Accepted, limits: &Result<Limits, String>) -> serde_json::Value {
    json!({
        "limits": limits.as_ref().ok(),
        "limits_unreadable": limits.as_ref().err(),
        "node_id": a.node_id,
        "trust_anchors": a.anchors,
        "members": a.members.members().values().map(|m| json!({
            "node_id": m.node_id,
            "name": a.names.get(&m.node_id),
            "addresses": m.addresses,
            "edge_addresses": m.edge.as_ref().map(|e| e.addresses),
            "mesh_public_key": m.mesh_public_key,
            "identity_public_key": m.identity_public_key,
            "roles": m.roles,
            "serve": m.serve,
            "policy_version": m.policy_version,
            "signed_by": signer_text(a, &m.signer),
        })).collect::<Vec<_>>(),
        "access_rules": a.access.in_effect().map(|(set, signer)| json!({
            "version": set.version,
            "rules": set.rules,
            "signed_by": signer_text(a, signer),
        })),
        "advertised_routes": a.members.members().keys()
            .filter(|id| !a.routes.of(id).is_empty())
            .map(|id| json!({
                "node_id": id,
                "version": a.routes.version(id),
                "routes": a.routes.of(id),
                "signed_by": a.routes.signer(id).map(|s| signer_text(a, s)),
            })).collect::<Vec<_>>(),
        "devices": a.devices.all().map(|d| json!({
            "credential_id": d.credential_id,
            "device_id": d.device_id,
            "name": d.name,
            "addresses": d.addresses,
            "public_key": d.public_key,
            "signed_by": signer_text(a, &d.signer),
        })).collect::<Vec<_>>(),
        "revoked_nodes": a.members.revoked(),
        "revoked_credentials": a.members.revocations().credentials(),
        "not_accepted": a.rejected,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use nett_core::name::NodeName;
    use nett_mesh::store::{DirBackend, Saved, TrustStore};
    use nett_site::compose::desired;
    use nett_site::dir::{SiteDir, new_node_id};
    use nett_site::ops::MachineOptions;
    use nett_site::state::NodeKeys;
    use nett_trust::encoding::Timestamp;
    use nett_trust::keys::X25519PublicKey;

    /// The listing names who signed what, the rules with the machines they are for, and what this
    /// machine refuses itself; it holds no key.
    #[test]
    fn the_listing_names_what_was_accepted_and_who_signed_it() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let path = tmp.path().join("site");
        SiteDir::init(&path, "https://nett.invalid").expect("init");
        let site = SiteDir::open(&path).expect("open");
        let mut state = site.load().expect("load");
        let name = |n: &str| n.parse::<NodeName>().expect("name");
        for (n, k) in [("mac", 1), ("nas", 2), ("old", 3)] {
            let options = MachineOptions {
                public: n == "nas",
                ipv4: (n == "nas").then(|| "203.0.113.10".parse().expect("ip")),
                keys: Some(NodeKeys {
                    mesh: X25519PublicKey::from_bytes([k; 32]),
                    identity: X25519PublicKey::from_bytes([k ^ 0xff; 32]),
                }),
                ..MachineOptions::default()
            };
            let id = new_node_id().expect("id");
            state.add(name(n), options, id).expect("add");
        }
        let removed = state.machine(&name("old")).expect("old").node_id.clone();
        state.remove(&name("old")).expect("removed");
        let routes = vec!["192.0.2.0/24".parse().expect("prefix")];
        state.set_routes(&name("nas"), routes).expect("routes");
        let side = |s: &str| vec![s.to_owned()];
        let ssh = vec!["22/tcp".parse().expect("port")];
        state
            .allow(&side("mac"), &side("nas"), ssh, None)
            .expect("allow");
        state
            .allow(&side("mac"), &side("nas.routes"), Vec::new(), None)
            .expect("allow");
        let recovery = site.key(&state.trust_anchors).expect("recovery");
        nett_site::sign::sign(&mut state, &recovery, Timestamp::now(), &[]).expect("signed");

        let doc = desired(&state, &name("nas")).expect("ok").expect("signed");
        let dir = tmp.path().join("nett");
        std::fs::create_dir(&dir).expect("dir");
        let saved = Saved::new(doc.node_id.clone(), doc.trust_anchors.clone());
        TrustStore::open(Box::new(DirBackend::new(dir.join(STATE_DIR))))
            .save(saved, &doc)
            .expect("saved");
        let accepted = read(&dir.join(STATE_DIR)).expect("read").expect("some");

        let limits: Limits = serde_json::from_value(json!({"ports": ["22/tcp"]})).expect("limits");
        let listed = text(&accepted, &Ok(limits.clone()));
        let row = |start: &str| {
            listed
                .lines()
                .find(|l| l.starts_with(start))
                .unwrap_or_else(|| panic!("no line {start}: {listed}"))
                .split("  ")
                .map(str::trim)
                .filter(|c| !c.is_empty())
                .collect::<Vec<_>>()
                .join("|")
        };
        assert!(
            row("nas ").ends_with("|routes, this machine|v1|recovery key"),
            "{listed}"
        );
        assert!(listed.contains("Access rules v1, signed by recovery key"));
        assert!(listed.contains("mac   nas"), "{listed}");
        assert_eq!(
            row("signed with"),
            "signed with|P-384 and SLH-DSA (post-quantum)"
        );
        assert!(listed.contains("192.0.2.0/24 behind nas"), "{listed}");
        assert_eq!(row("192.0.2.0/24"), "192.0.2.0/24|nas|v1|recovery key");
        assert!(
            listed.contains("Refused here whatever they allow, with `nett block`: 22/tcp\n"),
            "{listed}"
        );
        assert!(
            listed.contains(&format!("REVOKED\n{removed}\n")),
            "{listed}"
        );
        assert!(!text(&accepted, &Ok(Limits::default())).contains("Refused here"));

        let json = document(&accepted, &Ok(limits));
        assert_eq!(json["limits"]["ports"][0], "22/tcp");
        assert_eq!(json["access_rules"]["version"], 1);
        assert_eq!(json["revoked_nodes"][0], removed.as_str());
        assert_eq!(json["members"].as_array().map(Vec::len), Some(2));
    }
}
