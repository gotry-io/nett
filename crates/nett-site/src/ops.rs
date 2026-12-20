//! Operations that modify the site (design/site.md sections 4 and 5). Each operation only changes
//! the site state; it does not sign or write files; the caller then signs, lists the changes,
//! confirms and delivers. Operations run on a copy and replace the state only if validation passes:
//! on failure the site state is unchanged.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use nett_core::id::{CredentialId, DeviceId, NodeId};
use nett_core::name::NodeName;
use nett_core::prefix::IpPrefix;
use nett_mesh::config::{AliasTarget, ObfsPadding, Reachability};
use nett_trust::keys::{Ed25519PublicKey, X25519PublicKey};
use nett_trust::payload::{MeshAddresses, PortRange, Protocol, ServedPort};

use crate::SiteError;
use crate::state::{
    Credential, Device, DeviceSelector, Edge, Enrollment, Learned, Limited, Machine, NodeKeys,
    Part, RelayKey, RelayRole, Revoked, RevokedCredential, Rule, RuleId, Selector, State,
};

/// A new device (design/devices.md section 3): its IDs and public key come from the caller, which
/// generated the key pair.
#[derive(Debug, Clone)]
pub struct NewDevice {
    pub device_id: DeviceId,
    pub credential_id: CredentialId,
    pub public_key: X25519PublicKey,
    /// The machine whose relay it uses; left out, the relay the other devices use when they all use
    /// one, or the site's only relay.
    pub relay: Option<NodeName>,
    /// The machine it uses as its DNS server, which it gets a rule to.
    pub dns: Option<NodeName>,
}

/// Where `nett site alias` points a name (design/site.md section 4.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AliasTo {
    Machine(NodeName),
    /// An address inside the routes a machine advertises.
    Address(IpAddr),
}

/// Options when adding a machine.
#[derive(Debug, Clone, Default)]
pub struct MachineOptions {
    pub public: bool,
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
    pub port: Option<u16>,
    pub keys: Option<NodeKeys>,
}

/// Options when modifying a machine: items not given stay unchanged.
#[derive(Debug, Clone, Default)]
pub struct MachineChange {
    pub reachability: Option<Reachability>,
    pub ipv4: Option<Option<Ipv4Addr>>,
    pub ipv6: Option<Option<Ipv6Addr>>,
    pub port: Option<Option<u16>>,
}

impl State {
    /// Makes a modification on a copy and replaces the state only after success: on failure the
    /// site state is unchanged.
    fn attempt<T>(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<T, SiteError>,
    ) -> Result<T, SiteError> {
        let mut next = self.clone();
        let out = f(&mut next)?;
        next.drop_impossible_choices();
        *self = next;
        Ok(out)
    }

    pub fn add(
        &mut self,
        name: NodeName,
        opts: MachineOptions,
        node_id: NodeId,
    ) -> Result<(), SiteError> {
        self.attempt(|s| s.add_in(name, opts, node_id))
    }

    pub fn set(&mut self, name: &NodeName, change: MachineChange) -> Result<(), SiteError> {
        self.attempt(|s| s.set_in(name, change))
    }

    pub fn remove(&mut self, name: &NodeName) -> Result<(), SiteError> {
        self.attempt(|s| s.remove_in(name))
    }

    /// Makes a machine that has no public key yet wait to join through the Hub (design/hub.md
    /// section 6): records the new enrollment public key and the token's expiry time. When signing
    /// afterwards, the node policy is replaced by a new version carrying this public key, and the
    /// old token is invalidated.
    pub fn await_enrollment(
        &mut self,
        name: &NodeName,
        public_key: Ed25519PublicKey,
        expires_at: i64,
    ) -> Result<(), SiteError> {
        let m = self.machine_mut(name)?;
        if m.keys.is_some() {
            return Err(SiteError::invalid(format!(
                "`{name}` is already a member; `nett site invite {name}` prints the command that \
                 connects it to the Hub"
            )));
        }
        let policy = m.enrollment.take().and_then(|e| e.policy);
        m.enrollment = Some(Enrollment {
            public_key,
            expires_at,
            policy,
        });
        Ok(())
    }

    /// Runs a relay on a machine, or stops it with `None` (design/site.md section 4.1). `key` becomes
    /// the site's relay key, and `padding` its padding range for obfuscated UDP, when the site needs
    /// one and has none yet.
    pub fn set_relay(
        &mut self,
        name: &NodeName,
        role: Option<RelayRole>,
        key: RelayKey,
        padding: ObfsPadding,
    ) -> Result<(), SiteError> {
        self.attempt(|s| {
            if role.is_some() && s.relay_key.is_none() {
                s.relay_key = Some(key);
            }
            if role.as_ref().is_some_and(|r| r.obfs_port.is_some()) && s.obfs_padding.is_none() {
                s.obfs_padding = Some(padding);
            }
            let node = s.machine(name)?.node_id.clone();
            if role.is_none()
                && let Some(device) = s.device_through(&node)
            {
                return Err(SiteError::invalid(format!(
                    "device `{device}` connects through the relay on `{name}`; remove it first with \
                     `nett site device remove {device}`"
                )));
            }
            s.machine_mut(name)?.relay = role.clone();
            s.check()
        })
    }

    /// Gives a `public` machine its own obfuscated port, or removes it with `None` (design/site.md
    /// section 4, ADR 0031). `key` becomes the site's relay key, from which the port's key is
    /// derived, and `padding` its padding range, when the site has none yet.
    pub fn set_obfs(
        &mut self,
        name: &NodeName,
        port: Option<u16>,
        key: RelayKey,
        padding: ObfsPadding,
    ) -> Result<(), SiteError> {
        self.attempt(|s| {
            if port.is_some() {
                s.relay_key.get_or_insert(key);
                s.obfs_padding.get_or_insert(padding);
            }
            s.machine_mut(name)?.obfs_port = port;
            s.check()
        })
    }

    pub fn set_edge(
        &mut self,
        name: &NodeName,
        containers: Option<Vec<IpPrefix>>,
    ) -> Result<(), SiteError> {
        self.attempt(|s| s.set_edge_in(name, containers))
    }

    pub fn set_routes(&mut self, name: &NodeName, routes: Vec<IpPrefix>) -> Result<(), SiteError> {
        self.attempt(|s| s.set_routes_in(name, routes))
    }

    /// Sets the ports a machine serves to its services on `127.0.0.1` (ADR 0028); an empty list
    /// removes them.
    pub fn set_serve(&mut self, name: &NodeName, ports: Vec<ServedPort>) -> Result<(), SiteError> {
        self.attempt(|s| {
            let mut ports = ports;
            ports.sort_unstable();
            ports.dedup();
            s.machine_mut(name)?.serve = ports;
            s.check()
        })
    }

    pub fn allow(
        &mut self,
        from: &[String],
        to: &[String],
        ports: Vec<PortRange>,
        note: Option<String>,
    ) -> Result<RuleId, SiteError> {
        self.attempt(|s| s.allow_in(from, to, ports, note))
    }

    pub fn remove_rule(&mut self, id: RuleId) -> Result<(), SiteError> {
        self.attempt(|s| s.remove_rule_in(id))
    }

    /// Adds a device with one credential and returns its addresses (design/devices.md section 3).
    pub fn add_device(
        &mut self,
        name: NodeName,
        new: NewDevice,
    ) -> Result<MeshAddresses, SiteError> {
        self.attempt(|s| s.add_device_in(name, new))
    }

    /// Points alias `name` at a machine or an address inside a machine's routes, or removes it with
    /// `None` (design/site.md section 4.2).
    pub fn set_alias(&mut self, name: NodeName, to: Option<AliasTo>) -> Result<(), SiteError> {
        self.attempt(|s| {
            let Some(to) = to else {
                return s
                    .aliases
                    .remove(&name)
                    .map(|_| ())
                    .ok_or_else(|| SiteError::invalid(format!("there is no alias `{name}`")));
            };
            if s.machines.contains_key(&name) || s.devices.contains_key(&name) {
                return Err(SiteError::invalid(format!(
                    "`{name}` is a machine or a device; machines, devices and aliases share names"
                )));
            }
            let target = match to {
                AliasTo::Machine(m) => AliasTarget::Node(s.machine(&m)?.node_id.clone()),
                AliasTo::Address(ip) if s.routed_by(ip).is_some() => AliasTarget::Address(ip),
                AliasTo::Address(ip) => {
                    return Err(SiteError::invalid(format!(
                        "{ip} is inside no route a machine advertises: an alias points at a machine, \
                         or at an address inside what `nett site routes` gives one"
                    )));
                }
            };
            s.aliases.insert(name, target);
            s.check()
        })
    }

    /// Approves the upgrade to `version` (design/release.md section 7, ADR 0027) for `machines`,
    /// and for the Hub when `hub`: the Hub relays that release to them, and upgrades itself.
    pub fn approve_upgrade(
        &mut self,
        version: nett_trust::release::Version,
        machines: &[NodeName],
        hub: bool,
    ) -> Result<(), SiteError> {
        self.attempt(|s| {
            for name in machines {
                let m = s
                    .machines
                    .get_mut(name)
                    .ok_or_else(|| SiteError::invalid(format!("there is no machine `{name}`")))?;
                m.upgrade_to = Some(version);
            }
            if hub {
                s.hub_upgrade_to = Some(version);
            }
            Ok(())
        })
    }

    /// Removes a device: its credential is revoked for good, and the rules that name it are cleaned
    /// up as for a machine.
    pub fn remove_device(&mut self, name: &NodeName) -> Result<(), SiteError> {
        self.attempt(|s| {
            let d = s
                .devices
                .remove(name)
                .ok_or_else(|| SiteError::invalid(format!("there is no device `{name}`")))?;
            s.revoked_credentials.push(RevokedCredential {
                name: name.clone(),
                credential_id: d.credential.id.clone(),
            });
            s.strip(|sel| sel.device() == Some(&d.device_id));
            s.check()
        })
    }

    fn add_device_in(
        &mut self,
        name: NodeName,
        new: NewDevice,
    ) -> Result<MeshAddresses, SiteError> {
        if self.machines.contains_key(&name) || self.devices.contains_key(&name) {
            return Err(SiteError::invalid(format!(
                "`{name}` is already in the site; machines and devices share names"
            )));
        }
        self.name_not_alias(&name)?;
        if self
            .revoked_credentials
            .iter()
            .any(|r| r.credential_id == new.credential_id)
        {
            return Err(SiteError::invalid(
                "the new credential ID was revoked before",
            ));
        }
        let relay = self.relay_for_device(new.relay.as_ref())?;
        if let Some(dns) = &new.dns {
            self.machine(dns)?;
        }
        let addresses = self.allocate()?;
        self.devices.insert(
            name.clone(),
            Device {
                device_id: new.device_id,
                limited: Limited,
                relay,
                credential: Credential {
                    id: new.credential_id,
                    public_key: new.public_key,
                    addresses,
                    signed: None,
                },
            },
        );
        self.check()?;
        if let Some(dns) = new.dns {
            self.allow_in(
                &[name.to_string()],
                &[dns.to_string()],
                vec![PortRange {
                    protocol: Protocol::Udp,
                    first: nett_mesh::dns::PORT,
                    last: nett_mesh::dns::PORT,
                }],
                Some("DNS".to_owned()),
            )?;
        }
        Ok(addresses)
    }

    /// The machine whose relay a new device uses: the one given, the one the other devices use when
    /// they all use one, or the site's only one.
    fn relay_for_device(&self, given: Option<&NodeName>) -> Result<NodeId, SiteError> {
        let in_use: std::collections::BTreeSet<&NodeId> =
            self.devices.values().map(|d| &d.relay).collect();
        let relays: Vec<&Machine> = self
            .machines
            .values()
            .filter(|m| m.relay.is_some())
            .collect();
        let machine = match (given, in_use.first(), relays.as_slice()) {
            (Some(name), _, _) => self.machine(name)?,
            (None, Some(node), _) if in_use.len() == 1 => self
                .by_id(node)
                .ok_or_else(|| SiteError::invalid(format!("node {node} is not in the site")))?,
            (None, None, [only]) => only,
            (None, None, []) => {
                return Err(SiteError::invalid(
                    "devices connect through a relay, and the site has none: \
                     `nett site relay <machine>` runs one on a public machine",
                ));
            }
            (None, _, _) => {
                return Err(SiteError::invalid(
                    "the site has more than one relay; choose the device's with --relay <machine>",
                ));
            }
        };
        if machine.relay.is_none() {
            let name = self
                .name_of(&machine.node_id)
                .map_or_else(|| machine.node_id.to_string(), ToString::to_string);
            return Err(SiteError::invalid(format!(
                "`{name}` runs no relay: `nett site relay {name}` runs one on a public machine"
            )));
        }
        Ok(machine.node_id.clone())
    }

    /// Adds a machine: allocates a node ID and a mesh address. When the same name was removed
    /// before, this is a new machine (design/site.md section 4).
    fn add_in(
        &mut self,
        name: NodeName,
        opts: MachineOptions,
        node_id: NodeId,
    ) -> Result<(), SiteError> {
        if self.machines.contains_key(&name) {
            return Err(SiteError::invalid(format!(
                "`{name}` is already in the site; `nett site set {name}` changes it"
            )));
        }
        if self.devices.contains_key(&name) {
            return Err(SiteError::invalid(format!(
                "`{name}` is a device; machines and devices share names"
            )));
        }
        self.name_not_alias(&name)?;
        if self.revoked.iter().any(|r| r.node_id == node_id) {
            return Err(SiteError::invalid("the new node ID was revoked before"));
        }
        let mesh = self.allocate()?;
        self.machines.insert(
            name,
            Machine {
                node_id,
                reachability: if opts.public {
                    Reachability::Public
                } else {
                    Reachability::DialOnly
                },
                ipv4: opts.ipv4,
                ipv6: opts.ipv6,
                port: opts.port,
                keys: opts.keys,
                enrollment: None,
                learned: Learned::default(),
                mesh,
                relay: None,
                obfs_port: None,
                edge: None,
                routes: Vec::new(),
                serve: Vec::new(),
                policy: None,
                routes_signed: None,
                routes_version: 0,
                upgrade_to: None,
            },
        );
        self.check()
    }

    fn set_in(&mut self, name: &NodeName, change: MachineChange) -> Result<(), SiteError> {
        let m = self.machine_mut(name)?;
        if let Some(r) = change.reachability {
            m.reachability = r;
            if r == Reachability::DialOnly {
                m.ipv4 = None;
                m.ipv6 = None;
                m.port = None;
            }
        }
        if let Some(ipv4) = change.ipv4 {
            m.ipv4 = ipv4;
        }
        if let Some(ipv6) = change.ipv6 {
            m.ipv6 = ipv6;
        }
        if let Some(port) = change.port {
            m.port = port;
        }
        self.check()
    }

    /// Removes a machine: generates an identity revocation, and the parts of rules that reference
    /// it are deleted with it (design/site.md section 4).
    fn remove_in(&mut self, name: &NodeName) -> Result<(), SiteError> {
        let node = self.machine(name)?.node_id.clone();
        if let Some(device) = self.device_through(&node) {
            return Err(SiteError::invalid(format!(
                "device `{device}` connects through the relay on `{name}`; remove it first with \
                 `nett site device remove {device}`"
            )));
        }
        let m = self
            .machines
            .remove(name)
            .ok_or_else(|| SiteError::invalid(format!("there is no machine `{name}`")))?;
        self.revoked.push(Revoked {
            name: name.clone(),
            node_id: m.node_id.clone(),
        });
        self.strip(|s| s.node().is_some_and(|(n, _)| *n == m.node_id));
        // Its aliases go with it (design/site.md section 4.2)
        self.aliases
            .retain(|_, t| *t != AliasTarget::Node(m.node_id.clone()));
        self.check()
    }

    /// Sets a machine's Edge source; `None` removes Edge, and rules referencing it are cleaned up
    /// with it.
    fn set_edge_in(
        &mut self,
        name: &NodeName,
        containers: Option<Vec<IpPrefix>>,
    ) -> Result<(), SiteError> {
        let node = self.machine(name)?.node_id.clone();
        match containers {
            Some(containers) => {
                let existing = self.machine(name)?.edge.as_ref().map(|e| e.addresses);
                let addresses = match existing {
                    Some(a) => a,
                    None => self.allocate()?,
                };
                self.machine_mut(name)?.edge = Some(Edge {
                    containers,
                    addresses,
                });
            }
            None => {
                self.machine_mut(name)?.edge = None;
                self.strip(|s| s.node() == Some((&node, Part::Edge)));
            }
        }
        self.check()
    }

    /// Sets the routes a machine advertises; an empty list removes the advertisement, and rules
    /// referencing it are cleaned up with it.
    fn set_routes_in(&mut self, name: &NodeName, routes: Vec<IpPrefix>) -> Result<(), SiteError> {
        let node = self.machine(name)?.node_id.clone();
        let empty = routes.is_empty();
        self.machine_mut(name)?.routes = routes;
        if empty {
            self.strip(|s| s.node() == Some((&node, Part::Routes)));
        }
        // Aliases to addresses that no route covers go with the routes (design/site.md section 4.2)
        let gone: Vec<NodeName> = self
            .aliases
            .iter()
            .filter(|(_, t)| matches!(t, AliasTarget::Address(ip) if self.routed_by(*ip).is_none()))
            .map(|(n, _)| n.clone())
            .collect();
        for n in gone {
            self.aliases.remove(&n);
        }
        self.check()
    }

    /// Adds an access rule and returns its number.
    fn allow_in(
        &mut self,
        from: &[String],
        to: &[String],
        ports: Vec<PortRange>,
        note: Option<String>,
    ) -> Result<RuleId, SiteError> {
        let resolve = |list: &[String]| -> Result<Vec<Selector>, SiteError> {
            let mut out: Vec<Selector> = Vec::new();
            for text in list {
                let s = self.parse_selector(text)?;
                if !out.contains(&s) {
                    out.push(s);
                }
            }
            Ok(out)
        };
        let rule = Rule {
            from: resolve(from)?,
            to: resolve(to)?,
            ports,
            note,
        };
        let device = |side: &[Selector]| side.iter().any(|s| s.device().is_some());
        if device(&rule.from) && device(&rule.to) {
            return Err(SiteError::invalid(
                "a rule connects a device with machines: two devices do not reach each other",
            ));
        }
        if let Some((id, _)) = self.rules.iter().find(|(_, r)| **r == rule) {
            return Err(SiteError::invalid(format!("rule {id} already allows this")));
        }
        let id = RuleId(self.next_rule);
        self.next_rule = self
            .next_rule
            .checked_add(1)
            .ok_or_else(|| SiteError::invalid("rule counter overflow"))?;
        self.rules.insert(id, rule);
        self.check()?;
        Ok(id)
    }

    fn remove_rule_in(&mut self, id: RuleId) -> Result<(), SiteError> {
        self.rules
            .remove(&id)
            .map(|_| ())
            .ok_or_else(|| SiteError::invalid(format!("there is no rule {id}")))
    }

    fn name_not_alias(&self, name: &NodeName) -> Result<(), SiteError> {
        if self.aliases.contains_key(name) {
            return Err(SiteError::invalid(format!(
                "`{name}` is an alias; remove it first with `nett site alias {name} --none`"
            )));
        }
        Ok(())
    }

    /// `mac`, `edge-vps.edge`, `mac-app.routes`, or a device's name.
    pub fn parse_selector(&self, text: &str) -> Result<Selector, SiteError> {
        if let Ok(name) = text.parse::<NodeName>()
            && let Some(d) = self.devices.get(&name)
        {
            return Ok(Selector::Device(DeviceSelector {
                device: d.device_id.clone(),
            }));
        }
        let (name, part) = if let Some(name) = text.strip_suffix(".edge") {
            (name, Part::Edge)
        } else if let Some(name) = text.strip_suffix(".routes") {
            (name, Part::Routes)
        } else {
            (text, Part::Mesh)
        };
        let name: NodeName = name
            .parse()
            .map_err(|e| SiteError::invalid(format!("`{text}`: {e}")))?;
        let m = self.machine(&name)?;
        match part {
            Part::Edge if m.edge.is_none() => Err(SiteError::invalid(format!(
                "`{text}`: `{name}` runs no Edge; `nett site edge {name} <address>` sets one"
            ))),
            Part::Routes if m.routes.is_empty() => Err(SiteError::invalid(format!(
                "`{text}`: `{name}` advertises no routes; `nett site routes {name} <prefix>` sets them"
            ))),
            _ => Ok(Selector::machine(m.node_id.clone(), part)),
        }
    }

    /// Deletes the matching selectors in a rule; when one side is left empty, the whole rule is
    /// deleted (design/site.md section 5.1).
    fn strip(&mut self, gone: impl Fn(&Selector) -> bool) {
        for rule in self.rules.values_mut() {
            rule.from.retain(|s| !gone(s));
            rule.to.retain(|s| !gone(s));
        }
        self.rules
            .retain(|_, r| !r.from.is_empty() && !r.to.is_empty());
    }

    /// Allocates the next pair of addresses: the `next_host`-th in the mesh prefixes (not
    /// reclaimed, design/mesh.md section 3).
    fn allocate(&mut self) -> Result<MeshAddresses, SiteError> {
        let (IpAddr::V4(v4), IpAddr::V6(v6)) =
            (self.prefixes.ipv4.addr(), self.prefixes.ipv6.addr())
        else {
            return Err(SiteError::invalid(
                "mesh prefixes must be one IPv4 and one IPv6 prefix",
            ));
        };
        let n = self.next_host;
        let addrs = MeshAddresses {
            ipv4: Ipv4Addr::from(u32::from(v4) + n),
            ipv6: Ipv6Addr::from(u128::from(v6) + u128::from(n)),
        };
        if !self.prefixes.ipv4.contains(addrs.ipv4.into()) || addrs.ipv4.is_broadcast() {
            return Err(SiteError::invalid(format!(
                "the IPv4 mesh prefix {} has no addresses left",
                self.prefixes.ipv4
            )));
        }
        self.next_host = n
            .checked_add(1)
            .ok_or_else(|| SiteError::invalid("address counter overflow"))?;
        Ok(addrs)
    }
}
