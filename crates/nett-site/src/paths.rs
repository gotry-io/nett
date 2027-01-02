//! The paths the user chose for pairs of machines (design/mesh.md section 8.6, design/site.md section
//! 6, ADR 0038). Nothing here is signed: a choice orders paths that all carry the same ciphertext.

use nett_core::name::NodeName;
use nett_mesh::config::{PathChoice, PathTransport, PathWay};
use nett_mesh::path::is_decider;

use crate::SiteError;
use crate::compose::{connections, pair};
use crate::state::{ChosenPath, Machine, State};

impl State {
    /// Chooses the paths between two machines, or leaves them to measurement again with `None`.
    pub fn choose_path(
        &mut self,
        a: &NodeName,
        b: &NodeName,
        choice: Option<PathChoice>,
    ) -> Result<(), SiteError> {
        let (ma, mb) = (self.machine(a)?, self.machine(b)?);
        if ma.node_id == mb.node_id {
            return Err(SiteError::invalid("a path is between two machines"));
        }
        let between = pair(&ma.node_id, &mb.node_id);
        if !connections(self).contains(&between) {
            return Err(SiteError::invalid(format!(
                "`{a}` and `{b}` have no connection: two machines get one from a rule between them, \
                 and a dial-only machine has one to every public machine"
            )));
        }
        if let Some(choice) = &choice {
            self.offers(ma, mb, choice).map_err(SiteError::invalid)?;
        }
        self.path_choices.retain(|c| c.between != between);
        if let Some(choice) = choice {
            self.path_choices.push(ChosenPath { between, choice });
            self.path_choices.sort_by(|x, y| x.between.cmp(&y.between));
        }
        Ok(())
    }

    /// Drops the choices nothing offers any more: the pair has no connection, or the relay or the
    /// port the choice names is gone. A choice left behind would come back into effect unseen.
    pub(crate) fn drop_impossible_choices(&mut self) {
        if self.path_choices.is_empty() {
            return;
        }
        let pairs = connections(self);
        let mut choices = std::mem::take(&mut self.path_choices);
        choices.retain(|c| {
            pairs.contains(&c.between)
                && self
                    .by_id(&c.between.0)
                    .zip(self.by_id(&c.between.1))
                    .is_some_and(|(a, b)| self.offers(a, b, &c.choice).is_ok())
        });
        self.path_choices = choices;
    }

    /// Whether some path between `a` and `b` can match `choice`, judged by what the machines are set
    /// to offer, not by whether it works now; the error says what is missing.
    fn offers(&self, a: &Machine, b: &Machine, choice: &PathChoice) -> Result<(), String> {
        let name = |m: &Machine| self.node_label(&m.node_id);
        let decides = |me: &Machine, peer: &Machine| {
            is_decider(
                &me.node_id,
                me.reachability,
                &peer.node_id,
                peer.reachability,
            )
        };
        // Only the deciding end dials the other's obfuscated port or relay
        let host = if decides(a, b) { b } else { a };
        let obfs = PathTransport::Obfs;
        let relays = |m: &Machine, transport: Option<PathTransport>| {
            m.relay.as_ref().is_some_and(|r| match transport {
                None | Some(PathTransport::Udp) => true,
                Some(PathTransport::Obfs) => r.obfs_port.is_some(),
                Some(PathTransport::Quic) => r.quic_port.is_some(),
                Some(PathTransport::Tls) => r.tls_port.is_some(),
            })
        };
        let usable = |m: &Machine| {
            m.node_id == host.node_id || (m.node_id != a.node_id && m.node_id != b.node_id)
        };
        match (&choice.way, choice.transport) {
            (None, None) => Err("choose a way, a transport or both".to_owned()),
            (Some(PathWay::Direct), Some(PathTransport::Quic)) => Err(
                "QUIC goes through a relay: choose --relay <machine>, or --transport quic alone"
                    .to_owned(),
            ),
            (Some(PathWay::Direct), Some(PathTransport::Tls)) => Err(
                "TLS goes through a relay: choose --relay <machine>, or --transport tls alone"
                    .to_owned(),
            ),
            (Some(PathWay::Direct), Some(t)) if t == obfs && host.obfs_port.is_none() => {
                Err(format!(
                    "`{0}` has no obfuscated port: `nett site set {0} --obfs` gives a public machine \
                     one",
                    name(host)
                ))
            }
            (Some(PathWay::Direct), _) | (None, Some(PathTransport::Udp)) => Ok(()),
            (Some(PathWay::Relay(id)), transport) => {
                let Some(relay) = self.by_id(id) else {
                    return Err(format!("node {id} is not in the site"));
                };
                if !usable(relay) {
                    return Err(format!(
                        "the relay on `{0}` carries this pair only when `{0}` is the one dialed; \
                         choose another relay",
                        name(relay)
                    ));
                }
                if relays(relay, transport) {
                    return Ok(());
                }
                Err(match transport {
                    Some(t) if relay.relay.is_some() => format!(
                        "the relay on `{}` does not offer {}",
                        name(relay),
                        t.label()
                    ),
                    _ => format!("`{}` runs no relay", name(relay)),
                })
            }
            (None, Some(t)) => {
                let direct = t == obfs && host.obfs_port.is_some();
                let relayed = self
                    .machines
                    .values()
                    .any(|m| usable(m) && relays(m, Some(t)));
                if direct || relayed {
                    return Ok(());
                }
                Err(format!(
                    "nothing between `{}` and `{}` offers {}",
                    name(a),
                    name(b),
                    t.label()
                ))
            }
        }
    }
}
