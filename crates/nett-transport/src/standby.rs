//! Shared standby-connection timing, failure-warning throttling, and pre-authentication packet
//! holding used by both the TLS (`forward`) and QUIC (`quic`) relay transports.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use nett_core::transport::RELAY_PROBE;

use crate::queue::SEND_QUEUE;

/// Keepalive interval on standby TLS and QUIC relay connections (design/mesh.md section 5.3).
pub const KEEPALIVE: Duration = Duration::from_secs(25);
/// Connections to a relay start at most this often: one that closes after it ran for longer, as
/// when a reverse proxy in front of the relay reloads, is replaced with the next packet, and one
/// that failed is tried again no sooner.
pub(crate) const RECONNECT_DELAY: Duration = Duration::from_secs(1);
/// While a relay keeps failing for the same reason, the failure is logged again at warn this long
/// after it last was.
pub(crate) const REPEAT_WARNING: Duration = Duration::from_secs(600);
/// Number of packets held before the connection is authenticated: they go to the connection's send
/// queue, which keeps as many.
const MAX_HELD: usize = SEND_QUEUE;
/// How long a packet is worth holding: the mesh counts a probe as lost after 10 seconds and sends
/// a key request anew, WireGuard its handshake after 5, and a relay takes no probe older than 30
/// (design/mesh.md section 7.2).
pub(crate) const HELD_FOR: Duration = Duration::from_secs(10);
/// A connection is replaced when nothing has come back on it for this long after a ping or probe,
/// or while it takes nothing more.
pub(crate) const ANSWER_TIMEOUT: Duration = Duration::from_secs(15);

/// The attempts to connect to one relay that failed since it was last connected. The mesh's probes
/// of the relay pace the attempts, every second while it looks for a path (design/mesh.md section
/// 7), so a relay that keeps failing for one reason is logged at warn when that reason appears and
/// again every [`REPEAT_WARNING`], and each attempt at debug.
#[derive(Debug, Default)]
pub(crate) struct Failures {
    /// The reason last logged at warn, and when.
    warned: Option<(String, Instant)>,
    /// Failed attempts since that warning.
    since_warning: u32,
    /// Failed attempts since the last connection.
    total: u32,
}

impl Failures {
    /// Records an attempt that failed for `reason`; when it is to be logged at warn, returns the
    /// attempts that failed since the warning before it, this one included.
    pub(crate) fn failed(&mut self, reason: &str, now: Instant) -> Option<u32> {
        self.total = self.total.saturating_add(1);
        self.since_warning = self.since_warning.saturating_add(1);
        let due = self.warned.as_ref().is_none_or(|(last, at)| {
            last != reason || now.saturating_duration_since(*at) >= REPEAT_WARNING
        });
        if !due {
            return None;
        }
        self.warned = Some((reason.to_owned(), now));
        Some(std::mem::take(&mut self.since_warning))
    }

    /// A connection was made: returns how many attempts failed before it, and starts over.
    pub(crate) fn connected(&mut self) -> u32 {
        std::mem::take(self).total
    }
}

/// The packets waiting for a connection, in arrival order.
#[derive(Default)]
pub(crate) struct Held(pub(crate) VecDeque<(Instant, Vec<u8>)>);

impl Held {
    pub(crate) fn push(&mut self, data: Vec<u8>, now: Instant) {
        self.expire(now);
        if self.0.len() >= MAX_HELD {
            self.0.pop_front();
        }
        self.0.push_back((now, data));
    }

    /// The oldest relay probe still worth sending.
    pub(crate) fn take_probe(&mut self, now: Instant) -> Option<Vec<u8>> {
        self.expire(now);
        let probe = self
            .0
            .iter()
            .position(|(_, d)| d.first() == Some(&RELAY_PROBE))?;
        self.0.remove(probe).map(|(_, data)| data)
    }

    pub(crate) fn drain_valid(&mut self, now: Instant) -> impl Iterator<Item = Vec<u8>> + '_ {
        self.expire(now);
        self.0.drain(..).map(|(_, data)| data)
    }

    pub(crate) fn expire(&mut self, now: Instant) {
        self.0
            .retain(|(at, _)| now.saturating_duration_since(*at) < HELD_FOR);
    }
}
