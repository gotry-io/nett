//! The mesh's own messages on the WireGuard port, as the data planes tell them from WireGuard's.

use crate::kex::{KEY_REQUEST, KEY_RESPONSE, KeyHeader};
use crate::probe::{
    DIRECT_PROBE, DIRECT_REPLY, OUTER_LEN, RELAY_REPLY, THROUGH_PROBE, THROUGH_REPLY,
};

/// The mesh's messages that arrive on the WireGuard port (design/mesh.md section 7.1): a peer's direct
/// probe, the replies to this machine's direct and UDP relay probes, through probes and replies, which a
/// relay forwards there over UDP or the TLS transport hands there from TLS, and key requests and
/// responses, which come either way (section 4.3).
pub const WG_PORT_MESSAGES: [u8; 7] = [
    DIRECT_PROBE,
    DIRECT_REPLY,
    RELAY_REPLY,
    THROUGH_PROBE,
    THROUGH_REPLY,
    KEY_REQUEST,
    KEY_RESPONSE,
];

/// Whether `data`, whose first byte is one of [`WG_PORT_MESSAGES`], has the length of that message.
pub fn has_message_length(data: &[u8]) -> bool {
    match data.first() {
        Some(&(KEY_REQUEST | KEY_RESPONSE)) => KeyHeader::peek(data).is_some(),
        _ => data.len() == OUTER_LEN,
    }
}
