//! TLS certificate pinning for the Hub and relays. With `forwarding`, the transport also
//! carries WireGuard packets over TLS when UDP is unavailable and handles only
//! ciphertext (design/mesh.md section 5.3). It runs in the nett daemon (ADR 0013).
//!
//! Each TLS relay has a UDP port on this machine's loopback address: WireGuard and the mesh send
//! packets destined for this relay here, and each packet is sent as one binary WebSocket message; in
//! the other direction messages are dispatched by type: relay replies go back to the mesh's port
//! that sent the probe, and the rest go to the WireGuard port. It holds no keys: the connection is
//! authenticated by the first relay probe the mesh sends over it.

pub mod hybrid;
pub mod pin;

#[cfg(any(test, feature = "forwarding"))]
pub mod client;
#[cfg(any(test, feature = "forwarding"))]
pub mod forward;
#[cfg(any(test, feature = "forwarding"))]
mod obfuscated;
#[cfg(any(test, feature = "forwarding"))]
pub mod queue;
#[cfg(any(test, feature = "forwarding"))]
pub mod quic;
#[cfg(any(test, feature = "forwarding"))]
mod standby;

/// Lets the runtime's other tasks run after every 32 datagrams a forwarding loop takes. Waiting for
/// a socket with `readable` and taking from it with the `try_` calls counts nothing against tokio's
/// budget, so a socket that always has more would otherwise keep them from running.
#[cfg(any(test, feature = "forwarding"))]
#[derive(Default)]
pub struct Turn(usize);

#[cfg(any(test, feature = "forwarding"))]
impl Turn {
    const DATAGRAMS: usize = 32;

    /// A receive took `datagrams`; one that took none counts too.
    pub async fn took(&mut self, datagrams: usize) {
        self.0 += datagrams.max(1);
        if self.0 >= Self::DATAGRAMS {
            self.0 = 0;
            tokio::task::yield_now().await;
        }
    }
}

/// Waits until `time`, and forever without one.
#[cfg(any(test, feature = "forwarding"))]
pub(crate) async fn at(time: Option<tokio::time::Instant>) {
    match time {
        Some(time) => tokio::time::sleep_until(time).await,
        None => std::future::pending().await,
    }
}
