//! Forwarding between loopback ports and obfuscated ports, relays' and peers' (design/obfuscation.md
//! section 2), one task per port. Each packet from the loopback port is wrapped and sent on a socket
//! connected to the obfuscated port; each datagram from there is unwrapped and dispatched as on the
//! TLS transport: replies to probes go to the mesh's port that sent the probe, the rest to
//! WireGuard. What does not unwrap is dropped. The socket is connected, so the system delivers to it
//! only that port's datagrams: nothing here listens on a public address (hard rule 2).

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(target_os = "linux")]
use std::os::fd::AsFd as _;

#[cfg(target_os = "linux")]
use tokio::io::Interest;
use tokio::net::UdpSocket;

use nett_core::time::now_ms;
use nett_core::transport::{MAX_MESSAGE, ObfsTarget, RELAY_PROBE, RELAY_REPLY};
use nett_mesh::obfs::{MAX_DATAGRAM, ObfsKey, ObfsRng, Obfuscator, Salts};
use nett_mesh::probe::{DIRECT_PROBE, DIRECT_REPLY};

/// At most this many datagrams are drained from one socket per wakeup so a burst does not pay
/// reactor overhead per packet and neither side starves the other.
#[cfg(not(target_os = "linux"))]
const BATCH: usize = 64;
/// How long after a burst its memory goes back to the system (hard rule 14).
#[cfg(target_os = "linux")]
const RELEASE: std::time::Duration = std::time::Duration::from_secs(5);

pub(crate) async fn forward(
    target: &ObfsTarget,
    wireguard: SocketAddr,
    interface: Option<u32>,
    local: UdpSocket,
) -> std::io::Result<()> {
    let relay = connected(target.connect, interface).await?;
    for socket in [&local, &relay] {
        nett_mesh::sockbuf::enlarge_receive_buffer(socket);
    }
    #[cfg(target_os = "linux")]
    let (mut recv_batch, mut relay_out, mut local_out) = {
        let gro = nett_mesh::udp_batch::enable_gro(local.as_fd())
            | nett_mesh::udp_batch::enable_gro(relay.as_fd());
        (
            nett_mesh::udp_batch::RecvBatch::with_gro(gro, 4),
            nett_mesh::udp_batch::SendBatch::new(),
            nett_mesh::udp_batch::SendBatch::new(),
        )
    };
    // When the memory of a burst goes back: only Linux receives and sends in large batches
    let mut release: Option<tokio::time::Instant> = None;
    let obfuscator = Obfuscator::new(&ObfsKey::from_bytes(target.key.0), target.padding)
        .map_err(std::io::Error::other)?;
    let mut rng = ObfsRng::new();
    let mut salts = Salts::default();
    let mut turn = crate::Turn::default();
    // The mesh port that sent the probe: replies to probes go back to it
    let mut probe_source: Option<SocketAddr> = None;
    #[cfg(not(target_os = "linux"))]
    let mut buf = vec![0u8; MAX_MESSAGE];
    #[cfg(not(target_os = "linux"))]
    let mut datagram = vec![0u8; MAX_DATAGRAM];
    let mut wire = Vec::with_capacity(MAX_DATAGRAM);
    let mut plain = Vec::with_capacity(MAX_MESSAGE);
    tracing::info!(to = %target.connect, listen = %target.listen, "obfuscated transport ready");
    loop {
        tokio::select! {
            () = crate::at(release), if release.is_some() => {
                release = None;
                #[cfg(target_os = "linux")]
                {
                    recv_batch.release();
                    relay_out.release();
                    local_out.release();
                }
            }
            ready = local.readable() => {
                ready?;
                #[cfg(target_os = "linux")]
                {
                    match local.try_io(Interest::READABLE, || recv_batch.recv(local.as_fd())) {
                        Ok(n) => {
                            for i in 0..n {
                                let Some((pkt, from)) = recv_batch.get(i) else { continue };
                                // Forward only packets sent by this machine
                                if !from.ip().is_loopback() || pkt.is_empty() {
                                    continue;
                                }
                                if matches!(pkt[0], RELAY_PROBE | DIRECT_PROBE) {
                                    probe_source = Some(from);
                                }
                                if obfuscator.wrap(&mut rng, now_ms, pkt, &mut wire).is_ok() {
                                    relay_out.push(target.connect, &wire);
                                }
                            }
                            relay_out.flush(relay.as_fd());
                            if n > 1 && release.is_none() {
                                release = Some(tokio::time::Instant::now() + RELEASE);
                            }
                            turn.took(n).await;
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                        Err(e) => return Err(e),
                    }
                }
                #[cfg(not(target_os = "linux"))]
                for _ in 0..BATCH {
                    let (len, from) = match local.try_recv_from(&mut buf) {
                        Ok(got) => got,
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(e) => return Err(e),
                    };
                    // Forward only packets sent by this machine
                    if !from.ip().is_loopback() || len == 0 {
                        continue;
                    }
                    if matches!(buf[0], RELAY_PROBE | DIRECT_PROBE) {
                        probe_source = Some(from);
                    }
                    // A packet that cannot go out now is dropped, as UDP would drop it
                    if obfuscator.wrap(&mut rng, now_ms, &buf[..len], &mut wire).is_ok() {
                        drop(relay.try_send(&wire));
                    }
                }
                #[cfg(not(target_os = "linux"))]
                turn.took(BATCH).await;
            }
            ready = relay.readable() => {
                ready?;
                #[cfg(target_os = "linux")]
                {
                    match relay.try_io(Interest::READABLE, || recv_batch.recv(relay.as_fd())) {
                        Ok(n) => {
                            for i in 0..n {
                                let Some((pkt, _)) = recv_batch.get(i) else { continue };
                                if obfuscator.unwrap(now_ms, &mut salts, pkt, &mut plain).is_err() {
                                    continue;
                                }
                                let reply = matches!(plain.first(), Some(&(RELAY_REPLY | DIRECT_REPLY)));
                                let to = if reply { probe_source } else { Some(wireguard) };
                                if let Some(to) = to {
                                    local_out.push(to, &plain);
                                }
                            }
                            local_out.flush(local.as_fd());
                            if n > 1 && release.is_none() {
                                release = Some(tokio::time::Instant::now() + RELEASE);
                            }
                            turn.took(n).await;
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                        // An ICMP error on the connected socket surfaces as a failed receive
                        Err(_) => {}
                    }
                }
                #[cfg(not(target_os = "linux"))]
                for _ in 0..BATCH {
                    // An ICMP error on the connected socket surfaces as a failed receive
                    let len = match relay.try_recv(&mut datagram) {
                        Ok(len) => len,
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(_) => continue,
                    };
                    if obfuscator.unwrap(now_ms, &mut salts, &datagram[..len], &mut plain).is_err() {
                        continue;
                    }
                    let reply = matches!(plain.first(), Some(&(RELAY_REPLY | DIRECT_REPLY)));
                    let to = if reply { probe_source } else { Some(wireguard) };
                    if let Some(to) = to {
                        drop(local.try_send_to(&plain, to));
                    }
                }
                #[cfg(not(target_os = "linux"))]
                turn.took(BATCH).await;
            }
        }
    }
}

/// A UDP socket connected to the relay, bound to `interface` when the mesh names one (design/
/// userspace.md section 6.2).
async fn connected(relay: SocketAddr, interface: Option<u32>) -> std::io::Result<UdpSocket> {
    let any: SocketAddr = if relay.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let socket = std::net::UdpSocket::bind(any)?;
    if let Some(index) = interface {
        bind_to_interface(&socket, index, relay.is_ipv6())?;
    }
    socket.set_nonblocking(true)?;
    let socket = UdpSocket::from_std(socket)?;
    socket.connect(relay).await?;
    Ok(socket)
}

#[cfg(target_os = "macos")]
pub(crate) fn bind_to_interface(
    socket: &std::net::UdpSocket,
    index: u32,
    v6: bool,
) -> std::io::Result<()> {
    use std::os::fd::AsFd as _;
    nett_mesh::macos::bind_to_interface(socket.as_fd(), index, v6)
}

/// Only the macOS mesh names an interface.
#[cfg(not(target_os = "macos"))]
pub(crate) fn bind_to_interface(
    _socket: &std::net::UdpSocket,
    _index: u32,
    _v6: bool,
) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "binding a socket to an interface is only done on macOS",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::forward::Target;
    use nett_core::transport::{ObfsKeyBytes, ObfsPadding};
    use nett_mesh::loopback::LoopbackPorts;
    use std::sync::Arc;
    use std::time::Duration;

    fn free_loopback_port() -> SocketAddr {
        std::net::UdpSocket::bind("127.0.0.1:0")
            .and_then(|s| s.local_addr())
            .expect("a free port")
    }

    /// What WireGuard sends to a loopback port the mesh opened ahead reaches the obfuscated port once
    /// the transport serves it, so the first handshake of a new path is not lost while the transport
    /// starts (design/mesh.md section 5.3).
    #[tokio::test]
    async fn a_packet_sent_before_the_transport_starts_is_not_lost() {
        let key = [9u8; 32];
        let padding = ObfsPadding { min: 8, max: 64 };
        let relay = UdpSocket::bind("127.0.0.1:0").await.expect("relay");
        let wireguard = UdpSocket::bind("127.0.0.1:0").await.expect("wireguard");
        let target = ObfsTarget {
            listen: free_loopback_port(),
            connect: relay.local_addr().expect("addr"),
            key: ObfsKeyBytes(key),
            padding,
        };
        let ports = Arc::new(LoopbackPorts::default());
        ports.prepare(&[target.listen]);
        let mut handshake = vec![1u8, 0, 0, 0];
        handshake.resize(148, 0x55);
        wireguard
            .send_to(&handshake, target.listen)
            .await
            .expect("sent before the transport runs");
        let wg_addr = wireguard.local_addr().expect("addr");
        let task = tokio::spawn(Target::Obfs(target).run(wg_addr, None, ports));
        let mut buf = vec![0u8; MAX_DATAGRAM];
        let (len, _) = tokio::time::timeout(Duration::from_secs(2), relay.recv_from(&mut buf))
            .await
            .expect("in time")
            .expect("relay receives");
        let o = Obfuscator::new(&ObfsKey::from_bytes(key), padding).expect("padding");
        let mut plain = Vec::new();
        o.unwrap(now_ms, &mut Salts::default(), &buf[..len], &mut plain)
            .expect("unwraps");
        assert_eq!(plain, handshake);
        task.abort();
    }

    /// Packets from the loopback port reach the relay wrapped, the relay's datagrams reach
    /// WireGuard unwrapped, a relay reply goes back to the port that sent the probe, and neither a
    /// datagram from anywhere but the relay nor one that does not unwrap reaches WireGuard.
    #[tokio::test]
    async fn packets_cross_wrapped_and_only_the_relay_is_heard() {
        let key = [9u8; 32];
        let padding = ObfsPadding { min: 8, max: 64 };
        let relay = UdpSocket::bind("127.0.0.1:0").await.expect("relay");
        let wireguard = UdpSocket::bind("127.0.0.1:0").await.expect("wireguard");
        let mesh = UdpSocket::bind("127.0.0.1:0").await.expect("mesh");
        let target = ObfsTarget {
            listen: free_loopback_port(),
            connect: relay.local_addr().expect("addr"),
            key: ObfsKeyBytes(key),
            padding,
        };
        let listen = target.listen;
        let wg_addr = wireguard.local_addr().expect("addr");
        let task = tokio::spawn(Target::Obfs(target).run(wg_addr, None, Arc::default()));
        tokio::time::sleep(Duration::from_millis(100)).await;

        let o = Obfuscator::new(&ObfsKey::from_bytes(key), padding).expect("padding");
        let mut rng = ObfsRng::new();
        let mut salts = Salts::default();
        let mut buf = vec![0u8; MAX_DATAGRAM];
        let within = Duration::from_secs(2);
        let quiet = Duration::from_millis(300);

        // WireGuard's data, wrapped on the way to the relay
        let mut data = vec![4u8, 0, 0, 0];
        data.resize(96, 0x33);
        wireguard.send_to(&data, listen).await.expect("send");
        let (len, from) = tokio::time::timeout(within, relay.recv_from(&mut buf))
            .await
            .expect("in time")
            .expect("relay receives");
        let mut plain = Vec::new();
        o.unwrap(now_ms, &mut salts, &buf[..len], &mut plain)
            .expect("unwraps");
        assert_eq!(plain, data);
        let member = from;

        // A probe from the mesh's port, of a relay or of a peer's own port: the reply goes back to
        // that port
        let mut wire = Vec::new();
        for (probe, reply) in [(RELAY_PROBE, RELAY_REPLY), (DIRECT_PROBE, DIRECT_REPLY)] {
            mesh.send_to(&[probe, 1, 2, 3], listen)
                .await
                .expect("probe");
            tokio::time::timeout(within, relay.recv_from(&mut buf))
                .await
                .expect("in time")
                .expect("relay receives the probe");
            o.wrap(&mut rng, now_ms, &[reply, 4, 5, 6], &mut wire)
                .expect("wrap");
            relay.send_to(&wire, member).await.expect("reply");
            let (len, _) = tokio::time::timeout(within, mesh.recv_from(&mut buf))
                .await
                .expect("in time")
                .expect("mesh gets the reply");
            assert_eq!(buf[..len], [reply, 4, 5, 6]);
        }

        // The relay's handshake reaches WireGuard as WireGuard sent it
        let mut handshake = vec![2u8, 0, 0, 0];
        handshake.resize(92, 0x44);
        o.wrap(&mut rng, now_ms, &handshake, &mut wire)
            .expect("wrap");
        relay.send_to(&wire, member).await.expect("handshake");
        let (len, _) = tokio::time::timeout(within, wireguard.recv_from(&mut buf))
            .await
            .expect("in time")
            .expect("wireguard gets it");
        assert_eq!(buf[..len], handshake[..]);

        // Neither another sender nor garbage from the relay reaches WireGuard
        let stranger = UdpSocket::bind("127.0.0.1:0").await.expect("stranger");
        o.wrap(&mut rng, now_ms, &handshake, &mut wire)
            .expect("wrap");
        stranger.send_to(&wire, member).await.expect("send");
        relay.send_to(&[0u8; 80], member).await.expect("garbage");
        assert!(
            tokio::time::timeout(quiet, wireguard.recv_from(&mut buf))
                .await
                .is_err(),
            "nothing but the relay's wrapped datagrams reaches WireGuard"
        );
        task.abort();
    }
}
