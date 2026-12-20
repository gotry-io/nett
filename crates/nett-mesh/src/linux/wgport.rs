//! Sends the mesh's own messages with the in-kernel WireGuard port as the source port (design/mesh.md section 7.1),
//! going through WireGuard's own NAT mapping. Reception is by nftables rules that copy only these
//! messages ([`super::nft`]).
//!
//! Sending uses an `IPPROTO_RAW` raw socket with the IP header constructed by hand: this kind of socket
//! can only send, and the kernel does not copy received packets to it; a raw socket for `IPPROTO_UDP`
//! would receive a copy of every incoming UDP packet, and even if never read it would slow down
//! WireGuard's receive path.
//! A packet longer than the path's MTU is fragmented here, as the kernel does not fragment what a raw
//! socket sends: a key request (design/mesh.md section 4.3) is as long as a full data packet, and
//! WireGuard's data packets pass fragmented on the same paths.
//! Sent packets pass through connection tracking and NAT as usual. Requires `CAP_NET_RAW`.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};
use std::os::fd::{AsFd as _, OwnedFd};

use ring::rand::{SecureRandom as _, SystemRandom};
use rustix::net::{
    AddressFamily, SendFlags, SocketFlags, SocketType, ipproto, sendto, socket_with,
};

const IPV4_HEADER_LEN: usize = 20;
const IPV6_HEADER_LEN: usize = 40;
const FRAGMENT_HEADER_LEN: usize = 8;
const UDP_HEADER_LEN: usize = 8;
const NEXT_HEADER_FRAGMENT: u8 = 44;
const IPPROTO_UDP: u8 = 17;
const TTL: u8 = 64;

pub struct WgPort {
    port: u16,
    v4: OwnedFd,
    v6: OwnedFd,
}

fn raw_socket(family: AddressFamily) -> io::Result<OwnedFd> {
    Ok(socket_with(
        family,
        SocketType::RAW,
        SocketFlags::CLOEXEC,
        Some(ipproto::RAW),
    )?)
}

impl WgPort {
    pub fn open(port: u16) -> io::Result<Self> {
        Ok(Self {
            port,
            v4: raw_socket(AddressFamily::INET)?,
            v6: raw_socket(AddressFamily::INET6)?,
        })
    }

    /// Sends a UDP packet with the WireGuard port as the source port.
    pub fn send(&self, to: SocketAddr, payload: &[u8]) -> io::Result<()> {
        let route = route_to(to)?;
        let udp = udp_packet(route.source, to, self.port, payload);
        match (route.source, to.ip()) {
            (IpAddr::V4(s), IpAddr::V4(d)) => {
                for packet in ipv4_packets(s, d, &udp, route.mtu, random_id()) {
                    let to = SocketAddrV4::new(d, 0);
                    sendto(&self.v4, &packet, SendFlags::empty(), &to)?;
                }
            }
            (IpAddr::V6(s), IpAddr::V6(d)) => {
                for packet in ipv6_packets(s, d, &udp, route.mtu, random_id()) {
                    let to = SocketAddrV6::new(d, 0, 0, 0);
                    sendto(&self.v6, &packet, SendFlags::empty(), &to)?;
                }
            }
            _ => {
                return Err(io::Error::other(
                    "source and destination address families differ",
                ));
            }
        }
        Ok(())
    }
}

/// The UDP packet in one IPv4 packet, or in fragments that share `id` when it is longer than `mtu`. The
/// header checksum is left at 0, to be filled in by the kernel.
fn ipv4_packets(src: Ipv4Addr, dst: Ipv4Addr, udp: &[u8], mtu: usize, id: u32) -> Vec<Vec<u8>> {
    const MORE_FRAGMENTS: u16 = 0x2000;
    let whole = IPV4_HEADER_LEN + udp.len() <= mtu;
    // As WireGuard's own packets, it may be fragmented by a router on the way
    let [_, _, a, b] = id.to_be_bytes();
    let id = u16::from_be_bytes([a, b]).max(1);
    chunks(udp, mtu.saturating_sub(IPV4_HEADER_LEN), whole)
        .map(|(offset, chunk)| {
            let total = u16::try_from(IPV4_HEADER_LEN + chunk.len()).unwrap_or(u16::MAX);
            let last = offset + chunk.len() == udp.len();
            let flags =
                u16::try_from(offset / 8).unwrap_or(0) | if last { 0 } else { MORE_FRAGMENTS };
            let mut p = Vec::with_capacity(IPV4_HEADER_LEN + chunk.len());
            p.extend_from_slice(&[0x45, 0]);
            p.extend_from_slice(&total.to_be_bytes());
            p.extend_from_slice(&id.to_be_bytes());
            p.extend_from_slice(&flags.to_be_bytes());
            p.extend_from_slice(&[TTL, IPPROTO_UDP, 0, 0]);
            p.extend_from_slice(&src.octets());
            p.extend_from_slice(&dst.octets());
            p.extend_from_slice(chunk);
            p
        })
        .collect()
}

/// The UDP packet in one IPv6 packet, or in fragments that share `id` when it is longer than `mtu`.
fn ipv6_packets(src: Ipv6Addr, dst: Ipv6Addr, udp: &[u8], mtu: usize, id: u32) -> Vec<Vec<u8>> {
    let whole = IPV6_HEADER_LEN + udp.len() <= mtu;
    let room = mtu.saturating_sub(IPV6_HEADER_LEN + FRAGMENT_HEADER_LEN);
    chunks(udp, room, whole)
        .map(|(offset, chunk)| {
            let extra = if whole { 0 } else { FRAGMENT_HEADER_LEN };
            let len = u16::try_from(extra + chunk.len()).unwrap_or(u16::MAX);
            let next = if whole {
                IPPROTO_UDP
            } else {
                NEXT_HEADER_FRAGMENT
            };
            let mut p = Vec::with_capacity(IPV6_HEADER_LEN + extra + chunk.len());
            p.extend_from_slice(&[0x60, 0, 0, 0]);
            p.extend_from_slice(&len.to_be_bytes());
            p.extend_from_slice(&[next, TTL]);
            p.extend_from_slice(&src.octets());
            p.extend_from_slice(&dst.octets());
            if !whole {
                let more = u16::from(offset + chunk.len() != udp.len());
                // The offset counts in units of 8 bytes, in the field's upper 13 bits
                let field = u16::try_from(offset).unwrap_or(0) | more;
                p.extend_from_slice(&[IPPROTO_UDP, 0]);
                p.extend_from_slice(&field.to_be_bytes());
                p.extend_from_slice(&id.to_be_bytes());
            }
            p.extend_from_slice(chunk);
            p
        })
        .collect()
}

/// `udp` whole, or in pieces of at most `room` bytes with their offsets; every piece but the last is a
/// multiple of 8 bytes long, as a fragment's offset counts.
fn chunks(udp: &[u8], room: usize, whole: bool) -> impl Iterator<Item = (usize, &[u8])> {
    let size = if whole {
        udp.len().max(1)
    } else {
        (room & !7).max(8)
    };
    udp.chunks(size)
        .enumerate()
        .map(move |(i, chunk)| (i * size, chunk))
}

fn random_id() -> u32 {
    let mut b = [0u8; 4];
    // Without random numbers the fragments of two packets may mix; their checksums then fail
    let _ = SystemRandom::new().fill(&mut b);
    u32::from_be_bytes(b)
}

/// How the kernel sends to an address: with the source address and the MTU WireGuard's own packets
/// have there.
struct PathTo {
    source: IpAddr,
    mtu: usize,
}

fn route_to(to: SocketAddr) -> io::Result<PathTo> {
    let bind: SocketAddr = match to {
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    let probe = UdpSocket::bind(bind)?;
    probe.connect(to)?;
    Ok(PathTo {
        source: probe.local_addr()?.ip(),
        mtu: super::sys::path_mtu(probe.as_fd(), to.is_ipv6())?,
    })
}

/// UDP header plus payload, with the checksum computed over the pseudo-header (IPv6 requires a checksum).
fn udp_packet(src: IpAddr, dst: SocketAddr, sport: u16, payload: &[u8]) -> Vec<u8> {
    let len = UDP_HEADER_LEN + payload.len();
    let len16 = u16::try_from(len).unwrap_or(u16::MAX);
    let mut packet = Vec::with_capacity(len);
    packet.extend_from_slice(&sport.to_be_bytes());
    packet.extend_from_slice(&dst.port().to_be_bytes());
    packet.extend_from_slice(&len16.to_be_bytes());
    packet.extend_from_slice(&[0, 0]);
    packet.extend_from_slice(payload);

    let mut pseudo = Vec::with_capacity(40);
    match (src, dst.ip()) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            pseudo.extend_from_slice(&s.octets());
            pseudo.extend_from_slice(&d.octets());
            pseudo.extend_from_slice(&[0, IPPROTO_UDP]);
            pseudo.extend_from_slice(&len16.to_be_bytes());
        }
        (s, d) => {
            let v6 = |ip: IpAddr| match ip {
                IpAddr::V6(a) => a.octets(),
                IpAddr::V4(a) => a.to_ipv6_mapped().octets(),
            };
            pseudo.extend_from_slice(&v6(s));
            pseudo.extend_from_slice(&v6(d));
            pseudo.extend_from_slice(&u32::try_from(len).unwrap_or(u32::MAX).to_be_bytes());
            pseudo.extend_from_slice(&[0, 0, 0, IPPROTO_UDP]);
        }
    }
    let sum = checksum(&[&pseudo, &packet]);
    // A checksum of 0 means "no checksum"; when the computed value is 0 it is written as 0xffff
    let sum = if sum == 0 { 0xffff } else { sum };
    packet[6..8].copy_from_slice(&sum.to_be_bytes());
    packet
}

fn checksum(parts: &[&[u8]]) -> u16 {
    let mut sum: u32 = 0;
    for part in parts {
        let (pairs, rest) = part.as_chunks::<2>();
        for c in pairs {
            sum += u32::from(u16::from_be_bytes(*c));
        }
        if let [last] = rest {
            sum += u32::from(*last) << 8;
        }
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(u16::try_from(sum).unwrap_or(u16::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_checksum_verifies() {
        let src: IpAddr = "198.51.100.1".parse().expect("ip");
        let dst: SocketAddr = "198.51.100.2:41820".parse().expect("addr");
        let packet = udp_packet(src, dst, 41820, &[0x82; 64]);
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&[198, 51, 100, 1, 198, 51, 100, 2, 0, 17]);
        pseudo.extend_from_slice(&u16::try_from(packet.len()).expect("len").to_be_bytes());
        // Recompute with the checksum included: a result of 0 means the checksum is correct
        assert_eq!(checksum(&[&pseudo, &packet]), 0);
    }

    const V4: [Ipv4Addr; 2] = [Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2)];

    #[test]
    fn ip_headers_carry_lengths_and_protocol() {
        let udp = vec![0u8; 72];
        let v4 = ipv4_packets(V4[0], V4[1], &udp, 1500, 7);
        assert_eq!(v4.len(), 1);
        let v4 = &v4[0];
        assert_eq!(
            (v4[0], u16::from_be_bytes([v4[2], v4[3]]), v4[9]),
            (0x45, 92, 17)
        );
        assert_eq!(v4[6..8], [0, 0], "not a fragment, and may be fragmented");
        let v6 = ipv6_packets(Ipv6Addr::LOCALHOST, Ipv6Addr::LOCALHOST, &udp, 1500, 7);
        assert_eq!(v6.len(), 1);
        let v6 = &v6[0];
        assert_eq!(
            (v6[0] >> 4, u16::from_be_bytes([v6[4], v6[5]]), v6[6]),
            (6, 72, 17)
        );
    }

    /// The fragments of a key request on a path of a small MTU: each fits, and together, at the
    /// offsets they name, they are the packet.
    #[test]
    fn a_packet_longer_than_the_mtu_goes_in_fragments() {
        let udp: Vec<u8> = (0..1292u32).map(|i| (i * 31 % 251) as u8).collect();
        for mtu in [1280, 1000, 576] {
            let v4 = ipv4_packets(V4[0], V4[1], &udp, mtu, 0x1_0000);
            let mut together = vec![0u8; udp.len()];
            for (i, p) in v4.iter().enumerate() {
                assert!(p.len() <= mtu);
                assert_eq!(usize::from(u16::from_be_bytes([p[2], p[3]])), p.len());
                assert_ne!(
                    p[4..6],
                    [0, 0],
                    "the kernel would choose one for each fragment"
                );
                let field = u16::from_be_bytes([p[6], p[7]]);
                assert_eq!(field & 0x2000 != 0, i + 1 < v4.len());
                let at = usize::from(field & 0x1fff) * 8;
                together[at..at + p.len() - 20].copy_from_slice(&p[20..]);
            }
            assert!(v4.len() > 1);
            assert_eq!(together, udp);

            let v6 = ipv6_packets(Ipv6Addr::LOCALHOST, Ipv6Addr::LOCALHOST, &udp, mtu, 9);
            let mut together = vec![0u8; udp.len()];
            for (i, p) in v6.iter().enumerate() {
                assert!(p.len() <= mtu);
                assert_eq!(usize::from(u16::from_be_bytes([p[4], p[5]])), p.len() - 40);
                assert_eq!((p[6], p[40], &p[44..48]), (44, 17, &[0, 0, 0, 9][..]));
                let field = u16::from_be_bytes([p[42], p[43]]);
                assert_eq!(field & 1 != 0, i + 1 < v6.len());
                let at = usize::from(field & 0xfff8);
                together[at..at + p.len() - 48].copy_from_slice(&p[48..]);
            }
            assert!(v6.len() > 1);
            assert_eq!(together, udp);
        }
    }
}
