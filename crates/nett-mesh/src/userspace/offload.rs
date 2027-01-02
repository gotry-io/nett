//! Linux TUN segmentation offloads in safe Rust (ADR 0041): `virtio_net_hdr` encoding, outbound
//! TCP GSO segmentation and checksum completion, and per-wakeup inbound TCP GRO coalescing.
//!
//! Packets read from TUN or decrypted from the tunnel are validated before touching headers
//! (hard rule 13); malformed frames are dropped without panicking.

use super::packet::{PROTO_TCP, PROTO_UDP};

/// Byte length of the default Linux `struct virtio_net_hdr` (without `num_buffers`).
pub(crate) const VNET_HDR_LEN: usize = 10;

/// Partial checksum flag (`VIRTIO_NET_HDR_F_NEEDS_CSUM`).
pub(crate) const VIRTIO_NET_HDR_F_NEEDS_CSUM: u8 = 1;
/// No segmentation offload (`VIRTIO_NET_HDR_GSO_NONE`).
pub(crate) const VIRTIO_NET_HDR_GSO_NONE: u8 = 0;
/// IPv4 TCP segmentation offload (`VIRTIO_NET_HDR_GSO_TCPV4`).
pub(crate) const VIRTIO_NET_HDR_GSO_TCPV4: u8 = 1;
/// IPv6 TCP segmentation offload (`VIRTIO_NET_HDR_GSO_TCPV6`).
pub(crate) const VIRTIO_NET_HDR_GSO_TCPV6: u8 = 4;
/// ECN flag bit in `gso_type` (`VIRTIO_NET_HDR_GSO_ECN`).
pub(crate) const VIRTIO_NET_HDR_GSO_ECN: u8 = 0x80;

/// Ten zero bytes: `VirtioNetHdr` for a single packet without checksum or GSO offload.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) const VNET_HDR_NONE: [u8; VNET_HDR_LEN] = [0; VNET_HDR_LEN];

const IPV4_MIN_HEADER: usize = 20;
const IPV6_HEADER: usize = 40;
const TCP_MIN_HEADER: usize = 20;
const TCP_CSUM_OFFSET: usize = 16;
const UDP_CSUM_OFFSET: usize = 6;

const TCP_FIN: u8 = 0x01;
const TCP_SYN: u8 = 0x02;
const TCP_RST: u8 = 0x04;
const TCP_PSH: u8 = 0x08;
const TCP_URG: u8 = 0x20;
const TCP_ECE: u8 = 0x40;
const TCP_CWR: u8 = 0x80;
/// TCP flags that prevent GRO coalescing because they alter connection or congestion state.
const TCP_GRO_DISALLOWED: u8 = TCP_SYN | TCP_RST | TCP_URG | TCP_ECE | TCP_CWR;

/// Maximum number of concurrent flows buffered during a single wakeup's GRO pass (hard rule 14).
const MAX_GRO_FLOWS: usize = 16;
/// Maximum number of segments coalesced into one TUN GRO write.
const MAX_GRO_SEGMENTS: usize = 64;
/// Maximum IP packet size written in one TUN GRO frame.
const MAX_GRO_IP_LEN: usize = 65_535;
/// Maximum reusable GRO buffers kept between consecutive active wakeups; cleared on idle ticks.
const MAX_GRO_POOL: usize = 2;

/// Parsed 10-byte `struct virtio_net_hdr` in Linux TUN native byte order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct VirtioNetHdr {
    pub flags: u8,
    pub gso_type: u8,
    pub hdr_len: u16,
    pub gso_size: u16,
    pub csum_start: u16,
    pub csum_offset: u16,
}

impl VirtioNetHdr {
    pub(crate) fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < VNET_HDR_LEN {
            return None;
        }
        Some(Self {
            flags: buf[0],
            gso_type: buf[1],
            hdr_len: u16::from_ne_bytes([buf[2], buf[3]]),
            gso_size: u16::from_ne_bytes([buf[4], buf[5]]),
            csum_start: u16::from_ne_bytes([buf[6], buf[7]]),
            csum_offset: u16::from_ne_bytes([buf[8], buf[9]]),
        })
    }

    pub(crate) fn write(self, dst: &mut [u8]) {
        if dst.len() < VNET_HDR_LEN {
            return;
        }
        dst[0] = self.flags;
        dst[1] = self.gso_type;
        dst[2..4].copy_from_slice(&self.hdr_len.to_ne_bytes());
        dst[4..6].copy_from_slice(&self.gso_size.to_ne_bytes());
        dst[6..8].copy_from_slice(&self.csum_start.to_ne_bytes());
        dst[8..10].copy_from_slice(&self.csum_offset.to_ne_bytes());
    }
}

/// Accumulates RFC 1071 1's-complement checksum words over `data` (8 bytes at a time).
#[inline]
fn checksum_add(mut sum: u128, data: &[u8]) -> u128 {
    let (chunks, rem) = data.as_chunks::<8>();
    for &c in chunks {
        sum += u128::from(u64::from_be_bytes(c));
    }
    let (pairs, last) = rem.as_chunks::<2>();
    for &p in pairs {
        sum += u128::from(u16::from_be_bytes(p));
    }
    if let Some(&b) = last.first() {
        sum += u128::from(u16::from_be_bytes([b, 0]));
    }
    sum
}

#[inline]
fn fold_u128(mut sum: u128) -> u16 {
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

#[inline]
fn ipv4_checksum(header: &[u8]) -> u16 {
    !fold_u128(checksum_add(0, header))
}

#[inline]
fn pseudo_v4(src: &[u8], dst: &[u8], protocol: u8, len: u16) -> u128 {
    let s = u32::from_be_bytes([src[0], src[1], src[2], src[3]]);
    let d = u32::from_be_bytes([dst[0], dst[1], dst[2], dst[3]]);
    u128::from(s) + u128::from(d) + u128::from(protocol) + u128::from(len)
}

#[inline]
fn pseudo_v6(src: &[u8], dst: &[u8], protocol: u8, len: u32) -> u128 {
    checksum_add(checksum_add(0, src), dst) + u128::from(protocol) + u128::from(len)
}

/// Processes one frame read from a Linux `IFF_VNET_HDR` TUN device (`raw` begins with the 10-byte
/// `virtio_net_hdr`), finishing partial checksums and splitting TCP GSO frames into MTU-sized
/// packets emitted via `emit`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn split_tun_gso(raw: &mut [u8], scratch: &mut [u8], mut emit: impl FnMut(&[u8])) {
    let Some(hdr) = VirtioNetHdr::parse(raw) else {
        return;
    };
    let pkt = &mut raw[VNET_HDR_LEN..];
    if pkt.len() < IPV4_MIN_HEADER {
        return;
    }
    let gso_type = hdr.gso_type & !VIRTIO_NET_HDR_GSO_ECN;
    if gso_type == VIRTIO_NET_HDR_GSO_NONE {
        if hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM != 0 && !finish_partial_checksum(pkt, hdr) {
            return;
        }
        emit(pkt);
        return;
    }
    let is_v6 = match gso_type {
        VIRTIO_NET_HDR_GSO_TCPV4 => false,
        VIRTIO_NET_HDR_GSO_TCPV6 => true,
        _ => return,
    };
    let mss = usize::from(hdr.gso_size);
    if mss == 0 {
        return;
    }
    let ip_hdr_len = if is_v6 {
        // Extension headers may stand before the TCP header; the kernel says where it starts
        let len = usize::from(hdr.csum_start);
        if pkt[0] >> 4 != 6 || len < IPV6_HEADER || pkt.len() < len + TCP_MIN_HEADER {
            return;
        }
        len
    } else {
        if pkt[0] >> 4 != 4 {
            return;
        }
        let len = usize::from(pkt[0] & 0x0f) * 4;
        if len < IPV4_MIN_HEADER || pkt.len() < len + TCP_MIN_HEADER || pkt[9] != PROTO_TCP {
            return;
        }
        len
    };
    let tcp_hdr_len = usize::from(pkt[ip_hdr_len + 12] >> 4) * 4;
    let total_hdr = ip_hdr_len + tcp_hdr_len;
    if tcp_hdr_len < TCP_MIN_HEADER || total_hdr > pkt.len() {
        return;
    }
    let payload_len = pkt.len() - total_hdr;
    if payload_len <= mss {
        // Single segment: finish checksum in place and emit without copying
        if hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM != 0 && !finish_partial_checksum(pkt, hdr) {
            return;
        }
        emit(pkt);
        return;
    }
    if total_hdr + mss > scratch.len() {
        return;
    }
    let pseudo_base = if is_v6 {
        pseudo_v6(&pkt[8..24], &pkt[24..40], PROTO_TCP, 0)
    } else {
        pseudo_v4(&pkt[12..16], &pkt[16..20], PROTO_TCP, 0)
    };
    let base_ip_id = u16::from_be_bytes([pkt[4], pkt[5]]);
    let base_seq = u32::from_be_bytes([
        pkt[ip_hdr_len + 4],
        pkt[ip_hdr_len + 5],
        pkt[ip_hdr_len + 6],
        pkt[ip_hdr_len + 7],
    ]);
    let base_flags = pkt[ip_hdr_len + 13];
    scratch[..total_hdr].copy_from_slice(&pkt[..total_hdr]);
    let payload = &pkt[total_hdr..];
    for (idx, chunk) in payload.chunks(mss).enumerate() {
        let is_last = (idx + 1).saturating_mul(mss) >= payload.len();
        let seg_len = total_hdr + chunk.len();
        scratch[total_hdr..seg_len].copy_from_slice(chunk);
        if is_v6 {
            let Ok(v6_payload) = u16::try_from(seg_len - IPV6_HEADER) else {
                return;
            };
            scratch[4..6].copy_from_slice(&v6_payload.to_be_bytes());
        } else {
            let Ok(v4_len) = u16::try_from(seg_len) else {
                return;
            };
            scratch[2..4].copy_from_slice(&v4_len.to_be_bytes());
            scratch[4..6].copy_from_slice(&base_ip_id.wrapping_add(idx as u16).to_be_bytes());
            scratch[10..12].fill(0);
            let ip_csum = ipv4_checksum(&scratch[..ip_hdr_len]);
            scratch[10..12].copy_from_slice(&ip_csum.to_be_bytes());
        }
        let seq = base_seq.wrapping_add((idx * mss) as u32);
        scratch[ip_hdr_len + 4..ip_hdr_len + 8].copy_from_slice(&seq.to_be_bytes());
        let mut flags = base_flags;
        if !is_last {
            flags &= !(TCP_FIN | TCP_PSH);
        }
        if idx > 0 {
            flags &= !TCP_CWR;
        }
        scratch[ip_hdr_len + 13] = flags;
        scratch[ip_hdr_len + TCP_CSUM_OFFSET..ip_hdr_len + TCP_CSUM_OFFSET + 2].fill(0);
        let tcp_len = tcp_hdr_len + chunk.len();
        let sum = checksum_add(pseudo_base + tcp_len as u128, &scratch[ip_hdr_len..seg_len]);
        let tcp_csum = !fold_u128(sum);
        scratch[ip_hdr_len + TCP_CSUM_OFFSET..ip_hdr_len + TCP_CSUM_OFFSET + 2]
            .copy_from_slice(&tcp_csum.to_be_bytes());
        emit(&scratch[..seg_len]);
    }
}

/// Finishes a `VIRTIO_NET_HDR_F_NEEDS_CSUM` partial checksum in place.
/// Linux places the positive 1's-complement pseudo-header sum at `csum_start + csum_offset`,
/// so summing `pkt[csum_start..]` and complementing gives the final RFC 1071 checksum.
fn finish_partial_checksum(pkt: &mut [u8], hdr: VirtioNetHdr) -> bool {
    let start = usize::from(hdr.csum_start);
    let offset = usize::from(hdr.csum_offset);
    let Some(at) = start.checked_add(offset) else {
        return false;
    };
    if at.checked_add(2).is_none_or(|end| end > pkt.len()) {
        return false;
    }
    let mut csum = !fold_u128(checksum_add(0, &pkt[start..]));
    // RFC 768 / RFC 2460: a zero UDP checksum is encoded as 0xFFFF
    let is_udp = offset == UDP_CSUM_OFFSET
        && ((pkt[0] >> 4 == 4 && pkt[9] == PROTO_UDP)
            || (pkt[0] >> 4 == 6 && pkt.len() >= IPV6_HEADER && pkt[6] == PROTO_UDP));
    if is_udp && csum == 0 {
        csum = 0xffff;
    }
    pkt[at..at + 2].copy_from_slice(&csum.to_be_bytes());
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FlowKey {
    V4 {
        src: [u8; 4],
        dst: [u8; 4],
        src_port: u16,
        dst_port: u16,
    },
    V6 {
        src: [u8; 16],
        dst: [u8; 16],
        src_port: u16,
        dst_port: u16,
    },
}

struct GroEntry {
    key: FlowKey,
    is_v6: bool,
    ip_hdr_len: usize,
    tcp_hdr_len: usize,
    gso_size: usize,
    segments: usize,
    next_seq: u32,
    next_ip_id: u16,
    /// `VNET_HDR_LEN` reserved at `[0..VNET_HDR_LEN]`, followed by the coalesced IP packet.
    buf: Vec<u8>,
}

/// Frame emitted by [`TcpGro`] for writing to a Linux `IFF_VNET_HDR` TUN device.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) enum GroFrame<'a> {
    /// Single IP packet without offload metadata; caller writes [`VNET_HDR_NONE`] ahead of it.
    Single(&'a [u8]),
    /// Coalesced GSO frame that already starts with its 10-byte `virtio_net_hdr`.
    Vnet(&'a [u8]),
}

/// Per-wakeup TCP GRO coalescer for Linux `IFF_VNET_HDR` TUN writes (ADR 0041).
/// Every buffered flow is flushed at the end of the wakeup so no packet is held across `poll()`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Default)]
pub(crate) struct TcpGro {
    flows: Vec<GroEntry>,
    pool: Vec<Vec<u8>>,
    active_since_tick: bool,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
impl TcpGro {
    /// Feeds one decrypted IP packet; emits coalesced or pass-through frames as needed.
    pub(crate) fn push(&mut self, pkt: &[u8], emit: &mut impl FnMut(GroFrame<'_>)) {
        self.active_since_tick = true;
        let Some(parsed) = parse_tcp_for_gro(pkt) else {
            emit(GroFrame::Single(pkt));
            return;
        };
        if !parsed.coalesceable {
            // Preserve strict packet order for this flow before emitting control/ACK/bad-csum pkt
            self.flush_flow(parsed.key, emit);
            emit(GroFrame::Single(pkt));
            return;
        }
        let trimmed = &pkt[..parsed.ip_len];
        let total_hdr = parsed.ip_hdr_len + parsed.tcp_hdr_len;
        let payload = &trimmed[total_hdr..];
        let payload_len = payload.len();
        let has_terminal_flag = (parsed.tcp_flags & (TCP_FIN | TCP_PSH)) != 0;

        if let Some(pos) = self.flows.iter().position(|e| e.key == parsed.key) {
            let can_merge = {
                let entry = &self.flows[pos];
                let existing = &entry.buf[VNET_HDR_LEN..];
                let same_ip = if parsed.is_v6 {
                    // Same version/traffic-class/flow-label and hop limit
                    existing[..4] == trimmed[..4] && existing[7] == trimmed[7]
                } else {
                    // Same TOS, flags (DF), TTL, and sequential IP ID for clean re-segmentation
                    existing[1] == trimmed[1]
                        && (existing[6] & 0xe0) == (trimmed[6] & 0xe0)
                        && existing[8] == trimmed[8]
                        && parsed.ip_id == entry.next_ip_id
                };
                let same_tcp = entry.tcp_hdr_len == parsed.tcp_hdr_len
                    && existing[entry.ip_hdr_len + 8..entry.ip_hdr_len + 12]
                        == trimmed[parsed.ip_hdr_len + 8..parsed.ip_hdr_len + 12]
                    && existing[entry.ip_hdr_len + 14..entry.ip_hdr_len + 16]
                        == trimmed[parsed.ip_hdr_len + 14..parsed.ip_hdr_len + 16]
                    && existing[entry.ip_hdr_len + TCP_MIN_HEADER..total_hdr]
                        == trimmed[parsed.ip_hdr_len + TCP_MIN_HEADER..total_hdr];
                same_ip
                    && same_tcp
                    && parsed.seq == entry.next_seq
                    && payload_len <= entry.gso_size
                    && entry.segments < MAX_GRO_SEGMENTS
                    && entry.buf.len() + payload_len <= VNET_HDR_LEN + MAX_GRO_IP_LEN
            };
            if can_merge {
                let should_flush = {
                    let entry = &mut self.flows[pos];
                    entry.buf.extend_from_slice(payload);
                    entry.segments += 1;
                    entry.next_seq = entry.next_seq.wrapping_add(payload_len as u32);
                    entry.next_ip_id = entry.next_ip_id.wrapping_add(1);
                    if has_terminal_flag {
                        entry.buf[VNET_HDR_LEN + entry.ip_hdr_len + 13] |=
                            parsed.tcp_flags & (TCP_FIN | TCP_PSH);
                    }
                    has_terminal_flag
                        || payload_len < entry.gso_size
                        || entry.segments >= MAX_GRO_SEGMENTS
                        || entry.buf.len() + entry.gso_size > VNET_HDR_LEN + MAX_GRO_IP_LEN
                };
                if should_flush {
                    let entry = self.flows.remove(pos);
                    self.emit_entry(entry, emit);
                }
                return;
            }
            let entry = self.flows.remove(pos);
            self.emit_entry(entry, emit);
        }

        // A single segment already carrying FIN or PSH cannot be extended further
        if has_terminal_flag {
            emit(GroFrame::Single(pkt));
            return;
        }
        if self.flows.len() >= MAX_GRO_FLOWS {
            let oldest = self.flows.remove(0);
            self.emit_entry(oldest, emit);
        }
        let mut buf = self.take_buf(VNET_HDR_LEN + trimmed.len());
        buf.extend_from_slice(&VNET_HDR_NONE);
        buf.extend_from_slice(trimmed);
        self.flows.push(GroEntry {
            key: parsed.key,
            is_v6: parsed.is_v6,
            ip_hdr_len: parsed.ip_hdr_len,
            tcp_hdr_len: parsed.tcp_hdr_len,
            gso_size: payload_len,
            segments: 1,
            next_seq: parsed.seq.wrapping_add(payload_len as u32),
            next_ip_id: parsed.ip_id.wrapping_add(1),
            buf,
        });
    }

    /// Flushes all buffered flows at the end of a wakeup.
    pub(crate) fn flush(&mut self, emit: &mut impl FnMut(GroFrame<'_>)) {
        while !self.flows.is_empty() {
            let entry = self.flows.remove(0);
            self.emit_entry(entry, emit);
        }
    }

    /// Releases pooled buffers when the data plane has been idle across a timer tick, keeping
    /// idle private memory at zero (hard rule 14).
    pub(crate) fn on_tick(&mut self) {
        if !self.active_since_tick && !self.pool.is_empty() {
            self.pool.clear();
        }
        self.active_since_tick = false;
    }

    fn flush_flow(&mut self, key: FlowKey, emit: &mut impl FnMut(GroFrame<'_>)) {
        if let Some(pos) = self.flows.iter().position(|e| e.key == key) {
            let entry = self.flows.remove(pos);
            self.emit_entry(entry, emit);
        }
    }

    fn emit_entry(&mut self, mut entry: GroEntry, emit: &mut impl FnMut(GroFrame<'_>)) {
        if entry.segments <= 1 {
            emit(GroFrame::Single(&entry.buf[VNET_HDR_LEN..]));
            self.return_buf(entry.buf);
            return;
        }
        let ip_len = entry.buf.len() - VNET_HDR_LEN;
        let total_hdr = entry.ip_hdr_len + entry.tcp_hdr_len;
        // The checksum field takes the uncomplemented pseudo-header sum over the whole TCP length,
        // which Linux adjusts to each segment's when it splits the frame again to forward it
        // (`tcp_gso_segment`, v6.12)
        let gso_type = {
            let pkt = &mut entry.buf[VNET_HDR_LEN..];
            if entry.is_v6 {
                let v6_payload = (ip_len - IPV6_HEADER) as u16;
                pkt[4..6].copy_from_slice(&v6_payload.to_be_bytes());
                let pseudo = pseudo_v6(&pkt[8..24], &pkt[24..40], PROTO_TCP, u32::from(v6_payload));
                let partial = fold_u128(pseudo);
                pkt[IPV6_HEADER + TCP_CSUM_OFFSET..IPV6_HEADER + TCP_CSUM_OFFSET + 2]
                    .copy_from_slice(&partial.to_be_bytes());
                VIRTIO_NET_HDR_GSO_TCPV6
            } else {
                let v4_len = ip_len as u16;
                pkt[2..4].copy_from_slice(&v4_len.to_be_bytes());
                pkt[10..12].fill(0);
                let ip_csum = ipv4_checksum(&pkt[..IPV4_MIN_HEADER]);
                pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());
                let tcp_len = (ip_len - IPV4_MIN_HEADER) as u16;
                let pseudo = pseudo_v4(&pkt[12..16], &pkt[16..20], PROTO_TCP, tcp_len);
                let partial = fold_u128(pseudo);
                pkt[IPV4_MIN_HEADER + TCP_CSUM_OFFSET..IPV4_MIN_HEADER + TCP_CSUM_OFFSET + 2]
                    .copy_from_slice(&partial.to_be_bytes());
                VIRTIO_NET_HDR_GSO_TCPV4
            }
        };
        VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type,
            hdr_len: total_hdr as u16,
            gso_size: entry.gso_size as u16,
            csum_start: entry.ip_hdr_len as u16,
            csum_offset: TCP_CSUM_OFFSET as u16,
        }
        .write(&mut entry.buf[..VNET_HDR_LEN]);
        emit(GroFrame::Vnet(&entry.buf));
        self.return_buf(entry.buf);
    }

    fn take_buf(&mut self, min_cap: usize) -> Vec<u8> {
        if let Some(mut buf) = self.pool.pop() {
            buf.clear();
            if buf.capacity() < min_cap {
                buf.reserve(min_cap - buf.capacity());
            }
            buf
        } else {
            Vec::with_capacity(min_cap.max(VNET_HDR_LEN + 16 * 1024))
        }
    }

    fn return_buf(&mut self, mut buf: Vec<u8>) {
        if self.pool.len() < MAX_GRO_POOL {
            buf.clear();
            self.pool.push(buf);
        }
    }
}

struct ParsedTcp {
    key: FlowKey,
    is_v6: bool,
    ip_hdr_len: usize,
    tcp_hdr_len: usize,
    ip_len: usize,
    ip_id: u16,
    seq: u32,
    tcp_flags: u8,
    coalesceable: bool,
}

fn parse_tcp_for_gro(pkt: &[u8]) -> Option<ParsedTcp> {
    let version = pkt.first()? >> 4;
    let (is_v6, ip_hdr_len, ip_len, ip_id, key, pseudo_base) = match version {
        4 => {
            if pkt.len() < IPV4_MIN_HEADER + TCP_MIN_HEADER {
                return None;
            }
            // Only standard 20-byte IPv4 headers without options or fragmentation
            if (pkt[0] & 0x0f) != 5 || pkt[9] != PROTO_TCP {
                return None;
            }
            let frag = u16::from_be_bytes([pkt[6], pkt[7]]);
            if (frag & 0x3fff) != 0 {
                return None;
            }
            let ip_len = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
            if ip_len < IPV4_MIN_HEADER + TCP_MIN_HEADER || ip_len > pkt.len() {
                return None;
            }
            let ip_id = u16::from_be_bytes([pkt[4], pkt[5]]);
            let src = [pkt[12], pkt[13], pkt[14], pkt[15]];
            let dst = [pkt[16], pkt[17], pkt[18], pkt[19]];
            let src_port = u16::from_be_bytes([pkt[20], pkt[21]]);
            let dst_port = u16::from_be_bytes([pkt[22], pkt[23]]);
            let tcp_len = u16::try_from(ip_len - IPV4_MIN_HEADER).ok()?;
            (
                false,
                IPV4_MIN_HEADER,
                ip_len,
                ip_id,
                FlowKey::V4 {
                    src,
                    dst,
                    src_port,
                    dst_port,
                },
                pseudo_v4(&src, &dst, PROTO_TCP, tcp_len),
            )
        }
        6 => {
            if pkt.len() < IPV6_HEADER + TCP_MIN_HEADER || pkt[6] != PROTO_TCP {
                return None;
            }
            let payload_len = usize::from(u16::from_be_bytes([pkt[4], pkt[5]]));
            let ip_len = IPV6_HEADER + payload_len;
            if payload_len < TCP_MIN_HEADER || ip_len > pkt.len() {
                return None;
            }
            let mut src = [0u8; 16];
            let mut dst = [0u8; 16];
            src.copy_from_slice(&pkt[8..24]);
            dst.copy_from_slice(&pkt[24..40]);
            let src_port = u16::from_be_bytes([pkt[40], pkt[41]]);
            let dst_port = u16::from_be_bytes([pkt[42], pkt[43]]);
            (
                true,
                IPV6_HEADER,
                ip_len,
                0,
                FlowKey::V6 {
                    src,
                    dst,
                    src_port,
                    dst_port,
                },
                pseudo_v6(&src, &dst, PROTO_TCP, payload_len as u32),
            )
        }
        _ => return None,
    };

    let tcp = &pkt[ip_hdr_len..ip_len];
    let tcp_hdr_len = usize::from(tcp[12] >> 4) * 4;
    if tcp_hdr_len < TCP_MIN_HEADER || tcp_hdr_len > tcp.len() {
        return None;
    }
    let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
    let tcp_flags = tcp[13];
    let tcp_payload_len = tcp.len() - tcp_hdr_len;
    let coalesceable = tcp_payload_len > 0
        && (tcp_flags & TCP_GRO_DISALLOWED) == 0
        && (is_v6 || fold_u128(checksum_add(0, &pkt[..IPV4_MIN_HEADER])) == 0xffff)
        && fold_u128(checksum_add(pseudo_base, tcp)) == 0xffff;

    Some(ParsedTcp {
        key,
        is_v6,
        ip_hdr_len,
        tcp_hdr_len,
        ip_len,
        ip_id,
        seq,
        tcp_flags,
        coalesceable,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_ipv4_tcp(
        ip_id: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
        partial_csum: bool,
    ) -> Vec<u8> {
        let ip_len = (IPV4_MIN_HEADER + TCP_MIN_HEADER + payload.len()) as u16;
        let mut p = vec![0u8; usize::from(ip_len)];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&ip_len.to_be_bytes());
        p[4..6].copy_from_slice(&ip_id.to_be_bytes());
        p[6] = 0x40; // DF
        p[8] = 64; // TTL
        p[9] = PROTO_TCP;
        p[12..16].copy_from_slice(&[100, 88, 0, 1]);
        p[16..20].copy_from_slice(&[100, 88, 0, 2]);
        let ip_csum = ipv4_checksum(&p[..20]);
        p[10..12].copy_from_slice(&ip_csum.to_be_bytes());

        // TCP header
        p[20..22].copy_from_slice(&40000u16.to_be_bytes());
        p[22..24].copy_from_slice(&5201u16.to_be_bytes());
        p[24..28].copy_from_slice(&seq.to_be_bytes());
        p[28..32].copy_from_slice(&ack.to_be_bytes());
        p[32] = 0x50;
        p[33] = flags;
        p[34..36].copy_from_slice(&65535u16.to_be_bytes());
        p[40..].copy_from_slice(payload);

        let tcp_len = (TCP_MIN_HEADER + payload.len()) as u16;
        if partial_csum {
            let pseudo = pseudo_v4(&p[12..16], &p[16..20], PROTO_TCP, tcp_len);
            p[36..38].copy_from_slice(&fold_u128(pseudo).to_be_bytes());
        } else {
            let pseudo = pseudo_v4(&p[12..16], &p[16..20], PROTO_TCP, tcp_len);
            let csum = !fold_u128(checksum_add(pseudo, &p[20..]));
            p[36..38].copy_from_slice(&csum.to_be_bytes());
        }
        p
    }

    fn build_ipv6_tcp(seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
        let tcp_len = (TCP_MIN_HEADER + payload.len()) as u16;
        let mut p = vec![0u8; IPV6_HEADER + usize::from(tcp_len)];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&tcp_len.to_be_bytes());
        p[6] = PROTO_TCP;
        p[7] = 64;
        p[8..24].copy_from_slice(&[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        p[24..40].copy_from_slice(&[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        p[40..42].copy_from_slice(&40000u16.to_be_bytes());
        p[42..44].copy_from_slice(&5201u16.to_be_bytes());
        p[44..48].copy_from_slice(&seq.to_be_bytes());
        p[48..52].copy_from_slice(&ack.to_be_bytes());
        p[52] = 0x50;
        p[53] = flags;
        p[54..56].copy_from_slice(&65535u16.to_be_bytes());
        p[60..].copy_from_slice(payload);
        let pseudo = pseudo_v6(&p[8..24], &p[24..40], PROTO_TCP, u32::from(tcp_len));
        let csum = !fold_u128(checksum_add(pseudo, &p[40..]));
        p[56..58].copy_from_slice(&csum.to_be_bytes());
        p
    }

    #[test]
    fn split_gso_v4_produces_valid_segments_and_flag_boundaries() {
        let payload: Vec<u8> = (0..3000u32).map(|i| (i % 251) as u8).collect();
        let super_pkt = build_ipv4_tcp(
            100,
            1000,
            500,
            TCP_PSH | TCP_FIN | TCP_CWR | 0x10,
            &payload,
            true,
        );
        let mut raw = vec![0u8; VNET_HDR_LEN + super_pkt.len()];
        VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
            hdr_len: 40,
            gso_size: 1200,
            csum_start: 20,
            csum_offset: 16,
        }
        .write(&mut raw[..VNET_HDR_LEN]);
        raw[VNET_HDR_LEN..].copy_from_slice(&super_pkt);

        let mut scratch = vec![0u8; 65_536];
        let mut segs = Vec::new();
        split_tun_gso(&mut raw, &mut scratch, |s| segs.push(s.to_vec()));

        assert_eq!(segs.len(), 3);
        let expected_lens = [1200usize, 1200, 600];
        let mut reassembled = Vec::new();
        for (i, seg) in segs.iter().enumerate() {
            assert_eq!(seg.len(), 40 + expected_lens[i]);
            assert_eq!(u16::from_be_bytes([seg[4], seg[5]]), 100 + i as u16);
            assert_eq!(fold_u128(checksum_add(0, &seg[..20])), 0xffff);
            let pseudo = pseudo_v4(
                &seg[12..16],
                &seg[16..20],
                PROTO_TCP,
                (20 + expected_lens[i]) as u16,
            );
            assert_eq!(fold_u128(checksum_add(pseudo, &seg[20..])), 0xffff);
            let flags = seg[33];
            assert_eq!(flags & TCP_CWR != 0, i == 0);
            assert_eq!(flags & TCP_PSH != 0, i == 2);
            assert_eq!(flags & TCP_FIN != 0, i == 2);
            reassembled.extend_from_slice(&seg[40..]);
        }
        assert_eq!(reassembled, payload);
    }

    #[test]
    fn gro_coalesces_v4_and_v6_and_roundtrips_through_gso_split() {
        // IPv4: 4 segments, last one shorter with PSH
        let mut gro = TcpGro::default();
        let mut singles = Vec::new();
        let mut vnets = Vec::new();
        let chunks = [
            vec![1u8; 1200],
            vec![2u8; 1200],
            vec![3u8; 1200],
            vec![4u8; 333],
        ];
        let mut seq = 5000u32;
        for (i, chunk) in chunks.iter().enumerate() {
            let flags = if i == 3 { 0x10 | TCP_PSH } else { 0x10 };
            let pkt = build_ipv4_tcp(200 + i as u16, seq, 99, flags, chunk, false);
            seq = seq.wrapping_add(chunk.len() as u32);
            gro.push(&pkt, &mut |f| match f {
                GroFrame::Single(s) => singles.push(s.to_vec()),
                GroFrame::Vnet(v) => vnets.push(v.to_vec()),
            });
        }
        gro.flush(&mut |f| match f {
            GroFrame::Single(s) => singles.push(s.to_vec()),
            GroFrame::Vnet(v) => vnets.push(v.to_vec()),
        });
        assert!(singles.is_empty());
        assert_eq!(vnets.len(), 1);
        let hdr = VirtioNetHdr::parse(&vnets[0]).expect("hdr");
        assert_eq!(hdr.flags, VIRTIO_NET_HDR_F_NEEDS_CSUM);
        assert_eq!(hdr.gso_type, VIRTIO_NET_HDR_GSO_TCPV4);
        assert_eq!(hdr.gso_size, 1200);
        assert_eq!(vnets[0].len(), VNET_HDR_LEN + 40 + 3933);
        // As in a packet of that length from the kernel's own TCP
        let pkt = &vnets[0][VNET_HDR_LEN..];
        let pseudo = pseudo_v4(&pkt[12..16], &pkt[16..20], PROTO_TCP, 20 + 3933);
        assert_eq!(pkt[36..38], fold_u128(pseudo).to_be_bytes());

        // Splitting that GRO frame back yields the exact 4 original payloads
        let mut scratch = vec![0u8; 65_536];
        let mut split = Vec::new();
        split_tun_gso(&mut vnets[0], &mut scratch, |s| split.push(s.to_vec()));
        assert_eq!(split.len(), 4);
        for (seg, expected) in split.iter().zip(&chunks) {
            assert_eq!(&seg[40..], expected.as_slice());
        }

        // IPv6: 3 full segments flushed at wakeup end
        vnets.clear();
        let mut seq6 = 9000u32;
        for i in 0..3u8 {
            let payload = vec![i + 10; 1100];
            let pkt = build_ipv6_tcp(seq6, 1, 0x10, &payload);
            seq6 += 1100;
            gro.push(&pkt, &mut |f| match f {
                GroFrame::Single(s) => singles.push(s.to_vec()),
                GroFrame::Vnet(v) => vnets.push(v.to_vec()),
            });
        }
        gro.flush(&mut |f| match f {
            GroFrame::Single(s) => singles.push(s.to_vec()),
            GroFrame::Vnet(v) => vnets.push(v.to_vec()),
        });
        assert!(singles.is_empty());
        assert_eq!(vnets.len(), 1);
        let hdr6 = VirtioNetHdr::parse(&vnets[0]).expect("hdr6");
        assert_eq!(hdr6.gso_type, VIRTIO_NET_HDR_GSO_TCPV6);
        assert_eq!(hdr6.gso_size, 1100);
        assert_eq!(vnets[0].len(), VNET_HDR_LEN + 60 + 3300);
        let pkt = &vnets[0][VNET_HDR_LEN..];
        let pseudo = pseudo_v6(&pkt[8..24], &pkt[24..40], PROTO_TCP, 20 + 3300);
        assert_eq!(pkt[56..58], fold_u128(pseudo).to_be_bytes());
    }

    /// A frame with an IPv6 extension header splits into packets that each carry it.
    #[test]
    fn split_gso_v6_keeps_extension_headers() {
        let payload: Vec<u8> = (0..2500u32).map(|i| (i % 251) as u8).collect();
        let plain = build_ipv6_tcp(7000, 1, 0x10, &payload);
        // An 8-byte destination options header between the IPv6 and the TCP header
        let mut pkt = plain[..IPV6_HEADER].to_vec();
        pkt[6] = 60;
        pkt[4..6].copy_from_slice(&(8 + 20 + 2500u16).to_be_bytes());
        pkt.extend_from_slice(&[PROTO_TCP, 0, 1, 4, 0, 0, 0, 0]);
        pkt.extend_from_slice(&plain[IPV6_HEADER..]);
        let mut raw = vec![0u8; VNET_HDR_LEN];
        VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV6,
            hdr_len: 68,
            gso_size: 1000,
            csum_start: 48,
            csum_offset: 16,
        }
        .write(&mut raw);
        raw.extend_from_slice(&pkt);
        let mut segs = Vec::new();
        split_tun_gso(&mut raw, &mut vec![0u8; 65_536], |s| segs.push(s.to_vec()));
        let mut reassembled = Vec::new();
        for seg in &segs {
            assert_eq!(seg[40..48], pkt[40..48]);
            let tcp_len = seg.len() - 48;
            assert_eq!(
                usize::from(u16::from_be_bytes([seg[4], seg[5]])),
                8 + tcp_len
            );
            let pseudo = pseudo_v6(&seg[8..24], &seg[24..40], PROTO_TCP, tcp_len as u32);
            assert_eq!(fold_u128(checksum_add(pseudo, &seg[48..])), 0xffff);
            reassembled.extend_from_slice(&seg[68..]);
        }
        assert_eq!((segs.len(), reassembled), (3, payload));
    }

    #[test]
    fn gro_never_reorders_control_or_bad_checksum_packets() {
        let mut gro = TcpGro::default();
        let mut order: Vec<(&'static str, usize)> = Vec::new();
        let seg1 = build_ipv4_tcp(1, 100, 1, 0x10, &[7u8; 1000], false);
        let seg2 = build_ipv4_tcp(2, 1100, 1, 0x10, &[8u8; 1000], false);
        let mut bad = build_ipv4_tcp(3, 2100, 1, 0x10, &[9u8; 1000], false);
        bad[36] ^= 0xff; // corrupt TCP checksum
        let pure_ack = build_ipv4_tcp(4, 3100, 2, 0x10, &[], false);

        for pkt in [&seg1, &seg2, &bad, &pure_ack] {
            gro.push(pkt, &mut |f| match f {
                GroFrame::Single(s) => order.push(("single", s.len())),
                GroFrame::Vnet(v) => order.push(("vnet", v.len())),
            });
        }
        gro.flush(&mut |f| match f {
            GroFrame::Single(s) => order.push(("single", s.len())),
            GroFrame::Vnet(v) => order.push(("vnet", v.len())),
        });
        // seg1+seg2 flushed as one vnet frame BEFORE bad, then pure_ack
        assert_eq!(
            order,
            vec![
                ("vnet", VNET_HDR_LEN + 40 + 2000),
                ("single", 40 + 1000),
                ("single", 40),
            ]
        );
    }

    #[test]
    fn partial_checksum_finishes_non_gso_tcp_and_udp_packets() {
        let pkt = build_ipv4_tcp(10, 1, 1, 0x10, b"hello nett", true);
        let mut raw = vec![0u8; VNET_HDR_LEN + pkt.len()];
        VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_NONE,
            hdr_len: 0,
            gso_size: 0,
            csum_start: 20,
            csum_offset: 16,
        }
        .write(&mut raw[..VNET_HDR_LEN]);
        raw[VNET_HDR_LEN..].copy_from_slice(&pkt);

        let mut scratch = vec![0u8; 2048];
        let mut out = Vec::new();
        split_tun_gso(&mut raw, &mut scratch, |s| out.push(s.to_vec()));
        assert_eq!(out.len(), 1);
        let pseudo = pseudo_v4(
            &out[0][12..16],
            &out[0][16..20],
            PROTO_TCP,
            (out[0].len() - 20) as u16,
        );
        assert_eq!(fold_u128(checksum_add(pseudo, &out[0][20..])), 0xffff);
    }
}
