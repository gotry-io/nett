//! Batched UDP receive and send with Linux `UDP_GRO` and `UDP_SEGMENT` (ADR 0041):
//! one `recvmmsg` drains coalesced or individual datagrams from a socket, and outgoing bursts
//! to the same destination with uniform segment length use scatter-gather `UDP_SEGMENT`
//! (`sendmsg`) where the kernel has it, and `sendmmsg` elsewhere.
//!
//! `unsafe` is isolated to this module for `getsockopt`, `setsockopt`, `recvmmsg`, `sendmsg` and
//! `CMSG_*` macros; every pointer and length is bounded by local buffers that outlive each syscall.

use std::io::{self, IoSlice};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::fd::{AsRawFd as _, BorrowedFd};

use rustix::net::addr::SocketAddrArg as _;
use rustix::net::{MMsgHdr, SendAncillaryBuffer, SendFlags};

/// Plain datagrams taken or sent per `recvmmsg`/`sendmmsg` call.
pub const SLOTS: usize = 64;
/// Maximum size of one individual tunnel datagram (tunnel packet + obfuscation wrapper).
const MAX_DATAGRAM: usize = 2048;
/// Maximum size of a single coalesced `UDP_GRO` datagram buffer.
const GRO_SLOT: usize = 65_536;
/// Upper bound on `UDP_GRO` slots per `RecvBatch` (bounds memory per hard rule 14).
const MAX_GRO_SLOTS: usize = 16;
/// Maximum segments in one `UDP_SEGMENT` `sendmsg` call (Linux `UDP_MAX_SEGMENTS`).
const MAX_GSO_SEGMENTS: usize = 64;
/// Safe upper bound on total payload bytes in one `UDP_SEGMENT` `sendmsg` call (leaves room for
/// IPv6 + UDP headers inside the 65,535-byte IP datagram limit).
const MAX_GSO_BYTES: usize = 65_000;
/// Control-message buffer size per `recvmmsg` slot for `UDP_GRO`.
const RECV_CMSG_SPACE: usize = 64;
/// Control-message buffer size for one `UDP_SEGMENT` `u16` option.
const SEND_CMSG_SPACE: usize = 64;

/// Whether the kernel splits a send by `UDP_SEGMENT` (Linux 4.18). An older one ignores the control
/// message and sends the whole run as one datagram without an error, so it is asked first, as
/// wireguard-go does (`conn/features_linux.go`).
fn splits_sends(fd: BorrowedFd<'_>) -> bool {
    let mut value: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `value` and `len` are locals that outlive the call, and `len` is the size of `value`
    let rc = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_UDP,
            libc::UDP_SEGMENT,
            (&raw mut value).cast(),
            &raw mut len,
        )
    };
    rc == 0
}

/// Enables `UDP_GRO` on a Linux UDP socket (best-effort; returns `true` if supported).
pub fn enable_gro(fd: BorrowedFd<'_>) -> bool {
    let one: libc::c_int = 1;
    // SAFETY: `one` is a local `c_int` whose address and size are valid for `setsockopt`
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_UDP,
            libc::UDP_GRO,
            (&raw const one).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        true
    } else {
        tracing::debug!(
            error = %io::Error::last_os_error(),
            "udp: UDP_GRO not supported on socket, using plain recvmmsg"
        );
        false
    }
}

/// Reusable receive slab for `recvmmsg` (with optional `UDP_GRO` segment splitting).
pub struct RecvBatch {
    slab: Vec<u8>,
    slots: usize,
    slot_len: usize,
    gro: bool,
    /// A coalesced datagram came since the last [`Self::release`].
    grown: bool,
    /// Received datagrams: `(byte_offset_in_slab, len, source)`.
    received: Vec<(usize, usize, SocketAddr)>,
}

impl RecvBatch {
    /// Allocates a plain `recvmmsg` batch (`64 * 2048 = 128 KiB`).
    pub fn new() -> Self {
        Self::with_gro(false, 0)
    }

    /// Allocates a `recvmmsg` batch. When `gro` is `true`, allocates `gro_slots.clamp(1, 16)`
    /// slots of 64 KiB each so coalesced `UDP_GRO` buffers can be received without exceeding the
    /// daemon memory budget (ADR 0041, hard rule 14).
    pub fn with_gro(gro: bool, gro_slots: usize) -> Self {
        let (slots, slot_len) = if gro {
            (gro_slots.clamp(1, MAX_GRO_SLOTS), GRO_SLOT)
        } else {
            (SLOTS, MAX_DATAGRAM)
        };
        Self {
            slab: vec![0; slots * slot_len],
            slots,
            slot_len,
            gro,
            grown: false,
            received: Vec::with_capacity(SLOTS),
        }
    }

    /// Drains queued datagrams from `fd` without blocking (`WouldBlock` when empty).
    /// Datagrams are accessed via [`Self::get`]; individual datagrams longer than 2048 bytes are
    /// dropped.
    pub fn recv(&mut self, fd: BorrowedFd<'_>) -> io::Result<usize> {
        let slots = self.slots;
        let slot_len = self.slot_len;
        // SAFETY: plain C structs whose zeroed representation is valid; every active element is
        // initialized below before calling `recvmmsg`
        let mut names: [libc::sockaddr_storage; SLOTS] = unsafe { std::mem::zeroed() };
        // SAFETY: as above
        let mut iovecs: [libc::iovec; SLOTS] = unsafe { std::mem::zeroed() };
        // SAFETY: as above
        let mut msgs: [libc::mmsghdr; SLOTS] = unsafe { std::mem::zeroed() };
        // `usize` aligns each buffer for `cmsghdr`
        let mut cbufs = [[0usize; RECV_CMSG_SPACE / std::mem::size_of::<usize>()]; MAX_GRO_SLOTS];

        for i in 0..slots {
            let base = i * slot_len;
            iovecs[i] = libc::iovec {
                iov_base: self.slab[base..base + slot_len].as_mut_ptr().cast(),
                iov_len: slot_len,
            };
            let hdr = &mut msgs[i].msg_hdr;
            hdr.msg_name = std::ptr::from_mut(&mut names[i]).cast();
            hdr.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            hdr.msg_iov = std::ptr::from_mut(&mut iovecs[i]);
            hdr.msg_iovlen = 1;
            if self.gro {
                hdr.msg_control = cbufs[i].as_mut_ptr().cast();
                hdr.msg_controllen = RECV_CMSG_SPACE as _;
            }
        }
        // glibc declares flags as signed int and musl as unsigned int
        let flags = libc::MSG_DONTWAIT as _;
        // SAFETY: each header points into `names[i]`, `iovecs[i]` (covering `self.slab`'s slot `i`),
        // and optionally `cbufs[i]`; all outlive the `recvmmsg` call
        let n = unsafe {
            libc::recvmmsg(
                fd.as_raw_fd(),
                msgs.as_mut_ptr(),
                slots as libc::c_uint,
                flags,
                std::ptr::null_mut(),
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        self.received.clear();
        for (slot, (msg, name)) in msgs.iter().zip(&names).take(n as usize).enumerate() {
            if msg.msg_hdr.msg_flags & libc::MSG_TRUNC != 0 {
                continue;
            }
            let Some(from) = socket_addr(name) else {
                continue;
            };
            let total = (msg.msg_len as usize).min(slot_len);
            self.grown |= total > MAX_DATAGRAM;
            let base = slot * slot_len;
            let gro_size = if self.gro {
                parse_udp_gro_cmsg(&msg.msg_hdr)
            } else {
                None
            };
            if let Some(seg) = gro_size {
                if seg == 0 || seg > MAX_DATAGRAM {
                    continue;
                }
                let mut off = 0usize;
                while off < total {
                    let len = (total - off).min(seg);
                    self.received.push((base + off, len, from));
                    off += len;
                }
            } else if total <= MAX_DATAGRAM {
                self.received.push((base, total, from));
            }
        }
        Ok(self.received.len())
    }

    /// Gives back the memory coalesced datagrams took, up to 64 KiB a slot: fresh zeroed memory
    /// takes its place, which the system backs again only as it is written (hard rule 14).
    pub fn release(&mut self) {
        if std::mem::take(&mut self.grown) {
            self.received.clear();
            self.slab = Vec::new();
            self.slab = vec![0; self.slots * self.slot_len];
        }
    }

    /// Datagram `i` from the last [`Self::recv`] call and its source address.
    pub fn get(&self, i: usize) -> Option<(&[u8], SocketAddr)> {
        let &(off, len, from) = self.received.get(i)?;
        Some((&self.slab[off..off + len], from))
    }
}

impl Default for RecvBatch {
    fn default() -> Self {
        Self::new()
    }
}

/// Extracts the `UDP_GRO` segment size from a received `msghdr`'s ancillary data.
fn parse_udp_gro_cmsg(hdr: &libc::msghdr) -> Option<usize> {
    if hdr.msg_controllen == 0 || hdr.msg_control.is_null() {
        return None;
    }
    // SAFETY: `hdr` was just populated by the kernel in `recvmmsg` with valid control buffers
    let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(hdr) };
    // SAFETY: `CMSG_LEN(0)` is a pure ABI size calculation
    let hdr_len = unsafe { libc::CMSG_LEN(0) } as usize;
    while !cmsg.is_null() {
        // SAFETY: `cmsg` is a valid aligned `cmsghdr` returned by `CMSG_FIRSTHDR`/`CMSG_NXTHDR`
        let (level, ty, len) = unsafe { ((*cmsg).cmsg_level, (*cmsg).cmsg_type, (*cmsg).cmsg_len) };
        if level == libc::SOL_UDP && ty == libc::UDP_GRO {
            // `cmsg_len` is `usize` on glibc and `socklen_t` on musl
            #[allow(clippy::unnecessary_cast)]
            let data_len = (len as usize).saturating_sub(hdr_len);
            // SAFETY: `CMSG_DATA(cmsg)` points to `data_len` bytes written by the kernel
            let data = unsafe { libc::CMSG_DATA(cmsg) };
            // Linux kernels report `UDP_GRO` as `int` (4 bytes) or `u16` (2 bytes)
            if data_len >= 4 {
                let mut bytes = [0u8; 4];
                // SAFETY: `data` has at least 4 readable bytes
                unsafe { std::ptr::copy_nonoverlapping(data, bytes.as_mut_ptr(), 4) };
                let val = i32::from_ne_bytes(bytes);
                return usize::try_from(val).ok().filter(|&v| v > 0);
            }
            if data_len >= 2 {
                let mut bytes = [0u8; 2];
                // SAFETY: `data` has at least 2 readable bytes
                unsafe { std::ptr::copy_nonoverlapping(data, bytes.as_mut_ptr(), 2) };
                let val = u16::from_ne_bytes(bytes);
                return (val > 0).then_some(usize::from(val));
            }
            return None;
        }
        // SAFETY: advances to the next control message inside the kernel-written buffer
        cmsg = unsafe { libc::CMSG_NXTHDR(hdr, cmsg) };
    }
    None
}

/// Batched UDP sender for one socket, with `UDP_SEGMENT` GSO where the kernel has it and `sendmmsg`
/// elsewhere (ADR 0041).
#[derive(Default)]
pub struct UdpSender {
    /// Whether runs go out as one segmented send; asked of the kernel at the first send.
    gso: Option<bool>,
}

impl UdpSender {
    pub fn new() -> Self {
        Self::default()
    }

    /// Sends `datagrams` from `fd` in order. Consecutive datagrams to the same destination with
    /// uniform segment length are sent via a single scatter-gather `UDP_SEGMENT` `sendmsg`, and
    /// everything else via `sendmmsg`. What does not go out at once is dropped, as a lost packet.
    pub fn send<B: AsRef<[u8]>>(&mut self, fd: BorrowedFd<'_>, datagrams: &[(SocketAddr, B)]) {
        let mut gso = *self.gso.get_or_insert_with(|| splits_sends(fd));
        let mut i = 0usize;
        while i < datagrams.len() {
            if gso && let Some((end, seg_len)) = gso_run(datagrams, i) {
                match send_gso(fd, datagrams[i].0, seg_len, &datagrams[i..end]) {
                    Ok(()) => {}
                    Err(e) if is_would_block(&e) => {}
                    Err(e) => {
                        if gso_unavailable(&e) {
                            tracing::debug!(
                                error = %e,
                                "udp: the network card does not compute checksums; sending with sendmmsg"
                            );
                            gso = false;
                            self.gso = Some(false);
                        }
                        // Any other error is about this destination, such as a path narrower than
                        // one segment, which plain datagrams may still cross in fragments
                        send_mmsg(fd, &datagrams[i..end]);
                    }
                }
                i = end;
                continue;
            }
            // Collect consecutive datagrams that do not start a GSO run into one sendmmsg batch
            let start = i;
            i += 1;
            while i < datagrams.len() && i - start < SLOTS {
                if gso && gso_run(datagrams, i).is_some() {
                    break;
                }
                i += 1;
            }
            send_mmsg(fd, &datagrams[start..i]);
        }
    }
}

/// Reusable outgoing batch buffer paired with a [`UdpSender`] for async forwarders (`nett-relay`,
/// `nett-transport`): queues datagrams without per-packet heap allocations and flushes via
/// `UDP_SEGMENT` / `sendmmsg`.
pub struct SendBatch {
    sender: UdpSender,
    slab: Vec<u8>,
    ranges: Vec<(SocketAddr, usize, usize)>,
}

impl SendBatch {
    pub fn new() -> Self {
        Self {
            sender: UdpSender::new(),
            slab: Vec::new(),
            ranges: Vec::new(),
        }
    }

    /// Appends one datagram addressed to `to` into the batch.
    pub fn push(&mut self, to: SocketAddr, data: &[u8]) {
        let start = self.slab.len();
        self.slab.extend_from_slice(data);
        self.ranges.push((to, start, self.slab.len()));
    }

    /// Returns `true` when no datagrams are queued.
    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    /// Flushes all queued datagrams through `fd` in order and clears the batch.
    pub fn flush(&mut self, fd: BorrowedFd<'_>) {
        if self.ranges.is_empty() {
            return;
        }
        let slab = &self.slab;
        let slices: Vec<(SocketAddr, &[u8])> = self
            .ranges
            .iter()
            .map(|&(to, start, end)| (to, &slab[start..end]))
            .collect();
        self.sender.send(fd, &slices);
        self.slab.clear();
        self.ranges.clear();
    }

    /// Gives back the memory a burst took, once it has gone out (hard rule 14).
    pub fn release(&mut self) {
        if self.ranges.is_empty() && self.slab.capacity() > 2 * MAX_DATAGRAM {
            self.slab = Vec::new();
            self.ranges = Vec::new();
        }
    }
}

impl Default for SendBatch {
    fn default() -> Self {
        Self::new()
    }
}

/// Finds a valid `UDP_SEGMENT` run starting at `start` (at least 2 datagrams to the same
/// destination, all of length `seg_len` except possibly a shorter final datagram).
fn gso_run<B: AsRef<[u8]>>(datagrams: &[(SocketAddr, B)], start: usize) -> Option<(usize, u16)> {
    let (to, first) = datagrams.get(start)?;
    let seg_len = first.as_ref().len();
    if seg_len == 0 || seg_len > usize::from(u16::MAX) {
        return None;
    }
    let mut total = seg_len;
    let mut end = start + 1;
    while end < datagrams.len() && end - start < MAX_GSO_SEGMENTS {
        let (next_to, next_buf) = &datagrams[end];
        if next_to != to {
            break;
        }
        let len = next_buf.as_ref().len();
        if len == 0 || len > seg_len || total + len > MAX_GSO_BYTES {
            break;
        }
        total += len;
        end += 1;
        if len < seg_len {
            // Only the final datagram in a UDP GSO train may be shorter than `seg_len`
            break;
        }
    }
    if end - start >= 2 {
        Some((end, seg_len as u16))
    } else {
        None
    }
}

fn is_would_block(e: &io::Error) -> bool {
    matches!(e.kind(), io::ErrorKind::WouldBlock)
}

/// The error of a segmented send through a network card without transmit checksums (`udp(7)`), the
/// one wireguard-go stops segmenting for (`conn/errors_linux.go`).
fn gso_unavailable(e: &io::Error) -> bool {
    e.raw_os_error() == Some(libc::EIO)
}

/// Sends a uniform-length run of datagrams to `to` in one scatter-gather `UDP_SEGMENT` `sendmsg`.
fn send_gso<B: AsRef<[u8]>>(
    fd: BorrowedFd<'_>,
    to: SocketAddr,
    seg_len: u16,
    datagrams: &[(SocketAddr, B)],
) -> io::Result<()> {
    debug_assert!(!datagrams.is_empty() && datagrams.len() <= MAX_GSO_SEGMENTS);
    let (storage, addr_len) = to_sockaddr(to);
    // SAFETY: `iovec` is plain data; every active slot up to `datagrams.len()` is filled below
    let mut iovs: [libc::iovec; MAX_GSO_SEGMENTS] = unsafe { std::mem::zeroed() };
    for (dst, (_, buf)) in iovs.iter_mut().zip(datagrams) {
        let bytes = buf.as_ref();
        *dst = libc::iovec {
            iov_base: bytes.as_ptr().cast_mut().cast(),
            iov_len: bytes.len(),
        };
    }
    // Align control buffer for `cmsghdr`
    let mut cbuf_aligned = [0usize; SEND_CMSG_SPACE / std::mem::size_of::<usize>()];
    // SAFETY: `msghdr` is plain C data initialized below
    let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
    hdr.msg_name = std::ptr::from_ref(&storage).cast_mut().cast();
    hdr.msg_namelen = addr_len;
    hdr.msg_iov = iovs.as_mut_ptr();
    hdr.msg_iovlen = datagrams.len() as _;
    hdr.msg_control = cbuf_aligned.as_mut_ptr().cast();
    // SAFETY: pure ABI size computation for `u16`
    let cmsg_space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<u16>() as libc::c_uint) };
    hdr.msg_controllen = cmsg_space as _;

    // SAFETY: `hdr.msg_control` is aligned and large enough for `cmsg_space` bytes
    let cmsg = unsafe { libc::CMSG_FIRSTHDR(&raw const hdr) };
    if cmsg.is_null() {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    // SAFETY: `cmsg` points inside `cbuf_aligned`, which outlives `sendmsg`
    unsafe {
        (*cmsg).cmsg_level = libc::SOL_UDP;
        (*cmsg).cmsg_type = libc::UDP_SEGMENT;
        (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<u16>() as libc::c_uint) as _;
        let data = libc::CMSG_DATA(cmsg);
        std::ptr::copy_nonoverlapping(
            seg_len.to_ne_bytes().as_ptr(),
            data,
            std::mem::size_of::<u16>(),
        );
    }

    // SAFETY: `hdr`, `storage`, `iovs`, `cbuf_aligned` and all referenced datagrams outlive the call
    let rc = unsafe { libc::sendmsg(fd.as_raw_fd(), &raw const hdr, libc::MSG_DONTWAIT) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Sends `datagrams` from `fd`, [`SLOTS`] per `sendmmsg` system call, in order. One that cannot go
/// out, such as to a destination without a route, is left out, and the ones after it still go.
fn send_mmsg<B: AsRef<[u8]>>(fd: BorrowedFd<'_>, datagrams: &[(SocketAddr, B)]) {
    for chunk in datagrams.chunks(SLOTS) {
        let addrs: Vec<_> = chunk.iter().map(|(to, _)| to.as_any()).collect();
        let iovs: Vec<[IoSlice<'_>; 1]> = chunk
            .iter()
            .map(|(_, d)| [IoSlice::new(d.as_ref())])
            .collect();
        let mut controls: Vec<SendAncillaryBuffer<'_, '_, '_>> = chunk
            .iter()
            .map(|_| SendAncillaryBuffer::default())
            .collect();
        let mut msgs: Vec<MMsgHdr<'_>> = addrs
            .iter()
            .zip(&iovs)
            .zip(controls.iter_mut())
            .map(|((addr, iov), control)| MMsgHdr::new_with_addr(addr, iov, control))
            .collect();
        let mut sent = 0;
        while sent < msgs.len() {
            match rustix::net::sendmmsg(fd, &mut msgs[sent..], SendFlags::DONTWAIT) {
                Ok(n) => sent += n.max(1),
                Err(rustix::io::Errno::AGAIN) => return,
                Err(_) => sent += 1,
            }
        }
    }
}

/// Builds a `sockaddr_storage` and its length from a `SocketAddr`.
fn to_sockaddr(addr: SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    // SAFETY: `sockaddr_storage` is plain C data
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    match addr {
        SocketAddr::V4(v4) => {
            let sin = libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: v4.port().to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from_ne_bytes(v4.ip().octets()),
                },
                sin_zero: [0; 8],
            };
            // SAFETY: `sockaddr_in` fits inside `sockaddr_storage`
            unsafe {
                std::ptr::from_mut(&mut storage)
                    .cast::<libc::sockaddr_in>()
                    .write(sin);
            }
            (
                storage,
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        }
        SocketAddr::V6(v6) => {
            let sin6 = libc::sockaddr_in6 {
                sin6_family: libc::AF_INET6 as libc::sa_family_t,
                sin6_port: v6.port().to_be(),
                sin6_flowinfo: v6.flowinfo(),
                sin6_addr: libc::in6_addr {
                    s6_addr: v6.ip().octets(),
                },
                sin6_scope_id: v6.scope_id(),
            };
            // SAFETY: `sockaddr_in6` fits inside `sockaddr_storage`
            unsafe {
                std::ptr::from_mut(&mut storage)
                    .cast::<libc::sockaddr_in6>()
                    .write(sin6);
            }
            (
                storage,
                std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
            )
        }
    }
}

/// A received source address, IPv4 or IPv6.
fn socket_addr(name: &libc::sockaddr_storage) -> Option<SocketAddr> {
    match libc::c_int::from(name.ss_family) {
        libc::AF_INET => {
            // SAFETY: the family says the storage holds a sockaddr_in, which is smaller
            let v4 = unsafe { &*std::ptr::from_ref(name).cast::<libc::sockaddr_in>() };
            Some(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::from(u32::from_be(v4.sin_addr.s_addr)),
                u16::from_be(v4.sin_port),
            )))
        }
        libc::AF_INET6 => {
            // SAFETY: the family says the storage holds a sockaddr_in6, which is smaller
            let v6 = unsafe { &*std::ptr::from_ref(name).cast::<libc::sockaddr_in6>() };
            Some(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from(v6.sin6_addr.s6_addr),
                u16::from_be(v6.sin6_port),
                v6.sin6_flowinfo,
                v6.sin6_scope_id,
            )))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::UdpSocket;
    use std::os::fd::AsFd as _;
    use std::time::Duration;

    fn receiver() -> UdpSocket {
        let socket = crate::userspace::dual_stack_udp(0).expect("dual-stack socket");
        socket.set_nonblocking(true).expect("nonblocking");
        socket
    }

    fn at(socket: &UdpSocket) -> SocketAddr {
        SocketAddr::from((
            Ipv4Addr::LOCALHOST,
            socket.local_addr().expect("addr").port(),
        ))
    }

    /// One receive takes what is queued, each datagram with its own source; a datagram too long
    /// for a slot is left out, and the ones after it are kept.
    #[test]
    fn a_batch_takes_what_is_queued_and_leaves_out_what_is_too_long() {
        let socket = receiver();
        let sender = UdpSocket::bind("127.0.0.1:0").expect("sender");
        for datagram in [vec![1u8; 100], vec![2u8; MAX_DATAGRAM + 1], vec![3u8; 1400]] {
            sender.send_to(&datagram, at(&socket)).expect("sent");
        }
        std::thread::sleep(Duration::from_millis(50));
        let mut batch = RecvBatch::new();
        assert_eq!(batch.recv(socket.as_fd()).expect("received"), 2);
        let from = sender.local_addr().expect("addr");
        let (first, src) = batch.get(0).expect("first");
        assert_eq!(
            (first, nett_core::transport::udp_source(src)),
            (&[1u8; 100][..], from)
        );
        let (third, _) = batch.get(1).expect("third");
        assert_eq!(third, &[3u8; 1400][..]);
        assert!(batch.get(2).is_none());
        assert_eq!(
            batch.recv(socket.as_fd()).map_err(|e| e.kind()),
            Err(io::ErrorKind::WouldBlock)
        );
    }

    /// More datagrams than one batch go out in order, to each one's own address.
    #[test]
    fn datagrams_go_out_in_order_batch_after_batch() {
        let socket = receiver();
        let (a, b) = (receiver(), receiver());
        let datagrams: Vec<(SocketAddr, Vec<u8>)> = (0..SLOTS as u16 + 10)
            .map(|i| {
                let to = if i % 2 == 0 { &a } else { &b };
                let to = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), at(to).port());
                (to, i.to_be_bytes().to_vec())
            })
            .collect();
        let mut sender = UdpSender::new();
        sender.send(socket.as_fd(), &datagrams);
        std::thread::sleep(Duration::from_millis(50));
        for (to, parity) in [(&a, 0u16), (&b, 1)] {
            let mut batch = RecvBatch::new();
            let mut got = Vec::new();
            while let Ok(n) = batch.recv(to.as_fd()) {
                for i in 0..n {
                    let (d, _) = batch.get(i).expect("datagram");
                    got.push(u16::from_be_bytes([d[0], d[1]]));
                }
            }
            let want: Vec<u16> = (0..SLOTS as u16 + 10).filter(|i| i % 2 == parity).collect();
            assert_eq!(got, want);
        }
    }

    /// Uniform same-destination bursts traverse `UDP_SEGMENT` and `UDP_GRO` cleanly in order.
    #[test]
    fn udp_gso_and_gro_roundtrip_over_loopback() {
        let rx = receiver();
        let gro = enable_gro(rx.as_fd());
        let tx = receiver();
        let dst = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), at(&rx).port());
        let expected = vec![
            vec![1u8; 1200],
            vec![2u8; 1200],
            vec![3u8; 1200],
            vec![4u8; 500],
        ];
        let datagrams: Vec<(SocketAddr, Vec<u8>)> =
            expected.iter().cloned().map(|b| (dst, b)).collect();
        let mut sender = UdpSender::new();
        sender.send(tx.as_fd(), &datagrams);
        std::thread::sleep(Duration::from_millis(50));

        let mut batch = RecvBatch::with_gro(gro, 4);
        // Again after the memory was given back
        for _ in 0..2 {
            let mut got = Vec::new();
            while let Ok(n) = batch.recv(rx.as_fd()) {
                for i in 0..n {
                    let (d, _) = batch.get(i).expect("datagram");
                    got.push(d.to_vec());
                }
            }
            assert_eq!(got, expected);
            assert_eq!(batch.grown, gro);
            batch.release();
            assert!(!batch.grown && batch.get(0).is_some() != gro);
            sender.send(tx.as_fd(), &datagrams);
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// `SendBatch` works on a connected UDP socket (as used by `nett-transport`'s obfuscated
    /// forwarder) and delivers all datagrams in order.
    #[test]
    fn send_batch_works_on_connected_socket() {
        let rx = receiver();
        let dst = at(&rx);
        let tx = UdpSocket::bind("127.0.0.1:0").expect("tx");
        tx.set_nonblocking(true).expect("nonblocking");
        tx.connect(dst).expect("connect");

        let mut out = SendBatch::new();
        let expected = vec![vec![5u8; 2000], vec![6u8; 2000], vec![7u8; 400]];
        for pkt in &expected {
            out.push(dst, pkt);
        }
        out.flush(tx.as_fd());
        assert!(out.slab.capacity() > 0);
        out.release();
        assert!(out.is_empty() && out.slab.capacity() == 0);
        std::thread::sleep(Duration::from_millis(50));

        let mut batch = RecvBatch::new();
        let mut got = Vec::new();
        while let Ok(n) = batch.recv(rx.as_fd()) {
            for i in 0..n {
                let (d, _) = batch.get(i).expect("datagram");
                got.push(d.to_vec());
            }
        }
        assert_eq!(got, expected);
    }

    /// A kernel that does not know `UDP_SEGMENT` ignores it in a send, so what it answers when asked
    /// decides; a socket of another family stands in for one here.
    #[test]
    fn a_socket_that_does_not_know_segmented_sends_gets_none() {
        assert!(splits_sends(receiver().as_fd()));
        let other = std::os::unix::net::UnixDatagram::unbound().expect("socket");
        assert!(!splits_sends(other.as_fd()));
    }

    /// What cannot go to one destination, one datagram or a run of them, holds back nothing for the
    /// others: a broadcast address takes nothing from a socket not set up for it.
    #[test]
    fn a_destination_that_fails_holds_back_nothing_for_the_others() {
        let rx = receiver();
        let good = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), at(&rx).port());
        let refused = SocketAddr::new(Ipv4Addr::BROADCAST.to_ipv6_mapped().into(), 9);
        let tx = receiver();
        for gso in [true, false] {
            let mut sender = UdpSender { gso: Some(gso) };
            let datagrams: Vec<(SocketAddr, Vec<u8>)> = [
                (refused, vec![1u8; 100]),
                (good, vec![2u8; 100]),
                (refused, vec![3u8; 100]),
                (refused, vec![4u8; 100]),
                (good, vec![5u8; 100]),
                (good, vec![6u8; 100]),
            ]
            .into();
            sender.send(tx.as_fd(), &datagrams);
            std::thread::sleep(Duration::from_millis(50));
            let mut batch = RecvBatch::new();
            let n = batch.recv(rx.as_fd()).expect("received");
            let got: Vec<u8> = (0..n)
                .map(|i| batch.get(i).expect("datagram").0[0])
                .collect();
            assert_eq!(got, [2, 5, 6], "segmented sends: {gso}");
            assert_eq!(sender.gso, Some(gso), "one destination decides nothing");
        }
    }
}
