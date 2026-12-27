//! Minimal netlink implementation: encodes only the few kinds of messages the mesh uses
//! (rtnetlink interfaces and addresses, WireGuard's generic netlink).
//!
//! For the message format see Linux's `include/uapi/linux/netlink.h`. All fields are in host byte order;
//! attributes are aligned to 4 bytes.

use std::io;
use std::os::fd::OwnedFd;
use std::time::Duration;

use rustix::net::netlink::SocketAddrNetlink;
use rustix::net::sockopt::{self, Timeout, set_socket_timeout};
use rustix::net::{
    AddressFamily, Protocol, RecvFlags, SendFlags, SocketFlags, SocketType, bind, recv, sendto,
    socket_with,
};
use zeroize::Zeroizing;

/// Upper limit on waiting for the kernel's reply. Netlink operations all complete locally and normally
/// take microseconds.
const REPLY_TIMEOUT: Duration = Duration::from_secs(5);

/// Receive buffer. A single netlink datagram from the kernel does not exceed one skb (about a page to 32
/// KiB for a dump).
const RECV_BUFFER: usize = 64 * 1024;

pub(crate) const NLMSG_HDR_LEN: usize = 16;
const NLA_HDR_LEN: usize = 4;

const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;

pub(crate) const NLM_F_REQUEST: u16 = 0x1;
pub(crate) const NLM_F_ACK: u16 = 0x4;
const NLM_F_DUMP_INTR: u16 = 0x10;
pub(crate) const NLM_F_DUMP: u16 = 0x300;
pub(crate) const NLM_F_REPLACE: u16 = 0x100;
pub(crate) const NLM_F_EXCL: u16 = 0x200;
pub(crate) const NLM_F_CREATE: u16 = 0x400;

pub(crate) const NLA_F_NESTED: u16 = 1 << 15;
const NLA_TYPE_MASK: u16 = !(NLA_F_NESTED | (1 << 14));

#[derive(Debug, thiserror::Error)]
pub(crate) enum NlError {
    #[error("netlink socket: {0}")]
    Io(#[from] io::Error),
    #[error("{0}")]
    Kernel(io::Error),
    #[error("malformed netlink reply: {0}")]
    Malformed(&'static str),
    #[error("dump was interrupted by a concurrent change")]
    Interrupted,
}

impl NlError {
    pub(crate) fn errno(&self) -> Option<i32> {
        match self {
            NlError::Kernel(e) => e.raw_os_error(),
            _ => None,
        }
    }
}

impl From<rustix::io::Errno> for NlError {
    fn from(e: rustix::io::Errno) -> Self {
        NlError::Io(e.into())
    }
}

pub(crate) struct Socket {
    fd: OwnedFd,
    seq: u32,
    buf: Vec<u8>,
}

impl Socket {
    /// When `protocol` is `None` it is `NETLINK_ROUTE` (its value is 0).
    pub(crate) fn open(protocol: Option<Protocol>) -> Result<Self, NlError> {
        let fd = socket_with(
            AddressFamily::NETLINK,
            SocketType::RAW,
            SocketFlags::CLOEXEC,
            protocol,
        )?;
        bind(&fd, &SocketAddrNetlink::new(0, 0))?;
        set_socket_timeout(&fd, Timeout::Recv, Some(REPLY_TIMEOUT))?;
        set_socket_timeout(&fd, Timeout::Send, Some(REPLY_TIMEOUT))?;
        Ok(Self {
            fd,
            seq: 0,
            buf: vec![0; RECV_BUFFER],
        })
    }

    /// Sends a request and collects the replies until the kernel acknowledges (ordinary requests) or the dump
    /// ends. Returns the content of each reply message with the message header removed. Requests that
    /// carry a private key are zeroed after sending ([`Message`] uses `Zeroizing` internally).
    pub(crate) fn request(&mut self, msg: Message) -> Result<Vec<Vec<u8>>, NlError> {
        self.seq = self.seq.wrapping_add(1);
        let seq = self.seq;
        let dump = msg.flags & NLM_F_DUMP == NLM_F_DUMP;
        let bytes = msg.finish(seq);
        let sent = sendto(
            &self.fd,
            &bytes,
            SendFlags::empty(),
            &SocketAddrNetlink::new(0, 0),
        )?;
        if sent != bytes.len() {
            return Err(NlError::Malformed("short send"));
        }

        let mut replies = Vec::new();
        let mut interrupted = false;
        loop {
            let (len, full_len) = recv(&self.fd, &mut self.buf[..], RecvFlags::TRUNC)?;
            if full_len > len {
                return Err(NlError::Malformed("reply larger than the receive buffer"));
            }
            let mut rest = &self.buf[..len];
            while !rest.is_empty() {
                let (header, payload, next) = split_message(rest)?;
                rest = next;
                if header.seq != seq {
                    // Not a reply to this request (for example a reply that arrived late after the previous timeout)
                    continue;
                }
                interrupted |= header.flags & NLM_F_DUMP_INTR != 0;
                match header.ty {
                    NLMSG_ERROR | NLMSG_DONE => {
                        let code = payload
                            .get(..4)
                            .and_then(|b| b.try_into().ok())
                            .map(i32::from_ne_bytes)
                            .ok_or(NlError::Malformed("short error message"))?;
                        if code < 0 {
                            return Err(NlError::Kernel(io::Error::from_raw_os_error(-code)));
                        }
                        // An ordinary request ends with an acknowledgement (error code 0), a dump ends with DONE
                        if header.ty == NLMSG_DONE || !dump {
                            return if interrupted {
                                Err(NlError::Interrupted)
                            } else {
                                Ok(replies)
                            };
                        }
                    }
                    // After an ordinary request's reply there is still an acknowledgement; keep reading until it arrives
                    _ => replies.push(payload.to_vec()),
                }
            }
        }
    }
}

impl Socket {
    /// Sends a batch of messages (an nftables transaction, which takes effect whole or not at all) and
    /// waits for the kernel's verdict on it.
    ///
    /// Only the last change asks for an acknowledgement. The kernel answers after it has gone through
    /// the whole batch, so an answer to every change would overflow the receive buffer from a few
    /// hundred changes on. It reports a change it refuses whether asked or not.
    pub(crate) fn request_batch(&mut self, msgs: Vec<Message>) -> Result<(), NlError> {
        let asking = msgs.iter().rposition(|m| m.flags & NLM_F_ACK != 0);
        let first = self.seq.wrapping_add(1);
        let mut last_change = first;
        let mut bytes = Vec::new();
        for (i, mut msg) in msgs.into_iter().enumerate() {
            self.seq = self.seq.wrapping_add(1);
            if Some(i) == asking {
                last_change = self.seq;
            } else {
                msg.flags &= !NLM_F_ACK;
            }
            bytes.extend_from_slice(&msg.finish(self.seq));
        }
        self.fit_send_buffer(bytes.len());
        let sent = sendto(
            &self.fd,
            &bytes,
            SendFlags::empty(),
            &SocketAddrNetlink::new(0, 0),
        )?;
        if sent != bytes.len() {
            return Err(NlError::Malformed("short send"));
        }
        if asking.is_none() {
            return Ok(());
        }
        loop {
            let (len, _) = recv(&self.fd, &mut self.buf[..], RecvFlags::empty())?;
            if batch_done(&self.buf[..len], first, last_change)? {
                return Ok(());
            }
        }
    }

    /// Makes room for one datagram of `len` bytes: the kernel takes none larger than the send buffer,
    /// about 200 KiB by default. `CAP_NET_ADMIN` goes past the system limit (`net.core.wmem_max`);
    /// when it is refused, sending says that the message is too large.
    fn fit_send_buffer(&self, len: usize) {
        // The kernel keeps a few bytes of the buffer to itself
        let needed = len + 1024;
        if sockopt::socket_send_buffer_size(&self.fd).is_ok_and(|size| size >= needed) {
            return;
        }
        if sockopt::set_socket_send_buffer_size_force(&self.fd, needed).is_err() {
            let _ = sockopt::set_socket_send_buffer_size(&self.fd, needed);
        }
    }

    /// Receives one datagram (for subscription-type sockets, for example nfnetlink_log); returns `None` on
    /// timeout.
    pub(crate) fn recv_datagram(&mut self) -> Result<Option<&[u8]>, NlError> {
        match recv(&self.fd, &mut self.buf[..], RecvFlags::empty()) {
            Ok((len, _)) => Ok(Some(&self.buf[..len])),
            Err(e) if e == rustix::io::Errno::AGAIN || e == rustix::io::Errno::INTR => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    pub(crate) fn set_recv_timeout(&self, timeout: Duration) -> Result<(), NlError> {
        set_socket_timeout(&self.fd, Timeout::Recv, Some(timeout))?;
        Ok(())
    }
}

/// Whether the kernel's answers in `replies` complete the batch whose messages are numbered from
/// `first`: they do once the change numbered `last_change` is acknowledged. A refused change is an
/// error, and so is a transaction refused as a whole, which the kernel reports on the batch's first
/// message and before the acknowledgement.
fn batch_done(mut replies: &[u8], first: u32, last_change: u32) -> Result<bool, NlError> {
    let mut done = false;
    while !replies.is_empty() {
        let (header, payload, next) = split_message(replies)?;
        replies = next;
        // Not an answer to this batch (for example one that arrived late after the previous timeout)
        let ours = header.seq.wrapping_sub(first) <= last_change.wrapping_sub(first);
        if header.ty != NLMSG_ERROR || !ours {
            continue;
        }
        let code = payload
            .get(..4)
            .and_then(|b| b.try_into().ok())
            .map(i32::from_ne_bytes)
            .ok_or(NlError::Malformed("short error message"))?;
        if code < 0 {
            return Err(NlError::Kernel(io::Error::from_raw_os_error(-code)));
        }
        done |= header.seq == last_change;
    }
    Ok(done)
}

pub(crate) struct Header {
    pub(crate) ty: u16,
    flags: u16,
    pub(crate) seq: u32,
}

pub(crate) fn split_message(buf: &[u8]) -> Result<(Header, &[u8], &[u8]), NlError> {
    if buf.len() < NLMSG_HDR_LEN {
        return Err(NlError::Malformed("truncated message header"));
    }
    let len = u32::from_ne_bytes(read4(buf, 0)) as usize;
    if len < NLMSG_HDR_LEN || len > buf.len() {
        return Err(NlError::Malformed("bad message length"));
    }
    let header = Header {
        ty: u16::from_ne_bytes([buf[4], buf[5]]),
        flags: u16::from_ne_bytes([buf[6], buf[7]]),
        seq: u32::from_ne_bytes(read4(buf, 8)),
    };
    let next = align(len).min(buf.len());
    Ok((header, &buf[NLMSG_HDR_LEN..len], &buf[next..]))
}

fn read4(buf: &[u8], at: usize) -> [u8; 4] {
    [buf[at], buf[at + 1], buf[at + 2], buf[at + 3]]
}

pub(crate) const fn align(len: usize) -> usize {
    (len + 3) & !3
}

/// A netlink message to send. The content uses `Zeroizing`: a message that sets the WireGuard private key
/// is zeroed after sending.
pub(crate) struct Message {
    ty: u16,
    flags: u16,
    buf: Zeroizing<Vec<u8>>,
}

impl Message {
    pub(crate) fn new(ty: u16, flags: u16) -> Self {
        let mut buf = Zeroizing::new(Vec::with_capacity(256));
        buf.resize(NLMSG_HDR_LEN, 0);
        Self { ty, flags, buf }
    }

    /// The fixed-size structure after the message header (`ifinfomsg`, `ifaddrmsg`, `genlmsghdr`), whose
    /// length is always a multiple of 4.
    pub(crate) fn fixed(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
        self.pad();
    }

    pub(crate) fn attr(&mut self, ty: u16, payload: &[u8]) {
        let len = u16::try_from(NLA_HDR_LEN + payload.len()).unwrap_or(u16::MAX);
        self.buf.extend_from_slice(&len.to_ne_bytes());
        self.buf.extend_from_slice(&ty.to_ne_bytes());
        self.buf.extend_from_slice(payload);
        self.pad();
    }

    pub(crate) fn attr_u8(&mut self, ty: u16, v: u8) {
        self.attr(ty, &[v]);
    }

    pub(crate) fn attr_u16(&mut self, ty: u16, v: u16) {
        self.attr(ty, &v.to_ne_bytes());
    }

    pub(crate) fn attr_u32(&mut self, ty: u16, v: u32) {
        self.attr(ty, &v.to_ne_bytes());
    }

    /// A NUL-terminated string attribute.
    pub(crate) fn attr_str(&mut self, ty: u16, s: &str) {
        let mut bytes = Vec::with_capacity(s.len() + 1);
        bytes.extend_from_slice(s.as_bytes());
        bytes.push(0);
        self.attr(ty, &bytes);
    }

    /// Starts a nested attribute and returns its position, to hand to [`Self::end_nested`].
    pub(crate) fn begin_nested(&mut self, ty: u16) -> usize {
        let start = self.buf.len();
        self.buf.extend_from_slice(&0u16.to_ne_bytes());
        self.buf
            .extend_from_slice(&(ty | NLA_F_NESTED).to_ne_bytes());
        start
    }

    pub(crate) fn end_nested(&mut self, start: usize) {
        let len = u16::try_from(self.buf.len() - start).unwrap_or(u16::MAX);
        self.buf[start..start + 2].copy_from_slice(&len.to_ne_bytes());
    }

    /// Undoes back to a position, used to move the last item to the next message when it does not fit.
    pub(crate) fn truncate(&mut self, len: usize) {
        self.buf.truncate(len);
    }

    pub(crate) fn len(&self) -> usize {
        self.buf.len()
    }

    fn pad(&mut self) {
        let padded = align(self.buf.len());
        self.buf.resize(padded, 0);
    }

    fn finish(mut self, seq: u32) -> Zeroizing<Vec<u8>> {
        let len = u32::try_from(self.buf.len()).unwrap_or(u32::MAX);
        self.buf[0..4].copy_from_slice(&len.to_ne_bytes());
        self.buf[4..6].copy_from_slice(&self.ty.to_ne_bytes());
        self.buf[6..8].copy_from_slice(&(self.flags | NLM_F_REQUEST).to_ne_bytes());
        self.buf[8..12].copy_from_slice(&seq.to_ne_bytes());
        // Port number 0: filled in by the kernel
        self.buf[12..16].copy_from_slice(&0u32.to_ne_bytes());
        self.buf
    }
}

/// Iterates over a run of attributes. The attribute type has the nesting and byte order flags removed.
pub(crate) fn attrs(buf: &[u8]) -> impl Iterator<Item = Result<(u16, &[u8]), NlError>> {
    let mut rest = buf;
    std::iter::from_fn(move || {
        if rest.len() < NLA_HDR_LEN {
            return None;
        }
        let len = usize::from(u16::from_ne_bytes([rest[0], rest[1]]));
        let ty = u16::from_ne_bytes([rest[2], rest[3]]) & NLA_TYPE_MASK;
        if len < NLA_HDR_LEN || len > rest.len() {
            rest = &[];
            return Some(Err(NlError::Malformed("bad attribute length")));
        }
        let payload = &rest[NLA_HDR_LEN..len];
        rest = &rest[align(len).min(rest.len())..];
        Some(Ok((ty, payload)))
    })
}

pub(crate) fn parse_u16(b: &[u8]) -> Result<u16, NlError> {
    b.try_into()
        .map(u16::from_ne_bytes)
        .map_err(|_| NlError::Malformed("u16 attribute"))
}

pub(crate) fn parse_u32(b: &[u8]) -> Result<u32, NlError> {
    b.try_into()
        .map(u32::from_ne_bytes)
        .map_err(|_| NlError::Malformed("u32 attribute"))
}

pub(crate) fn parse_u64(b: &[u8]) -> Result<u64, NlError> {
    b.try_into()
        .map(u64::from_ne_bytes)
        .map_err(|_| NlError::Malformed("u64 attribute"))
}

pub(crate) fn parse_str(b: &[u8]) -> Result<&str, NlError> {
    let b = b.strip_suffix(&[0]).unwrap_or(b);
    std::str::from_utf8(b).map_err(|_| NlError::Malformed("string attribute"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_and_parses_nested_attributes() {
        let mut m = Message::new(16, NLM_F_ACK);
        m.fixed(&[0u8; 4]);
        m.attr_str(3, "nett0");
        let nest = m.begin_nested(18);
        m.attr_str(1, "wireguard");
        m.end_nested(nest);
        m.attr_u32(4, 1280);
        let bytes = m.finish(7);

        let (header, payload, rest) = split_message(&bytes).expect("message");
        assert!(rest.is_empty());
        assert_eq!((header.ty, header.seq), (16, 7));
        assert_eq!(header.flags, NLM_F_ACK | NLM_F_REQUEST);
        let parsed: Vec<_> = attrs(&payload[4..])
            .collect::<Result<_, _>>()
            .expect("attrs");
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].0, 3);
        assert_eq!(parse_str(parsed[0].1).expect("str"), "nett0");
        assert_eq!(parsed[1].0, 18);
        let inner: Vec<_> = attrs(parsed[1].1)
            .collect::<Result<_, _>>()
            .expect("nested");
        assert_eq!(parse_str(inner[0].1).expect("str"), "wireguard");
        assert_eq!(parse_u32(parsed[2].1).expect("u32"), 1280);
    }

    /// The kernel's answer to message `seq`: an error code, or 0 for an acknowledgement.
    fn answer(seq: u32, code: i32) -> Vec<u8> {
        let mut m = Message::new(NLMSG_ERROR, 0);
        m.fixed(&code.to_ne_bytes());
        m.fixed(&[0u8; 16]);
        m.finish(seq).to_vec()
    }

    #[test]
    fn a_batch_holds_only_when_nothing_in_it_was_refused() {
        // A batch of messages 10 (its beginning) to 14 (its last change)
        let done = |replies: &[Vec<u8>]| batch_done(&replies.concat(), 10, 14);
        let refused = |replies: &[Vec<u8>], code: i32| match done(replies) {
            Err(NlError::Kernel(e)) => e.raw_os_error() == Some(code),
            _ => false,
        };

        assert!(done(&[answer(14, 0)]).expect("acknowledged"));
        assert!(!done(&[]).expect("no answer yet"));
        assert!(!done(&[answer(12, 0)]).expect("another change"));
        // Late answers to an earlier batch
        assert!(!done(&[answer(9, -libc::EINVAL)]).expect("not this batch"));

        // One change refused, the last one fine by itself
        assert!(refused(
            &[answer(12, -libc::ENOENT), answer(14, 0)],
            libc::ENOENT
        ));
        // Every change fine by itself, the transaction refused: reported on its beginning
        assert!(refused(
            &[answer(10, -libc::ENOMEM), answer(14, 0)],
            libc::ENOMEM
        ));

        // The numbers wrap around within a batch
        let last = 1;
        assert!(batch_done(&answer(last, 0), u32::MAX, last).expect("acknowledged"));
        assert!(batch_done(&answer(u32::MAX, -libc::EPERM), u32::MAX, last).is_err());
    }

    #[test]
    fn a_filter_rule_keeps_its_netlink_layout_and_byte_order() {
        use super::super::nft::{meta, rule, verdict};

        fn values(bytes: &[u8]) -> Vec<(u16, &[u8])> {
            attrs(bytes).collect::<Result<_, _>>().expect("attributes")
        }

        // Read the layout independently of the builder constants. The netlink headers
        // use native byte order while the register, metadata key and verdict use big endian.
        let bytes = rule("table", "chain", |m| {
            meta(m, libc::NFT_META_IIFNAME as u32);
            verdict(m, libc::NF_ACCEPT as u32);
        })
        .finish(17);
        let (header, payload, rest) = split_message(&bytes).expect("rule");
        assert!(rest.is_empty());
        assert_eq!(header.ty, 0x0a06);
        assert_eq!(
            header.flags,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | 0x800
        );
        assert_eq!(&payload[..4], &[1, 0, 0, 0]);
        let rule = values(&payload[4..]);
        assert_eq!(rule[0], (1, b"table\0".as_slice()));
        assert_eq!(rule[1], (2, b"chain\0".as_slice()));
        assert_eq!(rule[2].0, 4);
        let exprs = values(rule[2].1);
        let meta = values(exprs[0].1);
        assert_eq!(meta[0], (1, b"meta\0".as_slice()));
        let load = values(meta[1].1);
        assert_eq!(load[0], (2, 6u32.to_be_bytes().as_slice()));
        assert_eq!(load[1], (1, 1u32.to_be_bytes().as_slice()));
        let immediate = values(exprs[1].1);
        assert_eq!(immediate[0], (1, b"immediate\0".as_slice()));
        let attrs = values(immediate[1].1);
        assert_eq!(attrs[0], (1, 0u32.to_be_bytes().as_slice()));
        let verdict = values(attrs[1].1);
        assert_eq!(values(verdict[0].1)[0], (1, 1u32.to_be_bytes().as_slice()));
    }

    #[test]
    fn rejects_malformed_attributes() {
        let bad = [8u8, 0, 1, 0, 0, 0];
        assert!(matches!(
            attrs(&bad).next(),
            Some(Err(NlError::Malformed(_)))
        ));
        let mut short = vec![0u8; NLMSG_HDR_LEN];
        short[0..4].copy_from_slice(&64u32.to_ne_bytes());
        assert!(split_message(&short).is_err());
    }
}
