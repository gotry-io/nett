//! Manages nftables through netlink (`include/uapi/linux/netfilter/nf_tables.h`), and receives packets
//! copied by rules through nfnetlink_log. The mesh does not call the `nft` command (hard rule 1).
//!
//! There are two chains here: one hands the mesh a copy of UDP packets sent to the WireGuard port
//! whose first payload byte is the type of one of the mesh's messages (design/mesh.md section 7.1); other packets only incur a few
//! extra rule matches and are not copied; `log` only copies and does not affect connection tracking.
//! The other drops packets entering the WireGuard port from idle TLS loopback ports (section 5.3).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use rustix::net::netlink::NETFILTER;

use super::netlink::{Message, NLM_F_ACK, NLM_F_CREATE, NlError, Socket, attrs, split_message};
use crate::port_messages::WG_PORT_MESSAGES;
use crate::probe::{WG_COOKIE_LEN, WG_COOKIE_REPLY};

/// The table holding the probe rules, separate from the access control rules so it can be rebuilt as a
/// whole.
const TABLE: &str = "nett_probe";
const CHAIN: &str = "probe_in";

const NFNL_SUBSYS_ULOG: u16 = 4;
const NFNL_SUBSYS_NFTABLES: u16 = 10;
pub(super) const NFNL_MSG_BATCH_BEGIN: u16 = 0x10;
pub(super) const NFNL_MSG_BATCH_END: u16 = 0x11;
pub(super) const NFT_MSG_NEWTABLE: u16 = libc::NFT_MSG_NEWTABLE as u16;
pub(super) const NFT_MSG_DELTABLE: u16 = libc::NFT_MSG_DELTABLE as u16;
pub(super) const NFT_MSG_NEWCHAIN: u16 = libc::NFT_MSG_NEWCHAIN as u16;
pub(super) const NFT_MSG_NEWRULE: u16 = libc::NFT_MSG_NEWRULE as u16;
pub(super) const NFT_MSG_DELRULE: u16 = libc::NFT_MSG_DELRULE as u16;
const NLM_F_APPEND: u16 = 0x800;

pub(super) const NFPROTO_IPV4: u8 = libc::NFPROTO_IPV4 as u8;
pub(super) const NFPROTO_IPV6: u8 = libc::NFPROTO_IPV6 as u8;
pub(super) const NF_INET_FORWARD: u32 = libc::NF_INET_FORWARD as u32;
pub(super) const NFPROTO_INET: u8 = libc::NFPROTO_INET as u8;
const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;

pub(super) const NFTA_TABLE_NAME: u16 = 1;
pub(super) const NFTA_CHAIN_TABLE: u16 = 1;
pub(super) const NFTA_CHAIN_NAME: u16 = 3;
pub(super) const NFTA_CHAIN_HOOK: u16 = 4;
pub(super) const NFTA_CHAIN_POLICY: u16 = 5;
pub(super) const NFTA_CHAIN_TYPE: u16 = 7;
pub(super) const NFTA_HOOK_HOOKNUM: u16 = 1;
pub(super) const NFTA_HOOK_PRIORITY: u16 = 2;
const NF_INET_LOCAL_IN: u32 = libc::NF_INET_LOCAL_IN as u32;
pub(super) const NF_ACCEPT: u32 = 1;
pub(super) const NFTA_RULE_TABLE: u16 = 1;
pub(super) const NFTA_RULE_CHAIN: u16 = 2;
pub(super) const NFTA_RULE_EXPRESSIONS: u16 = 4;
const NFTA_LIST_ELEM: u16 = 1;
const NFTA_EXPR_NAME: u16 = 1;
const NFTA_EXPR_DATA: u16 = 2;
const NFTA_META_DREG: u16 = 1;
const NFTA_META_KEY: u16 = 2;
pub(super) const NFT_META_IIFNAME: u32 = libc::NFT_META_IIFNAME as u32;
pub(super) const NFT_META_OIFNAME: u32 = libc::NFT_META_OIFNAME as u32;
pub(super) const NFT_META_L4PROTO: u32 = libc::NFT_META_L4PROTO as u32;
const NFT_META_IIF: u32 = libc::NFT_META_IIF as u32;
pub(super) const NFTA_IMMEDIATE_DREG: u16 = 1;
pub(super) const NFTA_IMMEDIATE_DATA: u16 = 2;
const NFTA_DATA_VERDICT: u16 = 2;
const NFTA_VERDICT_CODE: u16 = 1;
const NFT_REG_VERDICT: u32 = 0;
pub(super) const NF_DROP: u32 = 0;
/// The loopback interface in a network namespace always has number 1.
const LOOPBACK_IFINDEX: u32 = 1;
const GUARD_CHAIN: &str = "tls_guard";
const NFTA_CMP_SREG: u16 = 1;
const NFTA_CMP_OP: u16 = 2;
const NFTA_CMP_DATA: u16 = 3;
pub(super) const NFTA_DATA_VALUE: u16 = 1;
pub(super) const NFT_CMP_EQ: u32 = 0;
pub(super) const NFT_CMP_LTE: u32 = 3;
pub(super) const NFT_CMP_GTE: u32 = 5;
pub(super) const NFTA_PAYLOAD_DREG: u16 = 1;
pub(super) const NFTA_PAYLOAD_BASE: u16 = 2;
pub(super) const NFTA_PAYLOAD_OFFSET: u16 = 3;
pub(super) const NFTA_PAYLOAD_LEN: u16 = 4;
const NFT_PAYLOAD_TRANSPORT_HEADER: u32 = 2;
const NFTA_LOG_GROUP: u16 = 1;
const NFTA_LOG_SNAPLEN: u16 = 3;
pub(super) const NFT_REG_1: u32 = 1;
const IPPROTO_UDP: u8 = 17;
const ENOENT: i32 = 2;

const NFULNL_MSG_PACKET: u16 = 0;
const NFULNL_MSG_CONFIG: u16 = 1;
const NFULA_PAYLOAD: u16 = 9;
const NFULA_CFG_CMD: u16 = 1;
const NFULA_CFG_MODE: u16 = 2;
const NFULA_CFG_QTHRESH: u16 = 4;
const NFULNL_CFG_CMD_BIND: u8 = 1;
const NFULNL_COPY_PACKET: u8 = 2;

/// Length of the copy: the longest message is a key request through a relay (design/mesh.md section 4.3),
/// 1284 bytes after the IPv6 and UDP headers of 48, with some margin.
const SNAPLEN: u32 = 1400;
/// Receive timeout: the receive thread uses it to periodically check whether it should exit.
const RECV_TIMEOUT: Duration = Duration::from_millis(500);

pub(super) fn nfgen(family: u8, res_id: u16) -> [u8; 4] {
    let id = res_id.to_be_bytes();
    [family, 0, id[0], id[1]]
}

pub(super) fn nft_type(msg: u16) -> u16 {
    (NFNL_SUBSYS_NFTABLES << 8) | msg
}

pub(super) fn batch(ty: u16) -> Message {
    let mut m = Message::new(ty, 0);
    m.fixed(&nfgen(0, NFNL_SUBSYS_NFTABLES));
    m
}

/// Appends a rule to an inet chain. Host firewall rules prepend to an existing
/// chain of a specific family, using the same expression encoding below.
pub(super) fn rule(table: &str, chain: &str, build: impl FnOnce(&mut Message)) -> Message {
    let mut rule = Message::new(
        nft_type(NFT_MSG_NEWRULE),
        NLM_F_ACK | NLM_F_CREATE | NLM_F_APPEND,
    );
    rule.fixed(&nfgen(NFPROTO_INET, 0));
    rule.attr_str(NFTA_RULE_TABLE, table);
    rule.attr_str(NFTA_RULE_CHAIN, chain);
    let exprs = rule.begin_nested(NFTA_RULE_EXPRESSIONS);
    build(&mut rule);
    rule.end_nested(exprs);
    rule
}

pub(super) fn meta(m: &mut Message, key: u32) {
    expr(m, "meta", |m| {
        m.attr(NFTA_META_KEY, &key.to_be_bytes());
        m.attr(NFTA_META_DREG, &NFT_REG_1.to_be_bytes());
    });
}

pub(super) fn verdict(m: &mut Message, code: u32) {
    expr(m, "immediate", |m| {
        m.attr(NFTA_IMMEDIATE_DREG, &NFT_REG_VERDICT.to_be_bytes());
        let data = m.begin_nested(NFTA_IMMEDIATE_DATA);
        let v = m.begin_nested(NFTA_DATA_VERDICT);
        m.attr(NFTA_VERDICT_CODE, &code.to_be_bytes());
        m.end_nested(v);
        m.end_nested(data);
    });
}

/// An expression: a name plus data (nested attributes).
pub(super) fn expr(m: &mut Message, name: &str, data: impl FnOnce(&mut Message)) {
    let elem = m.begin_nested(NFTA_LIST_ELEM);
    m.attr_str(NFTA_EXPR_NAME, name);
    let d = m.begin_nested(NFTA_EXPR_DATA);
    data(m);
    m.end_nested(d);
    m.end_nested(elem);
}

pub(super) fn cmp(m: &mut Message, op: u32, value: &[u8]) {
    expr(m, "cmp", |m| {
        m.attr(NFTA_CMP_SREG, &NFT_REG_1.to_be_bytes());
        m.attr(NFTA_CMP_OP, &op.to_be_bytes());
        let data = m.begin_nested(NFTA_CMP_DATA);
        m.attr(NFTA_DATA_VALUE, value);
        m.end_nested(data);
    });
}

pub(super) fn load_transport(m: &mut Message, offset: u32, len: u32) {
    expr(m, "payload", |m| {
        m.attr(NFTA_PAYLOAD_DREG, &NFT_REG_1.to_be_bytes());
        m.attr(
            NFTA_PAYLOAD_BASE,
            &NFT_PAYLOAD_TRANSPORT_HEADER.to_be_bytes(),
        );
        m.attr(NFTA_PAYLOAD_OFFSET, &offset.to_be_bytes());
        m.attr(NFTA_PAYLOAD_LEN, &len.to_be_bytes());
    });
}

/// Deletes an nftables table (along with its chains and rules); ignored when it does not exist.
pub(super) fn delete_table(name: &str) -> Result<(), NlError> {
    let mut del = Message::new(nft_type(NFT_MSG_DELTABLE), NLM_F_ACK);
    del.fixed(&nfgen(NFPROTO_INET, 0));
    del.attr_str(NFTA_TABLE_NAME, name);
    match Socket::open(Some(NETFILTER))?.request_batch(vec![
        batch(NFNL_MSG_BATCH_BEGIN),
        del,
        batch(NFNL_MSG_BATCH_END),
    ]) {
        Ok(()) => Ok(()),
        Err(e) if e.errno() == Some(ENOENT) => Ok(()),
        Err(e) => Err(e),
    }
}

/// Removes the rules that copy probes on the WireGuard port, which only kernel WireGuard needs
/// (design/userspace.md section 4.2).
pub(crate) fn remove_probe_copy() -> Result<(), NlError> {
    delete_table(TABLE)
}

/// All nftables tables the mesh creates.
pub(super) fn tables() -> [&'static str; 4] {
    [
        TABLE,
        super::filter::ACCESS_TABLE,
        super::filter::EDGE_TABLE,
        super::filter::INGRESS_TABLE,
    ]
}

/// Rebuilds the probe rules (IPv4 and IPv6): `udp dport <port> @th,64,8 <type> log group <group>` for
/// each probe type that arrives on the WireGuard port, and WireGuard's cookie reply `udp dport <port>
/// udp length 72 @th,64,8 3 log group <group>` (design/mesh.md section 7.1).
pub(crate) fn install_probe_copy(port: u16, group: u16) -> Result<(), NlError> {
    let mut sock = Socket::open(Some(NETFILTER))?;
    // Delete the old table first (ignored when it does not exist), then rebuild in one transaction
    let mut del = Message::new(nft_type(NFT_MSG_DELTABLE), NLM_F_ACK);
    del.fixed(&nfgen(NFPROTO_INET, 0));
    del.attr_str(NFTA_TABLE_NAME, TABLE);
    match sock.request_batch(vec![
        batch(NFNL_MSG_BATCH_BEGIN),
        del,
        batch(NFNL_MSG_BATCH_END),
    ]) {
        Ok(()) => {}
        Err(e) if e.errno() == Some(ENOENT) => {}
        Err(e) => return Err(e),
    }

    let mut table = Message::new(nft_type(NFT_MSG_NEWTABLE), NLM_F_ACK | NLM_F_CREATE);
    table.fixed(&nfgen(NFPROTO_INET, 0));
    table.attr_str(NFTA_TABLE_NAME, TABLE);

    let mut chain = Message::new(nft_type(NFT_MSG_NEWCHAIN), NLM_F_ACK | NLM_F_CREATE);
    chain.fixed(&nfgen(NFPROTO_INET, 0));
    chain.attr_str(NFTA_CHAIN_TABLE, TABLE);
    chain.attr_str(NFTA_CHAIN_NAME, CHAIN);
    let hook = chain.begin_nested(NFTA_CHAIN_HOOK);
    chain.attr(NFTA_HOOK_HOOKNUM, &NF_INET_LOCAL_IN.to_be_bytes());
    // The priority value does not affect the result: log does not terminate the rule, and the packet is
    // handed to the later chains and WireGuard as usual
    chain.attr(NFTA_HOOK_PRIORITY, &(-150i32).to_be_bytes());
    chain.end_nested(hook);
    chain.attr(NFTA_CHAIN_POLICY, &NF_ACCEPT.to_be_bytes());
    chain.attr_str(NFTA_CHAIN_TYPE, "filter");

    // The first byte after the 8-byte UDP header is the message type
    let probes = WG_PORT_MESSAGES.map(|kind| {
        copy_rule(port, group, |rule| {
            load_transport(rule, 8, 1);
            cmp(rule, NFT_CMP_EQ, &[kind]);
        })
    });
    let udp_len = u16::try_from(8 + WG_COOKIE_LEN).expect("cookie reply fits in a UDP datagram");
    let cookies = copy_rule(port, group, |rule| {
        load_transport(rule, 4, 2);
        cmp(rule, NFT_CMP_EQ, &udp_len.to_be_bytes());
        load_transport(rule, 8, 1);
        cmp(rule, NFT_CMP_EQ, &[WG_COOKIE_REPLY]);
    });

    let mut messages = vec![batch(NFNL_MSG_BATCH_BEGIN), table, chain];
    messages.extend(probes);
    messages.extend([cookies, batch(NFNL_MSG_BATCH_END)]);
    sock.request_batch(messages)
}

/// A copy of UDP packets sent to the WireGuard port that also satisfy `matches` is handed to log group
/// `group`.
fn copy_rule(port: u16, group: u16, matches: impl FnOnce(&mut Message)) -> Message {
    rule(TABLE, CHAIN, |m| {
        meta(m, NFT_META_L4PROTO);
        cmp(m, NFT_CMP_EQ, &[IPPROTO_UDP]);
        load_transport(m, 2, 2);
        cmp(m, NFT_CMP_EQ, &port.to_be_bytes());
        matches(m);
        expr(m, "log", |m| {
            m.attr(NFTA_LOG_GROUP, &group.to_be_bytes());
            m.attr(NFTA_LOG_SNAPLEN, &SNAPLEN.to_be_bytes());
        });
    })
}

/// Rebuilds the TLS protection chain (design/mesh.md section 5.3): for each idle loopback port, drops
/// packets matching
/// `iif lo udp sport <port> udp dport <WireGuard port>`. Old rules are cleared and new rules written in
/// one transaction.
pub(crate) fn set_tls_guard(wg_port: u16, idle: &[u16]) -> Result<(), NlError> {
    let mut sock = Socket::open(Some(NETFILTER))?;
    let mut table = Message::new(nft_type(NFT_MSG_NEWTABLE), NLM_F_ACK | NLM_F_CREATE);
    table.fixed(&nfgen(NFPROTO_INET, 0));
    table.attr_str(NFTA_TABLE_NAME, TABLE);

    let mut chain = Message::new(nft_type(NFT_MSG_NEWCHAIN), NLM_F_ACK | NLM_F_CREATE);
    chain.fixed(&nfgen(NFPROTO_INET, 0));
    chain.attr_str(NFTA_CHAIN_TABLE, TABLE);
    chain.attr_str(NFTA_CHAIN_NAME, GUARD_CHAIN);
    let hook = chain.begin_nested(NFTA_CHAIN_HOOK);
    chain.attr(NFTA_HOOK_HOOKNUM, &NF_INET_LOCAL_IN.to_be_bytes());
    chain.attr(NFTA_HOOK_PRIORITY, &0i32.to_be_bytes());
    chain.end_nested(hook);
    chain.attr(NFTA_CHAIN_POLICY, &NF_ACCEPT.to_be_bytes());
    chain.attr_str(NFTA_CHAIN_TYPE, "filter");

    // Deletion without a rule number: clears this chain
    let mut flush = Message::new(nft_type(NFT_MSG_DELRULE), NLM_F_ACK);
    flush.fixed(&nfgen(NFPROTO_INET, 0));
    flush.attr_str(NFTA_RULE_TABLE, TABLE);
    flush.attr_str(NFTA_RULE_CHAIN, GUARD_CHAIN);

    let mut messages = vec![batch(NFNL_MSG_BATCH_BEGIN), table, chain, flush];
    for port in idle {
        messages.push(rule(TABLE, GUARD_CHAIN, |m| {
            meta(m, NFT_META_IIF);
            // The interface number is compared in host byte order
            cmp(m, NFT_CMP_EQ, &LOOPBACK_IFINDEX.to_ne_bytes());
            meta(m, NFT_META_L4PROTO);
            cmp(m, NFT_CMP_EQ, &[IPPROTO_UDP]);
            load_transport(m, 0, 2);
            cmp(m, NFT_CMP_EQ, &port.to_be_bytes());
            load_transport(m, 2, 2);
            cmp(m, NFT_CMP_EQ, &wg_port.to_be_bytes());
            verdict(m, NF_DROP);
        }));
    }
    messages.push(batch(NFNL_MSG_BATCH_END));
    sock.request_batch(messages)
}

/// Subscription to nfnetlink_log: receives packets copied by the probe rules.
pub(crate) struct ProbeLog {
    sock: Socket,
    port: u16,
}

impl ProbeLog {
    pub(crate) fn bind(group: u16, port: u16) -> Result<Self, NlError> {
        let mut sock = Socket::open(Some(NETFILTER))?;
        let mut m = Message::new((NFNL_SUBSYS_ULOG << 8) | NFULNL_MSG_CONFIG, NLM_F_ACK);
        m.fixed(&nfgen(0, group));
        m.attr(NFULA_CFG_CMD, &[NFULNL_CFG_CMD_BIND]);
        let mut mode = SNAPLEN.to_be_bytes().to_vec();
        mode.extend_from_slice(&[NFULNL_COPY_PACKET, 0]);
        m.attr(NFULA_CFG_MODE, &mode);
        // Each packet is delivered immediately: by default it waits to accumulate 100 packets or 1 second, which
        // would make probe replies late
        m.attr(NFULA_CFG_QTHRESH, &1u32.to_be_bytes());
        sock.request(m)?;
        sock.set_recv_timeout(RECV_TIMEOUT)?;
        Ok(Self { sock, port })
    }

    /// Receives a batch of copied probes: each is (source address, UDP payload). Returns empty on timeout.
    pub(crate) fn recv(&mut self) -> Result<Vec<(SocketAddr, Vec<u8>)>, NlError> {
        let port = self.port;
        let Some(mut rest) = self.sock.recv_datagram()? else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        while !rest.is_empty() {
            let (header, payload, next) = split_message(rest)?;
            rest = next;
            if header.ty != (NFNL_SUBSYS_ULOG << 8) | NFULNL_MSG_PACKET || payload.len() < 4 {
                continue;
            }
            let family = payload[0];
            for attr in attrs(&payload[4..]) {
                let (ty, packet) = attr?;
                if ty == NFULA_PAYLOAD
                    && let Some(probe) = parse_packet(family, packet, port)
                {
                    out.push(probe);
                }
            }
        }
        Ok(out)
    }
}

/// Takes the source address and UDP payload from a packet that starts at the network layer header.
fn parse_packet(family: u8, p: &[u8], port: u16) -> Option<(SocketAddr, Vec<u8>)> {
    let (src, udp) = match family {
        AF_INET if p.len() >= 20 && p[0] >> 4 == 4 && p[9] == IPPROTO_UDP => {
            let ihl = usize::from(p[0] & 0x0f) * 4;
            (
                IpAddr::V4(Ipv4Addr::new(p[12], p[13], p[14], p[15])),
                p.get(ihl..)?,
            )
        }
        AF_INET6 if p.len() >= 40 && p[0] >> 4 == 6 && p[6] == IPPROTO_UDP => {
            let src: [u8; 16] = p[8..24].try_into().ok()?;
            (IpAddr::V6(Ipv6Addr::from(src)), &p[40..])
        }
        _ => return None,
    };
    if udp.len() < 8 || u16::from_be_bytes([udp[2], udp[3]]) != port {
        return None;
    }
    let len = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
    let sport = u16::from_be_bytes([udp[0], udp[1]]);
    let data = udp.get(8..len.max(8))?;
    Some((SocketAddr::new(src, sport), data.to_vec()))
}
