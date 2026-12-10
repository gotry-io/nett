//! The system's forwarding chain on a gateway (design/mesh.md section 10.1, design/devices.md
//! section 6).
//!
//! Docker, and firewalls such as ufw, set the policy of the `filter FORWARD` chain to drop. An accept in
//! nett's own table does not get past a drop in another table, so while this machine forwards for the
//! mesh, rules at the top of that chain accept its traffic: on a mobile gateway alone, what comes from
//! the mesh interface and goes back out of it (`-i nett0 -o nett0 -j ACCEPT`); on a smart gateway,
//! everything from the mesh interface (`-i nett0 -j ACCEPT`) and the replies to it on connections
//! already established (`-o nett0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT`), so the LAN
//! opens no new connection into the mesh here. The rules are written the way `iptables-nft` writes
//! those, so iptables, and Docker through it, keep reading the chain; nett's own forwarding chain
//! still decides which traffic from the mesh interface passes. Each rule carries a comment nett finds
//! it by, and goes when the machine stops forwarding and with the mesh interface. Other base chains on
//! the forward hook that drop by default are reported, not changed.

use rustix::net::netlink::NETFILTER;

use super::netlink::{Message, NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP, NlError, Socket, attrs};
use super::nft::{
    NF_ACCEPT, NF_DROP, NFNL_MSG_BATCH_BEGIN, NFNL_MSG_BATCH_END, NFT_CMP_EQ, NFT_MSG_NEWRULE,
    NFT_REG_1, NFT_REG_VERDICT, NFTA_CHAIN_HOOK, NFTA_CHAIN_NAME, NFTA_CHAIN_POLICY,
    NFTA_CHAIN_TABLE, NFTA_DATA_VERDICT, NFTA_HOOK_HOOKNUM, NFTA_IMMEDIATE_DATA,
    NFTA_IMMEDIATE_DREG, NFTA_META_DREG, NFTA_META_KEY, NFTA_RULE_CHAIN, NFTA_RULE_EXPRESSIONS,
    NFTA_RULE_TABLE, NFTA_VERDICT_CODE, batch, cmp, expr, nfgen, nft_type,
};
use crate::dataplane::INTERFACE_NAME;

const TABLE: &str = "filter";
const CHAIN: &str = "FORWARD";

/// The gateway nett's rules in `filter FORWARD` accept traffic for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Accept {
    /// A mobile gateway alone: its devices' traffic goes back out of the mesh interface.
    BackToMesh,
    /// A smart gateway, whose advertised prefixes are behind another interface.
    FromMesh,
}

impl Accept {
    fn rules(self) -> &'static [Rule] {
        match self {
            Self::BackToMesh => &[Rule::Devices],
            Self::FromMesh => &[Rule::Forwarding, Rule::Replies],
        }
    }
}

/// One of nett's rules in `filter FORWARD`, found by its comment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rule {
    /// `-i nett0 -o nett0 -j ACCEPT`
    Devices,
    /// `-i nett0 -j ACCEPT`
    Forwarding,
    /// `-o nett0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT`
    Replies,
}

const RULES: [Rule; 3] = [Rule::Devices, Rule::Forwarding, Rule::Replies];

impl Rule {
    fn comment(self) -> &'static str {
        match self {
            Self::Devices => "nett: devices through this mobile gateway",
            Self::Forwarding => "nett: forwarding through this smart gateway",
            Self::Replies => "nett: replies through this smart gateway",
        }
    }
}

const NFT_MSG_GETCHAIN: u16 = 4;
const NFT_MSG_GETRULE: u16 = 7;
const NFT_MSG_DELRULE: u16 = 8;
const NFTA_RULE_HANDLE: u16 = 3;
const NFTA_RULE_USERDATA: u16 = 7;
/// The comment's type in nftables' rule userdata (`NFTNL_UDATA_RULE_COMMENT`).
const UDATA_RULE_COMMENT: u8 = 0;
const NFPROTO_UNSPEC: u8 = 0;
const NFPROTO_IPV4: u8 = 2;
const NFPROTO_IPV6: u8 = 10;
const NF_INET_FORWARD: u32 = 2;
const NFT_META_IIFNAME: u32 = 6;
const NFT_META_OIFNAME: u32 = 7;
const ENOENT: i32 = 2;
const NFTA_MATCH_NAME: u16 = 1;
const NFTA_MATCH_REV: u16 = 2;
const NFTA_MATCH_INFO: u16 = 3;
/// The revision of the `conntrack` match `iptables-nft` writes, whose data is `struct
/// xt_conntrack_mtinfo3` (linux/netfilter/xt_conntrack.h).
const CONNTRACK_REV: u32 = 3;
/// The size of `struct xt_conntrack_mtinfo3`, 162 bytes of fields padded to 164, rounded up to 8
/// bytes as `XT_ALIGN` does: the kernel accepts the match data only at this length.
const CONNTRACK_INFO_LEN: usize = 168;
/// Offsets of `match_flags` and `state_mask` in it: eight 16-byte addresses and masks, two `u32`
/// expiry bounds, then `u16` fields in host byte order: `l4proto`, four ports, `match_flags`,
/// `invert_flags`, `state_mask`.
const CONNTRACK_MATCH_FLAGS: usize = 146;
const CONNTRACK_STATE_MASK: usize = 150;
/// `XT_CONNTRACK_STATE`: match on the state.
const XT_CONNTRACK_STATE: u16 = 1;
/// `XT_CONNTRACK_STATE_BIT` of `IP_CT_ESTABLISHED` and of `IP_CT_RELATED`.
const CT_ESTABLISHED_OR_RELATED: u16 = (1 << 1) | (1 << 2);

/// A base chain on the forward hook.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Chain {
    family: u8,
    table: String,
    name: String,
    drops: bool,
}

/// Makes the rules of the gateway `want` present while the chain drops by default, and every other
/// rule of nett's absent. Returns the other forward chains that drop by default, as `<family> <table>
/// <chain>`, for the problem the gateway lists while it forwards.
pub(crate) fn reconcile(want: Option<Accept>) -> Result<Vec<String>, NlError> {
    let chains = forward_chains()?;
    for family in [NFPROTO_IPV4, NFPROTO_IPV6] {
        let drops = chains
            .iter()
            .any(|c| c.family == family && c.table == TABLE && c.name == CHAIN && c.drops);
        let wanted = want.filter(|_| drops).map_or(&[][..], Accept::rules);
        let ours = our_rules(family)?;
        for (handle, _) in ours.iter().filter(|(_, rule)| !wanted.contains(rule)) {
            delete(family, *handle)?;
        }
        let missing: Vec<Rule> = wanted
            .iter()
            .copied()
            .filter(|rule| !ours.iter().any(|(_, r)| r == rule))
            .collect();
        if !missing.is_empty() {
            insert(family, &missing)?;
        }
    }
    if want.is_none() {
        return Ok(Vec::new());
    }
    Ok(chains
        .into_iter()
        .filter(|c| c.drops && !(c.table == TABLE && c.name == CHAIN))
        .filter(|c| !c.table.starts_with("nett_"))
        .map(|c| format!("{} {} {}", family_name(c.family), c.table, c.name))
        .collect())
}

/// Removes nett's rules from both families, with the mesh interface.
pub(crate) fn remove() -> Result<(), NlError> {
    reconcile(None).map(|_| ())
}

fn family_name(family: u8) -> &'static str {
    match family {
        NFPROTO_IPV4 => "ip",
        NFPROTO_IPV6 => "ip6",
        1 => "inet",
        _ => "other",
    }
}

fn forward_chains() -> Result<Vec<Chain>, NlError> {
    let mut m = Message::new(nft_type(NFT_MSG_GETCHAIN), NLM_F_DUMP);
    m.fixed(&nfgen(NFPROTO_UNSPEC, 0));
    let replies = Socket::open(Some(NETFILTER))?.request(m)?;
    let mut chains = Vec::new();
    for reply in replies {
        let Some((&family, body)) = reply.split_first() else {
            continue;
        };
        let body = body.get(3..).unwrap_or_default();
        let (mut table, mut name, mut hook, mut policy) = (None, None, None, None);
        for attr in attrs(body) {
            let (ty, payload) = attr?;
            match ty {
                NFTA_CHAIN_TABLE => table = Some(text(payload)),
                NFTA_CHAIN_NAME => name = Some(text(payload)),
                NFTA_CHAIN_POLICY => policy = be_u32(payload),
                NFTA_CHAIN_HOOK => {
                    for inner in attrs(payload) {
                        let (ty, payload) = inner?;
                        if ty == NFTA_HOOK_HOOKNUM {
                            hook = be_u32(payload);
                        }
                    }
                }
                _ => {}
            }
        }
        if let (Some(table), Some(name), Some(NF_INET_FORWARD)) = (table, name, hook) {
            chains.push(Chain {
                family,
                table,
                name,
                drops: policy == Some(NF_DROP),
            });
        }
    }
    Ok(chains)
}

/// Handles of the rules in this family's `filter FORWARD` that carry one of nett's comments, with
/// the rule each is.
fn our_rules(family: u8) -> Result<Vec<(u64, Rule)>, NlError> {
    let mut m = Message::new(nft_type(NFT_MSG_GETRULE), NLM_F_DUMP);
    m.fixed(&nfgen(family, 0));
    m.attr_str(NFTA_RULE_TABLE, TABLE);
    m.attr_str(NFTA_RULE_CHAIN, CHAIN);
    let replies = match Socket::open(Some(NETFILTER))?.request(m) {
        Ok(r) => r,
        Err(e) if e.errno() == Some(ENOENT) => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut handles = Vec::new();
    for reply in replies {
        let body = reply.get(4..).unwrap_or_default();
        let (mut handle, mut rule) = (None, None);
        for attr in attrs(body) {
            let (ty, payload) = attr?;
            match ty {
                NFTA_RULE_HANDLE => {
                    handle = payload.try_into().ok().map(u64::from_be_bytes);
                }
                NFTA_RULE_USERDATA => {
                    rule = RULES
                        .into_iter()
                        .find(|r| payload == userdata(*r).as_slice());
                }
                _ => {}
            }
        }
        if let (Some(handle), Some(rule)) = (handle, rule) {
            handles.push((handle, rule));
        }
    }
    Ok(handles)
}

/// Adds the rules in one transaction, so a gateway never accepts its traffic out of the mesh
/// interface without the replies, or the other way round.
fn insert(family: u8, rules: &[Rule]) -> Result<(), NlError> {
    let mut messages = vec![batch(NFNL_MSG_BATCH_BEGIN)];
    messages.extend(rules.iter().map(|r| rule_message(family, *r)));
    messages.push(batch(NFNL_MSG_BATCH_END));
    Socket::open(Some(NETFILTER))?.request_batch(messages)
}

fn rule_message(family: u8, kind: Rule) -> Message {
    // Without NLM_F_APPEND the rule goes to the top of the chain
    let mut rule = Message::new(nft_type(NFT_MSG_NEWRULE), NLM_F_ACK | NLM_F_CREATE);
    rule.fixed(&nfgen(family, 0));
    rule.attr_str(NFTA_RULE_TABLE, TABLE);
    rule.attr_str(NFTA_RULE_CHAIN, CHAIN);
    let exprs = rule.begin_nested(NFTA_RULE_EXPRESSIONS);
    match kind {
        Rule::Devices => {
            interface(&mut rule, NFT_META_IIFNAME);
            interface(&mut rule, NFT_META_OIFNAME);
        }
        Rule::Forwarding => interface(&mut rule, NFT_META_IIFNAME),
        Rule::Replies => {
            interface(&mut rule, NFT_META_OIFNAME);
            // The xtables match rather than nftables' own `ct state`: iptables-nft cannot read a
            // chain that holds the latter, and Docker manages its rules through iptables
            expr(&mut rule, "match", |m| {
                m.attr_str(NFTA_MATCH_NAME, "conntrack");
                m.attr(NFTA_MATCH_REV, &CONNTRACK_REV.to_be_bytes());
                m.attr(NFTA_MATCH_INFO, &established_or_related());
            });
        }
    }
    expr(&mut rule, "immediate", |m| {
        m.attr(NFTA_IMMEDIATE_DREG, &NFT_REG_VERDICT.to_be_bytes());
        let data = m.begin_nested(NFTA_IMMEDIATE_DATA);
        let v = m.begin_nested(NFTA_DATA_VERDICT);
        m.attr(NFTA_VERDICT_CODE, &NF_ACCEPT.to_be_bytes());
        m.end_nested(v);
        m.end_nested(data);
    });
    rule.end_nested(exprs);
    rule.attr(NFTA_RULE_USERDATA, &userdata(kind));
    rule
}

/// The `conntrack` match's data for `--ctstate RELATED,ESTABLISHED`, the other fields zero.
fn established_or_related() -> [u8; CONNTRACK_INFO_LEN] {
    let mut info = [0; CONNTRACK_INFO_LEN];
    info[CONNTRACK_MATCH_FLAGS..CONNTRACK_MATCH_FLAGS + 2]
        .copy_from_slice(&XT_CONNTRACK_STATE.to_ne_bytes());
    info[CONNTRACK_STATE_MASK..CONNTRACK_STATE_MASK + 2]
        .copy_from_slice(&CT_ESTABLISHED_OR_RELATED.to_ne_bytes());
    info
}

fn delete(family: u8, handle: u64) -> Result<(), NlError> {
    let mut del = Message::new(nft_type(NFT_MSG_DELRULE), NLM_F_ACK);
    del.fixed(&nfgen(family, 0));
    del.attr_str(NFTA_RULE_TABLE, TABLE);
    del.attr_str(NFTA_RULE_CHAIN, CHAIN);
    del.attr(NFTA_RULE_HANDLE, &handle.to_be_bytes());
    match Socket::open(Some(NETFILTER))?.request_batch(vec![
        batch(NFNL_MSG_BATCH_BEGIN),
        del,
        batch(NFNL_MSG_BATCH_END),
    ]) {
        Err(e) if e.errno() == Some(ENOENT) => Ok(()),
        other => other,
    }
}

/// `meta iifname` (or `oifname`) equal to the mesh interface, compared with the name and its NUL as
/// iptables-nft compares an exact interface name.
fn interface(m: &mut Message, key: u32) {
    expr(m, "meta", |m| {
        m.attr(NFTA_META_KEY, &key.to_be_bytes());
        m.attr(NFTA_META_DREG, &NFT_REG_1.to_be_bytes());
    });
    let mut name = INTERFACE_NAME.as_bytes().to_vec();
    name.push(0);
    cmp(m, NFT_CMP_EQ, &name);
}

/// The comment as nftables stores it in rule userdata: type, length, then the text with its NUL.
fn userdata(kind: Rule) -> Vec<u8> {
    let comment = kind.comment();
    let mut out = vec![UDATA_RULE_COMMENT, 0];
    out.extend_from_slice(comment.as_bytes());
    out.push(0);
    out[1] = u8::try_from(comment.len() + 1).unwrap_or(u8::MAX);
    out
}

fn text(payload: &[u8]) -> String {
    String::from_utf8_lossy(payload.strip_suffix(&[0]).unwrap_or(payload)).into_owned()
}

fn be_u32(payload: &[u8]) -> Option<u32> {
    payload.try_into().ok().map(u32::from_be_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_comment_is_one_nftables_userdata_entry() {
        for kind in RULES {
            let data = userdata(kind);
            assert_eq!(data[0], UDATA_RULE_COMMENT);
            assert_eq!(usize::from(data[1]), data.len() - 2);
            assert_eq!(&data[2..data.len() - 1], kind.comment().as_bytes());
            assert_eq!(data.last(), Some(&0));
        }
    }
}
