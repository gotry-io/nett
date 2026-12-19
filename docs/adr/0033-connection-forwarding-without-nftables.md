# 0033. Connection forwarding on a smart gateway without nftables

- Status: accepted
- Date: 2026-12-10

## Context

A smart gateway forwards connections from the mesh to the LAN prefixes it advertises, with its own LAN address as the source (design/mesh.md section 10). Where the kernel has nftables, nett's tables filter, forward and masquerade, on the kernel data plane and the userspace one alike (mesh.md section 10.1).

Synology DSM, where a home's always-on NAS often runs, has none of this to build on. Its kernel has no nftables; its iptables is the legacy one, whose filter table DSM rewrites when its firewall settings change and when containers start or stop (design/dsm.md section 3); and the mesh runs no external commands (hard rule 1). The userspace data plane filters there in the nett daemon (design/userspace.md section 5), and packets it hands the kernel are ordinary packets arriving on `nett0`: the kernel would forward them only with DSM's own rules allowing it, and would not translate their source.

macOS, where an always-on Mac is a home's server as often as a NAS is, has the same gap. Its packet filter, pf, could translate, but forwarding is off by default, and pf holds one ruleset for the whole system, which macOS's own services and other programs load too.

How comparable products forward on such a machine:

- **Tailscale** (v1.106.4) handles subnet routes on Synology in its userspace network stack even when it has a TUN (`cmd/tailscaled/tailscaled.go`, `handleSubnetsInNetstack`), and installs no iptables or nftables rules there (`wgengine/router/osrouter/router_linux.go`, `platformCanNetfilter`: "Synology doesn't support iptables or nftables. Attempting to run it just blocks for a long time"; `ipn/ipnlocal/local.go`, "we don't use iptables on Synology"). After its packet filter (`net/tstun/wrap.go`), gVisor's netstack terminates each connection and dials the destination from a socket of the machine, so the LAN sees the NAS's own address and kernel forwarding is not needed. Pings are answered by running the system `ping`; its guide says shared subnets are "reachable over UDP and TCP, but not necessarily pingable". `tailscaled` on macOS does the same (v1.106.7, `handleSubnetsInNetstack` is true for `darwin`). On FreeBSD, which has pf too, it also stays with its userspace stack, because the rules need "anchor references in the host's pf ruleset, which cannot be inserted at runtime without losing the contents of tables the ruleset references";
- **NetBird** (v0.85.0) does the same on routing peers without a kernel firewall: route ACLs first, then a gVisor stack that terminates TCP and dials from a socket of the machine (`client/firewall/uspfilter`, `client/firewall/uspfilter/forwarder/tcp.go`), and on every system but Linux has no other way (v0.85.2 `client/firewall/create.go`).

Both carry a TCP/IP stack in userspace, gVisor's, written in Go.

## Decision

On a smart gateway whose kernel has no nftables, Synology DSM and macOS, the nett daemon forwards connections instead of packets, with the kernel's own TCP stack:

1. **The signed rules decide first**: a new connection from the mesh to an address in this machine's advertised prefixes goes through the access filter on its original source, destination and port, as every connection on the userspace data plane does (mesh.md section 12). What no rule allows is dropped there, and nothing after the filter widens it;
2. **Redirected into the kernel**: the data plane rewrites the destination of an allowed TCP connection to this machine's mesh address and its forwarding port, and its source port to one unique among the connections it forwards, records the original addresses in a bounded table, and writes the packet into the TUN. Packets the kernel sends back from the forwarding port get the original addresses back;
3. **The forwarding port**: while the machine advertises routes and has no nftables, its mesh listens on one TCP port the kernel picks, on its mesh addresses and bound to the mesh interface. It accepts only a connection the data plane's table records, closes any other at once, and connects only to the original destination that record names, from this machine's own address. The bounds and timeouts are those of served ports (ADR 0028): 1024 connections, 8 KiB of buffer each way, 10 seconds to connect, TCP keepalive on both sides;
4. **UDP** is forwarded through one socket per flow, connected to its destination from this machine's address; flows are bounded and idle ones close. **ICMP and fragments** are not forwarded;
5. **Failing closed**: while the port cannot be bound, new connections to the prefixes are dropped. While the table is full, a new connection's first packet is dropped, so the member's TCP sends it again and the connection waits for a place, as on a served port (hard rule 14); connections already forwarded stay;
6. Hard rule 2 names the forwarding port among what the mesh serves on mesh addresses.

The details are in mesh.md section 10.2.

## Rationale

- **What reaches the LAN is decided by the signed rules alone**: the redirect follows the filter and changes no decision, and the forwarder dials only the destination the filter allowed. A connection that reaches the port without the data plane's record, from a member or from a LAN host addressing the mesh address, is closed before any byte is copied;
- **The kernel's TCP stack instead of a second one**: the system already does retransmission, congestion control, window scaling and keepalive for every socket on the gateway. The data plane rewrites addresses and ports of packets it already parses, and the forwarder is the served-port forwarder pointed at another destination. Nothing new is placed on the system and no dependency is added;
- **The LAN sees the gateway's own address**, as with masquerading on Linux and as Tailscale and NetBird do here: hosts need no route back to the mesh;
- **DSM's firewall applies as on any port**: the redirected connection arrives on `nett0` with the member's mesh address as its source, which the rule the user adds for the mesh prefixes already allows (dsm.md section 9). nett adds no rule of its own and needs no kernel forwarding;
- **One mechanism on both systems**: the redirect, the table and the forwarder know nothing of the platform; a platform only says that its kernel has no nftables;
- **A port the kernel picks** collides with no service of the gateway, including one listening on all addresses.

## Alternatives considered

- **A userspace TCP/IP stack in the daemon, as Tailscale and NetBird have**: in Rust that is smoltcp (v0.14.0): a second implementation of TCP with its own buffers and timers per connection, a large dependency for a node held to the memory budget of hard rule 14, and its license, 0BSD, is not on the project's list;
- **Packet forwarding with iptables rules on DSM**: DSM rewrites its filter table at any time, so the rules would not hold, and adding them means running iptables, an external command the mesh does not run (hard rules 1 and 9);
- **pf rules on macOS**: they need kernel forwarding turned on for the whole Mac and a place in a ruleset other programs load, a system setting nett would have to keep in place and take back (release.md section 8 lists what nett places, and nothing there is needed for this);
- **Translation in the data plane with the kernel forwarding**: a packet the data plane writes into the TUN with the NAS's own LAN address as its source is a packet from a local address arriving on another interface, which the kernel drops; and forwarding would still depend on DSM's iptables;
- **No smart gateway on DSM or macOS**: the NAS or the Mac is often the one machine at home that is always on, and Tailscale offers both as subnet routers. A host that only the Mac should answer for, a virtual machine on it for example, would need another machine on the LAN in between.

## Consequences

- CLAUDE.md hard rule 2 lists the forwarding port; it is the one port the mesh listens on that no signed node policy names, and only the data plane's own redirects get through it;
- The userspace data plane keeps a bounded table of forwarded connections and flows, counted against the idle budget of hard rule 14 (scenario 38 measures it);
- Pings to hosts behind such a gateway get no answer; troubleshooting.md says so;
- design/release.md section 8 is unchanged: nothing is placed on the system.
