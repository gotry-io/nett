# Names and Diagnostics

- Status: draft
- Phase: M1 (roadmap: hostnames and hostname resolution, `whois`, `nett doctor`)

## 1. Goals

Everyday use on top of a working mesh:

- Reach a machine by name: `ssh nas.nett.internal` instead of a mesh address;
- Know who an address belongs to, from what this machine has verified (`nett whois`);
- See whether a peer answers right now, over which path and how fast (`nett ping`);
- Find out what is wrong in plain words, with what to do about it (`nett doctor`).

Hostnames, the responder's scope and the identity rule are decided in mesh.md section 11; this document is how they are built. Aliases are added with `nett site alias` (site.md section 4.2).

## 2. The DNS responder

- **Where**: the mesh answers on UDP port 53 of this machine's own mesh addresses (IPv4 and IPv6), and nowhere else (hard rule 2). With the userspace data plane, a query this machine sends to itself reaches the data plane, which answers it from the same names (userspace.md section 4). The socket is bound once the mesh interface has its addresses. The nett daemon runs as root; on Linux and in containers it keeps a few capabilities, `CAP_NET_BIND_SERVICE` among them for this port (ADR 0013). If the port cannot be bound, status lists a problem and the mesh keeps working;
- **What**: `A` and `AAAA` under `nett.internal`, for three kinds of names; the names come from the desired state (unsigned, mesh.md section 11) and the addresses from what this machine verified, so a wrong name can only point at a real member, device or advertised route, never at an address outside the mesh:
  - `<node name>`, for every admitted member: its mesh addresses from its admission material;
  - `<device name>`, for every device whose credential this machine accepted: the credential's addresses;
  - `<alias>`, for every alias in the desired state that points at an admitted member (its mesh addresses) or at an address inside a prefix an admitted member advertises in its verified routes (that address, `A` or `AAAA` by its family). An alias pointing anywhere else, and an alias whose name a member or a device already has, does not resolve;
- Names are compared without regard to case, and each is one label under the suffix;
- **Answers**: an authoritative answer with a TTL of 60 seconds; a name under the suffix that resolves to nothing, or a type it has no address of, gets an empty authoritative answer (`NXDOMAIN` for unknown names, `NOERROR` without records for other types); every other name gets `REFUSED`, except from the devices linked with this machine (section 2.1): the responder never recurses. Malformed queries, responses, and anything but a standard query with one question get no reply;
- **Bounds**: queries at most 512 bytes, its own replies at most 512 bytes (always enough for one name's two records), at most 1000 queries a second in total; above that, queries are dropped. Other members cannot reach it unless an access rule allows UDP 53, which no default does: each machine asks its own responder;
- **One thread** that waits on its sockets with `poll` and a timeout, owning a copy of the name table that the engine replaces after every applied desired state.

### 2.1 Forwarding for devices

A device that runs a standard WireGuard client and lists a machine as its DNS server sends every query there, not only names under the suffix: the WireGuard apps for iOS and macOS set the tunnel's DNS settings to match every domain (wireguard-apple 1.0.16-27 `PacketTunnelSettingsGenerator.swift`, `matchDomains = [""]`), Android's VPN interface has no per-domain DNS (`VpnService.Builder`), and the configuration format has no key for one. So a machine's responder forwards the rest for the devices linked with it, of which those added with `--dns` naming it have a rule that lets their queries in (devices.md section 3), as a Tailscale exit node resolves for the clients that use it (v1.106.4 `ipn/ipnlocal/peerapi.go`, `handleDNSQuery`):

- **Whose queries**: only queries whose source is an address of a device linked with this machine, by the credentials it accepted; from anything else, names outside the suffix get `REFUSED`. Names under the suffix are answered from the name table for everyone;
- **Where to**: the first `nameserver` in this machine's `/etc/resolv.conf` that is not one of its mesh addresses, read again at most every 10 seconds while forwarding; Tailscale's exit node takes the same one (v1.106.4 `net/dns/resolver/tsdns.go`, `stubResolverForOS`). Without one, the device gets `SERVFAIL`;
- **How**: the query is sent on as it came, with a transaction ID of the machine's own, from a socket connected to that server; a reply is taken only from that server, only for an ID in flight, and goes back to the device with the device's ID, as Tailscale's forwarder takes only replies from the queried address with the ID it sent (v1.106.4 `net/dns/resolver/forwarder.go`). A reply at most 4096 bytes long is passed on as it is, so the device's own EDNS size governs truncation;
- **Bounds**: at most 256 queries in flight and 32 for one device; a query over either limit is dropped, and the device asks again. A query without a reply after 5 seconds, the time Tailscale's exit node allows a peer's query, is answered `SERVFAIL`. Tailscale and NetBird set no such limits (Tailscale's peer DNS skips the 256 in-flight limit of its local resolver; NetBird v0.85.0 `client/internal/dnsfwd`), and nett keeps a bound on every queue (hard rule 14);
- **UDP only**: a device that gets a truncated reply and asks again over TCP gets no answer; such names, larger than the device's EDNS size, are rare among what phones look up;
- The forwarding socket exists only while devices are linked with this machine, and it is the only thing the responder sends beyond the mesh.

## 3. Using the names on each platform

The system resolver sends only names under `nett.internal` to this machine's mesh address. Where the suffix is also a search domain, a name alone, such as `nas`, is tried as `nas.nett.internal`, as Tailscale makes its suffix a search domain (v1.106.4: a search domain in systemd-resolved, `net/dns/resolved.go`; on macOS a file in `/etc/resolver` with only a `search` line, `net/dns/manager_darwin.go`):

| Platform | How | Done by |
|---|---|---|
| macOS | `/etc/resolver/nett.internal` with `nameserver <mesh IPv4>` and `search nett.internal`, which macOS adds to the search list. Tailscale puts its `search` line in a file of its own (v1.106.4); on macOS 15 the line in this file works the same, with no second file | the nett daemon (it runs as root) when the interface is up; removed by `sudo nett leave` and `sudo nett uninstall` |
| Linux with systemd-resolved | per-link settings on `nett0`: its DNS server is the mesh IPv4, the domain `nett.internal`, which systemd-resolved uses both to send names under it there and as a search domain, not a default route. Programs reach them when `/etc/resolv.conf` points at systemd-resolved's stub (`127.0.0.53`); some images point it at the upstream servers instead, and then only `resolvectl query` sees the names: `nett doctor` says so and leaves the file as it is | `nett resolver`, run by `nett.service` after the nett daemon starts (`ExecStartPost=+`, with full privileges, through `resolvectl`); it waits up to 15 seconds for `nett0`, and never fails the unit |
| Linux without systemd-resolved | no split resolution in `/etc/resolv.conf`: names work with `dig @<mesh IPv4>` and in programs that take a DNS server; `nett doctor` says so | — |
| Container (design/container.md) | the container's own resolver; services sharing its network use mesh addresses | — |

The mesh itself runs no external command (hard rule 1); `nett resolver` is a separate step of the service setup, run by systemd, calls only `resolvectl` by absolute path with its arguments as an array (hard rule 9), and does nothing when systemd-resolved is not running.

## 4. `nett whois <address>`

- A query on the local socket, `{"v":1,"query":"whois","address":"100.88.0.6"}`, answered for every local user, as Tailscale's `whois` needs only read access (status.md section 3);
- The mesh answers from verified admission material and device credentials only: the member whose mesh or Edge address it is (node ID, name, mesh addresses, roles); for an address inside a prefix a member advertises, that gateway; for a device's address, the device (name, credential ID) and the machine whose relay it uses; otherwise that it belongs to no member this machine has verified. The name is shown as a label; the node ID and the verified material are the identity (mesh.md section 11);
- `--json` prints the answer as is.

## 5. `nett ping <name or address>`

- Sends in-tunnel probes (mesh.md section 7.2, `0x80`) to the peer's probe port on its mesh address, once a second, 4 by default (`-c <count>`), each waiting up to 2 seconds, and prints the round-trip time of each reply and a summary (sent, received, loss, min/avg/max);
- The probe port is open between all members whatever the access rules say (design/mesh.md section 12), so a reply shows the tunnel works, not that a service port is open; the output says so when no rule allows anything to that peer;
- A name is looked up in this machine's status; before each probe it asks the mesh to probe every candidate path to that peer at once (status.md section 4.3), so a path that just started working, such as after a firewall in the way was opened, is taken during the ping instead of at the next scheduled probe, and each line shows the path the probe took: direct, LAN, or the relay and transport;
- Needs no privileges, like `tailscale ping`: the status and the `probe` request answer every local user (status.md section 3), and the probes go from an ordinary UDP socket whose source is this machine's mesh address; the peer answers only probes from the mesh address of an admitted member.

## 6. `nett doctor`

Runs a fixed list of checks on this machine, prints one line per check (`ok`, `warning`, `problem`) with what was found and, for anything not ok, what to do; exits 1 when there is a problem. It reads the local status, the configuration directory and the unit directory; it changes nothing.

| Check | Problem or warning when | Advice |
|---|---|---|
| nett service | the status socket does not answer | how to see the service's log |
| Admission and desired state | not admitted; the desired state rejected; problems in status | each problem's reason, and the command that shows more |
| Peers | a linked peer is unreachable or never connected | its candidates and their state: all relays failing points at the relay port, every direct candidate failing at the WireGuard port in the cloud's security group (the port list of mesh.md section 5.4) |
| Clock | not synchronized | enable time synchronization; switching by time slot needs it (mesh.md section 8.4) |
| Upgrade | the last upgrade failed | the reason recorded in `upgrade.json`; the next higher release is tried on its own |
| Relay | this machine's relay serves TLS or QUIC but nett-relay has not asked for its ports in the last minute | the relay service's log |
| Names | the responder does not answer this machine's own name, or the system resolver does not send `nett.internal` to it | per section 3 |
| Units (Linux) | `nett.service` or `nett-relay.service` in `/etc/systemd/system` overrides nett's | move it away (release.md section 5) |
| Host firewall (Linux) | ufw is on, denies incoming connections and has no rule for `nett0`: it drops what nett's own filter lets in, in-tunnel probes included, so other members see this machine as unreachable. A warning when this machine's relay sits behind a reverse proxy, no ufw rule lets TCP reach the address nett-relay listens on for it, and no connection to that address is established: a proxy in a container reaches that address as incoming traffic, which ufw drops, while a proxy on the host comes over the loopback interface, which ufw accepts, so an established connection shows that the proxy gets through. Only root reads ufw's rules: run as another user, the check says so instead of judging them | `sudo ufw allow in on nett0`: nett filters the interface itself (mesh.md section 12), so this opens nothing the access rules do not allow; `sudo nett install` says the same when it finds this. For the relay, `sudo ufw allow from <the proxy's container network> to <address> port <port> proto tcp` |

nett leaves the host firewall to the user and names the rule to add, as it does on DSM (dsm.md section 9). Tailscale instead puts a jump to its own chain at the top of `filter INPUT`, which accepts what arrives on its interface, and neither reads ufw nor reports on it (v1.106.4 `util/linuxfw/iptables_runner.go`, `AddHooks`, `addBase4`).

Network probes from outside (is my WireGuard port reachable from the internet) need another member's help and are left to the Hub view in `nett site status`.

## 7. Verification

| Level | Content |
|---|---|
| Unit tests | DNS: parsing and answers (member, other type, unknown name under the suffix, other domain refused, malformed and oversized ignored, case); the name table follows the admitted members, the accepted devices and the aliases that point at a member or inside a verified route, and an alias never hides a member or a device; forwarding: only a machine's own devices are forwarded, a reply comes back with the device's ID only from the server and for an ID in flight, the limits on queries in flight hold, a query without a reply gets `SERVFAIL`; whois for mesh, Edge and routed addresses; ping's summary; each doctor check from a status document |
| Lab | `hub-relay`: a member resolves another's name through its own responder and pings it, the path shown matches status; `nett doctor` is clean on a healthy member and names the cause when the relay is stopped. `access`: a member resolves an alias of a member and one of an address inside a route, and not one whose address no route covers. `devices`: from the machine `--dns` names, a device gets a member's and a device's address and that of a name outside the mesh, which the machine refuses to answer for itself |
| Real machines | the Mac resolves `<name>.nett.internal` and `<name>` alone through `/etc/resolver`, and other names as before; a Linux machine with systemd-resolved resolves `<name>` alone; an iPhone added with `--dns` resolves `<name>` alone |
