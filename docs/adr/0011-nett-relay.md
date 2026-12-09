# 0011. nett-relay: independent low-privilege relay and transport entry point

- Status: accepted
- Date: 2026-10-12

## Context

The self-built mesh (ADR 0007) needs relay forwarding, transport entry points such as TCP/TLS, and path probe responses, all of which require listening on public ports. Under ADR 0001, the high-privilege nett-node must not listen on public ports.

Another need is "the application itself initiates the TCP connection": clients on networks where UDP is restricted access internal services. Such clients are not convenient to run the mesh on, but commonly support HTTPS proxies. (The host where Edge runs is itself a mesh member, and origin traffic goes directly over the mesh, so CONNECT is not needed.)

## Decision

Add an independent process, **nett-relay**, running with low privileges on `public` nodes:

| Function | Description |
|---|---|
| Packet relay | Forwards WireGuard-encrypted packets without seeing their contents. **Each relay uses only one UDP port** and determines the destination from the WireGuard messages themselves (see below) |
| Transport entry point | Accepts TCP/TLS 443 transport (QUIC later) and hands packets to the local WireGuard; the UDP relay port does the same for a member that reaches this machine through its relay |
| Probe responses | Answers path-layer measurement probes; does not respond to unauthenticated probes |
| **HTTPS CONNECT proxy** | HTTP/2 over TLS; forwards per connection; multiple relays can be chained; credentials are a kind of device credentials (see auth.md) |

**Single-port relay**: `mac1` in a handshake initiation and a handshake response is computed with the receiver's public key as the key, so the relay can determine the receiver by trying the known public keys one by one. When forwarding a handshake initiation, it first records the initiator's session index and source (a pending entry), so a cookie reply can be sent back accordingly; after receiving the handshake response, it records both session indexes; subsequent data messages are forwarded by receiver index. The relay needs no private key.

**Address binding**: `mac1` only proves that the sender knows the receiver's public key. When the relay receives a handshake initiation from a new address, it does not change the binding at first; only **after the peer sends a response to that handshake** does it move the binding to the new address; a handshake response is accepted only from the peer's currently bound address. The relay has no keys and cannot verify whether a response is genuine: an attacker who can forge the source address may still forge a response and change the binding. The consequence is that this connection's ciphertext is sent to the wrong address, that is, a disconnection, and contents are not disclosed. Two further measures are therefore added: binding changes are rate limited; if no data arrives from the new address within a period after a new binding, the old binding is restored. The path layer switches as usual when it detects the interruption.

**Sharing 443 with a reverse proxy** (CONNECT measured with standard Caddy 2.10.2): on an entry node, 443 is occupied by the reverse proxy, which hands nett-relay traffic over. `nett site relay --domain` prints the section for the user's reverse proxy, which nett does not manage (ADR 0019); the Caddyfile of the Hub's Compose example carries it for a Hub host that also relays.

| Traffic | How the reverse proxy hands it over | Result |
|---|---|---|
| Websites | By Host | Works |
| WebSocket transport | Reverse proxy to nett-relay by Host: the member connects to the machine's address and sends the relay's domain as SNI and `Host`; nett-relay serves plain WebSocket on a local address | Works over HTTP/1.1, which Caddy copies without an idle timeout (design/mesh.md section 5.3) |
| HTTP/2 CONNECT | The request's `:authority` is the CONNECT target and cannot be routed by Host; match "method is CONNECT and the TLS SNI is nett-relay's domain" | The tunnel works, and TLS inside the tunnel works too; other SNIs are not let through |
| HTTP/1.1 CONNECT | Same as above | The request reaches nett-relay, but Caddy treats the response as an ordinary response, and the tunnel cannot be established |

Therefore, when handing over through Caddy only HTTP/2 CONNECT is offered; for other reverse proxies, go by measurement. Clients that support only HTTP/1.1 CONNECT use a nett-relay that listens on 443 directly on a non-entry node.

**TLS certificates**: a relay is either behind the reverse proxy or serves TLS itself, never both. Behind the proxy, the proxy terminates TLS with a certificate for the relay's domain, and clients verify it against the system's CA certificates and that domain. Serving TLS itself, nett-relay uses a self-signed certificate whose fingerprint the Hub distributes with the relay list, and clients verify by fingerprint and connect by IP without sending SNI, so no domain is needed (for example where the region requires domains to be registered with the cloud provider). Tailscale makes the same split for DERP servers: WebPKI for a server with a host name, a pinned certificate hash for one served by IP with a self-signed certificate (v1.106.4 `tailcfg/derpmap.go`, `CertName`).

**Every hop between relays uses TLS**; which relays are actually used and which path CONNECT takes is decided by the Hub based on line quality.

## Rationale

- It preserves "what has privileges is not exposed, what is exposed has no privileges": even if nett-relay is compromised, the attacker cannot obtain the mesh private key and cannot manage nodes;
- A single port means each relay needs only one UDP port opened in the security group, so a node with only one port mapped (such as the smart gateway at home) can also act as a relay;
- HTTPS CONNECT is a universal standard, so any client that supports an HTTPS proxy can use it directly, without a dedicated client;
- Packet relay and CONNECT share the TLS, authentication, and path selection infrastructure, and implementing them in one process costs the least;
- A member reaches the machine a relay runs on through that relay over UDP as well as TLS. A censor that identifies WireGuard drops UDP sent from the identified port into its network while the other ports of the same address pass: net4people/bbs#117 reports it at the Chinese border (2022), and a measurement found the same random payload arriving from every other source port of an address and none from its WireGuard port. The relay's own port keeps a UDP path there, without TCP over TCP. Tailscale lets a device be its own peer relay (v1.104.7 `wgengine/magicsock/magicsock.go`, `updateRelayServersSet` takes the peers and the device itself).

## Alternatives considered

- **Implement the relay in the nett daemon**, as Tailscale's peer relay runs in `tailscaled`: one process fewer, but the process that listens on public ports would hold the mesh private key and root, which violates ADR 0001 (ADR 0013).
- **Allocate two ports per relayed connection (like TURN)**: simple to implement, but a large range of ports must be opened in the security group, and a node with only one port mapped cannot act as a relay.
- **A separate port for CONNECT**: not limited by the capabilities of the reverse proxy, but restricted networks often allow only 443. Measurement shows HTTP/2 CONNECT can share 443 with websites, so a separate port is not needed.
- **Routing the TLS transport by SNI before TLS terminates** (a layer-4 router in front of the website): the relay could keep its own certificate and fingerprint, but stock Caddy routes by SNI only after it terminates TLS, so this would need a plugin or a different proxy in front of every website. Routing by host, as headscale's and NetBird's documentation configure their proxies (headscale v0.29.8 `docs/ref/integration/reverse-proxy.md`, NetBird v0.85.0 `infrastructure_files/getting-started.sh`), works with any reverse proxy that passes WebSocket upgrades.
- **Packet relay only**: clients that support only an HTTPS proxy cannot use it directly.
- **CONNECT only**: supports TCP only and cannot carry mesh traffic of arbitrary protocols.
- **Excluding the relay on the peer's own machine**, as Nebula does (v1.12.0 `relay_manager.go`): there the relay shares the node's one port, so going through the target gains nothing; nett-relay has a port of its own, and that port is what passes when the WireGuard port is blocked.
- **Moving the WireGuard port when it is blocked**: it leaves the current entry of the block list but not the detection that filled it, and moving ports repeatedly has been reported to end with the whole address blocked (net4people/bbs#425, 2024); measurement chooses among the paths that pass instead, and an obfuscated transport (roadmap M2) is what addresses the detection.

## Consequences

- CONNECT supports only TCP; UDP support (such as CONNECT-UDP) is left for later;
- A CONNECT relay can see the destination address, and the contents of unencrypted traffic are visible too. Relays all run on the user's own machines, which is acceptable;
- The CONNECT egress uses a dedicated mesh address (the CONNECT egress address) shared by all devices; the target node cannot tell devices apart from it, so nett-relay checks signed access rules per connection by credential; targets can only be mesh addresses, and it does not connect directly to the host where the relay runs or to its LAN (mesh.md section 5.4). A compromised nett-relay can reach all targets that CONNECT permits using this address;
- A single-port relay has to handle session index collisions and entry aging, and the cost of trying `mac1` must have an upper bound; when switching to a relay that has not yet handled a given connection, a new handshake is needed to establish the index (mesh.md section 8.4);
- At startup nett-relay obtains the relay assignment and the verified material needed by CONNECT from the mesh in the nett daemon over the helper socket (design/status.md section 3.1), and does not depend on nett-node when restarting (ADR 0013);
- A nett-relay on a non-entry node binds 443 and needs `CAP_NET_BIND_SERVICE`;
- One more process on `public` nodes, and its idle memory counts toward the resource budget.
