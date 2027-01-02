# 0011. nett-relay: independent low-privilege relay and transport entry point

- Status: accepted (the relay runs in the nett daemon and nett-relay is its public TLS and QUIC entry, see 0032 and 0042)
- Date: 2026-10-12

## Context

The self-built mesh (ADR 0007) needs relay forwarding, transport entry points such as TCP/TLS, and path probe responses, all of which require listening on public ports. Under ADR 0001, the high-privilege nett-node must not listen on public ports.

## Decision

A relay on `public` nodes, in two parts (ADR 0032): the nett daemon forwards packets and answers probes over UDP, and an independent process, **nett-relay**, runs with low privileges as its public TLS and QUIC entry:

| Function | Description |
|---|---|
| Packet relay | Forwards WireGuard-encrypted packets without seeing their contents. **Each relay uses only one UDP port** and determines the destination from the WireGuard messages themselves (see below) |
| Transport entry point | Accepts the TCP/TLS 443 and QUIC (UDP 443, ADR 0042) transports and hands packets to the relay in the nett daemon, which passes them on, to the local WireGuard too; the UDP relay port does the same for a member that reaches this machine through its relay |
| Probe responses | Answers path-layer measurement probes; does not respond to unauthenticated probes |

**Single-port relay**: `mac1` in a handshake initiation and a handshake response is computed with the receiver's public key as the key, so the relay can determine the receiver by trying the known public keys one by one. When forwarding a handshake initiation, it first records the initiator's session index and source (a pending entry), so a cookie reply can be sent back accordingly; after receiving the handshake response, it records both session indexes; subsequent data messages are forwarded by receiver index. The relay needs no private key.

**Address binding**: `mac1` only proves that the sender knows the receiver's public key. When the relay receives a handshake initiation from a new address, it does not change the binding at first; only **after the peer sends a response to that handshake** does it move the binding to the new address; a handshake response is accepted only from the peer's currently bound address. The relay has no keys and cannot verify whether a response is genuine: an attacker who can forge the source address may still forge a response and change the binding. The consequence is that this connection's ciphertext is sent to the wrong address, that is, a disconnection, and contents are not disclosed. Two further measures are therefore added: binding changes are rate limited; if no data arrives from the new address within a period after a new binding, the old binding is restored. The path layer switches as usual when it detects the interruption. A device, which runs a standard WireGuard client and has no path layer, is followed by its data when it changes networks, and a `dial-only` machine's address for its devices is learned from the authenticated probes it sends the relay (ADR 0008, design/devices.md section 7).

**Sharing 443 with a reverse proxy**: on an entry node, 443 is occupied by the reverse proxy, which hands nett-relay traffic over. `nett site relay --domain` prints the section for the user's reverse proxy, which nett does not manage (ADR 0019); the Caddyfile of the Hub's Compose example carries it for a Hub host that also relays.

| Traffic | How the reverse proxy hands it over | Result |
|---|---|---|
| Websites | By Host | Works |
| WebSocket transport | Reverse proxy to nett-relay by Host: the member connects to the machine's address and sends the relay's domain as SNI and `Host`; nett-relay serves plain WebSocket on a local address | Works over HTTP/1.1, which Caddy copies without an idle timeout (design/mesh.md section 5.3) |

**TLS certificates**: a relay is either behind the reverse proxy or serves TLS itself, never both. Behind the proxy, the proxy terminates TLS with a certificate for the relay's domain, and clients verify it against the system's CA certificates and that domain. Serving TLS itself, nett-relay uses a self-signed certificate whose fingerprint the Hub distributes with the relay list, and clients verify by fingerprint and connect by IP without sending SNI, so no domain is needed (for example where the region requires domains to be registered with the cloud provider). Tailscale makes the same split for DERP servers: WebPKI for a server with a host name, a pinned certificate hash for one served by IP with a self-signed certificate (v1.106.4 `tailcfg/derpmap.go`, `CertName`).

## Rationale

- It preserves "what has privileges is not exposed, what is exposed has no privileges": even if nett-relay is compromised, the attacker cannot obtain the mesh private key and cannot manage nodes;
- A single port means each relay needs only one UDP port opened in the security group, so a node with only one port mapped (such as the smart gateway at home) can also act as a relay;
- A member reaches the machine a relay runs on through that relay over UDP as well as TLS. A censor that identifies WireGuard drops UDP sent from the identified port into its network while the other ports of the same address pass: net4people/bbs#117 reports it at the Chinese border (2022), and a measurement found the same random payload arriving from every other source port of an address and none from its WireGuard port. The relay's own port keeps a UDP path there, without TCP over TCP. Tailscale lets a device be its own peer relay (v1.104.7 `wgengine/magicsock/magicsock.go`, `updateRelayServersSet` takes the peers and the device itself).

## Alternatives considered

- **Public TCP in the nett daemon too**: one process fewer, but a TLS and HTTP parser open to the internet would run in the process that holds the mesh private key and root (ADR 0032).
- **Allocate two ports per relayed connection (like TURN)**: simple to implement, but a large range of ports must be opened in the security group, and a node with only one port mapped cannot act as a relay.
- **Routing the TLS transport by SNI before TLS terminates** (a layer-4 router in front of the website): the relay could keep its own certificate and fingerprint, but stock Caddy routes by SNI only after it terminates TLS, so this would need a plugin or a different proxy in front of every website. Routing by host, as headscale's and NetBird's documentation configure their proxies (headscale v0.29.8 `docs/ref/integration/reverse-proxy.md`, NetBird v0.85.0 `infrastructure_files/getting-started.sh`), works with any reverse proxy that passes WebSocket upgrades.
- **An HTTPS CONNECT proxy on nett-relay**, for clients that take only an HTTPS proxy: none of the comparable products opens such an entry into its mesh for devices outside it. Tailscale's outbound HTTP proxy serves programs on its own machine, without authentication (v1.106.4 `cmd/tailscaled/proxy.go`); its one CONNECT on a public port, DERP's experimental ACE, reaches only Tailscale's control plane (`cmd/derper/ace.go`); and `tailscale serve` and Funnel route no CONNECT (`ipn/ipnlocal/serve.go`). NetBird has no CONNECT proxy and publishes services through a reverse proxy (v0.85.0 `proxy/README.md`); ZeroTier falls back to relaying its packets over TCP 443 (1.16.2 `service/OneService.cpp`); Nebula relays only between members (v1.12.0 `examples/config.yml`). Each need has its own answer: a member on a network that blocks UDP goes through a TLS relay (design/mesh.md section 5.3); a phone runs the app, a full member that uses the same relays (ADR 0018); a device outside the mesh reaches a service the user publishes through their own reverse proxy (Edge), as Tailscale Funnel and NetBird's reverse proxy publish one; where a proxy app holds a phone's one VPN slot, Tailscale's answer is its client embedded in the app, as sing-box (a `tailscale` endpoint since 1.12.0, v1.14.8 `docs/configuration/endpoint/tailscale.md`) and mihomo (v1.19.34 `adapter/parser.go`) embed it. What CONNECT alone would serve is a proxy app that reaches the mesh through a WireGuard outbound on a network that blocks UDP; for it the mesh would take connections from the internet for clients that are not members, with tokens as credentials, the nett daemon opening connections on their requests, and mesh addresses and filter rules of their own.
- **Excluding the relay on the peer's own machine**, as Nebula does (v1.12.0 `relay_manager.go`): there the relay shares the node's one port, so going through the target gains nothing; the relay has a port of its own, and that port is what passes when the WireGuard port is blocked.
- **Moving the WireGuard port when it is blocked**: it leaves the current entry of the block list but not the detection that filled it, and moving ports repeatedly has been reported to end with the whole address blocked (net4people/bbs#425, 2024); measurement chooses among the paths that pass instead, and an obfuscated transport (roadmap M2) is what addresses the detection.

## Consequences

- A single-port relay has to handle session index collisions and entry aging, and the cost of trying `mac1` must have an upper bound; when switching to a relay that has not yet handled a given connection, a new handshake is needed to establish the index (mesh.md section 8.4);
- At startup nett-relay obtains its ports from the mesh in the nett daemon over the helper socket (design/status.md section 3.1), and does not depend on nett-node when restarting (ADR 0013);
- A nett-relay on a non-entry node binds 443 and needs `CAP_NET_BIND_SERVICE`;
- One more process on `public` nodes, and its idle memory counts toward the resource budget.
