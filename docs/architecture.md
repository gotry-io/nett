# Architecture

This document is the overall design of nett: what runs on each machine, how the three kinds of traffic flow, where trust comes from, and where the risks are. Details for each topic are in [design/](design/README.md), which is authoritative; the rationale for key decisions is in [adr/](adr/README.md); development rules are in [CLAUDE.md](../CLAUDE.md).

## 1. Overview

```
┌──────────────────────── The user's computer ─────────────────────┐
│ nett site: maintains the site; computes, displays and signs      │
│ locally (this computer's key or the recovery key)                │
└───────────────┬──────────────────────────────────────────────────┘
                │ HTTPS: REST/JSON
┌───────────────▼─────────────────── Hub host ─────────────────────┐
│ Reverse proxy (Caddy by default): the Hub's HTTPS; hands off to  │
│   nett-relay by host                                             │
│ nett-hub: public API · authentication · desired state · audit    │
│           SQLite · node gateway                                  │
│ nett-relay: the relay's TLS and QUIC entry (low privilege)       │
│ nett daemon: the mesh, nett-node                                 │
└───────────────┬──────────────────────────────────────────────────┘
                │ Control: WebSocket over TLS + Protobuf (node connects out)
                │ Data: nett mesh (WireGuard session + nett path layer)
        ┌───────┼────────────┬─────────────────┐
     VPS node   VPS node     Smart gateway     Other hosts at home
     nett daemon (+ nett-relay) at home        (join via the smart gateway,
                                                nothing to install)

External: phone ─standard WireGuard─► relay ─► each machine the rules let it reach
```

**Three planes**

| Plane | Carries | Components | Does not depend on |
|---|---|---|---|
| Control plane | Desired state, inventory and link status, tasks | Hub ⇄ nett-node (WebSocket + Noise, see design/protocol.md) | The mesh: the Hub endpoint list keeps at least one endpoint that does not go through the mesh (protocol.md section 8) |
| Mesh data plane | IP traffic between members | The mesh in the nett daemon (WireGuard, path layer, DNS, filtering, the relay, the transports) + nett-relay for the relay's TLS and QUIC entry (see design/mesh.md) | The Hub being online; nett-node running (ADR 0013) |
| Ingress plane | Traffic from public visitors through the Edge (the user's own reverse proxy) to services | Edge → mesh → service (section 8) | The Hub being online; nett-node running |

The ingress plane depends on the mesh data plane. The control plane can use the mesh as a route (for example, connecting to the Hub through another ingress node), but cannot rely on the mesh alone; otherwise one faulty mesh configuration would leave nodes unable to receive a fix.

## 2. Roles and capability boundaries

| Role | Responsible for | Not responsible for | Privileges | Listens on public network |
|---|---|---|---|---|
| **Hub** | Stores desired state; aggregates node and link status; public API; distributes the mesh topology; forwards signed policies | Operating machines directly; raising any node's privileges on its own; sitting on the data path | Normal | Exposed through the local reverse proxy (section 4) |
| **nett daemon** | The one nett service on every machine (`nett daemon`, ADR 0013): runs the mesh, the relay on a machine that relays (ADR 0032) and, once the machine has a Hub, nett-node, below | Running a shell; accessing Docker; running AI logic | Root; on Linux with only `CAP_NET_ADMIN`, `CAP_NET_RAW` and `CAP_NET_BIND_SERVICE`, on a file system that is read-only except its directory, the program and nett's units (section 13.2); TUN permission on userspace platforms | Only UDP: the WireGuard port, and where the machine offers them its obfuscated port and its relay's ports |
| **nett-node** (in the nett daemon) | Control agent, on a thread of its own: enrolls, connects to the Hub; hands signed material to the mesh in the same process and starts and stops nett-relay; reports inventory and link status; upgrades (section 3) | Listening on any port; executing arbitrary commands; deciding privileges on its own | The daemon's | No |
| **The mesh** (in the nett daemon) | WireGuard configuration, path layer (measurement, path selection, switchover), DNS, access rules and address translation, admission material verification, the TLS transport (ciphertext only); keeps working while nett-node is stopped (ADR 0013) | Connecting to the Hub; executing external commands | The daemon's: `CAP_NET_ADMIN` and `CAP_NET_RAW` for WireGuard, nftables and probing on the WireGuard port (ADR 0021), `CAP_NET_BIND_SERVICE` for DNS on the mesh address | Only the WireGuard port: answers only authenticated probes and, like the kernel implementation, does not respond to unauthenticated packets |
| **nett-relay** | The relay's public TLS and QUIC entry: terminates both transports and hands their messages to the relay in the nett daemon over the loopback address (ADR 0032) | Decrypting mesh traffic; holding a mesh private key; any management function | Low | Yes (TCP; UDP for QUIC) |
| **Edge** | A reverse proxy the user runs on the ingress node (any implementation): terminates TLS and forwards requests to services through the mesh by domain name; nett does not generate or manage its configuration (section 8) | Any management function | Low | Yes |
| **Signing tool** (`nett site`) | Maintains the site on the user's own computer; computes, displays and signs changes that raise privileges (design/site.md) | Running as a daemon; connecting to nodes directly | Holds this computer's signing key or the recovery key | No |

**Three principles**

1. **Management and traffic are separate**: when the Hub and the nodes are both stopped, websites and the mesh keep working; changes are temporarily impossible.
2. **Privileged components are not exposed; exposed components are not privileged**: the nett daemon listens publicly only on UDP: its WireGuard port and, where the machine offers them, its obfuscated port and its relay's ports (its mesh provides DNS, probe responses and the ports its signed node policy serves only on the mesh address, ADR 0028); all public TCP listeners, and the relay's QUIC port, are handled by separate low-privilege processes (Edge, nett-relay for the relay's TLS and QUIC entry, ADR 0032, ADR 0042). The WireGuard UDP port is listened on by the kernel or the nett daemon, the obfuscated port by the nett daemon on the userspace data plane (ADR 0031), the relay's ports by the relay in the nett daemon; they answer only authenticated probes and handshakes and forward only what the relay's assignment allows, a datagram on an obfuscated port is opened with the site's key before anything else reads it, and none responds at all to unauthenticated packets.
3. **Decision and execution are separate; raising privileges requires a signature**: a compromised Hub cannot exceed its authority: signing happens on the user's own computer, and the content to be signed is computed and displayed locally by the signing tool, not through the Hub (ADR 0024, design/auth.md section 2). Mesh members, advertised routes and access rules are likewise composed of signed artifacts (ADR 0014).

## 3. nett-node

nett-node is the part of the nett daemon (ADR 0013) that connects the machine to its Hub. It runs on a thread of its own with a tokio single-threaded runtime, in the daemon **directly on the system, not in a container**: the mesh in the same process configures the host's network (kernel WireGuard and nftables through netlink), and nett-node starts and stops nett-relay and replaces the local executable on upgrade. Putting it in a container would require privileged mode and the host network, which amounts to running natively. A container is a member of its own instead, for machines that run only containers and for services that share its network (ADR 0016, design/container.md); Home Assistant OS does not allow installing programs directly, so nett runs as an app, its container image on the host network (ADR 0017). A panic in nett-node ends its thread only: the mesh keeps working as while the Hub is away, and nett-node starts again after 5 seconds.

nett-node is the control agent. It only handles enrollment, connecting to the Hub, keeping local state, upgrades, handing signed material to the mesh, reporting inventory (platform, capabilities, addresses) and link status, executing mesh actions, and pulling the Hub's encrypted backup (section 12.3); it does not access Docker. It consists of the following parts:

- **Transport**: connects to the Hub, authenticates, reconnects after disconnection, and picks the best of multiple endpoints;
- **Supervisor**: computes whether modules and roles are in effect (see the module switches below) and starts and stops nett-relay to match;
- **mesh module**: a reconciler (desired state → actual state → diff → execute), safe to repeat. It writes the `trust` and `mesh` partitions to the desired state file, has the mesh in the same process read it again, and relays link status from the mesh's status. The mesh work itself (section 6) continues while nett-node is stopped (ADR 0013);
- **State Store**: stores the identity key and the last effective configuration locally (the mesh topology, admission material and revocations are in the mesh's trust store, design/mesh.md section 4.2). **At start the daemon applies the locally saved desired state first, then nett-node connects to the Hub**, so the mesh and the Hub do not depend on each other.

### Module switches

**Effective = node capabilities ∩ signed policy**

| Layer | Decided by | Effect |
|---|---|---|
| Node capabilities | Automatically detected by the node | When kernel modules, root permission and the like are missing, the corresponding module is unavailable or an alternative implementation is used |
| Signed policy | Issued by the Hub | Lowering privileges can be issued directly; **raising privileges requires the user's signature**; the version number only increases |

The mesh module and the following roles can be switched. `subnet_router` and `edge` are written in the signed node policy (`node.set_roles`, requires a signature); being a relay is not signed, since a relay sees only ciphertext (design/site.md section 4.1):

| Switch | Effect | Typically enabled on |
|---|---|---|
| **mesh** module | Runs the mesh; this machine joins the mesh directly (see above) | Nodes that join the mesh directly |
| `relay` | Relays for other nodes in the nett daemon, and runs nett-relay while the relay serves TLS or QUIC (section 6.4) | `public` nodes |
| `subnet_router` | Smart gateway; brings a LAN prefix into the mesh (section 6.6) | One per LAN |
| `edge` | Declares that this machine runs an Edge and how to identify traffic sent by the Edge; an Edge address is allocated accordingly (section 8) | Ingress nodes |

### Zero configuration

A node stores only **identity and permissions** locally; everything else comes from the Hub or local detection: the Hub's address (one public address, in the enrollment token), LAN addresses, mesh address, and so on. The mesh private key is generated on the machine and never leaves the node.

```bash
curl -fsSL https://nett.gotry.io/install.sh | sh && sudo nett install <token>
```

## 4. Hub

- **Public API**: REST + JSON, resource-oriented; OpenAPI 3.1 generated from code; the command line, scripts, and later the web console and mobile clients all use the same API;
- **node gateway**: WebSocket + Protobuf;
- **Mesh control**: allocates addresses, distributes public keys and candidate paths, maintains the relay list;
- **Storage**: SQLite (WAL);
- **HTTPS**: the Hub sits behind a reverse proxy on the same machine, run with Caddy by default through Compose (ADR 0009, design/hub.md section 8). When the Hub host also relays, the same proxy hands the relay's domain off to nett-relay on port 443 (design/mesh.md section 5.3); `nett-hub init` prints the Hub's configuration snippet and `nett site relay --domain` the relay's. This reverse proxy can also be the user's Edge, but nett only provides the two snippets for the Hub and nett-relay.

**Resource protection**: all queues, caches and channels have limits; data and audit records have retention policies; a 24-hour soak test is done before going live.

## 5. Authentication and authorization

| Identity | Authentication |
|---|---|
| User | The signing key of each signing computer, or the recovery key, used by the signing tool (ADR 0036, design/site.md sections 3.1 and 8); passkeys and sessions arrive with the web console (ADR 0024) |
| API token | `owner` (issued to the signing tool when the site is linked, design/hub.md section 4), and `script`, added with the web console; has a permission scope and an expiry time and is revocable; fixed prefix; the server stores only the hash |
| node | One-time enrollment token → X25519 identity key; the enrollment secret is generated by the signing tool, and the node signs its admission proof with the keys derived from it (ADR 0014, ADR 0040); on connection, the Noise protocol inside the WebSocket provides mutual authentication and end-to-end encryption |
| Phone device | Device credentials (a WireGuard key) |

```
Request → identify → check permission scope → check policy → execute → write audit
```

**A token can only propose high-risk changes, not approve them.** Approval is a signature made by the user on their own computer with the signing tool, and the content to be signed is displayed locally (ADR 0024); once the web console arrives, a passkey can also be used to sign (design/auth.md section 10.2).

At enrollment, the signing tool allocates the node ID and address and generates the enrollment secret (design/hub.md section 6); the token carries the Hub's full public key (needed by Noise IK) and the enrollment secret; the node signs its admission proof with the keys derived from it; other members verify this node by "signed policy + admission proof", and once a signing computer has signed the node's keys by its signed policy alone, not by the Hub's word (design/auth.md section 8).

**Chain of trust**

| Root of trust | Signs | Verified by |
|---|---|---|
| The user's recovery key, and the keys of the signing computers it admits (ADR 0036; passkeys later) | Trust anchor updates (the recovery key only, and with the new one when it is replaced); change approvals; node policy; mesh admission material (members, device credentials, advertised routes, access rule sets); permission to downgrade (not built yet) | Nodes verify independently, without trusting the Hub |
| The one-time enrollment keys derived from the secret in the token | Admission proof (binds node ID, identity public key, mesh public key) | The Hub and all mesh members |
| The project's release signing keys (primary and backup, each a pair, ADR 0020, ADR 0040) | Release packages | Nodes (the public keys are embedded in `nett` at build time) |
| The user's backup key | Encrypted Hub backup | Only the user holding the offline private key can decrypt it |

After a Hub compromise, the attacker **can**: view the mesh state; perform low-risk operations; confirm medium-risk operations, such as changing a connection's policy; disconnect the mesh; and withhold a revocation from a member that has never received it. The attacker **cannot**: raise any node's privileges; add mesh members or widen mesh access (including by relabeling, and by letting an Edge address reach more targets); downgrade nodes; forge node identity; or restore revoked privileges by replaying old signed artifacts.

None of this requires the user to avoid anything the compromised Hub provides: the content to be signed is computed and displayed by the signing tool on the user's computer, and the first install takes the program from the project website, not from the Hub (design/auth.md section 2; ADR 0006, 0014, 0020, 0024).

## 6. The mesh

### 6.1 Goals

It works like a navigation app: there are multiple candidate paths and multiple transports between nodes, they are measured continuously, and the best path is selected automatically; when a path jitters or breaks, or a node goes offline, traffic switches automatically within seconds and **ongoing connections are not interrupted**; there is no single point. The experience on disconnect, fluctuation, fallback and recovery is no worse than the Tailscale baseline (ADR 0021).

### 6.2 Layers

```
┌─ Session layer: WireGuard (encryption) ──────────────────────────┐
│ One encrypted session per pair of nodes; the session is          │
│ unchanged when the path changes                                  │
│ Linux uses kernel WireGuard; platforms without the kernel        │
│ module use a Rust userspace implementation                       │
├─ Transport layer: pluggable (delivers encrypted packets) ────────┤
│ UDP (default) · obfuscated UDP · QUIC 443 · TCP/TLS 443          │
│                                                                  │
├─ Path layer: the mesh (path selection, ADR 0013) ────────────────┤
│ Candidate paths: LAN direct · public direct · via relay ·        │
│ multi-hop relay                                                  │
│ Measure continuously → score → select best (with hysteresis) →   │
│ switch fast when degraded                                        │
└──────────────────────────────────────────────────────────────────┘
Control plane: Hub (addresses, public keys, candidate paths, relay list)
```

- **The session layer uses only WireGuard**: compact code, formally verified, natively supported by the Linux kernel, with standard clients on every platform. WireGuard lets a peer change its address (designed for roaming), so switching paths only requires updating the session's peer address, and upper-layer connections are unaffected. WireGuard configuration, the path layer, and the userspace implementation on platforms without the kernel module are all in the mesh, in the nett daemon (ADR 0013); macOS joins as a native member (ADR 0018), and a container joins as a member of its own, with its services sharing its network (ADR 0016).
- **The transport layer is pluggable**: WireGuard supports only UDP, and its fingerprint is distinctive. When UDP is restricted, encrypted packets are put into a TCP/TLS or QUIC transport, so outsiders see ordinary HTTPS or HTTP/3 traffic.
- **The path layer is the core of nett**: it decides which path and which transport each pair of nodes uses.

### 6.3 Candidate paths and path selection

| Candidate path | Condition |
|---|---|
| LAN direct | The peer's LAN addresses (the Hub issues each node's LAN addresses to its peers, and probing decides which ones work) |
| Public direct | At least one end is reachable from outside (`public`; IPv4 and IPv6 are judged separately) |
| Via relay | Forwarded through the relay of some `public` node |
| Multi-hop relay (M2) | Through two or more relays (for example, over a high-quality line when crossing borders) |
| Hole-punched direct | At least one end is behind a cone NAT, or both ends have global IPv6 addresses; the mapped address is taken from the source address seen by a `public` node, agreed over the current tunnel, then packets are sent simultaneously from the WireGuard port, and the switch happens after the path is verified; a failure does not affect the current connection (design/mesh.md section 6.1); both ends behind symmetric NAT comes later |

Path selection:

- Latency, loss and jitter are measured continuously for each candidate path;
- The current path is chosen by score; among paths of the same type, a new path must be **clearly better and stay so for a while** before switching, to avoid flapping; a better type of path (for example, from relay back to direct) is switched back to as soon as it is verified;
- When probes on the current path get no response several times in a row, extra probes are sent immediately and all candidates are probed at the same time; a failure is declared after about 3 seconds, and traffic switches **immediately** to the best candidate just measured (design/mesh.md section 8.2);
- Nodes switch on their own according to the locally cached topology, **without depending on the Hub being online**.

### 6.4 Relays

- **Every `public` Linux machine can relay** (`dial-only` nodes and phones cannot relay for other nodes). The user chooses which ones do (`nett site relay`), and measurement picks among them for each pair; relay choice from a line quality matrix and traffic limits per relay come in M2 (design/mesh.md section 18).
- **A relay only forwards encrypted packets and cannot see the content**, so end-to-end encryption is unaffected.
- Relaying runs in the nett daemon of a `public` machine that relays (ADR 0032), with bounded tables, and consumes resources only while forwarding traffic; the separate low-privilege process nett-relay terminates its TLS and QUIC.
- Each relay uses a single UDP port. On an entry node, such as the Hub host, its TLS entry shares 443 with the websites: the reverse proxy hands the relay's domain off to nett-relay by host, and members verify the proxy's certificate against that domain (section 4, ADR 0011).

### 6.5 Network reachability

| Type | Meaning | Connection rule |
|---|---|---|
| `public` | Reachable from outside (a public address, or a mapped port) | Can accept connections and can act as a relay |
| `dial-only` | Can only dial out | Connects to `public` nodes; **connects to at least two** to avoid a single point |

The user states which type a machine is (`nett site add --public`, `nett site set`); the Hub learns the address of a `public` machine, IPv4 and IPv6 separately, and follows its changes (design/hub.md section 5). Cloud provider security groups must be opened manually by the user; the ports each role needs are in design/mesh.md section 5.4.

### 6.6 LAN access

A LAN needs only one host running nett as the **smart gateway** (subnet router): it brings the whole LAN prefix into the mesh, with full path selection and switchover. Other hosts on the LAN do not need any mesh software. The smart gateway forwards what the access rules allow with its own LAN address as the source, so LAN hosts need no route back to the mesh, as with Tailscale's and NetBird's subnet routers; a service that needs the visitor's real IP runs on a member instead (ADR 0015). Advertised LAN prefixes are closed by default, to members and devices alike, and a member routes only the prefixes its rules let it reach, never the LAN it is on (design/mesh.md section 10).

### 6.7 Fallback

tailscale (Headscale + derper + tailscaled) is an optional fallback: it is used in scenarios the in-house mesh does not yet cover, managed centrally by the Hub and hidden from the upper layers. The upper layers see only nett's own concepts (nodes, addresses, hostnames, access rules, link status). The fallback is not scheduled; it runs only on nodes where the user explicitly enables it and is not bound by the node memory budget; Headscale's address pool must exclude nett's mesh prefixes.

## 7. Phone access

The phone side is compatible with **any standard WireGuard client**: nett exports a standard configuration (a configuration file and a QR code) and does not pin a client; a client that takes WireGuard settings in a format of its own, such as a proxy app's WireGuard outbound, is set up from the same fields (ADR 0018). The configuration has **one peer per machine, all reached through one relay** (ADR 0008):

```
Phone ══ WireGuard session with each machine ══ the machine, and the LAN prefixes it advertises
      └─ one relay (a `public` node) forwards the ciphertext, also to machines behind NAT
```

- A device is trusted and permitted like a machine: its sessions end at the machines it talks to, and it reaches only what access rules allow (ADR 0023). The relay can delay or drop its traffic, and neither reads it nor sends any as the device (design/devices.md section 7);
- A standard client filters nothing that comes in, so each machine applies the rules to the connections it opens to a device;
- A machine the user names answers the device's name queries (design/names-and-diagnostics.md section 2.1);
- A device can have multiple credentials (for example, one each for two different client programs), each revocable independently, with permissions granted per device;
- A proxy app's WireGuard outbound set up from the standard configuration carries the mesh prefixes beside the proxy, so the mesh does not take the phone's only VPN slot;
- The phone app and Windows arrive in M3, when they are full members and choose paths themselves, directly to home and to other nodes (ADR 0018).

## 8. Origin traffic

The last hop of origin traffic determines two things: whether the service can get the visitor's real IP, and whether services that trust by source are accidentally opened up.

The Edge is a reverse proxy the user runs on the ingress node, and any implementation works (Caddy, nginx, Traefik, and so on); nett does not generate or manage its configuration (ADR 0019). Origin traffic from the Edge goes through the mesh, and the path layer selects the path; the Edge configuration uses mesh addresses instead of hostnames (the Edge often runs in a container and cannot resolve the mesh suffix).

**Edge address**: the `edge` role in the node policy (`node.set_roles`, requires a signature) declares that this machine runs an Edge and how to identify traffic sent by the Edge: the address of the container the Edge runs in. An Edge address is allocated accordingly, and the mesh rewrites the source of mesh traffic sent by the Edge to this address; other processes and containers on the machine cannot use it (ADR 0015).

**Origin identity** (ADR 0015): for a service that needs the visitor's real IP, the last hop must come from an address that only the Edge can use; the service trusts only the `X-Forwarded-For` sent from this address, and the user configures the corresponding forwarder address as a trusted proxy in the service. The Edge must overwrite this header with the visitor's real address (Caddy does so by default, fact 6 in section 17), so that a header forged by the visitor is overwritten.

| Where the service is | Origin path | Forwarder the service sees |
|---|---|---|
| On a mesh member (Linux, container or native process) | Edge → mesh → member's mesh address:port. On Linux, Docker port mapping applies destination NAT to external traffic and preserves the source | The ingress node's Edge address |
| In a service sharing the network of nett's container (Linux or macOS) | Edge → mesh → the container's mesh address:port (ADR 0016) | The ingress node's Edge address |
| LAN host behind a smart gateway | Edge → mesh → smart gateway → LAN host | The smart gateway's LAN address, the same for every caller: the service cannot tell the Edge from others, so one that needs the real IP runs as in the rows above |
| On a mesh member, listening only on `127.0.0.1` | Edge → mesh → member's mesh address:port, a port the member serves → the nett daemon → `127.0.0.1`:port (ADR 0028) | `127.0.0.1`: the service cannot tell the Edge from local programs |

**Services that trust by source**:

- The translated address must never be a loopback address; when forwarding to a service on the host, use the host's LAN address and never `host.docker.internal` (fact 2 in section 17). The one way mesh traffic reaches a service from loopback is a port the member serves (ADR 0028), which is for services that give loopback no extra trust;
- Advertised LAN prefixes are closed by default, to members and devices alike;
- An Edge address cannot reach any target by default; which hosts and ports it can reach is written by the user in the access rules. These rules belong to the signed access rule set: adding or changing an origin target amounts to exposing an internal port to the public network, so widening requires a signature (design/mesh.md section 12);
- Origin traffic from the Edge to a service on the same host does not go through the mesh and is not subject to these rules.

## 9. AI access

nett contains no AI logic. AI, like any other external program, uses nett only through the Hub API (a `script`-type API token, section 5) (ADR 0010).

## 10. Technology stack

| Part | Choice |
|---|---|
| Hub | Rust: axum, SQLite + sqlx, utoipa, rustls; webauthn-rs and rust-embed are added with the web console (ADR 0024) |
| node | Rust: tokio (single-threaded), tokio-tungstenite, prost, hyper; rustls-platform-verifier (the operating system verifies a Hub's public certificate and the website's, design/hub.md section 4); WireGuard is managed through netlink against the kernel implementation (only the few message types used are encoded; no netlink library) |
| Shared by all components | serde, serde_json; ring (signature verification, hashing, HMAC, HKDF, also the crypto backend of rustls); x25519-dalek (derives the keys for direct probing between members from the mesh private key; ring cannot import an existing private key); ml-kem (ML-KEM-768 for the key exchanges of ADR 0039 and the Hub's backups, which ring does not have); slh-dsa (the second signature of ADR 0040, which ring does not have); rustix (system calls for netlink and raw sockets; nftables rules are also installed through netlink, without calling the `nft` command); lexopt (command-line parsing) |
| The relay (in the nett daemon) and nett-relay | The relay: blake2 (computes `mac1` per the WireGuard protocol); nett-relay: tokio, rustls (via tokio-rustls), tokio-tungstenite (WebSocket for the TLS transport entry), quinn (the QUIC transport entry, ADR 0042) |
| TLS transport (in the nett daemon) | Rust: rustls (via tokio-rustls, verifying certificates by fingerprint), tokio-tungstenite, on the daemon's tokio runtime |
| Userspace WireGuard | The `noise` layer of gotatun, for platforms without the kernel module (design/userspace.md section 3) |
| Command line | The live views (`nett top`, `nett site top`): ratatui with its crossterm backend (design/top.md section 8) |
| Protocols | Public: REST + JSON (OpenAPI 3.1), and SSE for streams (the live view's, design/top.md section 6; the web console's later); internal: WebSocket + Protobuf |
| Web (console, ADR 0024) | React + Vite, TanStack Router / Query / Table, shadcn/ui + Tailwind, xyflow |
| Reverse proxy in front of the Hub | Caddy (default, ADR 0009) |

## 11. Code organization

See the [engineering map](engineering.md) for direct dependencies and state ownership.

```
nett/
├── proto/              # Protobuf definitions for node ↔ Hub
├── crates/             # node, mesh, transport, relay, cli are linked into the same nett executable
│   ├── nett-proto/
│   ├── nett-proto-gen/ # development tool for the committed Protobuf messages
│   ├── nett-core/      # shared domain model
│   ├── nett-trust/     # verification of signed payloads, trust anchors, admission material and revocations (shared by nett-node and the mesh)
│   ├── nett-hub/
│   ├── nett-node/      # nett-node: the connection to the Hub, upgrades (in the nett daemon, ADR 0013)
│   ├── nett-mesh/      # the mesh: platform-independent core (admission, measurement, path selection, switchover) + per-platform data plane backends (ADR 0018)
│   ├── nett-transport/ # the TLS transport (in the nett daemon)
│   ├── nett-relay/
│   ├── nett-site/      # site model and composition of desired state (shared by the signing tool and the Hub, design/site.md)
│   ├── nett-cli/       # the nett command
│   └── nett-lab/       # lab tooling: generates lab configuration, builds topologies, injects faults, collects measurements (development and testing only, not in release packages)
├── keys/               # release signing public keys (ADR 0020)
├── packaging/          # systemd units, container images, the install script and the project website (section 13.2)
└── docs/
```

Generation chain: `proto → prost → Rust`; `Hub code → utoipa → openapi.json`. The web console and its generated TypeScript client are deferred (ADR 0024). CI checks that the generated files are up to date.

## 12. Failure and availability

### 12.1 Relationship between the Hub and the node

The Hub is the control plane and the node is the executor:

- The node connects to the Hub; the Hub never connects to a node;
- The node executes only the signed desired state issued by the Hub and does not decide privileges on its own;
- **The nett daemon stores the last effective configuration locally** (the desired state, and the mesh topology, admission material and revocations in the mesh's trust store), and on restart applies it first, before nett-node connects to the Hub;
- **The Hub is not on the data path**: neither mesh traffic between nodes nor visitor traffic to services goes through the Hub; path switching is done by the nodes on their own.

### 12.2 Failure scenarios

| Scenario | Keeps working | Paused | Response |
|---|---|---|---|
| **Hub process stops** (crash, upgrade, restart) | Mesh between nodes and automatic switching, Edge origin traffic, phone access | Configuration changes, new nodes enrolling | The service manager restarts it automatically (section 13.2) |
| **nett-node stops** (a panic) | Mesh and automatic switching, DNS, Edge origin traffic | Status reporting, configuration changes, upgrades | The daemon starts it again after 5 seconds; the mesh keeps working meanwhile (ADR 0013) |
| **The nett daemon stops** (crash, upgrade, killed by the OOM killer) | On Linux, kernel WireGuard keeps the interface and the current paths | Path switching, DNS; all paths pause on macOS and the userspace data plane, whose TUN interface goes with the process | The service manager restarts it automatically; it loads the trust store first, then the desired state (design/mesh.md section 4.2) |
| **Reverse proxy in front of the Hub stops** | The mesh | The Hub's API; nodes that connect to the Hub through this host | Nodes switch to other endpoints in the Hub endpoint list |
| **Hub host goes down** | Paths and services that do not go through this host | All of the above, plus the reverse proxy and the relay on this host, with the devices that connect through it | The path layer routes around it automatically; see 12.3 |
| **A node goes down** | The remaining nodes; paths that use it as a relay route around it automatically | Services on that node | — |
| **A path degrades or breaks** | — | — | The path layer switches within seconds and connections are not interrupted |

### 12.3 Eliminating single points

1. **Multi-point connectivity**: a `dial-only` node connects to at least two `public` nodes.
2. **At least two usable relays**, on different hosts. This is a redundancy floor, not a limit on the number of relays.
3. **The mesh does not depend on the control plane being online**: the topology and keys are persisted locally on each node and do not expire; when the Hub is absent, nodes keep selecting paths and switching.
4. **A device uses one relay**: a standard WireGuard client cannot choose between two, so while that relay is down its devices reach nothing in the mesh, until the phone app, which chooses paths itself (ADR 0008).
5. **Backup and rebuild**: the Hub's database, together with the Hub identity private key, is encrypted with the backup public key and pulled periodically by other nodes (the Hub never connects to nodes); an operations manual for rebuilding the Hub on another host is provided. After the Hub moves behind the same domain name, nodes connect to it automatically; backup endpoints are not built yet (design/hub.md section 8.1). A backup always lags behind the state of the nodes; after a restore, the signing computers' copies of the site bring back what was signed since the backup (design/protocol.md section 6.4, design/hub.md section 8.2).

## 13. Packaging, installation and operation

### 13.1 Release artifacts

| Artifact | Contents | Installed on |
|---|---|---|
| **`nett`** | One executable that runs as different roles by subcommand: command line, `nett daemon`, `nett relay`, `nett container` | All nodes |
| **`nett-hub`** | The Hub (executable and container image, design/hub.md section 8) | The Hub host only |
| **HA app** (unscheduled, see the roadmap) | The container image of `nett` and the app repository (ADR 0017) | Devices running Home Assistant OS |

At the code level, node, mesh, transport, relay and cli remain separate crates that are finally linked into the same executable. This way installation and upgrade happen once and versions cannot be mismatched; the nett daemon and nett-relay map the same file, so code pages are shared by the system and total memory is lower. Security isolation relies on the user and privileges each process runs with, regardless of whether it is the same file: nett-relay, which listens on public addresses, runs as an unprivileged user apart from the root daemon (ADR 0013).

`nett` on Linux (x86_64, aarch64) is statically linked against musl: the same file works on all distributions and does not depend on the system's libc version; the resident memory of each process is also smaller. With dynamic glibc linking, the code pages of ld.so, libc and libgcc_s all count toward each process's RSS, and measured idle RSS of every process exceeds 5 MB, of which the process's own memory is under 1 MB (prototype.md section 9, scenario 21). The program is built for size, except the packages that carry traffic and those that sign and verify, which are built for speed (`[profile.release]` in `Cargo.toml`): at a page fault Linux also maps the pages of the same 64 KB that are already in the page cache, so nearly all of the program's code counts in a machine's PSS, and a smaller program is what lowers it. Each process disables transparent huge pages at startup (`PR_SET_THP_DISABLE`): when the system is set to `always` (for example, Linux 6.1), a thread stack is replaced wholesale by a 2 MB huge page and RSS grows by 2 MB; these processes have no use for huge pages. On macOS the launchd configuration starts the nett service with `MallocNanoZone=0`: the system allocator's nano zone (allocations up to 256 bytes) keeps a page for each size it has used on each CPU, and freed objects leave those pages dirty, so it held 2.4 MB for 114 KB of live objects in the service; without it the same allocations go to the tiny zone, which packs every size into one region (libmalloc-812.100.31 `src/nano_malloc_common.c` reads the variable). The pages a burst of traffic freed count in the service's physical footprint for as long as the allocator keeps them. On macOS 15 it keeps them until it is told to let them go, so the service hands the whole free pages back every 30 seconds (`malloc_zone_pressure_relief`, about 0.1 ms each time), as Go's runtime does for a Go program such as Tailscale from its background scavenger (go1.25.0 `runtime/mgcscavenge.go`, with `madvise(MADV_FREE_REUSABLE)` in `runtime/mem_darwin.go`). On macOS 27 it leaves them to the kernel to take when the system runs short of memory, and telling it does nothing (libmalloc-812.100.31 `src/xzone_malloc/xzone_malloc.c`: the deferred reclaim buffer, and an empty `pressure_relief`), so the launchd configuration also sets `MallocLargeCache=0`, with which it gives them back as they are freed. In a test that frees 44 MB, macOS 27 keeps all of it without this setting and 1.7 MB with it, and macOS 15 keeps 1.3 MB after a release. The setting costs no throughput, neither on the userspace data plane nor through a TLS relay; `MallocSpaceEfficient=1`, which covers both variables, holds another 0.2 to 0.4 MB less and makes traffic through a TLS relay 5 to 8 % slower. ZeroTier, which uses the same allocator, sets neither (1.16.2 `ext/installfiles/mac`).

### 13.2 How it runs

| Service | Runs as | Keys held | Listens on | When it runs |
|---|---|---|---|---|
| The nett daemon (`nett daemon`: `nett.service` on Linux, `io.gotry.nett` on macOS) | root; on Linux with only `CAP_NET_ADMIN`, `CAP_NET_RAW` and `CAP_NET_BIND_SERVICE`, on a file system that is read-only except its directory, the program and nett's units (ADR 0013); runs directly on the system, not in a container (section 3); on userspace platforms it creates the TUN | Mesh private key, node identity key | Mesh address (DNS, probe responses, served ports); on userspace platforms, the WireGuard port | All nodes; with its own memory limit and a lower OOM priority |
| `nett-relay` | A user systemd allocates while it runs (`DynamicUser`), may bind 443 | The relay's TLS certificate private key; does not hold the mesh private key | Public TCP 443, or behind a reverse proxy a local address only the proxy reaches; public UDP 443 for QUIC | While the machine's relay serves TLS or QUIC: nett-node enables or disables it with the desired state, and it fetches its ports from the nett daemon |
| `nett-hub` | A dedicated low-privilege user; can also run in a container (the Hub does not need to access the host) | Hub identity key | Local (exposed through the reverse proxy in front of the Hub) | The Hub host |
| Reverse proxy in front of the Hub | Low privilege | Private key of the certificate for the Hub domain | Public 80, 443 | The Hub host |

The user's own Edge is not part of nett and is not listed here. The list of public ports is in design/mesh.md section 5.4.

Each service is restarted automatically by the service manager after it exits; nett-node is started again by the daemon it runs in (section 3). Service management: Linux uses systemd (with a memory limit), macOS uses launchd, Synology DSM uses a systemd unit that a boot task starts (design/dsm.md), nett's container image uses its first process, `nett container` (design/container.md), and on Home Assistant OS that image runs as an app (ADR 0017).

**Open files**: each service raises its soft limit on open files to its hard limit when it starts, and on macOS to at most `kern.maxfilesperproc`, since older releases refuse a soft limit above it. Service managers start a service with a soft limit sized for programs built around `select()`: launchd with 256 (hard limit unlimited, measured on macOS 15), systemd with 1024 under a hard limit of 524288 (systemd v262.2 `src/core/main.c` and `meson.build`; the comment there asks programs that use poll or epoll to raise their soft limit themselves), and systemd before 240, such as DSM's 219, under the kernel's hard limit of 4096 (systemd `NEWS` for 240; Linux v7.3 `include/uapi/linux/fs.h`). What each service's bounds hold fits under 4096. The bounds of nett's services hold more at once: a served connection takes two descriptors (design/mesh.md section 12.1), as do a connection a smart gateway without nftables forwards, within the same bound, and a connection to nett-relay, and a UDP flow through that gateway takes one (design/mesh.md section 10.2). Go's runtime raises the limit the same way for every Go program, Tailscale's among them (go1.27.5 `src/syscall/rlimit.go` and `rlimit_darwin.go`; tailscale v1.106.4 writes no limit into its launchd configuration and relies on it). Each service knows what its bounds hold at once, plus a reserve of 128 for its own sockets and files (an idle daemon with two peers and a served port holds 25 to 27, measured on Linux); where the hard limit is below that, the nett daemon lists it as a problem (design/status.md section 6), and nett-relay and the Hub log an error. The programs nett runs (`systemctl`, `launchctl`, `resolvectl`, DSM's `esynoscheduler`, nett itself) inherit the raised limit; Go and systemd give a child the lower limit back, for a child that calls `select()` on more than 1024 descriptors of its own, which none of these opens.

**Reaching a bound** (hard rule 14): what a full bound does depends on who is on the other end.

- **Connections nett carries for another program wait**: a served port's connections come from browsers, reverse proxies and other programs that take a closed connection as a failed request and do not try again. At the bound, the nett daemon stops accepting: a new connection waits in the listen queue until one closes, and beyond the queue the system drops its handshake, which the client sends again. The queue is as long as the bound, 1024 per listener, as HAProxy passes its `maxconn` to `listen()` (v3.2.0 `doc/configuration.txt`, `backlog`) and Go the system's limit (go1.25.0 `src/net/sock_linux.go`); the system caps it at `net.core.somaxconn`, 4096 by default on Linux (v5.4 `include/linux/socket.h`), 65535 on DSM 7.2 and 128 on macOS. Behind a shorter queue, such as the 128 of the Rust 1.99.1 standard library, the system answers a burst beyond it with SYN cookies and drops a final ACK that finds the queue full: the client counts itself connected while the nett daemon has no connection until the client sends again, and a protocol whose server speaks first waits (Linux v7.3 `tcp_conn_request` in `net/ipv4/tcp_input.c`, XNU xnu-12377.121.6 `bsd/netinet/tcp_input.c`). HAProxy stops accepting at `maxconn` and leaves the rest "queued by the system in the socket's listen queue" (v3.5.0 `doc/configuration.txt`), as Go's `netutil.LimitListener` does (golang.org/x/net v0.65.0). Tailscale and NetBird forward in a userspace TCP stack and bound the handshakes in progress instead, 2048 on macOS and 8192 on Linux for Tailscale, 1024 for NetBird; a handshake beyond it is ignored, so the client retries (tailscale v1.106.4 `wgengine/netstack/netstack.go` with gVisor 0303b2605d5e `tcp/forwarder.go`; netbird v0.85.0 `client/firewall/uspfilter/forwarder/forwarder.go`). Neither bounds the connections once established, which hard rule 14 asks nett to do.
- **nett's own programs are refused at once**: the relay's public TCP entry and the Hub's listener close a connection over their bound as they accept it, as Tailscale's relay server does over its rate (tailscale v1.106.4 `cmd/derper/derper.go`: closing at once "signals to the client that something is going on" and keeps connections from piling up in the kernel). Their clients are nett's own programs, which retry with backoff.
- **Datagrams are dropped**: the DNS responder over its rate or with too many queries forwarded, and a data plane whose queue is full, drop a datagram, as a network does; the sender's own timer sends it again.

### 13.3 Installation

**Hub (once)**: run nett-hub and Caddy on the Hub host using the project's Compose example, or run natively (design/hub.md section 8), then:

```bash
nett-hub init --url https://hub.example.com   # on the Hub host: prints a one-time link code
nett site link nett_lnk_…                     # on the user's own computer
```

The link code is valid for 1 hour and can be used only once, which keeps others from linking first; `nett site link` hands the site's trust anchors to the Hub (design/hub.md section 3.1). The recovery key is generated at `nett site init` and stays with the user: on that computer, or offline once the computer has a signing key of its own (design/site.md sections 3.1 and 8).

**Nodes**: on the user's computer run `nett site add <name>`, then run the command it prints on that machine (design/hub.md section 3.3):

```bash
curl -fsSL https://nett.gotry.io/install.sh | sh && sudo nett install nett_enr_…
```

- **Installation runs no code provided by the Hub**: the enrollment command is generated by the signing tool, and the install script comes from the project website and checks the archive against the SHA-256 written in it (design/release.md section 6, ADR 0020). Later upgrades are downloaded through the Hub, and each machine verifies their release signatures with the public keys embedded in `nett` (ADR 0025);
- The token is valid once and expires quickly;
- You can also download manually, verify the signatures with minisign, then run `sudo nett install <token>`;

**Phone**: no nett installation is needed. `nett site device add` generates a standard WireGuard configuration (a configuration file and a QR code, ADR 0008) that any WireGuard client can import.

### 13.4 Commands

Commands are in three groups by scope, and each command does one thing. `nett` or `nett help` lists all commands in these three groups, and any command with `--help` shows its usage.

**The whole network**: run only on a computer that signs the site. The `nett site` commands maintain machines, Edges, advertised routes and access rules, and link with the Hub; each modifying command lists what is to be signed, and after confirmation signs and delivers it. Commands and usage are in design/site.md section 3.

**This machine**: run on each machine, most need root.

| Command | Effect |
|---|---|
| `nett status` | State of this machine and its peers (design/status.md) |
| `nett top` | This machine and its peers, live: state, path, traffic rates, round-trip time and loss, every second (design/top.md) |
| `nett reload` | Asks the nett daemon to re-read the desired state file and shows whether it was accepted (root, design/status.md section 4.1) |
| `nett install` | Sets this machine up as a member: generates keys, installs services, imports the desired state (macOS, design/release.md section 4); with an enrollment token, enrolls with the Hub (design/hub.md section 6) |
| `nett uninstall` | Removes nett from this machine and keeps its identity; running `install` again restores it (design/release.md section 8) |
| `nett keys` | Only generates this machine's keys and prints the line needed by `nett site add --keys`: for machines whose service configuration is written by hand |
| `nett leave` | Leaves this network (root): notifies the Hub, tears down the mesh interface, deletes this machine's keys, trust anchors and desired state, and uninstalls the services; the machine can then join any network (design/auth.md section 8.3) |
| `nett doctor` | Automatic diagnosis, with plain-language explanations and suggested fixes |
| `nett trust` | Lists the signed members, rules, routes, devices and revocations this machine has accepted, from its own trust store (root, design/auth.md section 2) |
| `nett block`, `nett unblock` | Refuse connections from the mesh on this machine whatever the signed rules allow, and lift it (root, design/mesh.md section 12.2) |
| `nett ping <peer>` | Probes a peer through the tunnel and shows the path each reply took (design/names-and-diagnostics.md section 5) |
| `nett whois <address>` | Looks up which node, device or Edge a mesh address belongs to, according to the admission material this machine has verified |
| `nett join <token>` | Enrolls without installing services, for containers and other service managers (design/hub.md section 7) |

`nett-hub` on the Hub host is a separate executable; its commands are in design/hub.md section 8.

**Service processes**: run by systemd, launchd or containers, not run directly by the user: `nett daemon` (the nett daemon), `nett relay`, `nett container` (the first process of nett's image, design/container.md) and `nett resolver` (points names under `nett.internal` at the daemon's DNS responder, run by the Linux unit, design/names-and-diagnostics.md section 3) (section 13.2).

### 13.5 Node forms

| Form | Typical machine | Processes run | Mesh | Notes |
|---|---|---|---|---|
| Hub host | A public VPS that can use the Hub domain | nett-hub, reverse proxy in front of the Hub (Caddy by default), the nett daemon, nett-relay | Kernel WireGuard, `public` | After the web console arrives, only this one address is used (design/auth.md section 5) |
| Public node | An ordinary VPS | The nett daemon, nett-relay, optionally the user's own Edge | Kernel WireGuard, `public` | Can relay |
| NAT node | A NAT-type VPS | The nett daemon | Kernel WireGuard, `dial-only` | Connects to at least two `public` nodes |
| Smart gateway | An always-on NAS, Mac or small host at home | The nett daemon, on Linux optionally nett-relay | Kernel or userspace (in the nett daemon) | Advertises the LAN prefix; becomes `public` once the router maps a port |
| LAN host | Other machines at home | Does not run nett | Through the smart gateway | Add an alias when a name is needed (design/mesh.md section 11) |
| macOS host | A Mac (including laptops) | The nett daemon, native | Native member: userspace WireGuard + utun (ADR 0018) | An always-on Mac can act as a smart gateway; a container on it that runs nett's image is a member of its own (ADR 0016) |
| HAOS device (unscheduled) | A device running Home Assistant OS | The nett daemon in the app, optionally nett-relay | Kernel WireGuard (ADR 0017) | Can act as a smart gateway |
| Device | Phone | Any WireGuard client, from the standard configuration | A session with each machine, through a relay (ADR 0008) | Does not run nett; the app arrives in M3 |

## 14. Supported platforms and external integrations

### 14.1 Platforms (first release)

| Platform | How it runs | Mesh | Available modules |
|---|---|---|---|
| Linux (Debian, Ubuntu, and other distributions with kernel ≥ 5.6) | systemd, native | Kernel WireGuard | All |
| Linux (older kernels) | systemd, native | Userspace WireGuard | All |
| Synology DSM 7.x | systemd units started by a boot task, native (design/dsm.md) | Userspace WireGuard | mesh (can act as a smart gateway), relay over UDP |
| macOS | launchd, native | Native member: userspace WireGuard + utun (ADR 0018) | mesh (can act as a smart gateway) |
| Docker on Linux or macOS (OrbStack, Docker Desktop) | nett's image, one container (ADR 0016, design/container.md) | Kernel WireGuard, or userspace over TUN | mesh |
| Phone | Any WireGuard client, from the standard configuration | — | — |

- Windows members and the iOS and Android apps arrive in M3 (ADR 0018);
- The Home Assistant OS app, nett's image on the host network (ADR 0017), is unscheduled (see the roadmap); until then a smart gateway advertises the device's address;
- Other platforms are marked "untested" and support is not promised; capability detection explains what is missing and what it degrades to;
- Home Assistant running on ordinary Linux (the Container and Core installation methods) is treated as Linux.

### 14.2 External integrations (first batch)

| Category | First batch supported | How to extend |
|---|---|---|
| Reverse proxy in front of the Hub | Caddy (in the project's Compose example, ADR 0009) | — |

### 14.3 Language

Everything nett ships and documents is in English only, like common open-source projects: the command line, API error messages, the future web console, README and guides, design documents and ADRs (CLAUDE.md, "Language"). Each text exists once, so when users report problems or search for troubleshooting material they are matching the same sentence. How to write command-line output:

- Keep the wording neutral and concise: state the result first, and when the user needs to do something next, give the complete command; do not reference design documents;
- Human-readable output is column-aligned, with units on values and a precision suited to reading, and times written as relative times (`12s ago`); where there is no value, write `-`;
- Output meant for programs uses `--json`, with stable field names and a version number;
- No colors and no emoji;
- Exit codes: 0 for success, non-zero for failure, which scripts use to decide. When the reader of the output goes away (`nett status | head -1`, or `| jq` where jq is not installed), the command ends quietly with 0, as ripgrep does: it did what was asked, and the reader stopped. Go programs such as the Tailscale CLI are ended by SIGPIPE instead; nett keeps SIGPIPE ignored, as Rust programs do, because its sockets rely on writes returning errors. A message that cannot be written to standard error leaves the exit status as it was.

### 14.4 Telemetry

No usage data is collected or reported by default.

## 15. Security essentials

| Point | Where |
|---|---|
| Release signing belongs to the project, with a primary and a backup key: the primary key is available only in a separate signing job in CI, and the backup key is stored offline only; nodes automatically accept only higher versions, and downgrades require a signature; upgrades go only through the `release` partition | design/auth.md section 11.3, ADR 0012, 0020 |
| The backup contains the Hub identity private key, is encrypted with the backup public key, and is pulled periodically by other nodes | design/auth.md section 12, design/protocol.md section 5 |
| The recovery key and the signing computers' keys are used only by the signing tool, and the Hub never sees a private key of theirs | design/site.md sections 3.1 and 8, design/auth.md section 4 |
| Nodes do not serve DNS on the "LAN address" of a cloud host; probe responses on LAN addresses do not respond to unauthenticated probes | design/mesh.md sections 7, 11 |
| The content to be signed is computed and displayed locally by the signing tool, not through the Hub | design/auth.md section 2, ADR 0024 |
| Revocations: old signed artifacts cannot restore revoked privileges; admission material is not rejected by its approved expiry time | design/auth.md sections 10.2, 10.4 |
| Access rules are signed as the expanded result, so relabeling cannot widen access | design/mesh.md section 12, design/api-resources.md section 5.5 |
| Edge address anti-spoofing | ADR 0015; design/mesh.md section 12 |
| Filter rules are attached before destination NAT, take effect before peers, and deny on failure | design/mesh.md section 12 |
| The Hub trusts only the `X-Forwarded-For` sent by the reverse proxy in front of it | design/auth.md section 12 |

## 16. Main risks

| Risk | Description | Response |
|---|---|---|
| Mesh workload | M1 is the largest piece of the whole project: path layer, admission verification, single-port relay, classified translation, hole punching | The first step of M1 is the Linux prototype gate, which measures relay takeover, switchover time, roaming correction and MTU, and compares performance with native WireGuard and Tailscale; only after it passes is the work spread out; the macOS native member and DSM share the userspace WireGuard; the core logic is platform-independent, leaving room for M3 clients |
| Userspace WireGuard performance and memory | Throughput, latency, CPU and idle memory | The session layer is wrapped behind a trait so the implementation can be replaced (design/userspace.md section 3); performance is compared with wireguard-go on the same Mac and with Tailscale on the same NAS; TUN, IP forwarding and NAT capabilities are verified one by one on the NAS system first |
| Network environment | UDP throttled or identified, poor cross-border line quality at evening peak, domain filing restrictions | TLS transport as a fallback; the mesh measures continuously and reports line quality; whether a given transport (for example, TLS by IP without SNI) is usable in a given network is decided by measurement, not assumed |
| Resource budget | Up to two resident processes per node (the nett daemon, and nett-relay on relays): idle, the daemon ≤ 8 MB and nett-relay ≤ 5 MB of private memory, ≤ 10 MB together (CLAUDE.md hard rule 14) | Measured as private memory per process and PSS per machine, RSS recorded beside them (CLAUDE.md, "Resource discipline"); message reassembly is bounded (design/protocol.md section 11); a soak test at every milestone |
| Cloud security groups can only be changed by hand | Cannot be automated | The port list in design/mesh.md section 5.4, and `nett doctor` gives specific hints |
| The Hub host is the largest single point | The Hub, the reverse proxy and the devices' relay are concentrated on one machine | Section 12.3; encrypted backups are pulled by other nodes |

## 17. Facts learned in practice

Items 1-7 come from a real deployment: Caddy on a cloud host, over a WireGuard tunnel, forwarding origin traffic to a container service in OrbStack on a macOS machine at home.

| # | Fact | Used in |
|---|---|---|
| 1 | Docker on macOS (OrbStack): all clients that reach a container through a published port appear inside the container as the container network's gateway address, whether from the LAN, a VPN, or the machine itself | Section 8; ADR 0015, 0016 |
| 2 | When a container reaches a native service on the host through `host.docker.internal`, the host sees the source as `127.0.0.1` | Section 8 |
| 3 | Kernel WireGuard inside an OrbStack container works normally while a proxy-style VPN app (enhanced mode) is on, on the host; UDP is sent out directly and is not intercepted by the proxy | ADR 0016 |
| 4 | Some cloud providers' security groups deny all inbound UDP by default and can only be changed manually in the web console | design/mesh.md section 5.4 |
| 5 | Caddy in a container can reach a tunnel address directly through the host's WireGuard interface, and Docker's address masquerading rewrites the source to the host's tunnel address | ADR 0015 (matching Edge traffic by container address) |
| 6 | Caddy overwrites `X-Forwarded-For` with the real source by default and writes `X-Forwarded-Proto: https`, so forged headers are overwritten | Section 8 |
| 7 | A tunnel endpoint in the service's own network namespace, listening only on the tunnel address, lets the service see each caller's tunnel address; such an endpoint container uses about 1.6 MiB of idle memory | ADR 0016 |
| 8 | Cloud hosts in mainland China: a domain that is not filed with that cloud provider cannot be used for website service (a known platform restriction, not measured) | design/mesh.md section 5.3 |
