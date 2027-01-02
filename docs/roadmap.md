# Roadmap

Every phase is **usable on its own**. Before each phase starts, write that phase's design document in [design/](design/README.md).

```
P0 Kickoff → M1 Mesh → M2 Mesh enhancements → M3 Clients
```

nett only does the mesh (ADR 0019). M1 is divided into stages that run in order, each usable once done; M3, and the items of M2 without a checkbox, are directions only and are detailed before they start.

## Where things stand

| Phase | Stage | State |
|---|---|---|
| P0 | Kickoff | Done |
| M1 | 1. Prototype gate | Done |
| M1 | 2. Local signing | Done |
| M1 | 3. Userspace data plane and the macOS native member | Done |
| M1 | 4. Hub | Done; several signing devices are stage 9 |
| M1 | 5. Names and diagnostics | Done |
| M1 | 6. A real site on the Hub | Done |
| M1 | 7. Phones and restricted networks | Done |
| M1 | 8. Home gateways | Done; the Home Assistant OS app is unscheduled |
| M1 | 9. Several signing devices | Done |
| M1 | Acceptance | Done; a Mac laptop changing networks and waking from sleep is in M2 |
| M2 | Mesh enhancements | In progress: obfuscated UDP, QUIC through relays, a Mac as a smart gateway, measurement by a pair's own traffic, the post-quantum key exchange, and post-quantum release signatures, site signatures and Hub backups are done; post-quantum identities (ADR 0040) remain, the rest are directions |
| M3 | Clients | Directions |

## P0: Kickoff

- [x] Vision, roadmap, architecture decision records
- [x] Designs (drafts): API resource model, authentication and authorization, change sets and action catalog, node ↔ Hub protocol, mesh, overall design (architecture.md)
- [x] Rust workspace skeleton (`crates/`) and CI (format, clippy, tests, cargo-deny, generated files)
- [x] Release signing keys: primary and backup, public keys in `keys/`; the primary private key is in CI's `release` environment, available only to protected `v*` version tags (ADR 0020)
- [x] Licenses (MIT or Apache-2.0), English README, scope: nett only does the mesh (ADR 0019)

## M1: Mesh

The stages follow ADR 0022: the prototype gate first, then replacing hand-made tunnels with local signing, then the Hub, then devices and platforms. The architecture underneath is the same in every stage: one nett daemon per machine runs the mesh, the TLS transport and nett-node, and the mesh keeps working while nett-node or the Hub is away (ADR 0013); the core logic is platform-independent with one data plane backend per platform (ADR 0018). The acceptance at the end of M1 shows where each criterion was met.

### 1. Prototype gate

Linux only, static configuration instead of the Hub. Scenarios, pass criteria and results are in [design/prototype.md](design/prototype.md).

- [x] Signed admission and admission counterexamples; UDP relay and switching to a new relay; switchover and time-slice rendezvous when both sides are `dial-only`; roaming correction; relay restart; MTU (large-packet TCP); TLS fallback
- [x] Hole punching: probing on the WireGuard port, success rate
- [x] Disconnect, flapping, fallback and recovery compared with Tailscale (ADR 0021)
- [x] Behavior of the chosen WireGuard implementation: index collision retry, handshake time after deleting and re-adding a peer
- [x] Performance against native WireGuard and Tailscale on paths of 1 Gbps and below (the site's public paths are measured in stage 6)

### 2. Local signing

[design/local-signing.md](design/local-signing.md).

- [x] The signing tool `nett site` on the user's computer, with the recovery key as the only trust anchor; keys generated on each node; release builds read the local desired state file
- [x] Access control, denied by default between members (ADR 0023); Edge address (`edge` role; Edge is the user's own reverse proxy, ADR 0015)
- [x] A locally signed mesh replaces hand-made WireGuard tunnels

### 3. Userspace data plane and the macOS native member

[design/userspace.md](design/userspace.md).

- [x] Userspace WireGuard (gotatun) in the mesh with in-process filtering; a Linux TUN backend runs it in the lab and CI
- [x] macOS native member: utun, routes, binding to the physical interface, network changes, launchd service

### 4. Hub

[design/hub.md](design/hub.md) section 9, [design/site.md](design/site.md), [design/release.md](design/release.md).

- [x] H1 Distribution and status: `nett-hub`, nett-node (in `nett daemon`), `nett site link`, `status`, `invite` for existing machines, `sudo nett install` on both platforms
- [x] H2 Enrollment and leaving: the same one-line enrollment command on all platforms, the install script on the project website, public addresses learned by the Hub, `sudo nett leave`
- [x] H3 Upgrade: machines upgrade themselves to signed releases the user approves, with downgrade protection and rollback (design/release.md section 7, ADR 0027)
- [x] H4 Runtime coordination: relays (`nett site relay`) with UDP and TLS paths for every connection, LAN direct paths from the addresses machines report, `dial-only` pairs switching together through the Hub
- [x] H5, first half: the encrypted Hub backup every machine keeps, `nett-hub restore` and the rebuild procedure (design/hub.md section 8.2); the second half is stage 9
- [x] Site: machines, Edge, advertised routes (denied by default) and access rules maintained with `nett site` commands; connections derived from access rules
- [x] Authentication: recovery key and backup key, the site's API token, node keys and admission proofs, trust anchors; signing on the user's own computer (ADR 0024)
- [x] Installation: release workflow (built in CI, a separate signing job), release packages of `nett` and `nett-hub`, the install script, the Hub's image and Compose example in `packaging/`, upgrades and rollback
- [x] Availability: the nett daemon applies the locally saved configuration at start-up, before nett-node connects to the Hub
- [x] OpenAPI document of the Hub API (`docs/api/openapi.json`)

### 5. Names and diagnostics

[design/names-and-diagnostics.md](design/names-and-diagnostics.md), [design/status.md](design/status.md).

- [x] Hostnames under `nett.internal` and hostname resolution on each platform
- [x] Node identity and the identity lookup interface (`nett whois`), `nett ping`, `nett doctor`, `nett status`; command line in English only (architecture.md section 14.3)

### 6. A real site on the Hub

A site that runs on local signing moves to the Hub, and the acceptance that does not depend on stages 7–9 is verified on real machines.

- [x] Run the Hub; connect the existing members (`nett site invite`) and enroll the rest
- [x] At least two usable relays on different hosts; `dial-only` nodes connect to at least two `public` nodes. On a host whose TCP 443 is held by a reverse proxy, the relay serves TLS on another TCP port until stage 7
- [x] Measurements on real machines: the site's public paths against the bare path, and across a border through an obfuscated port ([design/obfuscation.md](design/obfuscation.md) section 9); coexistence with a proxy-style VPN app's enhanced mode on a Mac. The acceptance below has the figures
- [x] Release key rotation: a release signed by the backup key (CI, `linux` job)
- [x] Troubleshooting manual, including how to run alongside proxy-style VPN apps ([troubleshooting.md](troubleshooting.md))
- [x] Synology DSM member ([design/dsm.md](design/dsm.md)): the userspace data plane chosen when the kernel has no WireGuard, the nett service for systemd 219 started by a boot task; verified on a NAS, whose services an Edge reaches through the mesh
- [x] Upgrades fetch the program through the Hub (ADR 0025): the Hub mirrors the current release's programs, nodes fetch them over their session and from the website when the Hub does not have them, a program that cannot be fetched is fetched again later
- [x] The container ([design/container.md](design/container.md), ADR 0016): one image from the registry, the token in the environment, services sharing its network and seeing each caller's mesh address (CI, `container` job)
- [x] The Hub and the container upgrade themselves from their state directory, and roll back a version that does not settle (ADR 0026; CI, `container` job); verified on the Hub host
- [x] Upgrades start when the user approves them (ADR 0027): `nett site upgrade` for every machine and the Hub, or for one machine first (CI, `linux` and `container` jobs); the site's machines and its Hub upgrade this way
- [x] Served ports (ADR 0028): `nett site serve` forwards a member's mesh port to a service on its `127.0.0.1` (CI, scenario 31), replacing hand-run forwarders on the site's machines
- [x] Live views ([design/top.md](design/top.md)): `nett top` and `nett site top`; machines report their status to the Hub when it changes, and send samples every 2 seconds only while a view is open
- [x] One nett daemon per machine (ADR 0013): one service on each machine, with nett-relay beside it where the machine relays; the site's machines move to it with `sudo nett uninstall` and `sudo nett install`, keeping their identity

### 7. Phones and restricted networks

[design/devices.md](design/devices.md); [design/mesh.md](design/mesh.md) sections 5.3 and 13; ADR 0008, 0011.

- [x] Device and credential model; devices end to end with each machine, through a relay, with access by rules like machines ([design/devices.md](design/devices.md); CI, `devices` scenario on both data planes)
- [x] On the site, a phone with a proxy app's WireGuard outbound and a peer per machine: it holds a session with each of two machines through one relay endpoint, and the machine a rule allows reaches a port on the phone while others do not
- [x] Export of standard WireGuard configurations (configuration file and QR code)
- [x] Hostname aliases (`hostnames`) and names for devices: `nett site alias`, and `nett site device add --dns` for names through a machine ([design/names-and-diagnostics.md](design/names-and-diagnostics.md) section 2; CI, `access` and `devices` scenarios)
- [x] Chosen paths (ADR 0038): `nett site path` has a pair use the direct path, a relay or a transport while it works (CI, scenario 40)
- [x] On entry nodes the reverse proxy hands the TLS transport to nett-relay by domain name, and members verify that relay by CA certificates and domain name: `nett site relay --domain` (CI, scenario 36 with Caddy); the Hub's Compose example with Caddy includes this section
- [x] TLS transport on macOS (in the nett daemon, ADR 0013)

### 8. Home gateways

[design/mesh.md](design/mesh.md) section 10.

- [x] LAN smart gateway: members, devices and Edge addresses reach advertised LAN prefixes as the access rules allow, through the gateway's own LAN address; masquerading on Linux, connection forwarding on DSM; members route only the prefixes they may reach and never their own LAN (CI, scenarios 37 and 38; on the site's Synology NAS, a member outside reached a LAN host through it, the host saw the NAS's LAN address, and a member on that host's LAN kept reaching it over its own interface)

### 9. Several signing devices

ADR 0036; [design/site.md](design/site.md) section 3.1, [design/hub.md](design/hub.md) section 4, [design/auth.md](design/auth.md) section 11.2.

- [x] H5, second half: the site state moves to the Hub, signed by the computer that pushes it, with a copy on each signing computer; several signing computers each use their own key (`nett site signer`); the recovery key alone updates the trust anchor list, and removing a signer signs its artifacts again first (CI, the `signers` scenario; on the site, a second computer linked through the Hub signed an access rule the machines enforced, and once it was removed the Hub refused its token while the machines kept the rule, signed again with the recovery key)
- [x] Against a stolen signing key, on the machine itself: `nett trust` lists what it has accepted, and `nett block` sets limits no signature lifts (ADR 0037; CI, scenario 39)

### Acceptance

Every criterion is met; each says where.

- [x] Performance: on paths of 1 Gbps or less, direct throughput is at least 95% of native WireGuard on the same machine, with no measurable latency difference; on both direct and relayed paths, throughput is at least 95% of Tailscale; record the CPU use of each, and the maximum forwarding throughput of a 1 vCPU relay. *Met in the lab (stage 1): with both ends limited to 1 Gbit/s, nett and native WireGuard each carry 907 Mbit/s, and a relay held to one core forwards 2.4–2.6 Gbit/s at 93% of that core. The site's public paths are slower than these limits: on those of 2–11 Mbit/s nett carries what the bare path and native WireGuard carry (stages 1 and 6), and the faster ones, up to 182–190 Mbit/s, were measured with nett alone; the lab's figures stand for full speed and for a fully loaded relay*
- [x] All Edge origin traffic goes through the mesh (Edge's configuration is maintained by the user), and services that need the real IP can identify the visitor's address. *Stage 6: every origin of the site's two Edges is a mesh address, and a service on a member sees the Edge address as the source of what the Edge forwards*
- [x] A phone away from home reaches the services at home and on the other nodes that its rules allow, with a standard WireGuard client, and with a proxy app's WireGuard outbound set up from the same configuration. *Met in the lab with plain WireGuard (stage 7, `devices` scenario). On the site, a phone's proxy app connects to the machines through a relay (stage 7); the phone opening services there was not tested*
- [x] On a Mac, the mesh works normally while the enhanced mode of a proxy-style VPN app is on (or works once configured as documented). *Stage 6: with the enhanced mode on, the mesh binds to the physical interface and connects directly, whichever of the two starts first*
- [x] Disconnect, flapping, fallback, recovery: compared with Tailscale in the same experiment under the same faults, outage time, recovery time, number of switches during flapping, throughput and latency are no worse (ADR 0021); **in-flight TCP connections are not interrupted**; the same holds when switching to a relay that has not carried the connection before and after a relay restarts; large-packet transfers are unaffected. *Stage 1*
- [x] Both sides behind cone NAT, or both with global IPv6 addresses and only a router firewall in between: hole punching succeeds in establishing a direct connection; with only one side behind a cone NAT, hole punching is attempted and the success rate is recorded; when hole punching fails, the current connection is unaffected. *Stage 1*
- [x] Stop any relay or node: paths that depend on it route around it automatically. *Met in the lab (stages 1 and 4); on real machines (stage 6), a connection on a relay whose ports closed moved to another relay within 0.5 s*
- [x] Block UDP: automatically falls back to TCP/TLS 443. *Met in the lab (stages 1 and 4). On real machines (stage 6): with a member's outgoing UDP blocked, its connections moved to TLS relays in 3.5–4.2 s and were back on direct paths 11–19 s after UDP returned. Through entry nodes: met in the lab (stage 7, scenario 36); on real machines, with a member's outgoing UDP blocked, its connections moved in 2.4–2.8 s to TLS relays on port 443, one of them behind an entry node's reverse proxy, a website the entry node serves from that member kept answering over that path, and they were back on UDP paths 1.3–7.5 s after UDP returned*
- [x] Stop the Hub: the mesh, automatic switching and phone access keep working. *Mesh and switching met in the lab (stage 4). On real machines, with the Hub stopped for 2.5 minutes, a phone with a standard WireGuard configuration of release 0.15, whose one peer was a machine that carried its traffic, kept reaching a service at home by address and by name, also after its public address changed, and the machines were back on the Hub within 25 seconds of its start*
- [x] Stop nett-node: the mesh keeps measuring and switching, and DNS keeps answering. *Stage 6, on two members*
- [x] Replace the primary key with a release signed by the backup key: after installation, nodes reject packages signed by the old primary key; official builds refuse to install packages signed by the development key. *Stage 6 (CI, with test keys)*
- [x] The Hub sends a peer without admission material: all members refuse to configure it; after a member is removed, the Hub resends its original admission material: all members refuse; a member that enrolled long ago can be verified normally by newly joined members. *Stages 1 and 4 (lab)*
- [x] Rebuild the Hub from backup on another host following the runbook, and all nodes reconnect automatically. The backup used is older than the nodes' state (changes were approved after the backup), and after restoration the user does not need to approve again (protocol.md section 6.4). *Met in the lab (stage 4): the Hub is rebuilt in a new data directory from the backup a member keeps, the members connect to it on their own and the next push reaches them. On real machines (stage 6), a member's copy of the backup restores the same machines, generation and Hub identity on another host; the site's Hub stays on its own host, so its domain name was not pointed at the other one*
- [x] Idle for 24 hours on a 1 vCPU / 1 GB machine: the memory of the nett daemon and of nett-relay each meets the resource budget; Hub ≤ 30–50 MB with memory not growing. *Stage 6: a 1 vCPU / 1 GB machine of the site that runs a relay, under the site's ordinary traffic, read every 10 minutes from 6.6 to 24.3 hours after it started: the nett daemon holds 1.9 MB of private memory and nett-relay 1.2 MB, level throughout, and their PSS adds up to 9.4–9.6 MB. The Hub, on another machine and read over the same hours, holds 4.9–5.7 MB of private memory and 10.8–12.8 MB of RSS, and does not grow*

## M2: Mesh enhancements

- Multi-hop relaying and automatic path finding; relay choice from a line quality matrix, traffic limits per relay
- An obfuscated UDP transport first: a censor that identifies WireGuard drops UDP sent from the identified address and port into its network (ADR 0011), so the transport wraps WireGuard's packets in a format with nothing fixed on the wire and site keys (ADR 0030)
  - [x] The format, relays' obfuscated port, the record of blocked endpoints, scenario 32 and the cost measured in the lab (0.10.0)
  - [x] The relay runs in the nett daemon, and nett-relay only terminates its public TCP (ADR 0032)
  - [x] On Linux, the userspace data plane applies the kernel data plane's nftables rules on its TUN: filter, Edge, forwarding (userspace.md section 4.2)
  - [x] A machine's own obfuscated port in the userspace data plane, the data plane following the desired state, and relays reaching members through theirs (ADR 0031); the cost measured again with the receiving end on the userspace data plane, on one CPU
  - [x] Batched receive and send in the userspace data plane on Linux (`recvmmsg`, `sendmmsg`): obfuscated UDP to a machine's port at 95-99% of plain kernel WireGuard on one CPU (design/obfuscation.md section 9)
  - [x] The userspace data plane under a handshake flood: the pair leaves a path for its loss only for one measured to lose less, and compares paths that lose alike on latency (mesh.md section 8.2); the loss is the socket's buffer filling while the kernel processes the flood (design/userspace.md section 9)
- [x] A Mac as a smart gateway, forwarding connections as on DSM ([design/mesh.md](design/mesh.md) section 10.2; CI, through a utun; on the site, the reverse proxy on an entry node reaches a web service on a virtual machine through the Mac that runs it, and its other ports stay closed)
- [x] Leaving a lossy path by the loss of the pair's own traffic: a pair whose path steadily loses 15% or more moves within seconds to a path measured to lose almost none ([design/mesh.md](design/mesh.md) section 8.2; CI, scenario 28)
- [x] Little probing where nobody needs it: pairs without traffic and machines that are off are probed rarely, a broken path is still left before it is needed, and a machine that returns is found within seconds ([design/mesh.md](design/mesh.md) section 7; CI, scenarios 42 and 43)
- [x] Post-quantum key exchange (ADR 0039): between members, with the Hub, and a preshared key for devices. It comes with 0.18, to which no earlier release connects
- Post-quantum signatures, identities and Hub backups (ADR 0040), each step a release of its own:
  - [x] Release signatures of two kinds, both required, and Hub backups sealed with X25519 and ML-KEM-768 together, with `nett site backup-key` to move a site to such a key. It comes with 0.19
  - [x] Site signatures of two kinds (P-384 and SLH-DSA), a trust root that moves to a new recovery key signed by the old and the new, and a member's keys in its signed node policy, with `nett site recovery-key` to move a site. It comes with 0.20
  - [ ] A secret derived from the relay key in the key exchange between members and in the channel to the Hub, so that breaking X25519 is not enough to stand in for a machine
- [x] QUIC transport through relays (ADR 0042), for networks that let UDP through only on port 443: a pair moves to it there, to TLS where all UDP is blocked or the path is too narrow for it, and back to direct ([design/mesh.md](design/mesh.md) section 5.3.1; CI, scenario 44). It comes with 0.21
- Hole punching when both sides are behind symmetric NAT (port guessing)
- A Mac laptop changing networks and waking from sleep, measured when one joins a site (the mesh's handling of network changes is in [design/userspace.md](design/userspace.md) section 6.4)

**Acceptance** (direction): when a single-hop relay is deliberately degraded, switching automatically to multi-hop when a two-segment relay is clearly better, with the connection uninterrupted; automatically switching to QUIC on networks that allow only UDP 443; the obfuscated transport still connects in environments that drop packets by WireGuard signature; hole punching succeeds when both sides are behind symmetric NAT; a Mac laptop recovers automatically after changing networks or waking from sleep and can initiate access to other members; resident processes still meet the resource budget.

## M3: Clients

- iOS and Android apps: full members, selecting their paths themselves (directly to home and to other nodes), running userspace WireGuard and the path layer in a Network Extension (iOS) and VpnService (Android)
- Windows member: wireguard-nt kernel driver, with filtering through Windows Filtering Platform (WFP)
- Reuse the platform-independent mesh core from M1, adding only the per-platform data plane backends and the app shells (ADR 0018); iOS needs an Apple developer account (paid)

## Unscheduled

- **Home Assistant OS app** (ADR 0017): nett's image on the host network, upgraded like the container, and its app repository. Until then a Home Assistant at home is reached through a smart gateway that advertises its address (stage 8).
- **Web console and passkeys** (ADR 0024): a graphical interface on the same API and the same site state on the Hub. View first: nodes, members and devices, access rules, and for each pair of nodes the current path, transport, latency and loss; then passkey login and signing, and change sets (design/changes.md)

## To be discussed

- **Agent-to-agent access**: workload identity (verifying which agent or container the caller is) may become a mesh extension, reusing the Edge address mechanism to give individual programs dedicated addresses; an MCP gateway is not part of nett (ADR 0019).
