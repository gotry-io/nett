# Architecture Decision Records (ADR)

One record per decision with a long-term architectural impact: context, decision, rationale, alternatives considered, consequences.

**Amendment rule**: until version 1.0, an ADR is revised directly and describes the current decision; earlier versions are in git. From 1.0 on, an accepted ADR is not modified: when a decision changes, a new ADR is added and the old one is marked "superseded".

| No. | Decision | Status |
|---|---|---|
| [0001](0001-hub-node-edge-roles.md) | Hub / node / public-facing processes are separate; management and traffic are separate | Accepted |
| [0002](0002-rust-for-hub-and-node.md) | Hub and node use Rust | Accepted |
| [0003](0003-api-and-protocols.md) | REST + OpenAPI externally, WebSocket + Protobuf internally | Accepted |
| [0004](0004-sqlite-storage.md) | Hub uses SQLite storage | Accepted |
| [0005](0005-react-spa-embedded.md) | Web console is a React SPA embedded in the Hub binary | Accepted; deferred, see 0024 |
| [0006](0006-auth-and-passkey-signing.md) | Identity model and passkey signing authorization | Accepted; passkey deferred, see 0024 |
| [0007](0007-own-mesh-wireguard-session-path-layer.md) | Own mesh: WireGuard session layer + nett path layer | Accepted |
| [0008](0008-devices-end-to-end.md) | Devices join over standard WireGuard, end to end with each machine | Accepted; pairing see 0024 |
| [0009](0009-caddy-as-first-edge.md) | The reverse proxy in front of the Hub defaults to Caddy | Accepted |
| [0010](0010-ai-via-api-only.md) | AI connects only through the Hub API; node has no AI logic | Accepted |
| [0011](0011-nett-relay.md) | nett-relay: independent low-privilege relay and transport entry point | Accepted; the relay runs in the daemon, see 0032 |
| [0012](0012-single-binary-packaging.md) | Single node-side executable, run as multiple processes by subcommand | Accepted; install script see 0020 |
| [0013](0013-one-daemon-per-machine.md) | One nett daemon per machine | Accepted |
| [0014](0014-signed-mesh-membership.md) | The mesh member table consists of signed artifacts | Accepted |
| [0015](0015-origin-identity-and-lan-default-deny.md) | Origin identity and default deny for LAN prefixes | Accepted |
| [0016](0016-containers.md) | Containers: one image, one container | Accepted |
| [0017](0017-home-assistant-os-addon.md) | Run as an app on Home Assistant OS | Accepted |
| [0018](0018-client-platforms.md) | End-user devices: macOS native member and client planning | Accepted |
| [0019](0019-mesh-only.md) | nett only does mesh networking | Accepted |
| [0020](0020-release-signing.md) | Release signing: two keys (primary and backup), the public key is a build parameter | Accepted |
| [0021](0021-tailscale-parity.md) | Mesh experience is baselined on Tailscale | Accepted |
| [0022](0022-local-signing-before-hub.md) | Before joining the Hub, replace existing tunnels with local signing | Accepted |
| [0023](0023-access-default-deny.md) | Access is denied by default | Accepted |
| [0024](0024-cli-first-headless-hub.md) | The command line is the operating interface; the Hub ships without a console at first | Accepted |
| [0025](0025-upgrades-through-the-hub.md) | Upgrades fetch the program through the Hub | Accepted |
| [0026](0026-upgrades-from-the-state-directory.md) | Programs that cannot replace themselves upgrade from their state directory | Accepted |
| [0027](0027-upgrades-by-approval.md) | Upgrades start when the user approves them | Accepted |
| [0028](0028-serve-loopback-services.md) | Serve: mesh ports forwarded to services on loopback | Accepted |
| [0029](0029-relay-paths-measured-end-to-end.md) | Relay paths are measured end to end | Accepted |
| [0030](0030-obfuscated-udp-transport.md) | Obfuscated UDP transport: WireGuard wrapped in a public format with site keys | Accepted; a machine's own port see 0031 |
| [0031](0031-obfuscated-ports-in-the-userspace-data-plane.md) | Obfuscated ports in the userspace data plane | Accepted |
| [0032](0032-relay-in-the-daemon.md) | The relay runs in the nett daemon; public TCP stays in nett-relay | Accepted |
| [0033](0033-connection-forwarding-without-nftables.md) | Connection forwarding on a smart gateway without nftables | Accepted |
| [0034](0034-workspace-boundaries.md) | Checking dependencies between packages and modules | Accepted |
| [0035](0035-local-state-publication.md) | Writing nett's files | Accepted |
| [0036](0036-several-signing-computers.md) | Several signing computers | Accepted |
| [0037](0037-limits-set-on-the-machine.md) | Limits set on the machine | Accepted |
| [0038](0038-chosen-paths.md) | Paths the user chooses | Accepted |
| [0039](0039-post-quantum-key-exchange.md) | Post-quantum key exchange | Accepted |
| [0040](0040-post-quantum-signatures.md) | Post-quantum signatures, identities and Hub backups | Accepted |
| [0041](0041-linux-segmentation-offloads.md) | Linux segmentation offloads for the userspace data plane and relay | Accepted |
| [0042](0042-quic-relay-transport.md) | QUIC relay transport over UDP 443 | Accepted |

Template:

```markdown
# Number. Title

- Status: draft / accepted / superseded by XXXX
- Date: YYYY-MM-DD

## Context
## Decision
## Rationale
## Alternatives considered
## Consequences
```
