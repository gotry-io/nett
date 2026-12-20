# Design documents

[architecture.md](../architecture.md) is the overall design; each document here covers one topic in enough detail to start implementing. Before each phase starts, write that phase's design document here; when the implementation and the document disagree, change the document first.

| Document | Contents | Status |
|---|---|---|
| [prototype.md](prototype.md) | Prototype gate (first step of M1): questions to validate, scope, static configuration, lab environment, scenarios and pass criteria, order of work | Draft |
| [local-signing.md](local-signing.md) | Local signing (second step of M1, before joining the Hub): signing tool and keys, site, distribution and updates, access control and Edge, replacing existing tunnels | Draft |
| [userspace.md](userspace.md) | Userspace data plane and the macOS native member (M1, after local signing): choice of WireGuard implementation, data plane structure and traffic splitting, in-process filtering, utun and routes, coexistence with proxy apps, how it runs, verification | Draft |
| [obfuscation.md](obfuscation.md) | Obfuscated UDP transport (M2): wire format, keys and per-site parameters, candidates and measurement, commands and ports, the measurement that decides the default, verification | Draft |
| [dsm.md](dsm.md) | Synology DSM member (M1, stage 6): the userspace data plane chosen when the kernel has no WireGuard, the nett service for systemd 219 and the boot task, DSM's firewall, verification | Draft |
| [devices.md](devices.md) | Devices (M1, stage 7): `nett site device`, the signed credential, what devices reach, the machines each is linked with, its relay, the exported WireGuard configuration with a peer per machine, sites from releases up to 0.15, verification | Draft |
| [site.md](site.md) | Site (M1, together with H1 of joining the Hub): maintaining machines, Edge, advertised routes and access rules with commands, connections derived from access rules, changes, signing and delivery, site directory | Draft |
| [hub.md](hub.md) | Joining the Hub (M1, after local signing): the command line as the operating interface, the headless Hub, site and Hub, node and Hub, enrollment, steps (H1–H5) | Draft |
| [status.md](status.md) | Local status (M1, before joining the Hub): the nett daemon's local socket and its queries, node name in the desired state, status contents, output of `nett status` | Draft |
| [top.md](top.md) | Live views (M1, stage 6): `nett top` for this machine and `nett site top` for the whole mesh through the Hub, where their numbers come from, the stream the Hub serves while a view is open, screen and keys, the terminal library, verification | Draft |
| [names-and-diagnostics.md](names-and-diagnostics.md) | Names and diagnostics (M1): the DNS responder for `<name>.nett.internal` and the system resolver on each platform, `nett whois`, `nett ping`, `nett doctor` | Draft |
| [container.md](container.md) | The container (M1): one image from the registry, the token in the environment, the sidecar sharing its network, the daemon in it, joining, upgrades in place, the volume, verification | Draft |
| [release.md](release.md) | Release and installation (M1): versions and artifacts, release workflow and signing, the command and the nett service on macOS, Linux | Draft |
| [mesh.md](mesh.md) | Mesh: address plan, session layer and admission verification, relay, candidate paths and hole punching, measurement, path selection and switchover, transports, LAN smart gateway, hostnames, access control, phones and other devices, platforms, failures and degradation | Draft |
| [auth.md](auth.md) | Authentication and authorization: trust model, identities and credentials, initialization and recovery, API tokens, permission scopes, node enrollment, device credentials, signature format, revocation, trust anchors, release signatures | Draft |
| [protocol.md](protocol.md) | Node ↔ Hub protocol: encrypted channel and authentication, message format, desired state, tasks, keepalive and reconnection, version compatibility | Draft |
| [api-resources.md](api-resources.md) | API resource model: general conventions, write paths and risk levels, resource details, real-time streams | Draft |
| [changes.md](changes.md) | Change sets and the action catalog: state machine, risk and approval, signing, execution, action catalog | Draft |

Naming: `<topic>.md`. Each document opens with its status (draft / accepted / implemented) and the phase it belongs to. Each mechanism it decides says how comparable products handle the same problem and why nett differs (CLAUDE.md, "Research before deciding").
