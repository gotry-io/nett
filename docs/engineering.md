# Engineering map and work queue

Use this map to find the owner before editing a concept. Start with its tests. For a
change across owners, agree on the boundary and its compatibility tests before splitting
the work. The [design index](design/README.md) covers behavior. [ADR 0034](adr/0034-workspace-boundaries.md)
covers dependency changes.

## Direct dependencies

Each row points to its direct workspace dependencies across all targets. Names in the two
dependency columns omit `nett-`. The test column lists only edges added for tests. Features
and platform conditions live in each Cargo manifest.

| Package | Direct | Test only | Entry points and responsibility |
|---|---|---|---|
| `nett-core` | — | — | IDs, names, IP prefixes, wall time, transport configuration, bounded file reads and command output |
| `nett-proto` | — | — | HTTP types and routes in `api`, tokens, control messages, Noise and framing |
| `nett-proto-gen` | — | — | Development tool, generates `proto` Rust messages from the versioned schema |
| `nett-trust` | core | — | Signed payloads, anchors, admission, revocations, releases, signing and backup features |
| `nett-mesh` | core trust | — | Desired state, engine, paths, data planes, local status and helper contracts |
| `nett-site` | core mesh trust | — | Site state, changes, operations, signing, composition and local storage |
| `nett-transport` | core mesh | — | Loopback targets, TLS client, outbound packet forwarding and queues |
| `nett-relay` | core mesh transport trust | — | Relay assignments, forwarding, service, separate public TLS entry |
| `nett-node` | core mesh proto relay transport trust | site | Hub session, enrollment, HTTP client, service and upgrade lifecycle |
| `nett-hub` | core mesh node proto site trust | — | API, node gateway, SQLite, live views and release mirror |
| `nett-cli` | core mesh node proto relay site transport trust | — | Commands, daemon composition, installation, rendering and diagnostics |
| `nett-lab` | core hub mesh node proto relay site trust | — | Development tool, Linux topology, scenarios and measurements |

The Hub uses node code for HTTP, fetching, staged programs and upgrade history. Its tests
also drive a real node session. The site composes mesh documents without a running daemon.
The mesh receives local configuration even when the Hub is unavailable. Only the CLI
assembles the node-side roles into a running service. See [architecture](architecture.md#11-code-organization)
for the stack, packaging and resource limits.

## Ownership and data flow

| Change | Authority and lifetime | Consumers and checks |
|---|---|---|
| User intent and permission | `site::state` and `ops` change the local site under `dir`'s lock. `changes` describes the diff and `sign` signs the expanded result. | `compose` builds per-machine documents. The Hub checks a push against anchors and prior state. `trust` verifies signed material. `site::tests` drives composition through acceptance. |
| Hub persistence | `hub::db` owns SQLite queries, migrations and retention. `hub::Hub` coordinates site generations, learned values, online sessions and backup state. | `api` and `gateway` consume snapshots. `site::updates` reconciles enrollment and leave. Test real routes and temporary databases in `nett-hub/tests`. |
| External contracts | `proto::api` owns JSON and paths. Hub handlers declare OpenAPI metadata. `proto/nett/v1/control.proto` owns field numbers. | CLI and node clients, Hub router, gateway and live SSE. Check OpenAPI, regenerate Protobuf and retain offline SQL data. |
| Identity and application | Node configuration pins the Hub. `session` receives desired bytes, writes them and asks the mesh to reload. `mesh::config` validates, `members`, `access` and `routes` enforce signed decisions. | `engine` applies filters before peers. `store` preserves trust and accepted state across restart. Test rejection, replay, failed writes and recovery. |
| Live networking | `path` owns per-peer choices, `prober` observations, `engine` reconciliation, `runtime` I/O. `dataplane` is the platform contract. | Kernel and userspace backends, DNS and served connections. Fake planes and clocks exercise policy. Linux lab scenarios exercise real flows. |
| Forwarding and limits | The mesh issues helper assignments. Relay bindings and target queues live with their serving tasks. Each bounded table owns expiry and overload behavior. | Transport and relay tests cover restart and delivery. `open_files` accounts for descriptor demand. See [resource rules](architecture.md#132-how-it-runs). |
| Observations and UI | Mesh events and local status feed the node. Hub live subscriptions and durable events have separate lifetimes. | CLI `layout`, `status`, `diagnose` and `top` project snapshots and streams. The static install page lives in `packaging/site`. The console is deferred (ADR 0024). |
| Installation and updates | CLI parses options and environment. Node platform code describes installed services. Trust verifies releases. Hub mirrors them. Each machine owns pending and failed upgrades. | Startup and rollback tests, service templates and CI install flows. [Release design §8](design/release.md) lists installed files. |
| Errors and retry | Typed library errors cross domain boundaries. Commands add context. HTTP problems, session acknowledgements and structured events describe different failure audiences. | Preserve redaction, timeouts and per-operation backoff. See [failure classes](failure-classes.md) for regression tests. |

## Work queue

Checked items describe the current guards. Git records the individual changes. For each
open item, compare the behavior of every caller before sharing an implementation.

- [x] `python3 scripts/check-architecture.py` checks the dependency table, inherited package metadata, shared versions, explicit features and lint inheritance in CI.
- [x] `path` owns pair roles and probe timing. `both_ends_agree_on_who_decides_and_whether_to_coordinate` covers both directions of each pair. The probe driver is private.
- [x] `dataplane` owns the backend kind, `forward` the redirect table and limits, and `sys` the platform calls. Status serialization, forwarding under load and peer identity tests protect these boundaries.
- [x] `forward::Target` owns loopback binding, restart delay and recovery. Transport tests cover a busy port, a pre-bound port, live reconfiguration and task cleanup on error.
- [x] Hub and `nett doctor` share the highest failed version lookup. The tests read existing upgrade and pending-marker JSON.
- [x] `node::upgrade_state` owns pending and failure files plus the start budget. Both installers test startup, settlement and rollback.
- [x] `mesh::config` and `mesh::key` own machine file names. CLI services share `logging::init`. Leave tests check literal on-disk names independently.
- [x] `InstallArgs::configure` selects the source for both services. `cli::desired` reads local files and checks machine ownership. Temporary site and Hub pin tests exercise explicit imports, discovery, unchanged state, and refusal to overwrite a linked machine.
- [x] `linux::nft` encodes appended inet rules, metadata and verdicts. The host firewall prepends rules with its own interface encoding. Netlink tests check byte order. Linux lab scenarios cover access, gateway forwarding and devices.
- [x] `cargo deny --locked check` rejects yanked releases on supported targets. Review only the affected dependency family and exercise its callers on both platforms.
- [x] Both platform jobs build public Rust documentation with warnings as errors. Public contracts refer to public types and describe private behavior in words.
- [x] Service polls and the signing identity check read complete streams under `pipefail`. Run `actionlint` when editing the workflows.
- [x] The lab redacts protocol tokens at the command error and report boundaries. A test checks join tokens, link codes and owner tokens in arguments, standard error and report details.
- [x] Link codes and both sides of the link API hide credentials in `Debug`. The protocol tests check diagnostic output and serialized round trips separately.
- [x] `TrustAnchorsDoc::token_fingerprint` validates and encodes the anchor list for issuance, local membership and enrollment. An independent digest fixture pins its text. Both token issuers use the same machine fields and keep their eligibility checks separate.
- [x] `cli::join` owns the token variable. The CLI decodes each token once. `HubConfig::from_token` selects the fields saved for both membership paths and the lab. CLI tests check argument precedence and redaction. The Hub scenario checks that an invitation for an existing member contains no enrollment secret.
- [x] CLI dispatch selects the platform service after parsing. Argument tests distinguish managed services from `leave --dir`.
- [x] `trust::payload::PortRange` owns the grammar, bounds, display and matching. CLI list diagnostics and signed JSON have independent tests.
- [x] `core::time` converts observed times to Unix seconds and milliseconds with tests for truncation and pre-epoch times. Signed expiry checks in `trust::encoding` fail closed and stay independent.
- [x] `core::transport` handles UDP socket addresses. Tests cover mapped sources, IPv4-only sends, native IPv6 and interface scope.
- [x] `core::transport::MAX_MESSAGE` limits unwrapped relay messages. `mesh::obfs::MAX_DATAGRAM` accounts for wrapping. A 2048-byte round trip with maximum padding and a 2049-byte rejection guard the boundary.
- [x] `ObfsPadding::is_valid` owns the range check. `Obfuscator::new` takes the same range as the transport config and checks it before creating the codec.
- [x] The Hub and node share `fetch::FetchBackoff` and the five-minute settlement deadline in `upgrade_state`. The paused-clock upgrade test follows retries from one minute to the one-hour ceiling. Manifest checks and session reconnects keep their own timers.
- [x] The maximum byte limit on a read cannot wrap to zero. `a_maximum_file_limit_still_reads_the_contents` reproduces the original overflow.
- [x] `core::file::read_bounded` handles local file size limits for the mesh, site, CLI, node and Hub. The privileged installer keeps its no-follow and nonblocking open policy with a separate symlink and FIFO test.
- [x] `lab::topology` owns candidate syntax and validates the checked-in topologies. `lab::net` owns the namespace names used during setup and cleanup.
- [x] `Lab::bring_up` owns the network and process lists. `HubLab` handles linking and enrollment. Exercise `hub`, `hub-restart` and `hub-relay` in isolated network namespaces.
- [x] `proto::api` paths drive clients, routing and OpenAPI. `published_owner_operations_require_authentication` checks methods and permissions against the running router.
- [x] `cargo test --locked -p nett-lab --test architecture` rejects top-level import cycles and direct dependencies from mesh policy on platform implementations. The original `net → topology → material → net` lab cycle fails this test.

### Decisions that need separate approval

- Moving site authority to the Hub, adding a console or changing the signing model affects
  product behavior. Follow the [roadmap](roadmap.md) and ADR 0024.
- Splitting release installation and HTTPS out of the node crate would change the package
  boundary shared with the Hub. Keep that edge until a separate design weighs build cost
  against reuse.
- Keep the site's owner credentials and the node's Hub pin separate even though both files
  are called `hub.json`. Keep the relay assignment ceiling separate from the site's member
  ceiling. Changing these formats or capacities needs a compatibility or resource decision.
- Failed upgrades use a map capped at 16 entries. The existing eviction order uses the text of the version. Choosing between oldest attempt and lowest release can change which program is eligible for a retry. Preserve the on-disk map and eviction policy pending a decision.
- Preserve distinct certificate lifetimes, sender-specific protocol timestamps, and
  create-only, atomic replacement and mode-preserving file writes. Their contracts differ.
