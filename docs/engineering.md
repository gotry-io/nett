# Engineering map and work queue

Use this map to find the owner before editing a concept. Start with its tests. For a
change across owners, agree on the boundary and its compatibility tests before splitting
the work. The [design index](design/README.md) covers behavior. [ADR 0034](adr/0034-workspace-boundaries.md)
covers dependency changes. [ADR 0035](adr/0035-local-state-publication.md) covers
file ownership, publication and recovery.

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
| `nett-site` | core mesh trust | — | Site state, changes, operations, composition and updates. The `signing` feature adds local storage and signing |
| `nett-transport` | core mesh | — | TLS certificate pinning. The `forwarding` feature adds relay clients, loopback targets and queues |
| `nett-relay` | core mesh transport trust | — | Relay assignments, forwarding, service, separate public TLS entry |
| `nett-node` | core mesh proto relay transport trust | site | HTTPS and staged upgrades. The `agent` feature adds Hub sessions, enrollment, services and in-place updates |
| `nett-hub` | core mesh node proto site trust | — | API, node gateway, SQLite, live views and release mirror |
| `nett-cli` | core mesh node proto relay site transport trust | — | Commands, daemon composition, installation, rendering and diagnostics |
| `nett-lab` | core hub mesh node proto relay site trust | — | Development tool, Linux topology, scenarios and measurements |

The Hub uses node code for HTTP, fetching, staged programs and upgrade history. Its tests
also drive a real node session. The site composes mesh documents without a running daemon.
The mesh receives local configuration even when the Hub is unavailable. Only the CLI
assembles the node-side roles into a running service. The [technology choices](architecture.md#10-technology-stack)
and [operating limits](architecture.md#132-how-it-runs) apply across packages.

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

## Configuration and build inputs

- `cli::site` resolves the site directory from `XDG_CONFIG_HOME` and `HOME`. The macOS
  service installer uses `SUDO_UID` to identify the invoking user for local discovery.
  The explicit configuration path goes through `cli::desired`.
- `cli::container` owns the absolute `NETT_STATE_DIR` path. For `nett join`, an explicit
  token takes precedence over `NETT_TOKEN`. The container removes the variable from
  the daemon's environment. `node::launchd` checks the installed service fingerprint
  in `NETT_SERVICE_CONFIG`.
- `rust-toolchain.toml` pins Rust. The root manifest owns shared package fields, external
  dependency versions and lint levels. Cargo.lock records the resolution. CI sets
  `SQLX_OFFLINE=true` to compile the Hub against the checked-in query metadata.
  The [development checks](../CONTRIBUTING.md#development) cover regeneration.

## Parallel changes

1. Pick a row in the ownership table. Start from a test of its observable behavior,
   including a rejected input or a failure during a transition. For a local change,
   run `cargo test --locked -p <package> --all-features`. Use
   `cargo tree --locked --workspace --target all -i <package>` to locate dependent packages.
2. For a shared contract, keep the schema, compatibility fixture and generated files
   together. One contributor owns those files. Consumers can work against the fixture in
   separate worktrees. Keep released wire examples and file names literal in the tests
   that check their compatibility.
3. Before integrating, search for every caller, including platform variants and lab
   scenarios. Remove the superseded path after those callers move. Run the workspace
   checks and the affected scenarios together. Update the dependency table only when an
   edge changes, and record the reason for a new boundary in the ADR.

## Work queue

Checked items describe the current guards. Git records the individual changes. For each
open item, compare the behavior of every caller before sharing an implementation.

### Workspace and delivery

- [x] `python3 scripts/check-architecture.py` checks the dependency table, inherited package metadata, shared versions, explicit features and lint inheritance in CI.
- [x] `cargo test --locked -p nett-lab --test architecture` rejects top-level import cycles and direct dependencies from mesh policy on platform implementations. Fixtures cover a grouped import, a nested reference back to its caller, local imports, platform-specific source files and exclusion of test modules.
- [x] `check_release` compares the distinct versions of each dependency with the reviewed counts in `duplicate_versions` per binary and target. Run `cargo tree --locked -p <package> --target <target> -e normal,build -d` to see the callers. Retire exceptions as the upstream version ranges converge.
- [x] `cargo deny --locked check` rejects yanked releases on supported targets. Review only the affected dependency family and exercise its callers on both platforms.
- [x] Both platform jobs build public Rust documentation with warnings as errors. Public contracts refer to public types and describe private behavior in words.
- [x] Service polls and the signing identity check read complete streams under `pipefail`. Run `actionlint` when editing the workflows.

### Authorization and protocol

- [x] The CLI owns site administration and signing ([ADR 0024](adr/0024-cli-first-headless-hub.md)). The Hub uses the shared site model, HTTPS client and staged installer. Its separate release build omits `nett-site/signing`, `nett-trust/signing`, `nett-node/agent`, `nett-transport/forwarding` and the relay. The release graph check covers each target in `deny.toml`.
- [x] `site::policy` owns the digest used to compare policy inputs on the Hub and on the signing machine. A fixed digest and a full enrollment test protect existing signatures.
- [x] [Failure class 10](failure-classes.md#10-a-secret-is-readable-only-where-it-is-meant-to-go) indexes redaction checks on private keys, relay credentials, obfuscation keys, backup keys and transported credentials.
- [x] `SiteHub` and `HubConfig` each own a private `hub.json` in a different directory. The site holds an owner credential and the node pins its Hub. Both readers reject the other format and mixed records. Both writers use mode `0600`.
- [x] `proto::api` paths drive clients, routing and OpenAPI. `published_owner_operations_require_authentication` checks methods and permissions against the running router.
- [x] `trust::payload::PortRange` owns the grammar, bounds, display and matching. CLI list diagnostics and signed JSON have independent tests.
- [x] The lab redacts protocol tokens at the command error and report boundaries. A test checks join tokens, link codes and owner tokens in arguments, standard error and report details.
- [x] Link codes and both sides of the link API hide credentials in `Debug`. The protocol tests check diagnostic output and serialized round trips separately.
- [x] `TrustAnchorsDoc::token_fingerprint` validates and encodes the anchor list for issuance, local membership and enrollment. An independent digest fixture pins its text. Both token issuers use the same machine fields and keep their eligibility checks separate.
- [x] `cli::join` owns the token variable. The CLI decodes each token once. `HubConfig::from_token` selects the fields saved for both membership paths and the lab. CLI tests check argument precedence and redaction. The Hub scenario checks that an invitation for an existing member contains no enrollment secret.

### Mesh and forwarding

- [x] Desired state accepts up to 256 members. The relay separately bounds handshake checks at 1024 assigned members. Tests cover each limit and one above it. The resolved assignment keeps `ProbeToken` redacted through the relay service.
- [x] `path` owns pair roles and probe timing. `both_ends_agree_on_who_decides_and_whether_to_coordinate` covers both directions of each pair. The probe driver is private.
- [x] `dataplane` owns the backend kind, `forward` the redirect table and limits, and `sys` the platform calls. Status serialization, forwarding under load and peer identity tests protect these boundaries.
- [x] `linux::nft` encodes appended inet rules, metadata and verdicts. The host firewall prepends rules with its own interface encoding. Netlink tests check byte order. Linux lab scenarios cover access, gateway forwarding and devices.
- [x] `relay::cert` creates missing credentials exclusively. Concurrent creators load the same key and certificate. A surviving key can sign a new certificate. Its new serial changes the fingerprint. A surviving certificate without its key requires explicit recovery ([mesh §5.3](design/mesh.md)).
- [x] `transport::pin` verifies both Hub and relay fingerprints. The relay handshake test tries matching and mismatched fingerprints. Proxy and public HTTPS clients retain their system trust policies.
- [x] `forward::Target` owns loopback binding, restart delay and recovery. Transport tests cover a busy port, a pre-bound port, live reconfiguration and task cleanup on error.
- [x] `core::transport` handles UDP socket addresses. Tests cover mapped sources, IPv4-only sends, native IPv6 and interface scope.
- [x] `core::transport::MAX_MESSAGE` limits unwrapped relay messages. `mesh::obfs::MAX_DATAGRAM` accounts for wrapping. A 2048-byte round trip with maximum padding and a 2049-byte rejection guard the boundary.
- [x] `ObfsPadding::is_valid` owns the range check. `Obfuscator::new` takes the same range as the transport config and checks it before creating the codec.

### Installation, upgrades and local state

- [x] `mesh::config` and `mesh::key` own machine file names. CLI services share `logging::init`. Leave tests check literal on-disk names independently.
- [x] CLI dispatch selects the platform service after parsing. Argument tests distinguish managed services from `leave --dir`.
- [x] `InstallArgs::configure` selects the source for both services. `cli::desired` reads local files and checks machine ownership. Temporary site and Hub pin tests exercise explicit imports, discovery, unchanged state, and refusal to overwrite a linked machine.
- [x] Failure history keeps the failure just recorded and the 15 highest other numeric releases. The Hub and node use the same typed lookup and the same on-disk map. See [release design §7](design/release.md).
- [x] Hub and `nett doctor` share the highest failed version lookup. The tests read existing upgrade and pending-marker JSON.
- [x] `node::upgrade_state` owns pending and failure files plus the start budget. Both installers test startup, settlement and rollback.
- [x] The Hub and node share `fetch::FetchBackoff` and the five-minute settlement deadline in `upgrade_state`. The paused-clock upgrade test follows retries from one minute to the one-hour ceiling. Manifest checks and session reconnects keep their own timers.
- [x] Hub envelopes carry whole seconds and node envelopes omit the sender time. Both senders test their wire convention ([protocol §4.1](design/protocol.md#41-envelope)).
- [x] `core::time` converts observed times to Unix seconds and milliseconds with tests for truncation and pre-epoch times. Signed expiry checks in `trust::encoding` fail closed and stay independent.
- [x] `core::file::write_atomic` stages and syncs complete files. Site initialization and backup keys use exclusive publication. The node replaces private state at 0600 and preserves the mode of regular desired files, defaulting to 0640. Service managers and the installer specify modes. The mesh also syncs its trust directory. Direct `create_new` remains appropriate for user exports and fresh keys that require exclusive creation on arbitrary filesystems.
- [x] `core::file::read_bounded` handles local file size limits for the mesh, site, CLI, node and Hub. The privileged installer keeps its no-follow and nonblocking open policy with a separate symlink and FIFO test.
- [x] The maximum byte limit on a read cannot wrap to zero. `a_maximum_file_limit_still_reads_the_contents` covers the inclusive upper bound.

### Network experiments

- [x] `lab::material` sets the seven-day lifetime for generated certificates and creates the IP certificates for the Hub and comparison services. The proxy scenario signs DNS names with its own CA. The pinned relay uses a persistent, self-signed identity ([mesh §5.3](design/mesh.md)).
- [x] `lab::topology` owns candidate syntax and validates the checked-in topologies. `lab::net` owns the namespace names used during setup and cleanup.
- [x] Admission exercises both address families and checks that each end records a receive after the first statistics sample. An initial nonzero byte count alone leaves the peer idle.
- [x] `Lab::bring_up` owns the network and process lists. `HubLab` handles linking and enrollment. Exercise `hub`, `hub-restart` and `hub-relay` in isolated network namespaces.
