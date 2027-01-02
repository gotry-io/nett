# Engineering map

Use this map to find the owner before editing a concept. Start with its tests. For a
change across owners, agree on the boundary and its compatibility tests before splitting
the work. The [design index](design/README.md) covers behavior. [ADR 0034](adr/0034-workspace-boundaries.md)
covers dependency changes. [ADR 0035](adr/0035-local-state-publication.md) covers how
nett writes its files.

## Direct dependencies

Each row points to its direct workspace dependencies across all targets. Names in the two
dependency columns omit `nett-`. The test column lists only edges added for tests. Features
and platform conditions live in each Cargo manifest.

| Package | Direct | Test only | Entry points and responsibility |
|---|---|---|---|
| `nett-core` | — | — | IDs, names, IP prefixes, wall time, transport configuration, bounded file reads and command output |
| `nett-proto` | core | — | HTTP types and routes in `api`, tokens, control messages, Noise and framing |
| `nett-proto-gen` | — | — | Development tool, generates `proto` Rust messages from the versioned schema |
| `nett-trust` | core | — | Signed payloads, anchors, admission, revocations, releases, signing and backup features |
| `nett-mesh` | core trust | — | Desired state, engine, paths, data planes, local status and helper contracts |
| `nett-site` | core mesh trust | — | Site state, changes, operations, composition and updates. The `signing` feature adds local storage and signing |
| `nett-transport` | core mesh | — | TLS certificate pinning. The `forwarding` feature adds relay clients, loopback targets and queues |
| `nett-relay` | core mesh transport trust | — | Relay assignments, forwarding, service, separate public TLS and QUIC entry |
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
