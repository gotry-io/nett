# 0034. Checking dependencies between packages and modules

- Status: accepted
- Date: 2026-12-12

## Context

The nett program links several roles into one executable: the mesh, the relay, the transports, nett-node and the command line (ADR 0013, ADR 0032). The Hub is a program of its own that shares the site model, the protocol and nett-node's HTTPS client and staged upgrades. Cargo rejects a cycle between packages, but it builds an import that couples two roles as long as it forms no package cycle, and a build on one platform does not see an import that only another platform compiles.

Two couplings matter beyond code layout:

- **The Hub cannot sign**: it only forwards what the user signed (hard rule 3). Its program needs the verification half of nett-trust, not the signing half, and none of nett-node's machine agent (enrollment, the Hub session, services) or the relay;
- **The mesh decides without the platform**: admission, measurement, scoring and switching are platform independent, and the data planes are per-platform backends (ADR 0018).

## Decision

1. **The workspace map** in `docs/engineering.md` lists each package's direct workspace dependencies, and separately those used only by tests. `scripts/check-architecture.py` compares it with Cargo's metadata for every target, and checks that each package inherits the shared package fields, the lint levels and its dependency versions from the root manifest, and that each external dependency names its features with `default-features = false`;
2. **Roles are Cargo features**: the command line selects `nett-site/signing` and `nett-node/agent`, which bring in `nett-trust/signing`, and `nett-transport/forwarding` with the relay's WebSocket stack. The Hub selects none of them. The release workflow builds `-p nett-cli` and `-p nett-hub` separately, and the script resolves each of them alone for every target in `deny.toml` and fails when the Hub's build enables one of these features or links nett-relay. Hub tests act as the signing tool and as a machine through dev-dependencies;
3. **No cycles between a package's top-level modules, and no platform implementation in mesh policy**: `crates/nett-lab/tests/architecture.rs` parses each package's sources from `lib.rs` and `main.rs`, including every platform's files and `#[path]` overrides, follows `crate::` and `super::` paths outside `#[cfg(test)]` modules, and fails on a cycle and on a mesh policy module that imports a platform backend. It runs on both CI platforms;
4. **Duplicate versions** of a dependency are reported by `cargo deny` across the workspace; a new one is traced to its callers with `cargo tree -d` when it appears.

## Rationale

- **The Hub's program holds no code that signs**: the signing key never reaches the Hub, and with this check the code that would use one does not either. A dependency added to a shared package that pulls a role into the Hub fails CI where it is added;
- **A coupling is caught on the platform that compiles it**: the module check reads every platform's files, so an import that only Linux compiles fails on a macOS run too;
- **The map says why an edge exists**: a review of a new dependency answers which operation needs it, and whether the package that owns that operation can offer it without learning about its caller.

## Alternatives considered

- **A package per module**: stronger privacy, at the cost of more public types, features and build units. Most boundaries fit in a module with private state;
- **A new package for the Hub's HTTPS client and staged upgrades**: it would still need the trust, protocol and transport packages. The Hub keeps its dependency on nett-node with the machine agent left out by a feature;
- **One shared utilities package**: it would hide which layer decides a behavior;
- **A recorded count of versions per dependency, checked in CI**: it fails a dependency update that removes a duplicate as well as one that adds it, and `cargo deny` already reports duplicates.

## Consequences

- A change of a dependency edge between workspace packages updates the map in the same change;
- The module check follows explicit paths only: glob imports, re-exports through the crate root, generated code and macro expansion are outside it, and Rust's visibility rules and the builds on each platform still apply;
- This decision is about source code. Process privileges, the wire format and the files on a machine follow their own designs.
