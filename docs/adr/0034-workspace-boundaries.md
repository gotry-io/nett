# 0034. Check dependencies at their owners

- Status: Accepted
- Date: 2026-12-12

## Context

The daemon links several roles into one program (ADR 0013, ADR 0032). An import can couple
those roles even when Cargo can still build the program. For example, the mesh can verify a
site's decisions without knowing about a Hub session, the command that signed the site or
the test lab. An import that only builds on Linux can escape a developer's macOS run.

## Decision

The [workspace map](../engineering.md) lists the direct dependencies each package needs.
Check it against Cargo for all targets, separating test-only edges. Keep package metadata,
dependency versions and lint policy in the workspace. Select external dependency features
explicitly. Within a package, place a shared contract with the code that owns its
invariants. Callers depend on that contract. Keep platform and process setup at the
edges. Test interoperability where separately built programs meet.

The architecture integration test in `nett-lab` visits the Rust syntax trees rooted at
each package's `lib.rs` and `main.rs`. Group submodules with their top-level owner and
combine platform variants, including explicit path overrides. Follow `crate::` and
`super::` references and imports outside `#[cfg(test)]` modules. Reject cycles and direct
imports of platform implementations in mesh policy. Run this on both CI targets. The
parser is a test dependency of a development tool.

This graph covers explicit source references. Resolving glob imports, re-exports through
the crate root, generated code and macro expansion remains outside its scope. Rust
visibility and the platform builds still matter.

### Release roles

Build the Hub and the CLI separately. The CLI selects `nett-site/signing` and
`nett-node/agent`. Both roles use `nett-trust/signing` for distinct purposes, respectively
local site authority and proof of enrollment. The Hub verifies artifacts and reconciles
admissions. It uses the same policy input digest as the signing machine so an unchanged
policy retains its signature. The Hub and relay clients share TLS pinning. Only machines
need `nett-transport/forwarding`, including the relay WebSocket stack.

Only a development build needs to exercise all roles
together. Cargo unifies features when multiple packages build in one invocation, so check
each released package separately on the targets in `deny.toml`.

Review dependency multiplicity on that same graph. Most packages should have one
version. Some upstreams require incompatible major versions, such as the two X25519
implementations selected by the tunnel library and current cryptography dependencies.
Check each package count, including build dependencies, in CI. A decrease requires
lowering the recorded count. An increase requires tracing its callers. Keep the broader
workspace warnings from `cargo deny` visible.

## Rationale

A dependency review then has two concrete questions. Which operation needs the edge?
Can its existing owner expose that operation without learning about the caller? Changes
inside one owner need no edits to the graph. A shared type or function earns its place
when removing it would spread a decision across callers.

## Alternatives considered

- Cargo rejects package cycles, but accepts an acyclic import from a domain crate into
  a framework. A check of just the current build also misses target-specific imports.
- A crate per module gives stronger privacy at the cost of more public types, features
  and build units. Most boundaries fit in a module with private state.
- A new package for the Hub's HTTPS client and staged upgrades would still need the
  trust, protocol and transport contracts. Keep the existing node dependency. Exclude the
  machine agent at compile time. Test the Hub with a real machine through dev dependencies.
- A single shared utilities crate would hide which layer decides the behavior.

## Consequences

Review additions and removals with the affected call sites. Keep test fixtures independent
when their job is to catch drift in a released format. Preserve the different lifetimes
of signed input, durable state and live observations. This decision concerns source
ownership only. Process privileges, the wire format and files on a machine follow their
existing designs.
