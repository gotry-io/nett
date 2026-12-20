# 0038. Paths the user chooses

- Status: accepted
- Date: 2026-12-20

## Context

nett measures the paths between two machines and chooses among them (mesh.md section 8). Measurement cannot know everything the user does: that a provider slows one route down every evening, that a network tolerates TLS and flags UDP, that a relay is there to be used first. For such a pair the user wants to say which path it takes.

Comparable products, read in source:

- **Tailscale** (v1.106.7, `wgengine/magicsock/`): the environment variables `TS_DEBUG_ALWAYS_USE_DERP` and `TS_DEBUG_NEVER_DIRECT_UDP` keep one machine off direct paths for every peer, and are strict; `tailscale debug force-prefer-derp` chooses the machine's home relay and falls back when it is unreachable. Grants limit which machines may use which peer relay. Nothing chooses a path for one pair;
- **NetBird** (v0.85.2, `client/internal/peer/`, `shared/relay/client/transport.go`): `--force-relay` keeps one machine off direct paths for every peer, and is strict; `NB_RELAY_TRANSPORT` takes `quic` and `ws`, which are strict, and `prefer-quic` and `prefer-ws`, which fall back. Nothing chooses a path for one pair;
- **Nebula** (v1.12.0, `handshake_manager.go`, `remote_list.go`): `relay.relays` names the relays that lead to a host, `preferred_ranges` prefers addresses and `remote_allow_list` limits them, for every peer of a host;
- **ZeroTier** (1.16.2, `service/OneService.cpp`): `virtual.<id>.blacklist` in `local.conf` keeps one peer off physical ranges, and is strict; its traffic then goes through a root.

Where these products choose, "force" is strict and "prefer" falls back.

## Decision

1. **`nett site path <a> <b>`** chooses for one pair: `--direct`, `--relay <machine>`, `--transport udp|obfs|tls`, or a relay and a transport together. `--auto` goes back to measurement alone, and `nett site paths` lists the choices;
2. **A choice is a preference**: the pair takes a chosen path as soon as it answers and stays on it however fast the others are. When every chosen path fails, the pair moves to the others as it would without a choice, and returns once a chosen one works;
3. **Among the chosen paths** and among the others, the order, the scores and the holds of mesh.md section 8 apply unchanged;
4. **The choice travels with the candidate paths** in the desired state, unsigned like them (mesh.md section 4.1), to both ends of the pair; the Hub composes it from the site like everything else there.

## Rationale

- **Falling back** keeps hard rule 8: the mesh is the way the user reaches the machines to repair them, and a strict choice would cut a pair off when a relay restarts. `nett status` shows when a pair is not on its chosen path, so the fallback does not hide;
- **Per pair, set from the site**: the two ends must agree on the relay when both are `dial-only` (mesh.md section 8.4), and the reasons above belong to a route, not to a machine. The machine-wide switches of the other products answer a different question, how to debug one machine;
- **Unsigned**: a relay sees only ciphertext, and the Hub already decides which candidates a pair has.

## Alternatives considered

- **Strict choices**: see above. A pair that must never use a relay has none if the relay is turned off; a pair that must never be direct has no such reason in this design, since all paths carry the same encryption;
- **Both a strict and a preferring form**, as NetBird's relay transport has: two forms to explain, and the strict one is the one that cuts machines off;
- **A weight added to the score**: the user would choose numbers against measurements that change by the minute.

## Consequences

- A machine or Hub older than 0.17.1 rejects a desired state that carries a choice, so the first choice waits until all run 0.17.1;
- A choice that no candidate can satisfy any more, because its relay was removed or stopped offering the transport, is removed with the change that caused it, and the change lists it.
