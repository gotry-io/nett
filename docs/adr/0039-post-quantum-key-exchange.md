# 0039. Post-quantum key exchange

- Status: accepted
- Date: 2026-12-20

## Context

Every key nett agrees on comes from X25519: WireGuard's sessions, the channel between a machine and the Hub, and TLS. Traffic recorded today can be decrypted once X25519 is broken, by a quantum computer or by new mathematics. In December 2026 OpenAI and Anthropic stated that their models had found weaknesses in some of the cryptography in use, without naming it, and that the post-quantum standards are not affected; the US agencies asked for a faster move to those standards. Whether X25519 is concerned is not public.

Comparable products, read in source unless noted:

- **Tailscale** (v1.106, wireguard-go pull request 98): changes WireGuard's handshake to Noise IKhfs+psk2 with X25519 and ML-KEM-768, in its own fork of wireguard-go. Each handshake agrees on a new key. There is no fallback between the two handshakes; machines on an older release get the classical one;
- **NetBird** (v0.85.0, `client/internal/pqkem/`): leaves WireGuard as it is and writes the result of an X25519 and ML-KEM-1024 exchange into its preshared key. The first exchange travels through the Signal service, later ones inside the tunnel at each WireGuard rekey, about every two minutes. Off by default;
- **Mullvad** (`talpid-tunnel-config-client/src/lib.rs`, main branch): exchanges keys inside a classical tunnel and puts the result into the preshared key of a second one;
- **Nebula, ZeroTier**: a search of their issues found no such work;
- **WireGuard** itself: a second version is being investigated, without a date. Its author names the preshared key as the way until then (mailing list, December 2026).

## Decision

1. **Members agree on a key with X25519 and ML-KEM-768 together** and give it to WireGuard as the pair's preshared key. Whoever wants the traffic has to break both;
2. **The exchange comes before the tunnel**, in two messages of nett's own from the WireGuard port, over the path the pair uses, directly or through a relay, and never through the Hub (mesh.md section 4.3);
3. **There is no classical fallback.** A member is a WireGuard peer only once the two have a preshared key. When the exchange does not complete, the pair is not connected, the mesh keeps trying, and `nett status` says why;
4. **The key changes every 2 minutes** while the pair is used. When a change fails, the key in use stays and connections continue;
5. **Towards the Hub**, a machine's channel uses Noise IKhfs with the same two algorithms (protocol.md section 3), and every connection nett makes accepts only the TLS group X25519MLKEM768 (hub.md section 4);
6. **Devices** run a standard WireGuard client, which cannot exchange keys: their exported configuration carries a fixed preshared key for each machine (devices.md section 8);
7. **No release before 0.18 connects to 0.18**, neither machines with each other nor with the Hub.

## Rationale

- **The preshared key rather than a changed handshake**: on Linux nett runs the kernel's WireGuard, whose handshake cannot be changed. The kernel (v6.12 `drivers/net/wireguard/netlink.c`) and gotatun both take a new preshared key while running and use it from the next handshake on, so changing it interrupts nothing;
- **Outside the tunnel**: two members whose preshared keys differ, as after one of them restarted, have no tunnel to agree on a new one. An exchange beside the tunnel needs no such repair, and no moment exists in which traffic crosses a classical tunnel;
- **Not through the Hub**: the mesh does not depend on the control plane (hard rule 8);
- **No fallback**: otherwise whoever drops the exchange's packets decides that a pair stays on the encryption they can record and break later. All machines of a site belong to one user and are upgraded together;
- **ML-KEM-768**: the size Tailscale and X25519MLKEM768 in TLS use. The request of ML-KEM-1024 is 384 bytes longer and would not fit the largest outer packet nett already sends (mesh.md section 4);
- **TLS to the Hub**: a push from the signing tool carries the site's relay key, from which the preshared keys of devices are derived, and TLS is all that protects it on the way. Machines speak Noise inside TLS; they use the same group, so nett has one rule for all its connections to the Hub;
- **Only one end starts the handshake after an exchange**: the kernel lets two initiations that cross cancel each other and tries again after 5 seconds. The end that asked gets its answer last, so when it starts, both have the key;
- **Requests are judged by their order, not by the clock**: WireGuard keeps the latest timestamp per peer and takes only later ones, so machines whose clocks are wrong still connect. A window around the receiver's clock, as nett's probes have, would cut off a machine whose clock is off, which cannot set it right without a connection.

## Alternatives considered

- **The exchange inside a classical tunnel** (Mullvad): needs a filter that admits nothing but the exchange until the key is set, and a way back to the classical tunnel whenever the two ends' keys differ;
- **The Hub hands out preshared keys**: simpler, but the Hub would know the keys of all traffic between machines, and new keys would need the Hub;
- **Userspace WireGuard everywhere, with Tailscale's handshake**: gives up the kernel's throughput and its sessions that outlive a restart of nett;
- **Waiting for WireGuard's second version**: it has no date, and traffic is recorded meanwhile.

## Consequences

- The relay forwards the two messages, finds a `dial-only` member before its first handshake where its latest authenticated probes came from, and lets that handshake follow the exchange (mesh.md section 5.2);
- A fault in the exchange disconnects a pair instead of weakening it. The lab covers loss, restarts, relays and an exchange that is dropped entirely (prototype.md section 7);
- New dependency `ml-kem` (RustCrypto, MIT or Apache-2.0, pure Rust): 65 KiB in a minimal program built with nett's release settings. It has not been audited independently; X25519 still protects the traffic if it fails;
- Devices import their configuration again. Their preshared keys do not change by themselves, and the Hub can compute them;
- **Identities and signatures stay classical**: who can break X25519 or the signature algorithms while a connection is made can still impersonate a machine. That cannot be done to the past, and a site's recovery key never changes (auth.md section 11.2), so it takes a decision of its own. Hub backups, encrypted with X25519, belong to it.
