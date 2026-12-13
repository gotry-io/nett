# 0036. Several signing computers

- Status: accepted
- Date: 2026-12-13

## Context

One computer signs a site: its site directory holds the recovery key, the only trust anchor, and the site state (site.md section 8). A second computer can change the site only with a copy of that directory, recovery key included, and then losing either computer means replacing the root of the whole network, which every machine leaves and joins again to follow. Two copies of the directory also fork: each signs from its own state. A later web console (ADR 0024) changes the same site data from a third place.

Comparable products:

- **Tailscale** has Tailnet Lock (v1.106.5: `tka/`, `cmd/tailscale/cli/tailnet-lock.go`; knowledge base articles 1226 and 1230, validated in December 2025 and January 2026). Signing nodes each hold a key whose private part stays on the device; a peer accepts a node key only when one of them signed it, and a pre-signed auth key admits a new node directly. The set of trusted keys changes through a chain of authority update messages, each signed by a key trusted in the state before it; any signing node adds or removes keys, and forks are resolved by signature weight, then removals before additions, then the lower hash. `tailscale lock remove` first signs again, with the remover's key, the node keys the removed key signed, then removes it (`--re-sign`, on by default); `revoke-keys` forks the chain from an earlier point to drop a compromised key and needs co-signatures from more signing nodes than the keys it revokes. Ten disablement secrets turn the lock off as a last resort. It needs at least two signing nodes, allows 20 by its documentation (512 keys in the code), and signs node keys only: the control plane still turns access policies into packet filters. The control plane holds the whole configuration and no signing key.
- **Headscale** (v0.29.8) has no Tailnet Lock (its issue 1307 is open), and **NetBird**'s management server decides membership itself.
- **Nebula** (v1.12.0, `cert/ca_pool.go`) trusts every certificate authority in a host's CA pool, each of which signs host certificates on its own, and blocklists certificate fingerprints; the pool is configuration the operator copies to every host, not a signed update.

## Decision

1. **Each signing computer has its own key**: an ES256 (P-256) key created on that computer, `signer.pk8` in its site directory, which never leaves it. The trust anchor list names the signers (id, name, public key). Any key in the list, a signer's or the recovery key, signs every artifact: node policies, access rules, advertised routes, device credentials;
2. **Only the recovery key changes the list**: adding or removing a signer is a trust anchor update, the whole new list with a higher version, signed by the recovery key. The recovery key itself never changes for a site, so a node checks any update against the recovery key it pinned, and the latest update is enough however many the node missed;
3. **Removing a signer signs again first**: the command that removes a signer signs again, with the recovery key and a higher version, every artifact the removed key signed, and pushes them with the update. A node that accepts the update stops counting every artifact in effect that no key in the new list signed, which only lowers privileges, and takes the ones signed again;
4. **The site state lives on the Hub**: each `nett site` command starts from the site the Hub holds, the last push together with what happened on the Hub side (hub.md section 4), and a push names the revision it started from: a push that started from an older revision is refused, and the command starts again from the current site. Every push carries the revision and the SHA-256 of the state, signed by the pushing computer's key, which every computer checks before it starts from that state. Each computer keeps the last site it pushed or fetched as a copy, for viewing while the Hub is away and for restoring a Hub rebuilt from a backup that lags behind (hub.md section 8.2). With a Hub, a change needs the Hub;
5. **Each computer has its own Hub token**: `nett site signer add` gives the new computer a one-time link code, and `nett site link` there checks the trust anchor list the code names before it takes a token that belongs to its signer; removing the signer deletes its tokens on the Hub;
6. A site without a Hub keeps one signing computer (local-signing.md).

## Rationale

- **Losing one computer is a removal**, not a new root: its key leaves the list, every other computer keeps signing, and no machine leaves the network;
- **The list cannot fork**: it is the root of all verification, and with one key allowed to change it no two updates compete, so nett needs neither fork resolution nor a chain of updates. A stolen signing computer signs artifacts until it is removed, as a Tailnet Lock signing node does, but it cannot add a key of its own or remove the user's other computers, and the removal that the recovery key signs cannot be outrun. Tailscale lets any signing node change the set and then needs fork resolution, co-signed revocation and disablement secrets; nett has an offline root already and uses it for the few list changes a site sees: adding a computer happens a handful of times in a site's life;
- **Signing again before a removal**, as Tailscale does, keeps every artifact signed by a key in the current list: a machine that joins later receives nothing else, and no list of artifacts the removed key signed has to travel with the update forever;
- **A signed state keeps the Hub a man in the middle**: signing on the user's computer from that computer's own state kept a compromised Hub from changing what the user signs (auth.md section 2). With the state on the Hub, the signature over it gives the same: a computer starts only from a state some signing computer produced, plus the Hub-side events it verifies itself (admission proofs, departures that only lower privileges, learned addresses that affect connectivity only), so the Hub cannot rename machines or move what a rule selects between two computers. Tailnet Lock signs node keys alone and leaves policy to the control plane; nett signs access as well, so the input to that signature is protected too;
- **The copies restore a Hub**: the computer that made the latest change holds it, so a Hub rebuilt from a backup gets back what came after the backup from that computer, verified like any push, and nodes need not send their artifacts back (protocol.md section 6.4).

## Alternatives considered

- **Copy the site directory to the second computer**: losing either one replaces the root, and the two copies fork;
- **Any signer changes the list** (Tailnet Lock): needs fork resolution and a way to drop a compromised key that has already changed the list, which Tailscale solves with weights, co-signed revocation and disablement secrets;
- **A keep-valid list on removal** (the hashes of the removed key's artifacts that stay valid, carried in the update): every later node needs the list, and it grows with every removal;
- **The site directory stays authoritative and the Hub holds a copy**: two computers fork, and the console has nothing to change;
- **Nodes send their artifacts back after a Hub is restored** (`ArtifactSync`): a new message and a recovery state on the Hub, where the signing computers already hold the site;
- **Hardware keys**: a later step for where a signer's key lives (auth.md section 14), with the same list and updates.

## Consequences

- auth.md sections 2, 3, 4, 10 and 11, hub.md sections 2, 3, 4, 8 and 9, site.md sections 3, 7 and 8, mesh.md section 4.2, protocol.md sections 5 and 6.4 and api-resources.md follow this record;
- A trust anchor list with signers and a desired state with a trust anchor update are unknown to older releases, so the Hub and every machine run a release that knows signers before the first one is added, which `nett site signer add` checks;
- A stolen signing computer has full control of the mesh until the recovery key removes it, as the recovery key on the one signing computer has; the recovery key can move offline once the computer that held it has its own key.
