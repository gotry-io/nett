# 0040. Post-quantum signatures, identities and Hub backups

- Status: accepted
- Date: 2026-12-22

## Context

ADR 0039 protects recorded traffic against whoever breaks X25519 later. What still rests on elliptic curves alone is who signs and who a machine is, and one thing that can be recorded: the Hub's backup, which every machine keeps.

| Use of a curve | Whoever breaks it can | What else it takes |
|---|---|---|
| Release signatures, Ed25519 | Make a release that runs as root on every machine | The public keys are published. The program must reach the Hub or the machine in place of the real one, and the user must approve that version (ADR 0027) |
| Site signatures, ES256 (recovery key, signing computers) | Admit members, widen access | The public keys, which the Hub and the machines hold, and the Hub, or its place on the line |
| Admission proofs, Ed25519 | Put their own keys in place of a member's | The same |
| Identities of machines and the Hub, X25519 | Stand in for a machine or the Hub | A place on the line |
| Hub backups, X25519 | Read the Hub's identity key, the relay key and the whole site | A copy of a backup, which can be opened at any later time |

A broken signature algorithm cannot be used on the past, but a new trust root can only be handed over while the old one still holds. NIST IR 8547 deprecates the curves after 2030 and disallows them after 2035.

Comparable products, read in source or in the standard's text:

- **Tailscale** (pull requests 23007 and 23008, merged 2026-12-18, not in v1.106.7; `clientupdate/distsign`): a second kind of release signature, ML-DSA-87, in a file `<name>.sig2` next to each package and its Ed25519 `<name>.sig`. Tailnet Lock and the control connection stay on curves;
- **Nebula** (pull requests 2094 and 2119, merged in December 2026, unreleased): certificate authorities sign with ML-DSA and a classical algorithm together; hosts prove who they are with an ML-KEM key in their certificate;
- **NetBird** (v0.85.2): classical signatures; pull request 8933, open, adds ML-DSA-44 with Ed25519 for peers;
- **minisign** (2.0.0), whose format nett's releases use: new keys are SLH-DSA-SHA2-128s, with signatures in `<name>.minisig2` beside the Ed25519 `<name>.minisig`. Its own releases carry both;
- **The Update Framework** (1.0.37, sections 5.3 and 6): a new root counts when it is signed by the keys of the old root and by its own, and a client that missed several fetches every root in between and checks each against the one before;
- **Tailnet Lock** (Tailscale v1.106.7, `tka`): one trusted key is enough to add or remove another; a node that was away gets every update it missed, oldest first (`MissingAUMs`);
- **Nebula's guide to a new certificate authority** (documentation of 2026-12-02): hosts trust the old and the new one side by side while every host's configuration is changed and its certificate issued again, then the old one is taken out;
- **age** (v1.3.0): files encrypted to X25519 and ML-KEM-768 together, with a new kind of key made for it;
- **BSI TR-02102-1** (2026-01, section 5.3.4): use a post-quantum signature together with a classical one, valid when both are, with keys made for this purpose; hash-based signatures can also be used alone.

## Decision

1. **Everything nett verifies carries two signatures, and both must hold**: a classical one and SLH-DSA-SHA2-128s (FIPS 205). Which algorithms are required comes from what the verifier trusts, never from the signature, and no setting accepts one signature;
2. **Release signatures** (release.md sections 2 and 7): Ed25519 as before and SLH-DSA, both in minisign's format, `<name>.minisig` and `<name>.minisig2`. Every build embeds two public keys of each kind, primary and backup (ADR 0020);
3. **Hub backups** are sealed with X25519 and ML-KEM-768 together (hub.md section 8.2). The site's backup key is replaced by a new one, `nett site backup-key`;
4. **Site signatures**: P-384 and SLH-DSA, by one **hybrid key** (auth.md sections 10.3 and 11):
   - The trust anchor list names the algorithm of its keys, and all keys in one list are of one kind. A new site starts with a hybrid recovery key; a site whose keys are P-256 alone keeps working until the user moves it;
   - The trust root moves with `nett site recovery-key`: an update that **both the old and the new recovery key sign**, a handover, the one way a site's recovery key changes. From then on the old key counts for nothing, and a list does not go back to keys of the earlier kind;
   - Every desired state carries the site's handovers besides the latest update, so a machine that was away accepts them in order and then the latest list;
   - The command creates a new key for the computer that runs it, when that computer signs with one of its own. The other signing computers' keys of the earlier kind leave the list, and these computers are added again;
   - The signed node policy of a member then holds its mesh and identity public keys, so one artifact admits a member. The admission proof of a machine that joins is signed by two keys derived from the token's secret, and serves until a signing computer next signs;
5. **Identities**: the key exchange between members and the channel to the Hub also mix in a secret derived from the site's relay key, as the preshared keys of devices are (devices.md section 8). Whoever breaks X25519 lacks that secret;
6. **In this order**: release signatures and backups first, then site signatures, then identities. A release that understands both forms comes before the command that moves a site, so no step disconnects a site as 0.18 did.

## Rationale

- **SLH-DSA**: its security rests on SHA-256 alone, and minisign uses it, so releases and sites need one new algorithm. nett signs rarely and sends signatures over TCP, so the size of a signature (7856 bytes, against 3309 for ML-DSA-65) matters less than in products that put it into a handshake. In a minimal program it adds 25 KB, ML-DSA-65 93 KB; verifying takes 0.08 ms on an Apple M-series core and 0.26 ms without SHA-256 instructions, signing 72 ms and 293 ms;
- **Two signatures**: the Rust libraries for both post-quantum algorithms have not been audited independently. A fault in one verifier leaves the other;
- **P-384 for sites**: `ring` verifies and signs with it, so it adds no dependency;
- **The second release signature next to the program, not in the manifest**: 0.18 refuses a manifest with fields it does not know, and signatures for all targets do not fit in the 64 KiB it accepts. The manifest stays as it is, and the signature travels with the program, as Tailscale's does;
- **A new backup key**: the public half of the present key is known to the Hub. A post-quantum key derived from the present private key would fall with it;
- **The recovery key can change**: otherwise a site could leave P-256 only by being built again. Requiring the old key keeps a thief of the new one from taking over, and requiring the new one proves that the user holds it;
- **Handovers travel with the configuration**: The Update Framework's clients fetch the roots they missed; nett's machines get everything from one document, which also works as a file without a Hub. A site has few handovers, about 23 KB each;
- **No time with both keys trusted**, as Nebula's guide has: as long as the old key is trusted, breaking it is enough. The handover, the new list and everything signed again arrive together, so connections continue;
- **One kind of key per list**: a list that named a hybrid recovery key and a P-256 signer would be as weak as the signer;
- **A shared secret for identities**: it leaves the packets as they are. Signatures or a second ML-KEM exchange in the handshake need several packets and defenses against amplification.

## Alternatives considered

- **SLH-DSA or ML-DSA alone**, as Tailscale's new release signature: a fault in one young library would be enough to forge;
- **ML-DSA-65**: signatures less than half the size, at the price of a newer assumption, 68 KB more program, and a second algorithm beside minisign's;
- **Signing the manifest instead of each program**: one signature per release, but the programs that the Hub and the container verify at every start (ADR 0026) would need the manifest kept beside them;
- **An ML-KEM identity key per machine**, as Nebula: does not trust the Hub with the secret, but the request of the key exchange grows beyond one packet and a third message is needed. It remains possible after step 3;
- **Waiting**: the handover of the trust root has to happen before the old algorithm falls, and backups can be copied today;
- **Other signing computers sign their new keys with their old ones**, so that they stay in the list: whoever broke P-256 could do the same.

## Consequences

- **The upgrade to the first release with two signatures is guarded by Ed25519 alone**: the version that installs it knows no other. From then on both are required;
- The Hub can compute the secrets of decision 5. A machine can still be impersonated by whoever breaks X25519 and controls the Hub; either alone is not enough;
- The user makes two new release keys (ADR 0020) and stores a new backup key and, with site signatures, a new recovery key;
- New dependency `slh-dsa` (RustCrypto, MIT or Apache-2.0, pure Rust, no advisories);
- With decision 4, a machine holds about 12 KB of signed material for each member it knows, 583 KB at 50 members, within the memory budget of the mesh state (1 MiB, mesh.md);
- **A machine that has not received the handover still trusts the old recovery key**: until it connects, breaking P-256 together with control of the Hub is enough to take it over;
- **Releases before 0.20 cannot read a hybrid site**: the command refuses while the Hub or a machine runs one. A machine that runs a new release and has connected to the Hub does not go back to the one before by itself (release.md section 7);
- **Passkeys make one signature**, so a hybrid list names none. Signing in the web console (ADR 0024) needs a second signature beside the passkey's, to be decided with the console;
- **Not covered**: TLS certificates, which wait for the public certificate authorities, so the first installation still trusts the website as it is (ADR 0020); Apple's signature on the macOS programs.
