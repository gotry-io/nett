# Release signing keys

Official nett release files carry two minisign signatures, one of each kind, and what nett installs needs both ([ADR 0020](../docs/adr/0020-release-signing.md), [ADR 0040](../docs/adr/0040-post-quantum-signatures.md)). Official builds embed all four public keys below: the primary keys sign releases; the backup keys are kept offline and are used only to replace the primary keys.

| Key | Ed25519, signs `<file>.minisig` | SLH-DSA-SHA2-128s, signs `<file>.minisig2` |
|---|---|---|
| Primary | `nett-release-primary.pub` | `nett-release-primary-slh-dsa.pub` |
| Backup | `nett-release-backup.pub` | `nett-release-backup-slh-dsa.pub` |

To verify a release file by hand, with both signature files next to it:

```bash
minisign -V -p keys/nett-release-primary.pub -m <file>
minisign -V -p keys/nett-release-primary-slh-dsa.pub -m <file>
```

The second command needs minisign 2.0 or later. Each prints the signed comment, `nett v<version> <file name>`: check that it names the version and the file you expect.
