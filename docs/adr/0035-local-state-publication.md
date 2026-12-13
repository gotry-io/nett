# 0035. Publish local state according to its owner

- Status: Accepted
- Date: 2026-12-13

## Context

A site command, a running daemon and a replacement executable can each read a file
that another process produced. Losing a recovery key, exposing a desired document and
retrying a failed program have different consequences. The file name alone cannot
establish who owns the data or who should be able to read it.

## Decision

The owner chooses the document, directory and replacement policy. The shared
`nett_core::file::write_atomic` operation stages bytes in the same directory, sets
permissions on the open file and syncs it before publication. Writers in a trusted
directory acquire a temporary name exclusively and clean up only their own work.

- The site and the machine each have a private `hub.json`. The site's owner credential
  must stay out of the machine's connection settings. Each rejects fields from the other.
- Initial site state, backup keys and relay credentials require exclusive publication.
  A contender for the same relay identity reads the winning key and certificate.
  [Mesh §5.3](../design/mesh.md) describes partial identities and pin recovery.
- The daemon can replace private state. Desired state inherits the access bits of a
  regular file so the service can still read it. The installer chooses modes explicitly.
  The mesh additionally syncs the directory holding its trust state.
- The Hub and node own separate upgrade files. Both apply the version ordering and
  bounded history in [release §7](../design/release.md#7-upgrades). The last failure
  recorded must survive that write, even when higher releases already failed.

## Rationale

Exclusive publication with a hard link fails on an occupied name, including a dangling
symlink. An atomic rename permits a complete replacement. Keeping these decisions
explicit lets each caller retain its access and recovery rules. The installed and
replacement executables can still read the same JSON.

## Alternatives considered

- Testing for absence before a rename leaves a gap for another creator to publish.
- Writing directly to the destination with `create_new` permits partial reads during
  initialization. It remains suitable for exclusive exports to an operator's own path.
- Evicting by attempt time needs timestamps absent from the released map. Comparing
  version strings misorders releases at digit boundaries.

## Consequences

Exclusive publication requires hard links within the private site and relay directories.
Unsupported filesystems report a write error. A crash may leave a private temporary
file. Publication covers one file at a time. Commands still need their own coordination
for multi-file changes, and restoring the original relay fingerprint requires its
matching certificate and key. The [regression index](../failure-classes.md) lists the
checks for exclusive creation, collisions, redaction and partial credentials.
