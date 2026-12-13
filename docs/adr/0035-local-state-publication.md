# 0035. Writing nett's files

- Status: accepted
- Date: 2026-12-13

## Context

Several processes write the files nett keeps: a `nett site` command in the site directory, the nett daemon in `/etc/nett`, `sudo nett install` in the system's directories, and during an upgrade the program before and the one after. A reader must never see half a file, a key must never be overwritten by a second process creating it at the same moment, and `sudo nett uninstall` and `sudo nett leave` must leave nothing behind (release.md section 8).

Two writers of one file must not meet in one temporary file: with a fixed temporary name that each deletes before writing, the second deletes the first one's file while it is still being written, and the first can then publish the second's partial bytes. Two creators of one key must not replace each other's: renaming over the name replaces a key the first creator has already paired with a certificate.

Tailscale writes its state with one function (v1.106.4 `atomicfile/atomicfile.go`, `WriteFile`): it creates a temporary file named after the target with a random suffix in the same directory, sets its mode, syncs it, renames it over the target, and removes the temporary file when a step fails. A temporary file a crash left stays where it is.

## Decision

1. **One operation writes every file** (`nett_core::file::write_atomic`): it creates a temporary file in the target's directory, exclusively and `0600` from the start, writes and syncs it, sets the mode its owner chose on the open file, and then publishes it. The temporary name is the target's name with a random part (`.desired.json.<16 hex digits>.tmp`), so concurrent writers never share or remove each other's temporary file;
2. **Two ways to publish**: state that changes replaces the old file with a rename. What must exist only once (the site's recovery key and first state, the backup key, the relay's key) is published with a hard link, which fails when any entry has the name, a link that leads nowhere included; the second creator then reads what the first published;
3. **The owner chooses the mode**: private state `0600`; nett-node keeps the mode of the desired state it replaces (`0640` when new) so that the service still reads it, and never writes it through a link; units and the launchd configuration `0644`; the program `0755`; the installer sets each mode itself. The trust store also syncs its directory after a write;
4. **Removing a file removes its leftovers** (`nett_core::file::remove`): what `uninstall` and `leave` delete, they delete together with the temporary files interrupted writes of it left;
5. Files that two programs read follow their own designs: the site's `hub.json`, which holds the owner token, and the machine's, which pins its Hub, reject each other's fields; the program before an upgrade and the one after read each other's `upgrade.json` (release.md section 7); the relay's certificate follows from its key (mesh.md section 5.3).

## Rationale

- **No reader sees half a file, and no writer publishes another's bytes**: each writer owns the temporary file it created exclusively, and only that file is renamed or linked into place;
- **A key is created once**: the hard link fails on an occupied name, where a rename would replace it. Checking for the name before renaming leaves a moment in which another creator can publish;
- **Nothing is left after uninstall**: the temporary names carry the target's name, as Tailscale's do, so the code that removes a file finds what an interrupted write of it left. Tailscale leaves such files behind; nett removes them with the file, since `uninstall` promises that nothing remains;
- **One implementation**: the steps and their order (exclusive creation, mode on the open file, sync before publishing) are decided in one place, and each owner decides only the mode and whether a file may be replaced.

## Alternatives considered

- **A fixed temporary name deleted before each write**: a second writer deletes the first one's file while it is being written (above). The trust store has one writer, but one way for every file keeps the rules in one place;
- **Writing directly at the destination with exclusive creation**: a reader can see a partial file. It stays the way to export into a path of the user's own, where nothing else reads;
- **Sweeping every directory for leftovers at start-up**: it would delete the temporary file of a writer still running. Removing leftovers together with their file happens only where the file itself is being removed.

## Consequences

- Publishing what must exist only once needs hard links in the site directory and in the relay's directory; on a file system without them (FAT, exFAT, some network mounts) it fails with a write error;
- A crash can leave a temporary file until the file it was for is removed;
- Publication covers one file at a time; a change to several files coordinates on its own, as the site directory's lock does (site.md section 7).
