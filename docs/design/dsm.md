# Synology DSM Member

- Status: draft
- Phase: M1, stage 6 (roadmap)

## 1. Goal

A Synology NAS on DSM 7 joins the mesh as a member, installed natively, upgraded by nett-node, started at boot and removed without leftovers. Other members reach the services on the NAS at its mesh address according to the access rules; an Edge that forwards origin traffic to a service on the NAS listening on a wildcard address is seen by the service as the Edge address, not a loopback address (hard rule 7).

## 2. Scope

| Included | Not included |
|---|---|
| The userspace data plane on Linux, chosen when the kernel has no WireGuard (DSM, old kernels) | nett-relay on DSM: a relay there serves no TLS (`nett site relay <machine> --no-tls`) |
| Service management on DSM: a unit that systemd 219 understands and a boot task | Names under `nett.internal` on the NAS itself: DSM has no systemd-resolved, so `nett resolver` does nothing there |
| Installation, upgrades, uninstall and leave on DSM | |
| The TLS transport on DSM (section 7) | |
| The smart gateway on DSM: connection forwarding to the advertised prefixes (mesh.md section 10.2, roadmap stage 8) | |

## 3. What DSM 7 allows

The design rests on these properties of DSM 7 (7.4 is the reference; section 10 checks the ones marked there):

- The kernel is old (4.4 on many models) and has no WireGuard module; the `tun` module is present, and `/dev/net/tun` is recreated as `root` `0600` at every boot;
- systemd is version 219. It has no `AmbientCapabilities`, `DynamicUser`, `LoadCredential`, `ProtectSystem=strict`, `ReadWritePaths` (it has the older `ReadWriteDirectories`), `MemoryMax` (it has `MemoryLimit`), `StateDirectory`, `RuntimeDirectoryPreserve` or the `+` prefix for privileged start steps, and it is built without seccomp. It accepts a directive it does not know with only a warning, so a unit can look confined and not be;
- Third-party packages run as a package user, never as root, and DSM refuses capabilities a package requests unless Synology signs it. Package services are one-shot wrappers that systemd does not restart;
- There is no `useradd`; the accounts DSM can create are DSM accounts that show in the control panel;
- Tasks in Task Scheduler survive DSM updates; a boot-up task runs from a one-shot unit and must return. `/usr/syno/sbin/esynoscheduler` creates, lists and deletes tasks from the command line; it is not documented by Synology;
- DSM's firewall filters traffic on every interface, a TUN interface included, and DSM rewrites the whole iptables filter table when its settings change and when containers start or stop;
- DSM loads the kernel's TUN driver (`/lib/modules/tun.ko`) only for packages that need it, such as Virtual Machine Manager, so at boot it can come after nett, or never;
- The journal is kept in memory only (`Storage=volatile`) and is small: the log of a boot is gone within minutes. A data plane failure stays visible in `nett status` and `nett site status` while it lasts (mesh.md section 15);
- Volumes survive DSM updates, and so did `/etc/nett`, the program under `/usr/local` and the boot task across an update of DSM 7.4.1 (section 10).

## 4. Installation

The same two steps as on other Linux machines (hub.md section 3.3): the install script puts the program in `/usr/local/lib/nett/nett` with the link `/usr/local/bin/nett` (release.md section 6), then `sudo nett install <token>`. SSH has to be enabled in DSM, and the user has to be in the `administrators` group to use `sudo`.

`nett` recognizes DSM by `/etc.defaults/VERSION` and `/etc.defaults/synoinfo.conf` together and then uses the DSM layout below; the rest is the Linux code. There is no DSM package: a package cannot run as root or hold the capabilities a TUN needs, so it would need the boot task of section 6 anyway and add a package user and a Package Center entry on top. Comparable products need the same root step: Tailscale's package asks the user to add a root boot task, NetBird installs with its Linux install script and a boot task.

## 5. Data plane

- The nett daemon uses kernel WireGuard when the kernel provides it, and otherwise the userspace data plane with the Linux TUN backend (userspace.md). It decides when it starts: a kernel that has no WireGuard family and no module to load for it gets the userspace data plane, and any other failure stays an error. The log records the choice and `nett status` shows it ("userspace WireGuard"). The same rule serves Linux with old kernels;
- Filtering happens in the nett daemon before a packet reaches the TUN (userspace.md section 5), so it also comes before any destination NAT the system does, for example Docker's published ports (hard rule 6). nett adds no iptables rules on DSM: DSM rewrites the filter table at any time, so rules there would not hold. Nor are there nftables tables, which nett makes only where the kernel has WireGuard (userspace.md section 4.2): `nett uninstall` and `nett leave` do not touch nftables where kernel WireGuard is missing, and DSM's kernel, which has no nftables, does not even answer such a request;
- The TUN interface `nett0` belongs to the nett daemon and goes away when it exits: a restart of the daemon, an upgrade included, interrupts mesh traffic until it is up again, as on macOS.

## 6. Services

### 6.1 The unit

One unit, `nett.service`, the DSM variant of the Linux one, in `packaging/systemd/dsm/`, written to `/usr/local/lib/systemd/system` by `sudo nett install` and kept up with the program by the nett daemon after upgrades (release.md section 7). It uses only directives systemd 219 knows; a test checks this against the list from that version (section 10).

The nett daemon runs as root with a bounded capability set, as on Linux (ADR 0013), and nett creates no accounts on DSM:

- it keeps `CAP_NET_ADMIN` (TUN, addresses, routes), `CAP_NET_RAW` (binding the in-tunnel probe socket to `nett0`, which needs it before Linux 5.7) and `CAP_NET_BIND_SERVICE` (the DNS responder on UDP 53 of the mesh address);
- it sees the file system read-only except its own directories (`ReadOnlyDirectories=/` with `ReadWriteDirectories=/etc/nett /usr/local/lib/nett /usr/local/lib/systemd/system /run/nett`; systemd 219 has no `ProtectSystem=strict`): a root process can write any file root owns, so the read-only view is what confines it. It writes its directory `/etc/nett` (the keys, the desired state, the Hub configuration and the trust store), the program it upgrades, nett's unit and its sockets in `/run/nett`;
- a non-root service with `CAP_NET_ADMIN` would need a system account, which DSM cannot create; capabilities set on the program file would reach every `nett` command any user runs, since nett is one program, and replacing the program in an upgrade would drop them;
- `/etc/nett` is owned by root with mode `0700`.

The unit has no `[Install]` section and no ordering on `network-online.target`: the boot task starts it (section 6.2), and the daemon already waits for the network itself (the mesh applies its saved configuration first, nett-node retries the Hub).

### 6.2 Starting at boot

- `sudo nett install` creates one boot-up task in Task Scheduler named `nett`, run as root, whose command is `/usr/local/lib/nett/nett install`. That is the command a machine with a Hub configuration already runs to repair itself (hub.md section 7): it writes the unit when it is missing or differs from the program's copy and starts the service, and then returns. systemd owns and restarts the service; the task holds nothing;
- The task is the only way the service starts at boot, so a DSM update that drops custom units does not keep nett down: the next boot writes it again;
- Before starting the service, `nett install` makes sure the TUN device opens. When it does not, nett loads `/lib/modules/tun.ko` with the `finit_module` system call, creates `/dev/net/tun` (root, `0600`) when the kernel did not, and stops before starting anything when the device still does not open; no package and no external program is involved. The driver stays loaded until the next restart, since other software may use it too. Should the device appear late anyway, the mesh creates its interface on a retry (mesh.md section 15);
- nett calls `esynoscheduler` by absolute path, with arguments as an array and a timeout (hard rule 9), and checks the task list after each change. When creating the task does not work, `sudo nett install` stops before starting anything and prints the steps to create it in Control Panel → Task Scheduler; once it exists, the next `sudo nett install` finds it. When the tool is missing, nett cannot check, and prints the same steps as a warning. `sudo nett uninstall` and `sudo nett leave` delete the task first, so a restart in the middle does not start nett again.

## 7. TLS transport

The nett daemon carries the TLS transport on DSM as on every platform (mesh.md section 5.3, ADR 0013): it needs nothing from systemd, so DSM runs the same code as other Linux machines.

## 8. Upgrades

As on Linux (release.md section 7): nett-node verifies the release, replaces `/usr/local/lib/nett/nett` and records the upgrade marker, and the service exits; systemd starts the new program, which refreshes the unit from its own copy. The TUN interface goes with the process, so mesh traffic pauses while it restarts (section 5). Nothing depends on file capabilities, so replacing the program loses no permission. The boot task names the program path, which stays the same across versions.

## 9. DSM's firewall

DSM's firewall applies to `nett0`. When it drops what the mesh lets in, other members see the NAS as unreachable, the same as a host firewall on Linux that denies incoming connections (troubleshooting.md). nett leaves DSM's firewall to the user: it neither changes nor reads its settings, and the user adds an allow rule for the mesh prefixes in Control Panel → Security → Firewall (troubleshooting.md). Tailscale does the same on DSM: its guide for Synology, as validated on 2026-01-05, has the user add a rule for its address range and does nothing to the firewall itself.

## 10. Verification

| Level | Content | Where |
|---|---|---|
| Unit tests | Preparing TUN (nothing to do, load the driver, create the device, stop when it still does not open); the choice of data plane (a missing WireGuard family means userspace, any other failure stays an error); the DSM unit contains only directives systemd 219 implements, from a list taken from its source, and the units for current systemd fail that check; the DSM unit's capability set and read-only view; the boot task's command and how the task list is read | CI |
| Lab scenarios | The userspace data plane runs the lab scenarios (userspace.md section 8) | Linux, CI |
| On a NAS | Installing a published release; a restart of the NAS: the boot task prepares TUN and starts the service; the bounded capability set in `/proc/<pid>/status`; routes on `nett0` stay after setup; DSM's firewall on with no rules; upgrades in a row through the Hub; an update of DSM 7.4.1: `/etc/nett`, the program and the boot task remain, and the mesh address is back within a minute of the volumes; uninstall, which leaves `/etc/nett` alone, and install again; idle private memory and PSS of the nett daemon after days of running (hard rule 14); services on the NAS reached by an Edge through the mesh, which see the Edge address | A NAS on DSM 7.4.1 (Linux 4.4, x86_64) |

## 11. Open questions

| Question | Notes |
|---|---|
| An upgrade to a later DSM version | An update within DSM 7.4.1 kept `/etc/nett` (section 10). Should a version upgrade remove it, the identity moves to a volume, which DSM updates leave alone |
| DSM's firewall when it denies what no rule allows | Not measured: the firewall of the NAS in section 10 allows what no rule matches. Section 9 follows from DSM's firewall applying to every interface (section 3) |
| `sudo nett leave` on DSM | It is the Linux code, which CI runs, and it deletes the boot task as `sudo nett uninstall` does, which section 10 ran; it has not run on a NAS |
