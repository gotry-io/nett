# 0017. Running as an app on Home Assistant OS

- Status: accepted
- Date: 2026-11-04

## Context

nett is designed as an open-source project and needs to cover the devices common among home users. Home Assistant OS (HAOS) runs on Raspberry Pi, mini PCs, official hardware or virtual machines, is usually powered on all the time, and sits on the home LAN, which makes it well suited as a mesh member and smart gateway.

But HAOS is a closed system: it has no package manager, users cannot install programs directly on the system, and all extensions run as **apps**, containers managed by HA's Supervisor (HA called them add-ons until 2026). Facts this decision rests on, from Supervisor 2026.12.0 and HAOS 18.5:

- An app on the host network with `NET_ADMIN` and `NET_RAW` configures the host's network; the Supervisor removes the app's container, image and data directory, and nothing it created on the host network;
- The HAOS kernel has WireGuard as a module, TUN built in, and nftables with masquerading; Docker runs on the host with its forwarding policy set to drop;
- The Supervisor checks no image signatures, offers whatever version the app repository names as an update, and restores the version recorded in a backup;
- A backup of an app holds its data directory, except the files the app excludes.

Every comparable product has a Home Assistant app: NetBird maintains one (`netbirdio/addon-netbird`, v0.85.0), and Tailscale, ZeroTier and WireGuard have community apps (`hassio-addons`). Home Assistant running on ordinary Linux (the Container or Core installation methods) is not affected; its host is treated as an ordinary Linux node.

## Decision

- **One image**: on HAOS, nett is an app that runs nett's container image (ADR 0016) on the host network, amd64 and aarch64, the architectures HA supports. The project keeps an app repository, which the user adds in HA once; each release updates the app's version there;
- **Capabilities**: host network, `NET_ADMIN`, `NET_RAW`, and `/dev/net/tun` for the userspace data plane when the WireGuard module cannot be used. No Docker API, no full access, no Supervisor API, nothing the mesh does not use; HA rates the app 3 of 6, as it rates NetBird's and ZeroTier's;
- **Joining and state**: the token is the app's one option; the image's first process reads it from the options file HA writes, in place of `NETT_TOKEN`, and keeps the identity, desired state and trust store in the app's data directory, as in a container's volume (design/container.md);
- **Backups leave the keys out**: the app excludes its private keys from HA's backups, which HA copies off the machine (hard rule 10). A restored app has no identity and joins again with a new token; Tailscale's app keeps its node key in the backup and restores the same node;
- **Upgrades like every machine**: the user approves a release with `nett site upgrade`, nett-node verifies it and places it in the data directory, and the image's program runs the newest verified program it finds there (ADR 0026, ADR 0027). Updating the app in HA replaces the image, whose program runs when it is newer. An older image, from the repository or a backup, still runs a newer verified program kept in the data directory. A backup brings back the data directory of its day without the keys, so the restored app joins again with a new token (above);
- **Nothing stays on the host**: when the app stops (an update or restart in HA, uninstalling it, shutting down), the image's first process removes the mesh interface, nett's nftables tables and its rule in the system's `FORWARD` chain before it exits, and at start it removes what a run that was killed left behind. A restart in HA therefore interrupts mesh traffic until the app is back, as Tailscale's app does when it removes its rules; nett's own upgrades do not stop the app and keep the interface;
- Module scope:

| Module | On HAOS | Notes |
|---|---|---|
| mesh | ✅ | Can be a mesh member, a smart gateway or a mobile gateway |
| relay | ✅ | Needs port forwarding on the router; its TLS entry needs TCP 443 free on the host |

- The node's `status.install_method` is `haos_app`.

## Rationale

- Apps are the only supported extension mechanism on HAOS, and every comparable product meets HA users there;
- One image and one upgrade mechanism for machines, containers and HAOS: what runs is always a program nett verified, whichever image HA starts;
- The kernel WireGuard, TUN, IP forwarding and nftables that the smart gateway needs are all usable with host network plus `NET_ADMIN`.

## Alternatives considered

- **Require users to enable debug mode on HAOS and install directly**: not supported by HA, and lost after a HAOS upgrade.
- **Request the highest privileges (disable protection mode, access Docker)**: would weaken HAOS's own security boundary, conflicts with "secure by default", and the mesh does not need it.
- **Support only HA's Container / Core installation methods**: would not cover HAOS, the most widely used.
- **HA updates the app, and a lower version than the highest one recorded puts nett in a restricted mode**: HA checks no signatures and lets a backup bring back an older image, so its update path cannot hold the release signature; a restore also brings back the recorded version, so the check misses it. The container's own upgrades already run only verified programs, whatever image HA starts.
- **Keeping the keys in HA's backups**, as Tailscale's app does: a restore brings back the same member without a new token, but every backup carries the private keys to wherever HA stores it.

## Consequences

- The release artifacts gain the app repository (ADR 0012), and the release workflow updates its version;
- The statement in architecture.md that the nett daemon runs directly on the system gains HAOS as an exception, as does the container;
- What the app places on the machine is listed with the other platforms in design/release.md section 8.
