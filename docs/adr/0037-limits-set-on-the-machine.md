# 0037. Limits set on the machine

- Status: accepted
- Date: 2026-12-20

## Context

The signed access rules decide which connections a machine accepts (ADR 0023). Whoever holds a signing key can therefore open any port of any machine, and a stolen signing computer does so until it is removed (ADR 0036). For the few ports whose loss would cost the most, such as SSH on the machine that holds the backups, the user wants a limit no signature can lift: one that is set on the machine and ends only there.

Comparable products, read in source:

- **Tailscale** (v1.106.7, `ipn/prefs.go`, `ipn/ipnlocal/local.go`, `wgengine/filter/filter.go`): `tailscale set --shields-up` refuses every incoming connection whatever the tailnet policy says. The setting is kept in the daemon's own state, replaces the filter the control plane sent, also stops traffic to advertised subnets, and is reported to the control plane. Open TCP connections stay. There is no limit on single ports;
- **NetBird** (v0.85.2, `client/cmd/system.go`, `client/internal/engine.go`): `--block-inbound` "overrides any policies received from the management service" and also stops routing for others; `--disable-server-routes` stops the routing alone. Both are kept in the local profile and reported. There is no limit on single ports;
- **Nebula** (v1.12.0, `firewall.go`): the firewall is configured on each host and only identities are signed centrally, so every limit is local, down to a port;
- **ZeroTier** (1.16.2, `service/OneService.cpp`): `allowManaged`, `allowGlobal`, `allowDefault` and `allowDNS` refuse addresses, routes and DNS from the controller on each machine, not connections.

In all of them the local setting wins and needs no approval from the centre.

## Decision

1. **`sudo nett block`** refuses new connections that arrive from the mesh, whatever the signed rules allow: on ports (`22/tcp`, `60000-61000/udp`), to the networks behind the machine (`routes`), or all of them (`all`). `sudo nett unblock` lifts a limit; `sudo nett block` alone lists them;
2. **The limits live in `limits.json`** in nett's directory, written only by these two commands. No message from the Hub and no signed artifact reads, changes or removes them; `sudo nett leave` deletes the file with the machine's identity, `sudo nett uninstall` keeps it;
3. **The filter enforces them** before the signed rules, in the same rule set on every platform, installed before any peer (hard rule 6). The mesh's own in-tunnel probes still pass, so paths are measured as before. Connections already open stay, as they do when a signed rule is removed (mesh.md section 12); what the machine itself opens is not affected;
4. **A port limit covers everything that arrives on the port**: the machine's own services, its containers' published ports, its served ports, and the networks it advertises, at any destination address;
5. **An unreadable file fails closed**: at start the machine refuses every new connection from the mesh and lists the problem; while running it keeps the limits it has;
6. **The limits are reported**: `nett status` shows them, and the Hub shows them in `nett site status`, so that a signed rule a machine refuses does not look like a fault.

## Rationale

- **Single ports, unlike Tailscale and NetBird**: their switch suits a laptop that serves nothing. nett's machines are servers, which serve something to the mesh, so a limit that stops everything would not be set on them;
- **No limit by machine**: which machine an address belongs to is what the signing key says. A limit that let one named machine through would open to whoever holds that key;
- **Not an allow list**: the signed rules already deny by default. A second list of what is allowed would have to be kept on every machine beside them;
- **Lowering needs no signature** (hard rule 3): a limit only narrows what the signed rules allow, and lifting it brings back exactly what they allow.

## Alternatives considered

- **A signed "never" rule**: the same key that signs it replaces it;
- **The system's own firewall**: it works, and a user who has one keeps it. On Linux the mesh's traffic to containers passes it by destination translation, Synology DSM has no nftables, and each platform is set differently; nett's filter is the one place every connection from the mesh passes;
- **Only all or nothing**: see above.

## Consequences

- A limit does not cover what reaches the machine in another way, such as SSH from its LAN or its public address;
- Root on the machine lifts a limit. The limit is against a stolen signing key and a wrong signature, not against a machine already lost;
- A release before 0.17.1 does not know the file: a machine that goes back to one no longer enforces its limits.
