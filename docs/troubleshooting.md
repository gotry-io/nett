# Troubleshooting

Start on the machine that misbehaves:

```
sudo nett doctor            # checks this machine and says what to do about each finding
nett status                 # every peer: connected or not, the path, round-trip time and loss
nett status <peer>          # one peer's candidate paths and its recent switches
nett ping <peer>            # probes every path now, then through the tunnel; works whatever the access rules allow
```

On the computer that holds the site, `nett site status` shows every machine as the Hub sees it: online or not, its version, whether it applied the latest change, and any problem it reported.

## A machine is unreachable, or its paths keep switching

- **Cloud security groups**: nett cannot open ports in a provider's console. A `public` machine needs UDP 41820 (WireGuard) open; a relay needs its UDP port (41822 by default) and its TLS port. The list per role is in [design/mesh.md](design/mesh.md) section 5.4. `nett doctor` on a machine that cannot connect points at the port that does not answer.
- **A host firewall that denies incoming connections** (ufw with `default deny incoming`, and similar setups) drops what arrives on `nett0` after nett's own filter lets it in, in-tunnel probes included. The other end then sees this machine as unreachable and keeps switching between direct and relay paths. Allow the interface:

  ```
  sudo ufw allow in on nett0
  ```

  nett filters `nett0` itself and denies everything the access rules do not allow, so this opens nothing more. `nett doctor` and `sudo nett install` say when ufw is in the way.
- **DSM's firewall** on a Synology NAS applies to `nett0` too. When it denies what no rule allows, add an allow rule for the mesh prefixes in Control Panel → Security → Firewall; as with ufw, nett's own filter still decides what gets through. nett does not read DSM's firewall settings, so `nett doctor` reports nothing about them: look there when other machines see the NAS as unreachable ([design/dsm.md](design/dsm.md) section 9).

- **`no new key with peer ...`** in `nett status`: the peer answers, but the two cannot agree on a key, without which they are not connected ([design/mesh.md](design/mesh.md) section 4.3). Check that both run the same release (`nett --version`, or `nett site status` for all): releases before 0.18 do not connect to later ones. Otherwise something on the way drops UDP packets of about 1300 bytes while smaller ones pass; nett tries the pair's other paths by itself.

## A relay behind a reverse proxy does not connect

Members reach such a relay through the proxy on its machine, by the domain given to `nett site relay --domain` ([design/mesh.md](design/mesh.md) section 5.3). When the TLS path to it fails, the member's log (`journalctl -u nett` on Linux) gives the reason in a `TLS relay connection failed` warning, when the failure starts or its reason changes and every 10 minutes while it lasts:

- `certificate not valid for name`: the proxy answers with a certificate for another name, as it does when no site of its configuration names the relay's domain. The site block names the domain exactly, and the domain's A or AAAA record points at the machine, so the proxy can obtain its certificate.
- `UnknownIssuer`: the certificate does not come from a CA the member's system trusts, such as the proxy's own internal CA. Members check the certificate against their system's CA certificates and the domain only; a certificate from a public CA, which Caddy obtains by default, passes.
- `502` in the WebSocket handshake: the proxy cannot reach nett-relay. On the relay's machine, `nett status` shows the address nett-relay listens on (`TLS 443 through the reverse proxy, to 100.88.0.1:41823`) and `journalctl -u nett-relay` whether it listens. A proxy in a container reaches that address through the host, so a host firewall that filters what containers send to the host must let the port through. With ufw, for a proxy on a Docker network whose subnet `docker network inspect` shows as `172.18.0.0/16`:

  ```
  sudo ufw allow from 172.18.0.0/16 to 100.88.0.1 port 41823 proto tcp
  ```

Each reload of the proxy's configuration closes the relay's connections: members on that path connect again at once, and connections inside the mesh stay up.

## Names under nett.internal do not resolve

Every machine answers `<name>.nett.internal` for the machines in the site, on its own mesh address ([design/names-and-diagnostics.md](design/names-and-diagnostics.md)). First ask the responder directly; this works on every platform:

```
dig @<this machine's mesh IPv4> <name>.nett.internal
```

If that answers and programs still do not resolve the name, the system resolver does not send the suffix to it:

- **macOS**: `/etc/resolver/nett.internal` should hold `nameserver <mesh IPv4>` and `search nett.internal`; the nett service writes it. Check with `scutil --dns | grep -A3 nett.internal`.
- **Linux with systemd-resolved**: `resolvectl status nett0` should list the mesh IPv4 as its DNS server and `nett.internal` as its domain. Programs reach these settings only when `/etc/resolv.conf` points at systemd-resolved's stub (`nameserver 127.0.0.53`). Some images point it at the upstream servers instead; then only `resolvectl query <name>.nett.internal` resolves the names. To use them everywhere, point the file at the stub (this sends every program's queries through systemd-resolved):

  ```
  sudo ln -sf ../run/systemd/resolve/stub-resolv.conf /etc/resolv.conf
  ```

- **Linux without systemd-resolved**: nothing routes the suffix; use `dig @<mesh address>` or the mesh addresses.

## A Mac with a proxy app in its enhanced (TUN) mode

- **The native member** binds its sockets to the physical interface, so its WireGuard and probe traffic does not enter the proxy app's tunnel; it works with the enhanced mode on.
- **nett's container on that Mac** (Docker, OrbStack) sends its traffic through the Mac's network stack, where the proxy app's tunnel takes it. Its direct paths to other machines then fail, and it falls back to relays. Exclude the public addresses of the machines it connects to from the proxy app's tunnel (in Surge, `tun-excluded-routes`), then reload the proxy app's configuration: the container moves back to its direct paths.

## Routes through a smart gateway

- **IP forwarding**: the gateway needs `net.ipv4.ip_forward`, and `net.ipv6.conf.all.forwarding` when it advertises an IPv6 address; nett checks them and does not change them, and `nett status` on the gateway lists the problem while one is 0. A gateway without nftables (below) needs neither.
- **A firewall that drops forwarded traffic**: nett adds its accepts to the system's `filter FORWARD` chain in nftables: traffic from `nett0`, and replies to `nett0` on connections already established. A chain in another nftables table that drops forwarded traffic by default is listed as a problem that names it; accept the same traffic there. With `iptables-legacy`, which nett cannot read, add `iptables -I FORWARD -i nett0 -j ACCEPT` and `iptables -I FORWARD -o nett0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT`, and keep them across reboots.
- **A gateway without nftables** (Synology DSM, macOS) forwards TCP connections and UDP flows rather than packets, so a host behind it answers on its ports but not to `ping`. When `nett status` on the gateway lists that connections to the advertised routes are not forwarded, its forwarding port could not be bound: it tries again, and new connections to the routes are dropped until it succeeds. DSM's firewall applies to that port on `nett0` as to any port on the NAS; a rule there that blocks the mesh interface blocks the routes too. On a Mac with a proxy app that takes the default route, advertise only hosts on the Mac's own networks: connections to any other go to the proxy app.
- **What the LAN sees**: every connection through the gateway comes from the gateway's own LAN address; hosts on the LAN need no route back to the mesh.
- **A member does not use the route**: a member routes an advertised prefix only when an access rule lets it reach an address in it (`nett site rules`), and never a prefix on a network it is on itself, which it reaches there directly. Where its system already has a route for the prefix, that route stays; `ip route get <address>` (`route get` on macOS) shows which one the member takes.

## Devices

- **A device does not connect**: `nett status` on the machine whose relay it uses lists each device linked with that machine and its last handshake. No handshake means the device does not reach the relay's UDP port (check the cloud security group and the host firewall) or uses a removed configuration.
- **It connects and does not reach a machine**: a device reaches only what a rule allows (`nett site rules`; `nett site allow <device> <machine> <ports>`), and only machines its configuration has a peer for. `nett status` on that machine shows whether the device has had a handshake with it; `nett site device peers <device>` prints the peers the configuration should have, for a machine or a route added after it was exported.
- **A machine behind NAT that blocks plain UDP**: the way from the relay to a `dial-only` machine is plain UDP from that machine's WireGuard port. On a network that passes only the obfuscated or TLS transport, members still reach the machine and devices do not (ADR 0008).
- **Nothing resolves on the device**: a device added with `--dns <machine>` sends every query to that machine, so while the machine is out of reach nothing resolves until the tunnel is off.

## The container

nett's image runs as one container ([packaging/container/compose.example.yaml](../packaging/container/compose.example.yaml), [design/container.md](design/container.md)); `docker compose exec nett nett status` and `nett doctor` work there as on a machine, and `docker logs` shows what its processes log.

- **It stops at the first start**: the volume holds no Hub configuration and `NETT_TOKEN` is missing or already used. `nett site invite <name>` prints a new token.
- **The service beside it is not reachable**: the service has to share the container's network (`network_mode: service:nett`) and listen on all addresses or the mesh address, and an access rule has to allow the caller (`nett site allow`). When the nett container is recreated or restarted (Docker restarts it when its first process exits), restart the service too, so that it joins the new network; an upgrade does neither.
- **The mesh interface does not come up**: the container needs `NET_ADMIN` and `NET_RAW`, and `/dev/net/tun` when the host kernel has no WireGuard.

## Upgrades

Machines installed with `sudo nett install`, containers and the Hub upgrade themselves to a release once you approve it with `nett site upgrade` (all of them, or `nett site upgrade <machine>` to try one first), after checking its signature ([design/release.md](design/release.md) section 7); the Hub upgrades first. The command has the Hub look for a release right then; on its own the Hub looks when it starts and every 6 hours, and `nett site status` shows the release it found as available. When an upgrade fails, `nett site status` shows the reason (for the Hub on its `hub upgrade` line) and `nett doctor` on the machine repeats it; that version is not tried again, and the next release is. A new version that does not settle goes back to the version before it by itself, on a machine, on the Hub and in a container, which is not recreated for it.

## What to collect for a report

- `nett status --json` and `sudo nett doctor` on the machines involved;
- the logs: `journalctl -u nett` on Linux (with `-u nett-relay` on a relay), `log show --last 1h --predicate 'process BEGINSWITH "nett"'` on macOS (with sudo; the system log names nett after the file its version first ran from, such as `nett-0.12.2-aarch64-apple-darwin`);
- `nett site status --json` from the computer that holds the site.

None of these contain keys or tokens.
