# Local Status and `nett status`

- Status: draft
- Phase: M1, after local signing and before joining the Hub (roadmap M1)

## 1. Goal

See on a node, with one command, how the mesh is doing right now: the machine's addresses and how it runs, whether each peer is reachable, which path it uses and with what quality, why it last switched, and whether the desired state and access rules have been rejected. It does not depend on the Hub, so existing nodes can use it right away.

Status comes from the nett daemon's local interface, which the command line uses to read status and to ask the daemon to re-read its desired state file (section 4.1). nett-node runs in the same process (ADR 0013): after joining the Hub it reads the mesh's status directly and reports it to the Hub (`LinkReport`, protocol.md section 5), and after writing the desired state file it has the mesh re-read it directly, with the same result as `reload` (hub.md section 5). Identity lookup (`whois`), names, `nett ping` and `nett doctor` are in names-and-diagnostics.md.

## 2. Scope

| Included | Not included |
|---|---|
| The nett daemon's local socket: status query; re-reading the desired state file (`nett reload`) | Identity lookup, names, `nett ping`, `nett doctor` (names-and-diagnostics.md) |
| Node name in the desired state (unsigned, for display only, section 5) | Continuously refreshing views |
| `nett status`, `nett status <peer>`, `--json` | |
| Linux (kernel and userspace WireGuard), macOS, the container | |

## 3. Local socket

- **Location**: a Unix socket, `/run/nett/mesh.sock` on Linux and in the container, `/var/run/nett/mesh.sock` on macOS. `nett daemon --socket <path>` can move it elsewhere (a lab scenario runs several members on one host), and `nett status --socket <path>` matches it;
- **Permissions**: the directory is `0711` (others reach a known name in it but cannot list it) and the socket `0666`, owned by the user the daemon runs as (root), as Tailscale's `tailscaled.sock` is `0666` on the platforms that check peer credentials (safesocket in tailscale main at c4d689c). The daemon checks peer credentials (`SO_PEERCRED` on Linux, `getpeereid` on macOS) on every connection: the queries that only read or probe (`status`, `whois`, `probe`) answer every local user, as Tailscale's LocalAPI gives every local user read access and its `ping` needs none; the query that changes something (`reload`) answers only root and the user the daemon runs as, and anyone else gets `permission_denied`. So `nett status`, `nett whois` and `nett ping` need no `sudo`, and `nett reload` does. Status contains no keys, tokens or other credentials (section 6); what it shows that an ordinary local user cannot learn otherwise is the members' public and LAN addresses, the relays, path measurements and traffic counts, which Tailscale's status shows to every local user too. Names, mesh addresses and advertised routes are visible without it, through the DNS responder and the routing table;
- **Creation**: the socket is for inspection only; if it cannot be created, the daemon logs a warning and the mesh keeps working (hard rule 8). When a socket already exists at the path, it first tries to connect: if a process answers, it does not take over; if nothing answers (left behind by an abnormal exit), it removes the socket and creates a new one; if the path holds some other kind of file, it leaves it alone. The socket is first created under a temporary name and set to `0666`, then renamed to the agreed path, so it has its permissions when it appears. The daemon removes it on exit. If the directory does not exist it is created with `0711`: the Linux systemd unit creates it in advance with `RuntimeDirectory=nett`, the container's first process creates it before it starts the daemon, and on macOS the daemon creates it itself;
- The socket is local to the machine and is not a network listener (hard rule 2).

### 3.1 Helper socket

On Linux nett-relay, the relay's public TLS and QUIC entry (ADR 0032), runs as a user systemd allocates and asks the nett daemon for its ports over a second socket, `helpers.sock` next to `mesh.sock`; the relay itself runs in the daemon and asks the mesh directly. The directory is `0711` (others can reach a known name but not list it) and both sockets are `0666`; on `helpers.sock` the daemon checks the caller on every connection: root, or a process of `nett-relay.service`. The relay runs as a user systemd allocates (release.md section 8), so a caller is known by its unit: the peer's process ID (`SO_PEERCRED`) leads to `/proc/<pid>/cgroup`, where only root can place a process in a unit, and the user ID in `/proc/<pid>/status` must equal the peer's, so a process ID reused after the caller exited does not pass. Where `/proc` hides other users' processes, the relay is refused. macOS runs no relay and has no helper socket; the TLS transport in the daemon asks the mesh directly on every platform (mesh.md section 5.3). One query per connection, as in section 4, at most 1 KiB:

```json
{"v": 1, "query": "tls_entry", "fingerprint": "sha256:…"}
```

- `tls_entry` (only from `nett-relay.service`): the reply is the relay's TLS port, the local address nett-relay listens on for the reverse proxy when the relay sits behind one, and the loopback port of the relay in the daemon that nett-relay hands connections to (mesh.md section 5.3), or `null` when this machine's relay serves no TLS. Until the daemon has read its desired state and the relay has opened that port, as when the daemon starts, the reply is the error `busy`. The request carries the fingerprint of the relay's TLS certificate, which the daemon shows in status (section 6) and the Hub learns from there, which is why the query is answered only for the relay's unit;
- nett-relay asks when it starts and again every 5 seconds: it follows a changed hand-off port, which changes when the daemon restarts, and starts again on a changed TLS port or listening address. It ends on `null`, and the members' TLS connections with it; on an error, or while the daemon does not answer, it goes on with the ports it has.

## 4. Messages and versions

- One query per connection: the client sends one line of JSON, the daemon replies with one JSON document and closes the connection.

  ```json
  {"v": 1, "query": "status"}
  ```

- `v` is the major version of the interface, and the reply carries the same `v`. Within a major version only fields are added: the client ignores fields it does not recognize and shows missing fields as `-`. This way a `nett` command of a nearby version, such as the new one after an upgrade while the service has not restarted yet, still reads the daemon's status;
- When the major version differs, the query is unknown, or the request is not valid JSON, the reply is an error and the connection is closed:

  ```json
  {"v": 1, "error": {"code": "unknown_query", "message": "unknown query `stats`"}}
  ```

- The request is validated as untrusted input (hard rule 13): at most 1 KiB, and the connection is closed if it is not fully read within 1 second.

### 4.1 Re-reading the desired state

```json
{"v": 1, "query": "reload"}
```

- The daemon re-reads `desired.json` in its directory, the same as on receiving `SIGHUP`; the request carries nothing itself and is only a trigger. The reply is sent after the background thread has finished applying:

  ```json
  {"v": 1, "reload": {"result": "applied", "problems": []}}
  {"v": 1, "reload": {"result": "rejected", "reason": "listen port 41821 is one nett itself uses on this host: …"}}
  ```

  `applied`: this desired state is in effect, and `problems` lists situations that still need attention after applying (section 6, for example a member's admission material being rejected); `rejected`: the whole document is rejected and the previous one stays in use;
- If applying has not finished within 10 seconds (for example a data plane operation is stuck), the reply is `busy`, and this desired state continues to be applied as usual;
- `nett reload` sends this request and shows the result: the exit code is 0 for `applied`, listing `problems`; 1 for `rejected` or when the nett daemon cannot be reached. In the container use `docker compose exec <service> nett reload`. **Do not use `docker kill -s HUP`**: whenever any signal is sent with `docker kill`, Docker records the container as manually stopped, and a `unless-stopped` container then does not start automatically after Docker restarts (host reboot);
- `sudo nett install` sends the same request when it has changed the desired state of a running service (release.md section 4); `SIGHUP` (`systemctl reload nett` on Linux) does the same without a result to inspect.

### 4.2 Coordination with nett-node

- nett-node and the mesh run in the same process (ADR 0013) and keep a coordination connection between them: a Unix socket pair, one end held by nett-node and the other read by the mesh on a thread of its own. Both sides write one JSON object per line, each at most 1 KiB. It carries the switch proposals and confirmations that go through the Hub when both ends of a pair are `dial-only` (mesh.md section 8.4), so the mesh never connects to the Hub:

  ```json
  {"hub": true}
  {"path_switch": {"peer": "node_01J…", "message": "<base64>"}}
  ```

- nett-node sends `hub` when the connection opens and whenever its Hub session comes up or goes down; the mesh uses the Hub path only while it is `true`. `path_switch` from the mesh names the peer it is for, and from nett-node the peer it came from; the message is authenticated end to end and opaque to nett-node and the Hub;
- One connection at a time: it outlives Hub sessions, and when nett-node starts again (architecture.md section 3) its new connection replaces the old one. Lines in each direction queue up to 16 and further ones are dropped (the sender retries); a line that is not valid is dropped and the connection kept.

### 4.3 Probing a peer's paths now

```json
{"v": 1, "query": "probe", "peer": "node_01J…"}
```

- Probes every candidate path to that peer once, at once, outside the schedule of mesh.md section 7, and replies right away; the replies to the probes are handled as usual, so a path that now works is taken as if its scheduled probe had found it. At most once a second per peer: a request within a second of the last one is answered without probing again;
- The reply is `{"v": 1, "probe": {"candidates": 3}}`, the number of paths probed, or the error `unknown_peer` when no member has that node ID;
- `nett ping` sends it before each of its in-tunnel probes (names-and-diagnostics.md section 5), as each `tailscale ping` probes every address at once: moving to a better path takes two replies in a row (ADR 0021), which a few pings a second apart give.

## 5. Node names

The desired state has an unsigned `names` entry: a map from node ID to node name. The signing tool writes it from the names of the machines in the site (site.md section 4); after joining the Hub, the Hub delivers it, from the same source as hostnames (mesh.md section 11).

```json
"names": { "node_01JC…": "edge-vps", "node_01JD…": "mac-app" }
```

- Node names are used only for display and lookup, not as a basis for identity: a wrong name never causes any peer to be configured or allowed. To confirm who the other side is, use the node ID, or `nett whois` (names-and-diagnostics.md section 4);
- The format is the same as the names of machines in the site: lowercase letters, digits and `-`, at most 63 characters; with a wrong format the whole desired state is rejected and the previous one stays in use (local-signing.md section 5). A node without a name is shown by its node ID.

## 6. Status contents

Times are UTC in RFC 3339 format; durations and relative times are computed by `nett status` from the local clock.

| Part | Contents |
|---|---|
| `node` | Node ID and name, `nett` version, mesh address, Edge address (with the `edge` role), the TCP ports it serves to `127.0.0.1` (`serve`, mesh.md section 12.1), reachability, data plane (`kernel` / `userspace`), WireGuard port, NAT type and mapped address (mesh.md section 6.1), LAN addresses with their prefix length (private IPv4 and IPv6 unique local addresses on interfaces other than the mesh interface, loopback and container or virtual machine bridges, at most 8, which the Hub hands to peers as LAN direct candidates, mesh.md section 6; a bridge address such as Docker's `172.17.0.1` is the same on many hosts and leads back to the machine itself, which is why bridges are left out where Tailscale lists every interface, and public addresses are covered by public direct and hole punching), whether the clock is trusted (mesh.md section 8.4), the time the mesh started, the limits set on this machine (`limits`, mesh.md section 12.2; absent when there are none) |
| `relay` | On a relay: UDP and TLS ports, the local address nett-relay listens on behind a reverse proxy, the number of members and links assigned, the TLS certificate fingerprint nett-relay reported and when it last asked for its ports (mesh.md section 5.2); absent elsewhere |
| `config` | The time the desired state in effect was accepted; the version of the access rule set. A rejected desired state is listed in `problems` (when a reload fails, the previous one stays in use) |
| `peers` | One entry for each admitted member, see the table below |
| `devices` | The devices linked with this machine (devices.md section 6): credential ID and name, mesh addresses, the machine whose relay it uses, endpoint, last handshake, bytes received and sent |
| `problems` | Situations that need attention, each with a time and a reason: this machine is not among the admitted members, desired state rejected, a member's admission material rejected, access rule set or advertised routes rejected, a device credential rejected, the DNS responder could not start (names-and-diagnostics.md section 2), data plane operation failed, trust store read or write failed (mesh.md section 4.2), the limits set on this machine could not be read (mesh.md section 12.2; listed until they are), a peer that is heard and has answered no key request for 30 seconds (mesh.md section 4.3; listed until it does). Those before the data plane belong to one desired state: they are discarded when the next desired state is accepted, and those that still exist are reported again on application (material that fails verification is reported on every application). A data plane failure while applying a desired state is retried until it succeeds (mesh.md section 15) and stays listed until then; other data plane failures, on one peer and redone by later ticks, are listed if one happened in the last 5 minutes. A trust store read or write failure stays listed until the next successful write; a served port that cannot be bound stays listed until it is forwarded or no longer served; on a smart gateway without nftables, a forwarding port that cannot be bound stays listed until it is bound or the machine advertises no routes (mesh.md section 10.2); a limit on open files below what the daemon's bounds hold at once, which only the hard limit the service manager sets can cause (architecture.md section 13.2), stays listed while the daemon runs |
| `events` | The mesh's 32 most recent events (path switches, hole punching, admission and rejection, and so on, the same as the events in the log), for investigating recent switches. The paths a pair tries while nothing comes from its peer (mesh.md section 7) are not among them: a machine that is off would fill the list |

For each peer:

| Field | Contents |
|---|---|
| `id`, `name` | Node ID and name |
| `mesh`, `edge`, `routes` | Mesh address; Edge address (with the `edge` role); the routes it advertises |
| `state` | `connected`: a packet from the peer was received in the last 30 seconds; `connecting`: no key agreed with it yet (mesh.md section 4.3), or sending to it and nothing received yet; `unreachable`: sending to it, something was received before, but nothing in the last 30 seconds; `idle`: no packets in either direction in the last 30 seconds. The end that decides the path probes it at least every 10 seconds (mesh.md section 7), so this appears on the other end, when the peer has stopped; `no_path`: the desired state has no connection with it (site.md section 6), so it is not a WireGuard peer (mesh.md section 4) |
| `path` | The current path: `kind` (`lan` / `direct` / `direct_obfs` / `relay` / `relay_obfs` / `relay_quic` / `relay_tls`), the relay it goes through, the endpoint in WireGuard, whether it was obtained by hole punching (`punched`), the time and reason of switching to it. The follower does not choose paths, and the path is judged from WireGuard's current endpoint: if it is one of the local candidates, the relay on this machine, or a relay's own address, its UDP or obfuscated port as the candidates in the desired state give them, the path is via that relay, otherwise it is direct. A relay sends to a `public` member from its own address, at the member's own obfuscated port when it offers one (mesh.md section 5.1), while the member's candidate for that relay over obfuscated UDP is the transport's loopback port, so the relay's own addresses are what tell such a path. The address alone does not say whether the peer's packets are obfuscated, since a peer that reaches this machine's obfuscated port sends from its WireGuard port; the data plane records for each peer the port its endpoint came in on (userspace.md section 4.1), and a direct path whose endpoint came in on the obfuscated port is `direct_obfs`. There is no switching time or reason |
| `rtt_ms`, `loss`, `jitter_ms` | Round-trip time of in-tunnel probes on the current path, loss rate and jitter over the last 10 probes (mesh.md section 7). Empty when this machine follows by roaming and does not probe; when both sides are `dial-only`, both ends measure |
| `last_handshake`, `key_agreed`, `last_received`, `rx_bytes`, `tx_bytes` | Time of the last completed WireGuard handshake; when the key in use was agreed (mesh.md section 4.3), or, for one kernel WireGuard kept across a restart of the mesh, when the mesh started, empty while there is none; time the last packet from the peer was received; bytes received and sent |
| `role` | This machine's role in the pair: `decider` (decides the path, sends probes) / `follower` (follows by roaming, mesh.md section 8.3); between `public` and `dial-only`, the `dial-only` side decides |
| `candidates` | Each candidate path on the decider: type, relay, address, round-trip time, loss rate, and `current` / `ok` / `failing` / `untested` / `blocked` (plain UDP recorded as blocked, obfuscation.md section 5); `chosen` on those the user chose (mesh.md section 8.6) |

Status contains no private keys, probe tokens, or any credential content other than signatures and certificate fingerprints (hard rule 10).

## 7. `nett status`

Output is in English, following architecture.md section 14.3. `nett top` shows the same status live, with traffic rates (top.md section 4).

### 7.1 Overview

```
$ nett status
node     mac (node_01JD7M3XQ4W8N2K5R9T6V3B7C1)
version  nett 0.2.0
mesh     100.88.0.4, fd00:88::4
network  dial-only, userspace WireGuard, port 53557
nat      cone, 198.51.100.7:53557
config   applied 3h ago, access rules v3

PEER      ADDRESS     STATE        PATH                RTT     LOSS  HANDSHAKE
edge-vps  100.88.0.1  connected    direct              9.4 ms  0%    41s ago
laptop    100.88.0.5  unreachable  relay vps-02 (tls)  -       -     2h ago
mac-app   100.88.0.3  no path      -                   -       -     -
vps-02    100.88.0.6  connected    direct              31 ms   <1%   12s ago
```

- The header is this machine, one item per line; items that do not apply are not shown (for example there is no `edge` line without the `edge` role, a `public` node has no `nat` line, and `refuses` appears with limits set on this machine);
- Peers are sorted by name; `PATH` shows the type and the relay it goes through, and a direct path obtained by hole punching is shown as `direct (punched)`, one to the peer's own obfuscated port as `direct (obfs)`, and paths through a relay over obfuscated UDP, QUIC or TLS as `relay <name> (obfs)`, `relay <name> (quic)` and `relay <name> (tls)`;
- For peers where this machine is the follower (for example the `dial-only` peers of a `public` node), `RTT` and `LOSS` are `-`: only the decider measures, and a line under the table names those peers, such as `laptop measures and chooses the path: its own nett status shows RTT and LOSS.`;
- When there are `problems`, they are listed at the end, one per line, with a relative time:

  ```
  PROBLEMS
  2m ago  desired state rejected, still using the previous one: listen port 41821 is one nett itself uses on this host: …
  ```

- When the system's time service does not keep the clock synchronized (mesh.md section 8.4), the header gets an extra line `clock  not synchronized`; when this machine is not among the admitted members, the `mesh` line reads `not admitted`;

- Round-trip times under 10 milliseconds keep one decimal place and the rest are rounded to integers; loss rates are rounded to integers, and shown as `<1%` when below 1% but not 0; byte counts use decimal units (`13.2 MB`); relative times are written as `41s ago`, `5m ago`, `2h ago`, `3d ago`;
- When output is not a terminal it is the same, not truncated and without color.

### 7.2 One peer

```
$ nett status edge-vps
peer       edge-vps (node_01JC4QK2ZB8X5R3N9T7V6W2Y1H)
mesh       100.88.0.1, fd00:88::1
edge       100.88.0.2, fd00:88::2
state      connected
path       direct 203.0.113.10:41820, since 2h ago (better path type)
quality    rtt 9.4 ms, loss 0%, jitter 0.3 ms
handshake  41s ago
key        X25519 and ML-KEM-768, agreed 42s ago
received   1s ago
traffic    13.2 MB in, 10.1 MB out
role       decider

CANDIDATE     ADDRESS              RTT     LOSS  STATE
direct        203.0.113.10:41820   9.4 ms  0%    current
relay vps-02  198.51.100.20:41822  12 ms   0%    ok

EVENTS
2h ago  path switched to direct 203.0.113.10:41820 (better path type)
2h ago  path switched to relay 198.51.100.20:41822 (unreachable)
```

The argument is the peer's name or node ID; if not found, it reports an error and lists the existing peers. Events are listed newest first, only those related to this peer; paths in events are the same as in the log and are written as addresses. When this machine is the follower there is no `quality`, no candidate paths and no switch reason, and the `role` line reads `follower (edge-vps measures and chooses the path)`.

### 7.3 `--json` and exit codes

- `--json` outputs the whole status the daemon replied with (section 6), with field names and versions kept stable per section 4; used together with a peer name, it outputs only that peer;
- Exit codes: 0 when status was obtained, even if some peers are unreachable; 1 when the nett daemon cannot be reached, permissions are insufficient, or the peer is not found. Errors are written to standard error:

  ```
  nett: the nett service is not running (no socket at /run/nett/mesh.sock)
  nett: the nett service is not running (/run/nett/mesh.sock does not accept connections)
  nett: permission denied for /run/nett/mesh.sock; run with sudo
  ```

  The last one comes from `nett reload` run as an ordinary user.

## 8. Implementation and resources

- The daemon has one more thread that accepts connections and handles them one at a time: it reads the request, sends a query to the runtime's background thread (through an existing bounded queue), the background thread builds a snapshot from the engine, the path selection state and the data plane's peer statistics and hands it back, and then it is written back to the client. When the queue is full, or no snapshot can be delivered within 2 seconds (for example the desired state is being applied), the reply is `busy`; reads and writes each have a 1-second timeout. After replying it first closes the write direction, then discards input from the other side that was not read (at most 64 KiB): when closing with unread data, Linux sends a reset to the other side, which may then be unable to read the reply;
- The thread that accepts connections checks every 500 milliseconds whether it should exit, without depending on the socket file still being there (exit does not hang when the file has been deleted);
- The event ring buffer holds 32 entries; `problems` holds one entry each for the desired state and the access rule set, and at most 32 each for members and advertised routes (hard rule 14); a reply is at most 4 MiB, and `nett status` reads no more than that;
- The thread that accepts connections uses a 256 KiB stack (only the pages actually used are resident); the extra memory when idle targets within 100 KB, measured on Linux (RSS, PSS) and macOS (RSS, `footprint`);
- `nett status` is read-only and does not change any state of the daemon;
- `reload` is handed over a bounded channel to the party that reads the desired state, going the same way as `SIGHUP`: read the file, validate, hand to the background thread; after applying, the background thread hands the result back. At most 4 `reload` requests are in progress at once, and the rest get `busy`.

## 9. Verification

| Level | Contents |
|---|---|
| Unit tests | Snapshot generation (the various peer states and paths, follower without probe data, peer without a path); no private keys or probe tokens in the serialized result; request validation (too long, not JSON, wrong version, unknown query, timeout); the results of `reload` (accepted with problems listed, whole document rejected, `busy`) and how the party that reads the desired state handles them; `nett status` layout (units, precision, relative times, missing fields, `problems`), comparing the output against fixed status documents |
| Lab scenarios | In the admission scenario (`admission`, which CI runs on all three topologies), each member's `nett status --json` lists the other members and their names, a pair that has just connected has state `connected` and a path, and the negative case is listed as `member_rejected` on the first member; the same is readable on userspace members. When reloading a desired state that carries only lower-version material, `nett reload` reports `applied` and lists this rejection, and peers already in effect stay unchanged. The state attached to a failed scenario includes each member's status (there is no `wg show` on userspace members) |
| Real machines | Run `nett status` on edge-vps (kernel WireGuard), the Mac native member (userspace) and a container (design/container.md), and compare with `wg show` and the logs; as an ordinary user `nett status` answers and `nett reload` is refused |
| Resources | The memory target in section 8 |
