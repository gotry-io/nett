# 0042. QUIC relay transport over UDP 443

- Status: accepted
- Date: 2026-12-30

## Context

On networks that block arbitrary high UDP ports (for example enterprise Wi-Fi, campus firewalls and strict cloud security groups) while permitting port 443 on both UDP and TCP, plain UDP and obfuscated UDP relay candidates fail, forcing traffic onto the TCP/TLS WebSocket fallback (`RelayTls`, design/mesh.md section 5.3). Carrying WireGuard over TCP suffers from TCP-over-TCP head-of-line blocking whenever the outer path loses packets.

The M2 roadmap specifies a QUIC transport over UDP 443 so members on UDP-443-only networks keep a datagram path without TCP-over-TCP degradation, while retaining `RelayTls` when all UDP is blocked.

What comparable products do:

- **Tailscale** (v1.106.7): has no QUIC relay; when direct UDP and Peer Relays fail, traffic falls back to DERP over TCP/TLS 443 (HTTP Upgrade);
- **NetBird** (v0.85.2, `shared/relay/client/dialer/quic`): serves both WebSocket (`443/tcp`) and QUIC (`443/udp`, `quic-go` RFC 9221 unreliable datagrams) on its relay and races both from the client. Default small QUIC initial MTU (`1232`) has caused `DatagramTooLargeError` for full-sized tunnel packets, and L7 reverse proxies cannot forward raw QUIC UDP;
- **Mullvad** (2025.9+, `mullvad-masque-proxy`): tunnels WireGuard inside HTTP/3 MASQUE (RFC 9298 `CONNECT-UDP`) over `quinn`. Adding a full HTTP/3 stack increases binary size and per-connection state, and requires a domain SNI that SNI-based QUIC filters can match.

## Decision

- **Protocol (`quinn` + RFC 9221 unreliable `DATAGRAM`)**:
  - Client (`nett-transport`) and server (`nett-relay`) use `quinn` (`default-features = false, features = ["runtime-tokio", "rustls-ring"]`, MIT OR Apache-2.0) over the workspace's existing `rustls` + `ring` crypto stack, reusing the pinned Ed25519 self-signed certificate and SHA-256 fingerprint verification (hard rule 11);
  - Handshakes advertise ALPN `h3` so middleboxes inspecting QUIC Initial packets see standard HTTP/3 ALPN, connect by IP with no SNI (avoiding SNI-based QUIC filtering and requiring no domain), and disable QUIC streams (`max_concurrent_bidi_streams = 0`, `max_concurrent_uni_streams = 0`) so all tunnel packets and relay probes travel as unreliable RFC 9221 `DATAGRAM` frames with zero head-of-line blocking and minimal per-connection state;
  - A connection carries traffic only while one datagram takes a full-size packet: 1312 bytes, the WireGuard message around a packet of the mesh interface's MTU (a key request is at most 1284, design/mesh.md section 4.3). It starts from the 1200-byte packets every QUIC path takes, and quinn's path MTU discovery (RFC 8899) measures what this one takes; each end waits for that before it uses the connection, within its time limit for connecting. When the path gets narrower under a connection, the end that finds a full-size packet no longer fits closes it. The mesh then finds no answer over QUIC and uses `RelayTls`, where TCP fits the packets to the path. Small probes would pass on such a path and keep it chosen while nothing larger arrives, so their answers alone do not decide;
- **Process boundary (ADR 0032, hard rules 1 and 2)**:
  - The public `UDP 443` QUIC listener runs inside the low-privilege `nett-relay` process beside the `TCP 443` TLS listener, sharing its existing `CAP_NET_BIND_SERVICE`, `LoadCredential` certificate, total connection limit (`1024`), unauthenticated limit (`64`), and loopback `handoff` UDP protocol to the relay in `nett daemon`. Connections therefore survive `nett daemon` restarts and upgrades, and the privileged daemon never parses public QUIC or TLS 1.3 frames;
  - A connection request is one datagram whose source address may be forged, so it takes no place: nett-relay answers it with a Retry packet (RFC 9000 section 8.1) and keeps nothing until the token comes back from that address, as TCP's handshake does for the TLS entry. Otherwise 64 forged datagrams would hold every unauthenticated place of both entries. Connecting takes one round trip more;
  - The client side runs inside `nett-transport` in the nett daemon, using mesh-allocated loopback ports starting at `41880`, guarded against roaming pull-back when inactive just like `RelayTls` and `RelayObfs`;
- **Configuration and reverse-proxy coexistence**:
  - Opt-in per relay via `nett site relay <machine> --quic [--quic-port 443]` (`quic_port: Option<u16>` on `RelayRole`), and a release before 0.21 refuses a desired state with a QUIC port or path: the command asks the Hub which release each machine runs and changes nothing while one is older;
  - Because stock reverse proxies such as Caddy bind `UDP 443` for websites by default and do not proxy raw QUIC datagrams, `--domain` (reverse-proxied TLS) does not enable QUIC implicitly; operators enable `--quic` only when `nett-relay` can bind the chosen UDP port directly, always verifying by the relay's pinned certificate fingerprint;
- **Path ranking and candidate cap**:
  - Ranking from best to worst: `Lan` > `DirectObfs` > `Direct` > `RelayObfs` > `Relay` > `RelayQuic` > `RelayTls` (`QUIC_PENALTY_MS = 15.0` on top of `RELAY_PENALTY_MS = 10.0`, vs `TLS_PENALTY_MS = 20.0`);
  - `MAX_CANDIDATES` increases from `6` to `8`, reserving at least one `RelayQuic` candidate and at least one `RelayTls` candidate when relays offer them so high-port UDP candidates never crowd out either port-443 fallback;
- **Resource bounds (hard rule 14)**:
  - Each way of a connection holds 32 full-size packets, as many as the send queue of a `RelayTls` connection, and a newer packet pushes out the oldest; zero streams are permitted; connection requests not yet taken are bounded at 64 with 16 KiB each, where quinn's defaults are 65,536 and 100 MB in all; and `nett-relay` shares its `1024` open / `64` unauthenticated bounds across TCP and QUIC;
  - The member sends a keepalive every 25 s, and either end drops a connection on which nothing came for 75 s. The member closes one on which nothing at all came for 15 s after a probe. nett-relay's QUIC stack acknowledges each probe itself, so a relay whose daemon restarts, or a lost answer, closes no connection, as the WebSocket ping does for `RelayTls`.

## Rationale

- Eliminates TCP-over-TCP degradation on UDP-443-only lossy networks while preserving WireGuard as the session layer (ADR 0007) and keeping zero-SNI, fingerprint-pinned authentication;
- Keeping QUIC termination in `nett-relay` avoids exposing a complex QUIC/TLS 1.3 parser in the root daemon, needs zero new systemd capabilities or services, and reuses the tested loopback hand-off and restart-survival path;
- Direct RFC 9221 datagrams avoid pulling experimental `h3` crates and per-connection QPACK tables into the 5 MiB `nett-relay` idle budget.

## Alternatives considered

- **Full HTTP/3 MASQUE (RFC 9298 `CONNECT-UDP`)**: adds `h3` dependencies and per-connection HTTP/3 state, still cannot pass through stock Caddy `reverse_proxy`, and is indistinguishable on the wire from ALPN `h3` QUIC datagrams once encrypted;
- **Running the QUIC server inside `nett daemon`**: saves one loopback hop on the relay, but puts a public TLS 1.3 + QUIC parser in the privileged process that holds the mesh private key, violating ADR 0032 and hard rule 2;
- **Starting at a large packet size (`initial_mtu = 1444`, `min_mtu = 1400`)**: saves the discovery's round trips, but assumes the path instead of measuring it. On a path that takes less, the handshake and every small packet still pass, so nothing fails while full-size packets vanish; in the lab, with a path MTU of 1300, a transfer got no byte through in either direction and the pair stayed on QUIC;
- **Using a connection before its packet size is known**: saves the same round trips, but drops full-size packets until the discovery is done.

## Consequences

- Adds `quinn` (`runtime-tokio`, `rustls-ring`, MIT OR Apache-2.0) to `Cargo.toml` (already planned in `docs/architecture.md` section 10). Measured with the static release build (aarch64, `nett-lab run resources`, 60 s idle after 128 MiB over each path), against the build before it: the program grows from 6.56 to 7.16 MB; nett-relay holds 1.0 MiB of private memory where it held 0.5, and 0.9 on a relay without QUIC; a member's daemon 1.0 where it held 0.8; all four nett processes of the lab 8.6 MiB of PSS where they held 7.5. A relay's machine, with both processes, comes closest to the 10 MB of hard rule 14;
- quinn sets aside 32 receive slots of 94 KB on Linux and keeps every page a burst wrote to, 3 MB per socket. A socket of nett offers it 2, which carries as much in the lab;
- On a line of 100 Mbit/s with 2% loss each way, TCP through the tunnel gets about the same over QUIC and over TLS (42-84 and 43-87 Mbit/s, round trip about 1 ms), and 99% of round trips take up to 1.9 ms over QUIC and 161 ms over TLS, where a lost segment holds back every packet after it. Without loss one connection gets 0.9 Gbit/s each way over QUIC, and 2.3 one way and 0.7 the other over TLS; at 200 Mbit/s the lab's machines spend 1.24 processors on QUIC and 1.08 on TLS;
- Relays enabling `--quic` open `443/udp` in their firewall/security group alongside `443/tcp`;
- Members on UDP-443-only networks automatically select `RelayQuic` over `RelayTls` and fall back to `RelayTls` if `443/udp` is also blocked.
