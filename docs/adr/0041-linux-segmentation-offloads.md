# 0041. Linux segmentation offloads for the userspace data plane and relay

- Status: accepted
- Date: 2026-12-30

## Context

On Linux, the userspace data plane (`nett-mesh`) runs whenever a machine offers an obfuscated port (ADR 0031) or runs on a kernel without WireGuard, such as Synology DSM (design/userspace.md). The relay (`nett-relay`) forwards UDP and obfuscated UDP datagrams inside the nett daemon (ADR 0032).

Even with `recvmmsg` and `sendmmsg` on UDP sockets, packet-at-a-time TUN I/O and unsegmented UDP sends leave most of the CPU time in kernel crossings rather than cryptography:

- On the outbound path, the kernel TCP stack segments a 64 KiB stream write into roughly 52 MTU-sized packets, each crossing `/dev/net/tun` in its own `read()` call and traversing the UDP/IP stack as an individual datagram;
- On the inbound path, decrypted TCP packets cross `/dev/net/tun` one `write()` per packet, each allocating a kernel socket buffer, passing through netfilter and acquiring the receiving TCP socket lock separately;
- On a relay, `nett-relay` previously received and forwarded one UDP datagram per system call on Linux instead of using batched receive/send and kernel UDP segmentation.

What comparable products do:

- **Tailscale** (v1.104.7, `net/batching/conn_linux.go`, and its `wireguard-go` at `9e0ab45c16ca`, `tun/offload_linux.go`, `tun/tcp_gro_linux.go`, `conn/bind_std.go`): enables `IFF_VNET_HDR` with `TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6` on Linux TUN to accept TCP GSO super-packets from the kernel and coalesce incoming TCP segments in userspace before writing to TUN, and pairs it with `UDP_GRO` on receive and `UDP_SEGMENT` (UDP GSO) on send, falling back automatically when a kernel or driver refuses an offload;
- **Mullvad GotaTun** (v0.10.2, `src/udp/socket/linux.rs`): enables `UDP_GRO` on Linux UDP sockets with `recvmmsg` and `sendmmsg`. Its default receive pool preallocates `100 * 64 * 4096` bytes (~26 MiB), which exceeds nett's idle private memory budget (hard rule 14: daemon ≤ 8 MiB, machine total PSS ≤ 10 MiB).

## Decision

- **Linux TUN `IFF_VNET_HDR` with TCP GSO/GRO**: when opening `/dev/net/tun` on Linux, `nett-mesh` requests `IFF_TUN | IFF_NO_PI | IFF_VNET_HDR` and enables `TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6` via `TUNSETOFFLOAD`. If the kernel rejects `IFF_VNET_HDR` or `TUNSETOFFLOAD` (older kernels), creation falls back to `IFF_TUN | IFF_NO_PI` with no behavioral change.
  - On TUN reads, the userspace data plane finishes partial checksums (`VIRTIO_NET_HDR_F_NEEDS_CSUM`) and segments IPv4/IPv6 TCP GSO super-packets (`VIRTIO_NET_HDR_GSO_TCPV4`, `VIRTIO_NET_HDR_GSO_TCPV6`) in pure safe Rust before passing each MTU-sized IP packet through peer selection, filtering and encryption;
  - On TUN writes within a single wakeup, the userspace data plane verifies IPv4/TCP checksums of eligible in-order TCP segments and coalesces up to 64 contiguous segments of the same flow (bounded to a fixed flow table, flushed at the end of every wakeup with zero cross-wakeup delay) into one `virtio_net_hdr` GSO write. Its TCP checksum field holds the pseudo-header sum over the whole TCP length, from which Linux computes each segment's when it splits the frame to forward it (`tcp_gso_segment`, v6.12), as wireguard-go writes it; single non-coalesced packets are written with a zero `virtio_net_hdr` via `writev` without extra copying;
- **Linux UDP GRO and UDP GSO (`UDP_SEGMENT`)**:
  - Underlay UDP sockets in the userspace data plane and the relay attempt `setsockopt(SOL_UDP, UDP_GRO, 1)` on Linux. When active, batched receive parses `UDP_GRO` control messages and slices each coalesced buffer by its reported segment size;
  - Batched UDP send groups consecutive datagrams addressed to the same destination with uniform segment length (up to 64 segments and 65,000 bytes) into a single scatter-gather `sendmsg` carrying a `UDP_SEGMENT` control message. Before its first send a socket asks the kernel whether it knows the option (`getsockopt`), as wireguard-go does (`conn/features_linux.go`): one before Linux 4.18, such as Synology DSM's 4.4, ignores the control message and sends the run as one large datagram without an error. `EIO`, which a network card without transmit checksums causes, ends segmentation on that socket, as in wireguard-go (`conn/errors_linux.go`); any other error is about one destination, such as a path narrower than a segment, and only that run goes out with `sendmmsg`;
- **Fair turns**: a forwarding loop on the nett daemon's runtime lets other tasks run after every 32 datagrams, and the loops that feed a relay connection's queue after every batch, so a flood on one socket stops nothing else and a burst longer than the queue is not lost while the connection takes it;
- **Bounded memory**: GRO receive slabs use a small fixed slot count (`8` slots of 65,536 bytes = 512 KiB in the data plane, `4` slots = 256 KiB per relay socket), allocated only when `UDP_GRO` is enabled on the socket. What a burst took, received and waiting to go out, goes back to the system within seconds, keeping idle private memory and total PSS well within hard rule 14;
- **Safe Rust isolation**: all `virtio_net_hdr` parsing, checksum computation, TCP GSO segmentation and TCP GRO coalescing live in safe Rust (`nett-mesh/src/userspace/offload.rs`), unit-tested on all platforms. Raw `ioctl`, `setsockopt`, `recvmmsg` and `sendmsg` calls stay isolated in the existing Linux syscall modules (`linux/sys.rs` and `udp_batch.rs`).

## Rationale

- **Zero wire-protocol change**: segmentation and coalescing happen strictly between the local Linux kernel and the local `nett` process. Peers running kernel WireGuard, macOS, earlier `nett` versions, or plain WireGuard devices interoperate without negotiation;
- **Zero new dependencies**: uses Linux kernel interfaces already exposed through `libc` and `rustix`;
- **Netfilter compatibility**: Linux `tun_get_user` constructs standard GSO socket buffers (`CHECKSUM_PARTIAL`), which pass through nett's existing `nftables` access, Edge NAT and forwarding tables on `nett0` identically to NIC GRO frames;
- **Zero added latency**: TCP GRO coalesces only packets already decrypted in the same event-loop wakeup and flushes immediately before returning to `poll()`.

## Alternatives considered

- **UDP fragmentation/GSO on TUN (`TUN_F_USO4`/`TUN_F_USO6`)**: requires Linux ≥ 6.2; TCP GSO/GRO (`TUN_F_TSO4`/`TUN_F_TSO6`) works on every Linux kernel since 2.6.32 while UDP socket GSO/GRO already accelerates all WireGuard and obfuscated UDP traffic regardless of inner protocol. TUN USO can be added later under the same capability probe if needed;
- **AF_XDP or eBPF data path**: requires `CAP_BPF`/`CAP_SYS_ADMIN` (conflicting with the systemd service sandbox), NIC driver support, and cannot run ChaCha20-Poly1305 obfuscation in eBPF (ADR 0031);
- **Large preallocated GRO pools (as in GotaTun)**: allocates tens of megabytes of anonymous memory per socket, violating hard rule 14 (`daemon ≤ 8 MiB`, `MemoryMax=64M`).

## Consequences

- Higher single-stream and multi-stream throughput and lower CPU usage per megabit on Linux for the userspace data plane, obfuscated UDP paths and the relay;
- Every offload is capability-probed with automatic fallback, so older kernels (including Synology DSM) continue working unchanged;
- While a socket carries a burst, private memory increases by at most ~256–512 KiB for receiving and as much for sending each way, and goes back after it, so idle memory stays far below the 8 MiB daemon and 10 MiB total PSS limits (verified by `nett-lab run resources`).
