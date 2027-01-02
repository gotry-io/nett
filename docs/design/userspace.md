# Userspace Data Plane and the macOS Native Member

- Status: draft
- Phase: M1, after local signing (roadmap M1, ADR 0018)

## 1. Goal

A Mac joins the mesh as a native member: it has its own mesh address, other members reach native services on the Mac according to the access rules, and the Mac can also reach the mesh. When Edge forwards origin traffic to a service on the Mac that listens on a wildcard address, the service sees the Edge address as the source, not a loopback address (hard rule 7).

The userspace data plane is platform-independent: DSM and older-kernel Linux use the same implementation and only swap the TUN and interface-configuration backend (ADR 0018). A Linux machine that offers an obfuscated port runs it too, since only a data plane that holds the WireGuard socket can open obfuscated datagrams before WireGuard (ADR 0031).

## 2. Scope

| Included | Not included |
|---|---|
| Userspace data plane: WireGuard sessions, peer selection by `AllowedIPs` with source validation, in-process stateful filtering, demultiplexing on the WireGuard port | DNS and `/etc/resolver` (done together with hostnames and DNS) |
| macOS backend: utun, addresses, routes, binding outbound sockets to the physical interface, network changes; forwarding to the routes a Mac advertises (mesh.md section 10.2) | The Edge role on macOS |
| Linux TUN backend: the data plane on Linux when the kernel has no WireGuard (Synology DSM, older kernels; dsm.md section 5) or the machine offers an obfuscated port, with the kernel's netfilter where the kernel has WireGuard (section 4.2), TCP/UDP segmentation offloads (`IFF_VNET_HDR`, `UDP_GRO`, `UDP_SEGMENT`; ADR 0041), and in lab scenarios and CI to verify the userspace data plane | Service management on DSM (dsm.md section 6) |
| launchd operation (installation is in design/release.md section 4); macOS nodes in local signing | Dedicated optimization for laptop sleep and frequent network switching (basic network-change handling is in section 6.4) |
| Measured coexistence with proxy-type VPN apps (Surge enhanced mode) | |

Candidate paths are the same as in local signing (local-signing.md).

## 3. WireGuard implementation

| Candidate | License | Status | Fit with this project | Verdict |
|---|---|---|---|---|
| gotatun (Mullvad) | MPL-2.0 | 21 releases in 2026; third-party audit completed in February 2026; Mullvad uses it on Android, macOS, iOS and desktop platforms | `noise::Tunn` can be used on its own, without its socket and TUN layers; `tokio`, `futures` and `eyre` are always compiled in; the timer advances every 250 ms; up to 256 packets are buffered per peer before the handshake completes | Adopted |
| sanstun (Firezone) | Apache-2.0 (0.1.0 on crates.io is marked BSD-3-Clause) | 0.1.0 released 2026-10-30, interface still has incompatible changes, not audited, maintained mainly by one person | Does no I/O (including time and randomness); timers advance by deadline; no internal packet buffering; fewest dependencies | Re-evaluate before M3 (section 9) |
| boringtun (Cloudflare) | BSD-3-Clause | Maintenance only; fixes on other branches are not merged | | Not used |
| neptun (Nord) | BSD-3-Clause | Published only as git tags | | Not used |

Usage:

- Imported with `default-features = false, features = ["ring"]`: only the `noise` layer is used, not its `device`, `socket` or `tun`; AEAD uses the project's existing ring, and aws-lc is not introduced;
- The session layer is wrapped behind a `Session` trait (encryption, decryption, timers, handshake state); the rest of the data plane does not use gotatun types directly, so replacing the implementation changes one module;
- When it is introduced, report binary size (`cargo bloat`) and idle memory on macOS and Linux.

## 4. Data plane structure

The core of the mesh (engine, path layer, probing) is unchanged and operates the data plane through the `DataPlane` interface. The userspace implementation gets its TUN and interface configuration from the platform backend.

- **Data plane thread**: uses `poll` to wait on the TUN, the WireGuard port socket, the obfuscated port socket, the control queue and, on a smart gateway without nftables, the sockets of the UDP flows it forwards (mesh.md section 10.2) at the same time. Sessions, the peer table, the connection table and the UDP flows belong to this thread alone and take no locks; the table of forwarded TCP connections is shared with the forwarder, which reads it as it accepts each connection;
- **Batches and offloads on Linux (ADR 0041)**: on Linux the TUN opens with `IFF_VNET_HDR` and `TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6` (falling back to plain `IFF_NO_PI` on kernels without it), segmenting outbound TCP GSO frames before encryption and coalescing in-order inbound TCP segments per wakeup before writing to TUN. UDP sockets enable `UDP_GRO` where the kernel supports it, receive in batches with `recvmmsg`, and send uniform same-destination bursts via scatter-gather `UDP_SEGMENT` (`sendmsg`) where the kernel knows it, and everything else with `sendmmsg` (64 per call, in order). Tailscale uses the same combination on Linux (v1.104.7, `net/batching/conn_linux.go` and `wireguard-go` `tun/offload_linux.go`). macOS has no public batch interface, and reads and writes one datagram at a time;
- **Control**: the engine thread sends commands to the data plane thread through a bounded queue (sync peers, change endpoint, re-handshake, replace filter rules, set the obfuscated ports, read statistics) and waits for the reply with a timeout; the `DataPlane` methods keep synchronous semantics;
- **Timing**: the data plane thread advances the session timers every 250 ms;
- **Inbound**: UDP → demultiplex (section 4.1) → decrypt → validate the inner packet (IP version, length) → the source address must be within that peer's `AllowedIPs` → filter (section 5) → write to the TUN. A packet that fails any step is dropped without a response;
- **Outbound**: TUN → longest-prefix match of the destination address against peers, drop if there is no peer → record the connection (section 5) → encrypt → send from the WireGuard port to the peer's current endpoint;
- **This machine's own mesh address**: macOS routes the address of a point-to-point interface into it, so a packet a local program sends to this machine's own mesh address (the system resolver asking the DNS responder, a local client of a service on the mesh address) arrives on the TUN, and the system leaves its TCP or UDP checksum unfilled, as for the loopback path it would otherwise take. The data plane fills in the checksum and writes the packet back into the TUN, and the system delivers it locally. A DNS query among them (UDP port 53) is answered by the data plane itself from the responder's name table (names-and-diagnostics.md section 2), with the reply written into the TUN: on macOS a datagram handed back to the daemon's own socket was dropped before reaching it, while other programs received theirs. No filter applies to either: both ends are this machine, and only the local system writes into the TUN (a peer's packet with this machine's address as its source fails source validation);
- **endpoint**: same as kernel WireGuard. An authenticated packet from a new address updates the endpoint (roaming), and the path layer corrects it (mesh.md section 8.3); `set_endpoint` changes only the endpoint and leaves the session unaffected; `rehandshake` discards the session and the next packet triggers a new handshake, and `rehandshake_restarted` does so for a peer that restarted, where the peer is, only while the latest handshake is from before its start (mesh.md section 8.4);
- **Limits**: the control queue, the connection table and a smart gateway's forwarded connections and UDP flows have limits set by named constants; packets buffered before the handshake completes are limited by the session layer (256 per peer);
- **Receive buffer**: every socket that carries tunnel traffic asks for a 1 MiB receive buffer (Linux doubles the value for its bookkeeping): the WireGuard port socket and the obfuscated port socket, the loopback ports of the TLS and obfuscated transports and the obfuscated transport's socket to the relay (mesh.md section 5.3, obfuscation.md section 2), and the relay's sockets (mesh.md section 5.1). The system default, about 200 KiB on Linux, holds less than 2 ms of traffic at gigabit rates, so a short scheduling delay of the data plane thread drops packets, and TCP inside the tunnel reads the loss as congestion. On Linux the daemon has `CAP_NET_ADMIN` and sets it with `SO_RCVBUFFORCE`, past the system limit `net.core.rmem_max`; a process without that capability gets at most the limit. The send buffer keeps the default: when the uplink is slower, a full send buffer drops packets at the sender instead of queuing them;
- **Process exit**: on macOS a utun belongs to the process that created it, so the interface is deleted when the process exits and connections through the mesh are interrupted. After the service manager restarts the process, it recovers from the locally saved configuration (architecture.md section 12).

### 4.1 Demultiplexing on the WireGuard port

The nett daemon itself holds the WireGuard port socket and demultiplexes both receiving and sending in-process:

- A first byte of 1-4 is a WireGuard message and goes to the session layer; a cookie reply also notifies the engine (mesh.md section 8.4);
- Probe messages have a type byte different from WireGuard's (mesh.md section 7.2) and go to the engine for authentication;
- All other packets are dropped without a response (hard rule 2);
- **Handshake limits**: anyone who knows this machine's public key can construct a handshake message that passes the `mac1` check, and processing each one (cryptography, cookie reply, system calls) costs far more than receiving it. Before entering the session layer, handshake messages (types 1 and 2) are limited per source IP: 128 per second per source, 2048 per second across all sources, and at most 4096 entries in the source table; anything over the limit is dropped without a response. A flood therefore costs one receive and one table lookup, and cannot crowd out other peers' handshakes or the data of established sessions. The session layer's own load protection still applies: when one source initiates more than 100 handshakes per second, it replies with a cookie and requires a retry carrying `mac2`;
- Direct probes and probes of UDP relays are sent from the same socket, with the same source port as WireGuard's own packets and through the same NAT mapping. The engine hands them to the data plane thread through a bounded queue, and the thread sends each from the port it belongs to, wrapped where it goes to an obfuscated port, so the keys stay in that thread. The raw socket and nftables copy required by the Linux kernel backend are not needed on userspace platforms;
- Packets from the idle TLS loopback port (mesh.md section 5.3) are dropped during demultiplexing;
- In-tunnel probes are the same as on Linux: the daemon listens on the probe port of the local mesh address, with the socket bound to the mesh interface;
- **The obfuscated port** (obfuscation.md section 2): each datagram on it is opened with this machine's obfuscation key, and a datagram on the WireGuard port from a peer's obfuscated port, the endpoint of an obfuscated candidate, is opened with that peer's key. What does not open is dropped without a response; what opens is demultiplexed as above, with the handshake limits applied to the obfuscated port's sources as to the WireGuard port's. A peer's endpoint records which port its packets came through only once WireGuard has authenticated one of them, so a forged source address cannot turn the replies to a peer into obfuscated ones or plain ones. What goes to a peer whose endpoint came through the obfuscated port is wrapped with this machine's key and sent from that port; what goes to a peer's obfuscated port is wrapped with that peer's key and sent from the WireGuard port.

### 4.2 Linux: the kernel's netfilter, and the choice of data plane

- **The choice**: Linux runs kernel WireGuard when the kernel has it, unless the desired state gives this machine an obfuscated port; a kernel without WireGuard (DSM, older kernels) gets the userspace data plane. The daemon chooses at start-up from the desired state it saved. A new desired state that changes the choice is saved and the daemon exits, and the service manager starts it again on the other data plane, as after an upgrade (release.md section 7): the userspace data plane first deletes the kernel's `nett0`, and kernel WireGuard finds the TUN gone with the process. Connections through the mesh pause for that restart, and for every later restart and upgrade while the machine is on the userspace data plane (section 4, process exit);
- **Netfilter**: where the kernel has WireGuard, which nett takes as the sign that it can hold nftables tables, the userspace data plane on Linux applies the kernel data plane's nftables tables, which match the mesh interface by its name `nett0`, to its TUN: the filter, Edge source address translation and anti-spoofing, and forwarding to advertised routes (mesh.md sections 10 to 12, hard rules 6 and 7). The filter is in place before the first peer is added, and a failed update keeps denying, as on kernel WireGuard. The in-process filter (section 5) then stays off, so one filter applies. Probes on the WireGuard port are demultiplexed in-process (section 4.1), so the kernel data plane's raw socket and copy rule are not installed. Tailscale does the same on Linux: userspace wireguard-go on a TUN, with subnet routes' source address translation and stateful filtering in netfilter (v1.104.7, `wgengine/router/osrouter/router_linux.go`);
- **On a Linux kernel without WireGuard** (DSM, older kernels), which counts as one without nftables: the in-process filter applies, and a smart gateway forwards connections instead of packets (mesh.md section 10.2). The Edge needs nftables and is not available there. An obfuscated port works on this data plane as on the other, but no lab scenario covers the two together.

## 5. In-process filtering

On macOS and on a Linux kernel without WireGuard, the data plane filters in-process; elsewhere on Linux the kernel's netfilter filters (section 4.2). It uses the same `FilterSpec` as Linux (mesh.md section 12): rules apply only to new connections arriving from the tunnel, anything not allowed by a rule is rejected (ADR 0023), and packets of established connections and related packets are allowed directly. IPv4 and IPv6 are handled the same way. This section covers traffic addressed to this machine; a smart gateway without nftables filters the connections it forwards the same way, on their original destination (mesh.md section 10.2).

**To a device** (devices.md section 5) the same rules apply to what this machine sends, by the table below with the directions exchanged: a new connection needs a rule, and the answers to the device's own connections pass.

| Protocol | New connection | Allowed directly |
|---|---|---|
| TCP | A packet with SYN and without ACK, matched against the rules | Other TCP packets: those not belonging to any connection are dropped or reset by the local stack and cannot be used to establish a connection |
| UDP | A packet not belonging to any entry in the connection table, matched against the rules | Reply packets of flows this machine has sent (same addresses and ports at both ends) |
| ICMP | Echo request, matched against the rules | Replies to echo requests this machine has sent; ICMP errors (unreachable, time exceeded, packet too big) whose embedded header has this machine's mesh address as the source |
| Other | Matched against the rules | |
| Fragments | The first fragment is matched by its protocol | Subsequent fragments: without the first fragment the receiver cannot reassemble them |

- **Connection table**: records only UDP flows and ICMP echoes that this machine sent through the tunnel, and the UDP flows a device opened to it, and expires entries after 2 minutes of idleness; the number of entries has a limit (named constant), and when full the least recently used entry is evicted. For an evicted flow, reply packets are matched against the rules again and may be rejected, but are never widened;
- **Reject on failure**: when the data plane starts, the filter rules deny everything, so all new connections are dropped until the engine installs the first rule set; replacing rules completes in one step on the data plane thread with no intermediate state (hard rule 6).

## 6. macOS backend

### 6.1 utun, addresses and routes

- **Creation**: a `PF_SYSTEM` control socket connects to `com.apple.net.utun_control`, and the system assigns the number (`utunN`). The interface name is not the fixed `nett0`; the daemon reads the actual name after creation and writes it to logs and events. Each packet is preceded by a 4-byte address family header;
- **Address**: the IPv4 mesh address is configured point-to-point (both the local and the remote end are its own mesh address); the IPv6 mesh address has prefix length 128; MTU 1280 (mesh.md section 4);
- **Routes**: the mesh prefixes (IPv4 and IPv6) and the routes advertised by other members are added to the utun through a routing socket (`PF_ROUTE`) and disappear when the interface is deleted;
- **System calls only**: `ifconfig` and `route` are not called (hard rule 1: the mesh does not execute external commands). System calls are concentrated in one module, and `unsafe` is allowed only in that module, with the reason commented at each use;
- The in-tunnel probe socket is bound to the utun with `IP_BOUND_IF`, corresponding to `SO_BINDTODEVICE` on Linux.

### 6.2 Coexistence with proxy-type VPN apps

The enhanced mode of a proxy app (for example Surge) creates its own utun and takes over the default route and DNS.

- Sockets sent to the underlying network (the WireGuard port, which also carries the probes, and the TLS connections to relays) are bound with `IP_BOUND_IF` and `IPV6_BOUND_IF` to the physical interface that carries the default route (tunnel interfaces such as utun do not count); the TLS connections take that interface with the transport configuration and connect again when it changes. This keeps WireGuard and probe packets out of the proxy app's TUN: the path layer measures the real network and is not affected by policies such as the proxy app's "reject when UDP cannot be proxied". Tailscale does the same on macOS;
- The routes for the mesh prefixes are more specific than the proxy app's default route, so traffic to the mesh enters nett's utun. If the proxy app also lists the mesh prefixes in its own routes, the mesh prefixes must be excluded in its configuration. [Troubleshooting](../troubleshooting.md) says what to exclude on such a Mac.

### 6.3 Operation

- launchd runs the nett daemon as root (creating a utun requires root) as one service, `io.gotry.nett` (`/Library/LaunchDaemons/io.gotry.nett.plist`, running `nett daemon --dir "/Library/Application Support/nett"`), starts it at boot and starts it again whenever it exits, at most every 5 seconds. `sudo nett install` installs the service (design/release.md section 4): the service runs the copy in the root-only directory, not the program the installation ran from;
- Files are placed in `/Library/Application Support/nett/` (owner root, mode `0700`): the copy of the program, the mesh private key and identity private key (`0600`), and the desired state file, all generated and copied by `sudo nett install`, and with a Hub the Hub configuration; the daemon keeps its trust store in `state/` there;
- The daemon carries the TLS transport (mesh.md section 5.3) and, with a Hub, nett-node (hub.md section 7): nett on macOS is one service and adds no account to the system (ADR 0013). An upgrade restarts the service (release.md section 7), and connections through the mesh pause until it is back (section 4, process exit);
- Reload: `sudo nett reload`, or `sudo nett install` when the desired state has changed (status.md section 4.1);
- Logs: when running as a service, logs go to the system log through syslog (info is recorded as notice, which the system keeps persistently by default), and the size is managed by the system; an error that ends the service and a panic go there too, so the service has no log files. When run interactively, logs go to standard error. The system log names a process after the file its build first ran from on the machine, not the file it runs from now (shown on macOS 15: one build run first as `a` and then as `b` logs as `a` both times; the syslog identifier is not kept), so a release tried from its download, `nett-0.12.2-aarch64-apple-darwin`, logs under that name once installed. The command nett gives for its log selects processes whose name begins with `nett`: `log show --last 1h --predicate 'process BEGINSWITH "nett"'`.

### 6.4 Network changes

- The mesh subscribes to routing socket messages. When the physical interface carrying the default route changes (switching Wi-Fi, plugging or unplugging a cable, waking from sleep), the sockets sent to the underlying network are rebound to the new interface, and the port number stays the same. The physical interface is chosen from the routing table: a default route that is not a tunnel interface and has a gateway, preferring the one that is not interface-scoped;
- The path layer then handles it as usual: measurement, switching and re-handshake (mesh.md section 8);
- The mesh maintains the routes on the mesh interface while the interface exists; if another program deletes them, they are restored at the next sync.

## 7. macOS nodes in local signing

- In a site, a macOS node is the same as other nodes and is usually `dial-only`; the formats of signed artifacts and the desired state file are unchanged;
- A Mac that is always on can be a smart gateway, for hosts on its LAN and for virtual machines on it that have an address of their own: it forwards connections (mesh.md section 10.2). The mesh on macOS does not apply the `edge` role of a node policy, and reports an event;
- A container on the Mac that runs nett's image is a member of its own beside the native member (ADR 0016): the native member handles services on the Mac itself and the Mac's outbound access to the mesh, and the container serves the services that share its network, which see each caller's mesh address. They are different node identities with different mesh addresses.

## 8. Verification

| Level | Content | Where |
|---|---|---|
| Unit tests | Demultiplexing, source validation, filtering (TCP new connections, UDP replies, ICMP errors, connection table limit and expiry), command timeouts; TUN and UDP use test doubles | All platforms, CI |
| Lab scenarios | The Linux TUN backend runs the existing scenarios (admission, switching, access control, etc.), mixing userspace members and kernel WireGuard members in the scenarios, with unchanged pass criteria. The exception is the handshake flood (scenario 20c): the userspace flooded side limits by source (section 4.1) and does not require other sources to carry a cookie, so this item becomes that a handshake after switching relays gets an answer directly; the criterion that the tunnel recovers during the flood without switching back and forth is the same | Linux, CI |
| macOS smoke test | Create a utun, configure addresses and routes, the in-tunnel probe socket, cleanup after exit; a smart gateway: a member's TCP connection and UDP flow reach an advertised address through a utun, from the Mac's own address, and what no rule allows does not | macOS, CI |
| macOS end to end | A native member on a Mac and a Linux member in OrbStack (kernel WireGuard) on the same Mac: handshake, two-way access, access rules, recovery after the daemon restarts, network change | Developer's Mac, scripted |
| Coexistence with proxy app | Surge enhanced mode on and off: the mesh is connected; WireGuard packets use the physical interface; Surge started first and started later; sleep and wake | Developer's Mac |
| Resources | Idle private memory of the nett daemon ≤ 8 MB (hard rule 14); macOS has no PSS: the physical footprint (`footprint`) stands for private memory there, and RSS is recorded beside it | macOS, Linux |
| Performance | Between the Mac and the OrbStack member on the same Mac, compare throughput, latency and CPU with wireguard-go. Record first; judge against the roadmap's criteria in M1 acceptance | Developer's Mac |

## 9. Open questions

| Question | Notes |
|---|---|
| sanstun re-evaluation | Done before M3 (mobile) starts: the deadline-driven timers and the no-packet-buffering design save more power. At that point check whether the interface is stable and whether it has been audited |
| Receive capacity under a handshake flood | In scenario 20 (c), at about 450,000 flood packets per second, the handshake limit lets a handshake after switching relays get an answer immediately (longest interruption 0.4-0.6 s, while kernel WireGuard has to wait for the cookie retry, about 10.5 s), but the flood fills the socket's receive buffer and every path loses alike. At 1.27 million flood packets a second (more than a 1 Gbit/s link carries at this size, about 660,000), the links deliver all of them, and the socket drops 16.5% of what arrives, data and flood alike (`RcvbufErrors`); the data plane thread drains the other 1.06 million a second on 20-25% of a CPU, and over 10 seconds it was runnable but waiting for a CPU for 7.4 seconds while the kernel processed the flood (`schedstat`), long enough for the 2 MB buffer, about 2 ms of arrivals, to fill. Receiving in batches with `recvmmsg` (section 4) raised throughput on one CPU (obfuscation.md section 9) and changes nothing here, as the thread is not busy. Tailscale reads each socket the same way, with one reader: `connBind.Open` hands wireguard-go one receive function per socket, and wireguard-go runs one `RoutineReceiveIncoming` for each (v1.104.7, `wgengine/magicsock/magicsock.go`; `device/device.go` in its wireguard-go at 9e0ab45c16ca). The tunnel's probes in the last 5 seconds of the flood were 41-46 of 50; the path layer keeps the pair on its path through a loss every path shares, and still moves it to a much faster relay (mesh.md section 8.2): in scenario 20(c) the pair switches once in both cases, the longest interruption is 0.3-0.5 s and the long-lived connection carries 13.1 Mbit/s. macOS has no public batch interface, and native members are usually `dial-only` behind NAT, so the outside cannot reach their WireGuard port; a Linux machine that offers an obfuscated port (ADR 0031) and DSM are reachable from outside |
| Interruption during restart | A macOS utun is deleted when the process exits, so connections through the mesh are interrupted while the daemon restarts, an upgrade included (release.md section 7). After measuring the restart time, decide whether the interface needs to be kept across restarts |
