# 0008. Devices join over standard WireGuard, end to end with each machine

- Status: accepted (pairing runs in the signing tool, see 0024)
- Date: 2026-10-12

## Context

Phone operating systems only allow network access through the system VPN interface, and only one VPN can run at a time. Phones need to reach services at home and the other nodes. A standard WireGuard client has one fixed endpoint per peer: it neither measures paths nor switches between them, and most of the machines it needs are behind NAT.

Whoever decrypts a device's traffic on the way can act as the device towards every machine it may reach. A device therefore gets the trust model and the permissions of a machine: no third machine holds its sessions, and it reaches only what rules allow.

## Decision

- The device side is compatible with **any standard WireGuard client**; nett exports a standard configuration and does not restrict the client; a client that takes WireGuard settings in a format of its own, such as a proxy app's WireGuard outbound, is set up from the same fields (ADR 0018);
- **End to end**: a device has one WireGuard peer per machine, with that machine's key and addresses, and each machine it talks to has the device as a peer of its own, from the signed credential. No machine carries a device's address for another;
- **Through a relay**: the endpoint of every peer is the same relay port. The relay finds the receiver from WireGuard's own messages (ADR 0011) and forwards ciphertext, so one endpoint the client can always reach serves every machine, those behind NAT included;
- **No access by default**: a device reaches what rules allow, like a machine (ADR 0023), and is reached as rules allow: a standard client filters nothing itself, so the machine that opens a connection to it applies them;
- **Devices and credentials are separate**: a credential has an ID, a key and addresses of its own and is revoked by its ID, while rules name the device; `nett site` gives each device one (design/devices.md section 2);
- Pairing: the signing tool adds the device -> allocates the address and keys -> signs the credential -> exports a standard WireGuard configuration (config file and QR code) (ADR 0024);
- **Direct paths come with the phone app** (M3, ADR 0018): there the phone is a full member and selects its paths itself, directly to home and to other nodes as the network allows.

## Comparable products

- **Tailscale** (v1.106.7): a phone runs the client and is a node with a key of its own; DERP and peer relays carry ciphertext. Its `IsWireGuardOnly` peers (`tailcfg/tailcfg.go`) are plain WireGuard, speak neither disco nor DERP, and must have endpoints of their own, so a plain client behind NAT is not covered.
- **Netmaker** (v1.8.0): a plain WireGuard client has one peer, its gateway (`controllers/ext_client.go`), and the other hosts carry the client's addresses in the gateway's `AllowedIPs` (`logic/peers.go`): the gateway can act as the client.
- **NetBird** (v0.85.2): no plain WireGuard clients were found in its source.

None was found that takes a plain WireGuard client end to end through a relay. nett can, because its relay needs nothing from the client beyond WireGuard's own messages.

## Rationale

- A standard protocol means any WireGuard-capable client can join, so no client has to be developed for each platform, and the user's choice is not restricted;
- A compromised relay machine can delay or drop a device's traffic, and sees which machines the device talks to and when; it can neither read what the device exchanges with other machines nor send any of it as the device;
- A standard client cannot choose between entries by itself; one relay keeps the configuration the same for every client and asks nothing of the home network.

## Alternatives considered

- **A mobile gateway**, a machine that is the device's only peer, decrypts its traffic and sends it on from the device's address: one peer in the configuration whatever machines are added later, and the path beyond the gateway chosen by the path layer. Whoever controls that machine has everything the device may reach, and it is a machine with public ports.
- **Two entries, direct to a machine at home and through a relay**: heavy traffic from home (such as video) does not detour, and home stays reachable while the relay is down. A standard client cannot pick between the two, so it adds a backup configuration and a manual switch, and the home router maps a port. The phone app brings the same benefits with paths chosen automatically.
- **The phone joins a Tailscale network directly**: needs a dedicated client, inconsistent with the self-built mesh.
- **Only a private protocol**: all clients must be self-built; when the network is healthy, WireGuard is faster and uses less battery.

## Consequences

- A device's traffic to the mesh goes through its relay: it is limited by that machine's bandwidth, and while the relay is unreachable the device reaches nothing in the mesh;
- The way between the relay and a `dial-only` machine is plain UDP from that machine's WireGuard port: a network at that machine which passes only the obfuscated or TLS transport keeps devices out of it, while members still reach it;
- A machine linked with a device and in an attacker's hands can open connections to it, whatever the rules say, until the phone app filters on the device itself (M3); the device's own firewall applies until then;
- A machine added to the site, or one that joined again with a new key, is a new peer in the configuration of each device that uses it;
- Phones need nothing on the home network to be reachable from outside.
