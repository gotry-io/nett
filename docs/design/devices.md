# Devices

- Status: draft
- Phase: M1, stage 7 (roadmap)
- Related: ADR [0008](../adr/0008-devices-end-to-end.md), [0011](../adr/0011-nett-relay.md), [0018](../adr/0018-client-platforms.md), [0023](../adr/0023-access-default-deny.md); mesh.md sections 4, 5, 12 and 13; auth.md sections 9 and 10; site.md

## 1. Goal

A phone or a computer that does not run nett joins the mesh with a standard WireGuard client: the user adds it on the computer that holds the site, imports the configuration on the device, and from then on the device reaches what the access rules allow. It is trusted and permitted like a machine: its WireGuard sessions end at the machines it talks to, the relay between them forwards ciphertext (ADR 0008), and without a rule it reaches nothing (ADR 0023). Nothing of nett is installed on the device, and the device's private key exists only in the configuration it imports.

## 2. Scope

| Included | Not included |
|---|---|
| Devices with one WireGuard credential each, added and removed with `nett site device` | More than one credential per device |
| Connections between a device and machines, in either direction, and from a device to the LAN prefixes machines advertise, as rules allow | Connections between two devices |
| Any machine on either data plane, `public` or `dial-only`, as the other end | A second relay a device moves to |
| Names: every machine resolves `<device>.nett.internal`; a device added with `--dns <machine>` uses that machine as its DNS server, which forwards its other queries (names-and-diagnostics.md section 2.1) | DNS over TCP from devices |
| Export of a standard WireGuard configuration (file and QR code) | Configurations in the formats of particular apps: a client that takes WireGuard settings in a format of its own, such as a proxy app's WireGuard outbound, is set up from the same fields |
| The devices that connect to a machine, with their last handshake, in that machine's status | Devices in `nett site status` |

## 3. Commands

```
$ nett site device add phone --relay gw --dns nas
+ phone (device), 100.88.0.10, through the relay on gw
Access rules v14 -> v15:
  + r11  phone (100.88.0.10) -> nas (100.88.0.4)  53/udp  DNS
Sign and push? [y/N] y
Pushed. 7 of 7 machines applied.
Wrote ./phone.conf (WireGuard), with a peer for each of 7 machines.
It holds the device's private key, and nett keeps no copy: import it, then delete it.
phone reaches what rules allow: nett site allow phone <machine> <ports>
<QR code of phone.conf>

$ nett site allow phone nas 443/tcp
Access rules v15 -> v16:
  + r12  phone (100.88.0.10) -> nas (100.88.0.4)  443/tcp

$ nett site devices
NAME   ADDRESS      RELAY  REACHES
phone  100.88.0.10  gw     nas

$ nett site device peers phone
$ nett site device remove phone
```

- `nett site device add <name>` adds a device with one credential: the signing tool generates the key pair, assigns the next mesh address pair (mesh.md section 3), signs the credential, and writes the exported configuration (section 8);
- **`--relay <machine>`** names the machine whose relay the device connects through (site.md section 4.1). Left out, it is the relay the other devices use when they all use one, or the site's only relay. It is fixed when the device is added. A machine cannot be removed, become `dial-only` or stop its relay while devices come through it;
- **`--dns <machine>`** writes that machine's mesh address into the configuration as the device's DNS server, so the device resolves names under `nett.internal`, and `nett.internal` as its search domain, so a name alone, such as `nas`, resolves too. Every WireGuard client takes an entry of `DNS` that is not an address as a search domain (wg-quick v1.0.20260223, wireguard-apple 1.0.16-27 `dnsSearch`, wireguard-android 1.0.20260315 `dnsSearchDomains`). The device gets one ordinary rule with it, to that machine on `53/udp`, listed with the change and removable like any other. A standard WireGuard client then sends all its queries there, and the machine forwards the others to its own resolver (names-and-diagnostics.md section 2.1): while the machine is out of reach, the device resolves nothing until its tunnel is off. Whoever controls the DNS server can answer a name with the address of something else, so it is better a machine at home than the relay's. Without `--dns` the device keeps its own DNS and uses mesh addresses;
- **`nett site device peers <name>`** prints the peers of the device's configuration as they are now, for the machines added since it was exported. nett keeps no copy of the device's private key, so it prints no whole configuration;
- `nett site device remove <name>` revokes the device's credential (identity revocation, auth.md section 10.4) and deletes the rules that name it, as `remove` does for a machine (site.md section 5.1);
- `nett site devices` lists the devices, the machine whose relay each uses and what its rules name; `--json` gives the full content;
- Devices and machines share one namespace of names, so rules name either: `nett site allow phone gw 8081/tcp`, `nett site allow mac phone 22/tcp`. A rule with devices on both sides is refused;
- These are modifying commands like the others (site.md section 7): changes are listed, confirmed, signed and delivered.

## 4. Signed material and the desired state

- **Artifact `device_credential`** (auth.md section 10.1), signed in an `enrollment_policy` payload like the site's other artifacts:

  ```json
  {
    "kind": "device_credential",
    "device_id": "dev_…",
    "credential_id": "dcr_…",
    "public_key": "…",
    "addresses": { "ipv4": "100.88.0.10", "ipv6": "fd…::a" }
  }
  ```

  A credential has no version: it is created once and revoked for good. A new configuration for a device is a new credential with a new ID and a new address;
- **Revocation `device_credential`** by credential ID, kept permanently like a node revocation;
- **Desired state**: a list `devices`, one entry per credential: the signed credential, the machine whose relay it uses, the device's name, and whether this machine is a peer of it (section 6). Only the credential is signed. The rest lets nobody in: a machine that is wrongly made a peer of a device still denies what no signed rule allows, and a relay only ever sees ciphertext;
- **Every machine verifies each credential** before using it: the signature, the ID not revoked, the addresses inside the mesh prefixes and overlapping no member or other credential. A credential that fails is rejected alone and listed, as a member is;
- **Limits**: at most 256 credentials in a desired state, like members.

## 5. Access

- A device reaches only what a rule names it in, like a member (ADR 0023): machines, their served ports (mesh.md section 12.1) and the prefixes they advertise. Connections to a device are denied the same way unless a rule allows them;
- **From a device**: each machine filters what its own device peers send, against the signed rule set it enforces for members (mesh.md section 12). WireGuard accepts a device's addresses only from the device's key, so the filter's source address is proven by the device's own session;
- **To a device**: a standard WireGuard client filters nothing that comes in, so the machine that opens the connection applies the same rules to it as it leaves, on both data planes, after source translation: to the address the device would see. Only a machine linked with the device (section 6) has a session with it at all. Netmaker filters for its plain WireGuard clients on their gateway (v1.8.0 `logic/acls.go`, `GetFwRulesOnIngressGateway`); Tailscale and NetBird filter in the client on the device itself (v1.106.7 `wgengine/filter/filter.go`, `RunIn`; v0.85.2 `client/firewall/uspfilter`), as nett's phone app will (M3);
- **The limit of this**: a linked machine in an attacker's hands can leave that filter out and open connections to the device, from its own address. The device's own firewall, or having no service listening, as on a phone, is what stops it there; a computer that joins as a device and offers services keeps its firewall on.

## 6. The machines a device connects to

- **Links**: a device has a link with every machine a rule names together with it, in either direction, a machine whose routes a rule names included, and with the machine whose relay it uses. The last one holds the NAT mapping in front of the device: its peer is the one with a keepalive (section 8);
- **Peers**: on both data planes, each device linked with a machine is a WireGuard peer on `nett0` there, with the credential's addresses as `AllowedIPs` and no keepalive. A `dial-only` machine adds it with the relay's port as its endpoint, so it can open a connection to the device before the device's first handshake; a `public` one adds it without an endpoint. From then on WireGuard keeps the address the device's packets come from, which is the relay's. Device peers are not members: the path layer does not probe them, switch their paths or ask them to handshake again. Filter rules are installed before peers are added, as for members (hard rule 6);
- **After a restart** on the userspace data plane, which loses its sessions, WireGuard on the device handshakes again once what it sent has gone unanswered for 15 seconds;
- **Status**: `nett status` on a machine lists the devices linked with it: name, address, relay, last handshake, bytes received and sent.

## 7. The relay

The relay forwards between a device and the machines it has links with, and only for credentials it verified (hard rule 4). To the relay a device is a member whose address it learns from handshakes, as a `dial-only` member's (mesh.md section 5.2), with three differences, since a device runs plain WireGuard, sends no probes and does not measure paths:

- **Reaching a `dial-only` machine**: the machine may have no session through this relay whose handshake would have told the relay where it is. A `dial-only` machine with device links therefore measures that relay as it measures the relays among its candidates, with an authenticated probe from its WireGuard port every 5 seconds (mesh.md section 7), and the relay sends a device's handshakes to the address the latest one came from. Only a probe sent later than every probe before it moves that address, so a replayed one does not. The probes also hold the NAT mapping the device's traffic uses. The address is kept apart from the binding the machine's member links use, which may be on another transport: a handshake that comes over plain UDP from no known machine's address goes there, every other one to the binding;
- **A device that changes networks**: WireGuard roams without a handshake, so the relay follows the device's data. Data for a session that comes from another address than the device's shows where it may be now; what goes back is sent to both addresses, for every session at the old one, until data comes from the new address after the old one has been silent for 10 seconds, when the sessions move there. Prototype measurements: a transfer continued after 3 milliseconds, where a relay that keeps the old address waits for the next handshake, 15 seconds. A `public` machine's address comes from the assignment and a `dial-only` one's from its probes, so data never moves theirs;
- **Binding**: a device's handshake that would move its binding within the rate limit is forwarded and leaves the binding as it is. Each session goes back to the address its own handshake came from, so a client that uses a socket per peer works too.

The relay cannot verify data, as it cannot verify handshakes (mesh.md section 5.2): someone who sees a device's packets on the way can send one with the same session index from elsewhere and get copies of the ciphertext, or interrupt the session until the device sends again. Nothing is disclosed.

**What the relay's machine can do when it is compromised**: drop or delay a device's traffic; see which machines the device talks to, when and how much; use the rules of its own machine; open connections to the device, like every machine linked with it (section 5); and, when it is the device's DNS server, answer names wrongly. It cannot read what the device exchanges with other machines or send any of it as the device.

## 8. Exported configuration

The signing tool writes the file with mode `0600`, refusing to overwrite an existing file, in the current directory or `--out <dir>`, and prints the QR code of the WireGuard configuration when its output is a terminal wide enough for it. The private key is generated in memory, written only into this file and the QR code, and never stored in the site or sent to the Hub (auth.md section 9).

```ini
# phone.conf
[Interface]
PrivateKey = …
Address = 100.88.0.10/32, fd…::a/128
MTU = 1280
DNS = <the DNS machine's mesh IPv4>, nett.internal   # only with --dns

[Peer]
PublicKey = <gw's mesh public key>
Endpoint = <gw's public address>:<relay port>
AllowedIPs = 100.88.0.2/32, fd…::2/128
PersistentKeepalive = 25

[Peer]
PublicKey = <nas's mesh public key>
Endpoint = <gw's public address>:<relay port>
AllowedIPs = 100.88.0.4/32, fd…::4/128, <the routes nas advertises>
```

- **`AllowedIPs`** of a peer are the machine's mesh addresses, its Edge addresses, so a service it runs behind its Edge can answer and open connections a rule allows, and the routes it advertises;
- **A peer for every machine** that has joined, whatever the device may reach: the rules decide which machines answer, and the configuration stays valid when rules change. A peer costs nothing until the device sends to it. The configuration therefore names every machine's public key and mesh address, but not its name;
- **One keepalive**, on the peer of the relay's machine, which always answers: WireGuard clients send to every peer from one socket, so one mapping in the NAT in front of the device serves all peers with the same endpoint. The client would keep trying to handshake with a peer no rule lets answer, so no other peer has a keepalive;
- A machine or route added after the configuration was exported is not in it: `nett site device peers` prints the peers to add in the device's WireGuard app;
- The MTU equals the mesh interface's (1280), so the packets a device sends fit `nett0`;
- The QR code is generated by `qrcodegen` (MIT), with no dependencies of its own, 17 KiB of code in `nett`. It is drawn with light modules as blocks, as `qrencode -t UTF8` does, for a terminal with light text on a dark background. With many machines the configuration outgrows the terminal or a QR code (about 14 machines); the command then says so, and the file imports the same configuration.

## 9. Sites from releases up to 0.15

Up to 0.15 a device had one peer, its mobile gateway, which carried its traffic, and reached every machine unless it was added as limited.

- The site state and the desired state keep the field names `gateway`, for the machine whose relay the device uses, and `limited`, which is always written as set: a signing computer on an older release reads every device as one that reaches only what rules allow;
- A node policy signed with the role `gateway` stays valid, and the role grants nothing. The next change signs the policy without it, and signs the access rules without the rule that let devices reach every machine;
- The Hub leaves the device links out of what it sends a machine that runs an older release, which would refuse the whole desired state for a field it does not know;
- A device keeps its credential, key and address. Its old configuration, whose one peer is the gateway at its WireGuard port, reaches that machine as rules allow; for the others, its peers are replaced with those `nett site device peers` prints;
- The rule an older release added to the system's `filter FORWARD` chain is removed when the nett daemon starts (release.md section 8).

## 10. Verification

| Level | Content |
|---|---|
| Unit tests | Signing and verifying a credential; a revoked, overlapping or unsigned credential is rejected alone; a device without rules is linked with its relay's machine only, and the signed rules name it nowhere; a rule links it with its machines, and removing the device revokes it and strips its rules; a rule between devices is refused; `--dns` adds its rule; the exported configuration has a peer per joined machine, one endpoint and one keepalive; site and desired states of 0.15 are read, and written as 0.15 reads them. Relay: a device reaches a `dial-only` member known only by its probes, an older probe moves nothing, a member's binding is left alone, a roaming device's sessions follow its data, a machine's do not, nothing is forwarded without a link, and all of it survives a restart. A machine's filter holds every device's addresses, and what it opens to one needs a rule, while the answers to a device's own connections pass |
| Hub integration tests | A push with a device verifies the credential; a revoked credential never comes back; a device disappears only with a revocation; a machine on an older release is sent a desired state without device links |
| Lab scenario `devices` | Network namespaces with plain `wg` as the devices, a relay on a `public` member, a member behind NAT, and kernel and userspace data planes: a device reaches what its rules allow on the relay's machine and on the member behind NAT, and nothing else; a device without rules reaches nothing; the relay's machine, sending from a device's address, reaches nothing; the member opens a connection to a device a rule allows and to no other, and neither does the relay's machine; a device that changes its address continues its connection; the relay restarts without interrupting it; through its DNS machine a device resolves a member's and a device's name and a name outside the mesh; after `device remove` the device's traffic stops |
| Real machines | The iPhone with a WireGuard app reaches services at home that its rules allow and nothing else |
