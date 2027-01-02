# Site: Maintaining the Whole Network with Commands

- Status: draft
- Phase: M1, together with H1 of joining the Hub (hub.md section 9); sites without a Hub use it the same way

## 1. Goals

The user maintains the whole network on their own computer with the `nett site` commands: add and remove machines, set the Edge and advertised routes, add and delete access rules. The command line is the only operating interface (ADR 0024), modeled on ufw: rules are added one at a time, listed with numbers, and deleted by number.

- Each modifying command validates on the spot, lists what will be signed (the addresses and ports after selector expansion), and after confirmation signs and delivers: with a Hub it pushes to the Hub (hub.md section 3.2), without one it writes the desired state file of each node (local-signing.md section 5);
- With or without a Hub, the same commands and the same site state are used;
- Which machines connect to each other is derived from the access rules, and the user does not specify it pair by pair (section 6).

## 2. Division of work

| Content | How maintained | Signing |
|---|---|---|
| Machines: name, reachability, public address and port, relay | `add`, `set`, `relay`, `remove` | Not signed; removal generates a revocation |
| A machine's public keys | Without a Hub, `add --keys`; with a Hub, given to the Hub by the machine when it enrolls (hub.md section 6) | Written into the admission material |
| Permissions: Edge, advertised routes, access rules | `edge`, `routes`, `allow`, `rules remove` | Both widening and narrowing are signed with a new version (section 7) |
| Connections and candidate paths | Derived from the access rules (section 6) | Not signed |

All site content is stored by the tool in the site directory (section 8), and there are no files to edit by hand. Rules are recorded by machine ID: when a machine is removed, the rules that reference it are cleaned up with it, and a machine that later joins with the same name does not inherit them (section 4).

## 3. Commands

| Command | Purpose |
|---|---|
| `nett site init` | Create the site: recovery key, trust anchor list, mesh prefixes (section 8) |
| `nett site add <machine>` | Add a machine (section 4) |
| `nett site set <machine>` | Change a machine's reachability, public address and port |
| `nett site relay <machine>` | Run a relay on a `public` machine, or stop it with `--off` (section 4.1) |
| `nett site remove <machine>` | Remove a machine, cleaning up the rules that reference it |
| `nett site invite <machine>` | Prepare what an added machine needs to enroll: with a Hub, prints the enrollment command (hub.md sections 3.3 and 3.5); without one, re-signs and rewrites its desired state file |
| `nett site edge <machine>` | Set this machine's Edge sources (section 5.2) |
| `nett site routes <machine>` | Set the routes this machine advertises (section 5.2) |
| `nett site serve <machine>` | Set the ports this machine serves to its services on `127.0.0.1` (section 5.3) |
| `nett site alias <name> <machine or address>` | Add or change an alias under `nett.internal`, or remove it with `--none` (section 4.2) |
| `nett site aliases` | List aliases |
| `nett site path <machine> <machine>` | Choose the path between two machines, with `--direct` or `--relay <machine>`, `--transport udp\|obfs\|quic\|tls`, or both; `--auto` leaves it to measurement again (section 6.1) |
| `nett site paths` | List the chosen paths |
| `nett site device add <name>` | Add a device, which connects through the relay of the machine `--relay` names, and export its configuration, with `--dns <machine>` naming its DNS server; `nett site device remove <name>` revokes it (devices.md section 3) |
| `nett site device peers <name>` | Print the peers of a device's configuration as they are now, with their preshared keys |
| `nett site devices` | List devices |
| `nett site allow` | Add an access rule (section 5.1) |
| `nett site rules` | List access rules; `nett site rules remove <number>` deletes one |
| `nett site upgrade [<machine>...] [--hub]` | Have the Hub check for a release, and approve the one it holds: for the Hub and every machine, for the named machines, or with `--hub` for the Hub alone (release.md section 7) |
| `nett site status` | List all machines; with a Hub, adds each one's online status and the path between each pair of machines (hub.md section 3.4) |
| `nett site top` | All machines and the links between them, live through the Hub: state, path, traffic rates, round-trip time and loss, every 2 seconds (top.md) |
| `nett site link` | Link with the Hub (hub.md section 3.1) |
| `nett site backup-key` | Replace the key the Hub's backups are sealed to (hub.md section 8.2) |
| `nett site signer key` | On a computer that is to sign: create its signing key and print the line that adds it (section 3.1) |
| `nett site signer add <name> [<key>]` | Add a signing computer, this one when no key is given; needs the recovery key (section 3.1) |
| `nett site signer remove <name>` | Remove a signing computer; needs the recovery key (section 3.1) |
| `nett site signer link <name>` | A new link code for a signing computer that has not linked yet (section 3.1) |
| `nett site signers` | List the signing computers |
| `nett site recovery-key` | Replace the recovery key with a new one, which also moves a site to hybrid keys; needs the present one (section 3.2) |

- Run only on a computer that signs the site, as an ordinary user, without `sudo`; the site directory defaults to `$XDG_CONFIG_HOME/nett` (`~/.config/nett` when unset), and `--dir` can place it elsewhere;
- Modifying commands (`add`, `set`, `relay`, `remove`, `edge`, `routes`, `serve`, `alias`, `path`, `device add`, `device remove`, `allow`, `rules remove`, `upgrade`, `signer add`, `signer remove`, `recovery-key`, `backup-key`) list the changes, confirm, sign and deliver according to section 7; when not on a terminal, `--yes` is required;
- Viewing commands (`rules`, `status`, `aliases`, `paths`, `devices`, `signers`) output the full content with `--json`.

### 3.1 Signing computers

With a Hub, more than one computer can sign the site, each with a key of its own (ADR 0036): one where the user works and a laptop, for example. Losing one is then a removal, and no machine leaves the network.

```
# On the new computer
$ nett site signer key
Created this computer's signing key in ~/.config/nett/signer.key.
On a computer that holds the site's recovery key, run:
  nett site signer add <name> nett_sgk_…

# On the computer that holds the recovery key
$ nett site signer add laptop nett_sgk_…
~ trust anchors v1 -> v2, signed by the recovery key
+ signing computer laptop: its key signs this site
Sign with the recovery key and push? [y/N] y
Pushed. 6 of 6 machines applied.
On laptop, run within 1 hour (once):
  nett site link nett_lnk_…
```

- `signer key` creates `signer.key` in the site directory when it has none, and prints the line again when it has. The key is a hybrid key (auth.md section 10.3) that never leaves the computer; the line holds its public key;
- `signer add <name> <key>` adds the computer the line belongs to; without a key it adds this computer, creating its key first, after which this computer signs with it and the recovery key is needed only to add or remove a computer, so it can move offline. The name follows the rules for machine names and is unique among signers, at most 16 of them; signers are not machines and do not share their names;
- `signer remove <name>` removes a signing computer, this one included. The listing names every artifact it signed: they are signed again with the recovery key and a higher version and delivered with the update, every machine stops counting what only the removed key signed, and the Hub deletes the removed computer's token (auth.md section 11.2). A computer that removes itself keeps its token, as the one that holds the recovery key, and signs with that key again;
- `signer link <name>` prints a new link code for a signing computer whose code expired before it linked; a signer that has linked gets no second one (hub.md section 3.1);
- Both change the trust anchor list, so they sign with the recovery key: the one in the site directory, or the file `--recovery` names, such as an offline copy;
- A site whose keys are of the earlier kind takes no new signing computer: `signer add` says to run `nett site recovery-key` first. Its signing computers go on signing until then;
- `nett site signers` lists each signer's name, ID and whether it is this computer, and whether this computer holds the recovery key;
- Signing computers need a Hub, which holds the site state they share (hub.md section 4); without one, the site has one computer (local-signing.md).

### 3.2 Replacing the recovery key

`nett site recovery-key` replaces the site's recovery key. It is the one way a site made before 0.20 gets hybrid keys (ADR 0040), and what to do when the recovery key may have leaked.

```
$ nett site recovery-key --recovery ~/Downloads/recovery.pk8
~ trust anchors v2 -> v3, signed by the present and the new recovery key
~ the recovery key: a new one, P-384 and SLH-DSA; the present one stops counting, and everything is signed again
~ signing computer mac: a new key, P-384 and SLH-DSA
~ mac: node policy v4 -> v5, signed again with the new recovery key
…
Sign with both recovery keys and push? [y/N] y
Pushed. 5 of 6 machines applied.
  nas is offline since 3h ago; it takes the change when it connects
The new recovery key is in ~/.config/nett/recovery.key. Store it offline, then delete it here: this computer signs with its own key.
Delete copies of the old one once every machine has applied the change and `nett site status` shows a backup made after it.
```

- **What it does**: creates the new recovery key, signs the handover with the present and the new one (auth.md section 11.2), and signs every artifact again with a higher version. `--recovery` names the file of the present key when it is not in the site directory;
- **Signing computers**: when this computer signs with a key of its own and that key is of the earlier kind, it gets a new one under the same name. The other signing computers with such keys leave the list, which the command lists: on each, `nett site signer key` and what it prints add the computer again, and `nett site link` there goes on in the same site directory (hub.md section 3.1). Hybrid signing keys stay as they are;
- **Machines waiting to join**: their tokens stop working, because a token names the trust anchor list it was made for, and `nett site invite` prints a new one;
- **Everything has to understand it first**: a release before 0.20 refuses a hybrid list as a whole. The command therefore asks the Hub for its own version and the one each machine last reported, and changes nothing while one of them is older or a machine has never connected, naming them: `nett site upgrade` first, or remove a machine that is gone. A machine that reported a release has connected with it, so it no longer goes back to the one before by itself (release.md section 7). Without a Hub nobody knows the versions, and the command says that every machine needs 0.20 before it asks;
- **Stopped halfway**: the new keys are in the site directory before the push, the recovery key as `recovery.key.new` and a new signing key as `signer.key` beside `signer.pk8`, and the old ones are deleted once the Hub has the handover, or without a Hub once the state is saved. A command that failed before is run again and goes on with the same keys; when it stopped after, the next `nett site` command finds that the site names the new keys and puts them in place;
- The old key is deleted from the site directory then: it counts for nothing on a machine that has the handover, and for one that has not it is a risk to keep (ADR 0040). An offline copy still has a use until the Hub's backups hold the handover: a Hub restored from an older one, with every signing computer's copy of the site lost too, would be back at the old key.

## 4. Machines

```
$ nett site add edge-vps --public --ipv4 203.0.113.10 --keys "…"
+ edge-vps (public, 203.0.113.10:41820), 100.88.0.1
Sign? [y/N] y
Wrote the desired state for edge-vps in ~/.config/nett/nodes/<machine>/desired.json.
```

- **Name**: lowercase letters, digits and `-`, at most 63 characters (status.md section 5), unique within the site. The name is used for display and to refer to the machine in commands, and is not used as the basis of identity;
- **Reachability**: `--public` means it can be reached from outside, and other members connect to it at its public address; when omitted it is `dial-only`, which only connects outward (mesh.md section 2). A `public` machine states its public addresses with `--ipv4` and `--ipv6`; with a Hub they can be omitted and the Hub learns them (hub.md section 5), the site records the learned address and its source, and once an address is stated the stated one takes precedence;
- **Port**: the WireGuard port of a `public` machine defaults to `41820`, and `--port` uses another one (for example when the same host has two `public` members). The port, like a relay's ports, cannot be the probe port `41821` the nett daemon binds on the mesh address (mesh.md section 7.2): the WireGuard socket binds all local addresses, and when they coincide the one that binds later fails. Any other port can be given: the transports' loopback ports go around the machine's own WireGuard and relay ports (mesh.md section 5.3), so a port a site already uses stays valid when a release adds loopback ports. The port of a `dial-only` machine is assigned by the system (mesh.md section 5.4), and no port or public address is given;
- **Public keys**: without a Hub, `--keys` is required and is the line printed by `nett keys` on the machine (`sudo nett install` on macOS). With a Hub it is omitted: the command signs the node policy and prints the line to run on the new machine (hub.md section 3.3), the public keys are given to the Hub by the machine when it enrolls, and the signing tool fetches them afterwards (hub.md sections 4 and 6). Until it enrolls, the machine is in the waiting to join state: `invite` replaces the token with a new one, and `remove` removes it as usual;
- **Adding** assigns a node ID and a mesh address and signs its node policy; addresses are not reclaimed (mesh.md section 3). `set` changes reachability, public address and port, and with `--obfs [--obfs-port <port>]` gives a `public` machine an obfuscated port, which `--no-obfs` removes (design/obfuscation.md, ADR 0031): the machine then runs the userspace data plane, which the change listing says, together with the port to open in its firewall; these are not signed, and are likewise listed and confirmed first, then delivered;
- **Removal** (`remove`) lowers privileges and is never blocked for any other reason: when a machine is compromised, removal must take effect immediately. The tool generates an identity revocation, all members delete this machine, and no version of a signed artifact can restore it (auth.md section 10.4); the parts of rules that reference it are deleted with it (section 5.1) and listed in the output:

  ```
  $ nett site remove nas
  - nas (node_01JD…): every member drops it
  Access rules v5 -> v6:
    - r5  mac (100.88.0.4) -> nas (100.88.0.6)  22/tcp
  Connections:
    - mac - nas
  Sign? [y/N] y
  ```

- Running `add` again later with the same name creates a new machine: a new node ID and address, without the earlier rules, Edge and routes. When a machine leaves by itself (`nett leave`, auth.md section 8.3), it is handled the same way (hub.md section 4).

### 4.1 Relays

```
$ nett site relay edge-vps --tls 8443
~ edge-vps runs a relay: UDP 41822, TLS 8443
Connections:
  ~ mac - nas  punch, relay edge-vps (udp, tls)
Sign and push? [y/N] y
```

- A relay forwards ciphertext between members that cannot reach each other directly, or when the direct path is worse (mesh.md section 5). It runs in the nett daemon of a `public` Linux machine and forwards only between admitted members on the links its assignment lists; its TLS entry runs as the separate low-privilege service nett-relay, which holds no mesh key and has no management privileges (hard rule 1, ADR 0032);
- `--port` sets the UDP relay port (default `41822`); `--tls <port>` also serves the TLS transport on that TCP port (default `443`, mesh.md section 5.3), `--no-tls` serves UDP only. `--obfs` also serves obfuscated UDP, for networks that block WireGuard, on a random port unless `--obfs-port` gives one, and `--no-obfs` stops it (design/obfuscation.md); the listing names the port to open in the machine's firewall or security group. Options not given keep their current value. `--off` stops the relay; the paths through it go away from every connection;
- `--quic` also offers QUIC over UDP (mesh.md section 5.3.1), on port `443` unless `--quic-port` gives one, for networks that let UDP through only there, and `--no-quic` stops it. Members check the relay's own certificate by fingerprint, also when its TLS goes through a reverse proxy, which does not pass QUIC on; a proxy that serves HTTP/3 holds UDP `443` itself, so QUIC needs another port beside it. A release before 0.21 refuses a configuration with QUIC in it and would keep the one it has, so with a Hub the command asks it which release each machine runs, and changes nothing while the Hub or a machine is older or has never connected; without a Hub it says so;
- The relay creates its own TLS certificate the first time it starts; the members check it by fingerprint. With a Hub, the Hub learns the fingerprint from the machine's status, and the TLS candidates appear after that; without a Hub, give it with `--fingerprint` from `sudo nett status` on that machine;
- **Behind the machine's reverse proxy** (mesh.md section 5.3), when a website already holds the TLS port: `--domain <name>` names the domain the proxy serves the relay under, whose A or AAAA record points at the machine so the proxy can obtain its certificate. The proxy listens on the TLS port, which moving behind it sets to `443` unless `--tls` gives another, and forwards that host to nett-relay, which listens for it on the machine's mesh IPv4 address and TCP `41823` unless `--listen <address:port>` names a loopback or private-use address of the machine. The members check the proxy's certificate against the domain, so no fingerprint is involved, and `--domain` does not go with `--fingerprint`; `--domain none` makes the relay serve TLS itself again. Once signed, the command prints the site block to add to the proxy, for Caddy:

  ```
  $ nett site relay edge-vps --domain relay.example.com
  ~ edge-vps runs a relay: UDP 41822, TLS 443 through the reverse proxy for relay.example.com
  Sign and push? [y/N] y
  The reverse proxy on edge-vps forwards relay.example.com to nett-relay, for example in Caddy:
    relay.example.com {
        reverse_proxy 100.88.0.1:41823
    }
  ```

  A firewall on the machine that filters what the proxy's containers send to the host must let that port through;
- Being a relay is not signed: a relay sees only ciphertext, and a wrong relay affects connectivity, not privileges. The probe token between each member and each relay (mesh.md section 7.2) is derived from the site's relay key (section 8), so the site and the Hub compute the same tokens and store none of them.

### 4.2 Aliases

```
$ nett site alias grafana nas
+ grafana.nett.internal -> nas
Sign and push? [y/N] y
$ nett site alias printer 192.0.2.20
+ printer.nett.internal -> 192.0.2.20 (nas.routes)
```

- An alias is one more name under `nett.internal` (mesh.md section 11): `nett site alias <name> <machine>` points it at a machine's mesh addresses, `nett site alias <name> <address>` at one address inside the routes a machine advertises (section 5.2), for a LAN host that runs no nett. Running it again with the same name points the alias elsewhere; `--none` removes it, and `nett site aliases` lists them;
- The name follows the rules for machine names and is not the name of a machine, a device or another alias: machines, devices and aliases share one namespace, so an alias never hides a machine. Adding a machine or a device with an alias's name is refused until the alias is removed;
- An alias goes with what it points at: removing its machine, or advertised routes that no longer cover its address, removes the alias, and the change listing says so;
- Aliases are not signed: a name only locates, and every machine resolves an alias only to a member it admitted or an address inside a route it verified (names-and-diagnostics.md section 2). Changing them signs nothing; they are listed, confirmed and delivered like the rest of the site (section 7).

## 5. Permissions

### 5.1 Access rules

```
$ nett site allow edge-vps.edge mac-app.routes 8686/tcp --note "web app"
Access rules v3 -> v4:
  + r4  edge-vps.edge (100.88.0.130) -> mac-app.routes (172.30.0.10/32)  8686/tcp  web app
Sign? [y/N] y

$ nett site rules
ID  FROM           TO              PORTS     NOTE
r2  edge-vps.edge  mac             3000/tcp
r4  edge-vps.edge  mac-app.routes  8686/tcp  web app

$ nett site rules remove r2
```

- **Selectors**: `<machine>` is its mesh address, `<machine>.edge` is its Edge address, and `<machine>.routes` is the routes it advertises; when one side has several, separate them with commas, for example `mac,nas`. Selectors are expanded in the signing tool, and the signed artifact contains the expanded addresses and ports (mesh.md section 12);
- **Ports**: `<port>[-<port>]/<tcp|udp>`, several separated by commas; when omitted it means all ports, and the change listing says `all ports`;
- **Note**: `--note` describes what the rule is for; it is stored only in the site and does not go into the signed artifact;
- **Number**: `r1`, `r2`, ... assigned in the order of addition and not reused after deletion, so a number always refers to the same rule;
- **Allow only, no order**: a rule that matches allows the connection, rules do not affect each other, and adding or deleting one does not require considering position. The signed artifact format supports deny rules and ordered matching (mesh.md section 12); the signing tool generates only allow rules, arranged by number;
- **Referenced things disappear**: when a machine referenced by a rule is removed, or its Edge or routes are removed, the selectors in the rule that reference it are deleted with it; when one side is left empty, the whole rule is deleted. These are all narrowing and are listed in the same change;
- Deleting a rule is narrowing and is signed with a new version (section 7); it is likewise listed and confirmed first: deleting the wrong rule would cut off a service in use.

### 5.2 Edge and advertised routes

```
$ nett site edge edge-vps 172.17.0.2/32
$ nett site routes mac-app 172.30.0.10/32
```

- **Edge**: give the address of the container where the Edge runs (ADR 0015, local-signing.md section 6). This machine's node policy gets the `edge` role, and a pair of Edge addresses is assigned;
- **Advertised routes**: this machine's node policy gets the `subnet_router` role, and the routes are signed separately as a versioned artifact (auth.md section 10.5). Routes cannot overlap the mesh prefixes or the routes advertised by other machines. Advertise the hosts that need reaching, each as its own address, rather than the whole LAN. Members and devices reach what a rule names; the hosts there see every connection come from this machine's LAN address (mesh.md section 10), so a host that trusts that address or its LAN trusts all of it;
- Each time, the machine's complete list is written; `--none` removes it. The node policy and the advertised routes are then signed with a new version (section 7), and when removed, the rules that reference it are cleaned up according to section 5.1.

### 5.3 Served ports

```
$ nett site serve mac 8080/tcp
+ mac serves 8080/tcp to 127.0.0.1
    8080/tcp is reached by edge-vps.edge (r4); the service sees 127.0.0.1
Sign? [y/N] y
```

- **What it is for**: a service on the machine that listens only on `127.0.0.1`. The mesh on the machine listens on the port on its mesh address and forwards each connection to `127.0.0.1` on the same port (ADR 0028, mesh.md section 12.1). A service that listens on all addresses needs no serving;
- **Who reaches it** is decided by the access rules, as for any other port of the machine (section 5.1), for example `nett site allow edge-vps.edge mac 8080/tcp`; the listing names the rules that reach each port, or says that nothing does yet;
- **The service sees `127.0.0.1`** for every connection: a service that skips authentication or grants more to local connections is not to be served, because everything that reaches the port gets that trust;
- **Ports**: `<port>/tcp`, several separated by spaces, at most 16. Each time, the machine's complete list is written; `--none` removes it. The node policy is then signed with a new version (section 7).

## 6. Connections

When the desired state is composed (with a Hub, the Hub composes it with the same logic, hub.md section 4), the following rules decide which machines connect to each other:

1. **Every pair of machines involved in an access rule**: each selector on either side of a rule corresponds to one machine (`<machine>`, `<machine>.edge` and `<machine>.routes` all correspond to the machine itself), a connection is established between each pair across the two sides, except a machine with itself;
2. **Every `dial-only` member with all `public` members**: used to determine the NAT type and mapped address (mesh.md section 6.1), and also redundancy on failure (architecture.md section 12.3);
3. The candidate paths of each connection are generated per mesh.md section 6: when one end is `public`, the other end connects directly to its public address (generated separately when there are IPv4 and IPv6 addresses); when both ends are `dial-only`, hole punching is used for a direct connection; with a Hub, a LAN direct path to each LAN address the other end reports (mesh.md section 6), which do not count toward the 6 candidates; when the other end offers an obfuscated port, the deciding end's path to it, after the LAN paths and before all others, so the first handshake is already obfuscated (design/obfuscation.md section 5); then, when one end runs a relay and the other end decides the path (mesh.md section 8.3), that relay for the deciding end, over the obfuscated UDP it serves, UDP and the TLS it serves, which keeps the two connected when only the relay's port or only TCP passes between them (mesh.md section 5.1); and through every relay other than the two ends (section 4.1), in the order of the relays' node IDs, obfuscated UDP before UDP before TLS, until the connection has 6 candidates, of which one stays a TLS candidate when any relay serves TLS (design/obfuscation.md section 5). Both ends get the same relays, except that an end never gets a path through its own relay, and each relay gets the connections that list it;
4. **A device and the machines it is linked with**: those a rule names together with it, and the machine whose relay it uses. The device has no candidate paths: that relay carries every link of it (devices.md sections 6 and 7).

- A connection is only a channel: access is still decided by the rules, denied by default (ADR 0023). There is no connection between two machines that no rule involves, neither is a WireGuard peer of the other (mesh.md section 4), and in `nett status` this pair is `no path`. When a change of rules removes the connection between two machines, what is open between them ends with it;
- A connection with both ends `dial-only` and no relay in the site connects only over a LAN: hole punching starts through a tunnel over a relay (mesh.md section 6.1). The change listing says `punch only; connects over a LAN, or once a relay is added: nett site relay <machine>` for such a connection;
- When rules change, connections are added or removed accordingly and listed in the same change:

  ```
  $ nett site allow mac nas 22/tcp
  Access rules v4 -> v5:
    + r5  mac (100.88.0.4) -> nas (100.88.0.6)  22/tcp
  Connections:
    + mac - nas  punch only; connects over a LAN, or once a relay is added: nett site relay <machine>
  Sign? [y/N] y
  ```

### 6.1 Chosen paths

```
$ nett site path mac nas --relay edge-vps
Connections:
  ~ mac - nas  punch, relay edge-vps (obfs, udp, tls), relay vps-02 (udp); chosen: relay edge-vps
```

- `nett site path` chooses the path two machines use while it works (mesh.md section 8.6, ADR 0038); without a choice, measurement picks it. One choice for each pair: running the command again replaces it, and `--auto` removes it;
- A choice is refused when nothing between the two offers it, with what is missing: the machines have no connection, the named machine runs no relay or its relay does not offer the transport, the peer has no obfuscated port, or TLS without a relay. The relay on one of the two machines counts only when the other end decides the path, as in rule 3 above;
- A change that takes away what a choice names (the relay stops or is removed, a port goes, the last rule between the two machines is removed) removes the choice with it, so it does not come back into effect unseen when a relay of that name is added later. The change lists the connection as it is afterwards;
- A choice is not signed, like the candidate paths: it is listed, confirmed and delivered like the rest of the site (section 7).

## 7. Changing, signing and delivery

Each modifying command: read the site state → compute the state after the change and validate → list the changes → confirm → sign → deliver → save the site state. With a Hub the site state is read from the Hub, verified against the signature of the computer that pushed it (hub.md section 4), and saved as this computer's copy after the push.

- **What is listed is what is signed**: the addresses and ports after selector expansion, the artifact version changes, the connections and members added or removed, and what the Hub learned about a machine (its public addresses, WireGuard port, LAN addresses and relay certificate), which the other machines' candidates are built from; widened items are marked with `+`, narrowed ones with `-`, and other changes with `~`;
- **Signing**: artifacts whose content changed get their version incremented by one and are re-signed; unchanged ones keep their original signature, which nodes treat as idempotent (auth.md section 10.2); a member's signed node policy less than 7 days from expiry is re-signed with a new version (local-signing.md section 5). The node policy of a machine waiting to join is signed again only when it changes: its token lasts 30 minutes, and `invite` signs a new policy for the new token's key (hub.md section 3.3). Tailscale likewise replaces an expired auth key with a new one and renews none (its auth keys page, as validated on 2026-06-30);
- **Narrowing**: removing a machine generates an identity revocation (auth.md section 10.4); deleting a rule or removing an Edge or routes re-signs with a higher version. Nodes only increase versions (mesh.md section 4.2), and replaying an old signed artifact cannot restore narrowed permissions;
- **Signing key**: a computer signs with its own key (section 3.1) when the trust anchors name it, and otherwise with the recovery key; trust anchor updates always with the recovery key;
- **Members' keys** (ADR 0040): with hybrid keys, the node policy of a machine whose public keys the site has holds them, so it needs no admission proof beside it. The first command after a machine has joined through the Hub signs its policy again this way, as part of recording that it joined;
- **Delivery**: with a Hub, push to the Hub and wait for the machines to apply it (hub.md section 3.2); a push that another computer's push overtook is refused, and the command lists its changes again on the Hub's site and asks once more. Without a Hub, rewrite `nodes/<machine>/desired.json` for every machine whose desired state changed, and list these machines and how to apply it (local-signing.md section 5);
- When validation fails, the whole command makes no change and says what is wrong;
- The site directory is locked, and only one modifying command runs at a time on a computer; with a Hub, the revision of the site keeps two computers from overwriting each other (hub.md section 4);
- The recovery key, the signing key, the first state and the backup key are created only where no entry has their name, a link that leads nowhere included, and each appears whole; later writes of the state replace it whole (ADR 0035).

## 8. Site directory

```
$ nett site init
Created a site in ~/.config/nett.
recovery.key signs everything in this network. Back it up offline now:
without it, every machine has to leave and join again.

Next, for each machine:
  1. On the machine, create its keys:
       macOS  sudo nett install
       Linux  sudo nett keys --dir /etc/nett
  2. Here: nett site add <name> --keys "<the printed line>"
     (with --public --ipv4 <address> when other machines connect to it)
  3. Allow what may connect: nett site allow <from> <to> <ports>
```

- When `init` creates the directory, its mode is set to `0700`. The mesh prefixes are fixed at creation and cannot be changed later: IPv4 is `100.88.0.0/16`, and IPv6 is a randomly generated ULA `/48` (mesh.md section 3);
- The directory contains: the recovery key `recovery.key` (`0600`, read only when signing) on the computer that created the site, until the user moves it offline; this computer's signing key `signer.key` (`0600`, section 3.1) once it has one; on a site whose keys are of the earlier kind they are `recovery.pk8` and `signer.pk8`; while the recovery key is being replaced, the new one is `recovery.key.new` (section 3.2); with a Hub, `hub.json` (the Hub's address and this computer's token, `0600`) and, on the computer that linked the site or last replaced the key, `backup.key` (`0600`, hub.md section 8.2; `backup.key.previous` after a replacement); the site state `state.json`: the trust anchor list, mesh prefixes, the machines (node ID, name, reachability, address and port, public keys, Edge, routes, signed artifacts and versions), access rules (number, selectors, ports, note, plus the expanded signed rule set and version), revocations, assigned addresses, the relay key (32 random bytes, created with the first relay, from which the probe tokens and the obfuscation keys are derived, section 4.1), and the padding range of obfuscated UDP (design/obfuscation.md section 4); without a Hub there are also the generated desired states `nodes/<machine>/desired.json`;
- Without a Hub the site state is whatever this directory holds; with one, the site state lives on the Hub and `state.json` is this computer's copy of the last site it pushed or fetched, with its revision and signature (hub.md section 4). The admission proofs of machines that enrolled through the Hub are recorded in it;
- Backing up this directory is enough to restore this computer, and the recovery key gets a separate offline backup (local-signing.md section 3).

## 9. Verification

| Level | Content |
|---|---|
| Unit tests | The change each modifying command makes to the site state and the listed changes; no change when validation fails; numbers are not reused; when a machine is removed or an Edge or routes are removed, the rules that reference it are cleaned up, and a new machine with the same name gets a new node ID and address and none of the old rules; an alias points only at a machine or inside its routes, shares names with machines and devices, and goes with its machine or with the routes that cover it; derivation of connections (every pair involved in a rule, `dial-only` to all `public`, candidate paths); the split between widening and narrowing; unchanged artifacts keep their original signature; no modification when not on a terminal and without `--yes`; the generated desired state is accepted by the mesh |
| Unit tests (signers) | `signer add` and `signer remove` change the list with a recovery key signature and a version one higher; removal signs again every artifact the removed key signed; a computer with a signing key signs with it; a fetched site whose signature does not verify, or whose signer the list does not name, is refused; a refused push starts the command again from the Hub's site |
| Unit tests (recovery key) | A handover signs every artifact again with a higher version, voids the tokens of waiting machines, keeps hybrid signing keys and drops those of the earlier kind; a command that stopped at any step goes on with the same keys; it is refused while the Hub or a member runs a release before 0.20; a site 0.18 wrote is read and written back the same, and what 0.20 writes stays readable |
| Lab | `recovery-key`: a site with keys of the earlier kind moves to hybrid ones and replaces its recovery key again while traffic flows; a machine that was off for both follows them in order when it returns; a Hub restored from a backup made before takes the computer's copy back; a token from before is refused and a new one joins a machine |
| CI | The macOS install flow (release.md section 4) adds the local machine with `nett site add` |
