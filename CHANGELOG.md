# Changelog

User-visible changes by version. Versions follow [Semantic Versioning](https://semver.org); see design/release.md section 2.

## [Unreleased]

- When nett restarts on a relay, as after an upgrade, the other machines keep their TLS and QUIC paths
  through it. The Hub could take them away until the relay's next status report, up to 15 seconds
  later, which cut off machines on networks that block UDP for longer than the restart.

## [0.21.0] - 2027-01-02

- A relay can also be reached over QUIC, for networks that let UDP through only on port 443:
  `nett site relay <machine> --quic`, with UDP 443 (or `--quic-port`) open in the machine's firewall.
  Machines on such a network move to it on their own, which spares them the stalls of TLS on a lossy
  line, and go on to TLS where all UDP is blocked. Turn it on once the Hub and every machine run
  0.21: an earlier release cannot read it, and the command names the machines that do not
  (ADR 0042).
- On Linux, relays, obfuscated connections and machines without kernel WireGuard carry more traffic
  with less CPU: packets cross between nett and the system in large blocks where the kernel offers it
  (ADR 0041).
- A connection between two machines takes up to 8 paths into account instead of 6.

## [0.20.1] - 2026-12-29

- `nett` is about a quarter smaller, and on Linux its processes hold less memory: most of what a
  machine counted for them was the program's own code. Throughput is the same.
- On macOS 27 the nett service gives back the memory a burst of traffic took; it stayed at the most it
  had ever used. After the upgrade this takes effect when the Mac next starts, or at
  `sudo nett install`.

## [0.20.0] - 2026-12-27

This release connects to 0.19 and 0.18, so the machines, the Hub and the computers that sign the site
can take it in any order. Replace a site's recovery key once all of them run it.

- Site signatures are two in one: P-384 and SLH-DSA, and both have to hold. Neither a flaw in one of
  the two methods nor a quantum computer is then enough to sign for your site. New sites start with
  such keys; a site made before this release goes on as it is until `nett site recovery-key` replaces
  its keys (ADR 0040).
- `nett site recovery-key [--recovery <file>]` replaces the site's recovery key and signs everything
  again; connections stay up. Use it to move a site to the new keys, or when the recovery key may have
  leaked. With a Hub it waits until the Hub and every machine run 0.20 and names the ones that do not.
  Afterwards store the new `recovery.key` offline. Another computer that signs the site needs
  `nett site signer key` and `nett site signer add` once more, and a machine still waiting to join a
  new token. An earlier `nett site`, Hub or machine cannot read the site from then on, so do not
  install an earlier release by hand.
- The recovery key and a computer's signing key are one line each, in `recovery.key` and `signer.key`.
  Sites made before this release keep `recovery.pk8` and `signer.pk8` until their keys are replaced.
- A site with keys of the earlier kind takes no new signing computer until then; the ones it has go on
  signing.
- `nett site signers` and, on a machine, `nett trust` show which kind of keys signs the site.
- On Linux, access rules that become more than a few hundred filter rules on a machine could not be
  installed, and the machine went on refusing new connections; they can now. A rule set that the
  system refuses as a whole is reported as an error too.
- The TLS connections through a relay stay open when the nett service on the relay's machine restarts,
  as after an upgrade. Now and then `nett-relay` ended a moment later and started again, and they were
  made anew.
- Two machines behind NAT move to a faster relay about half a minute after it is up. When one of them
  had just found it not running yet, they could stay on the slower one for a minute longer.
- When the Hub does not take a signing computer because its key was removed or replaced, `nett site`
  says so and how to add it again.

## [0.19.3] - 2026-12-25

This release connects to 0.19 and 0.18, so the machines, the Hub and the computers that sign the site
can take it in any order.

- `nett site upgrade` has the Hub look for a release right then, so one command is enough after a
  release, without waiting for the Hub's own check every 6 hours or restarting it. The command waits
  until the Hub has fetched the release and shows how far it is; when the website cannot be reached,
  it says why and goes on with the release the Hub already holds.
- A relay keeps the standby TLS connection of a machine whose links nobody uses. It forgot one after 2
  minutes without a probe and took it up again with the next, which could lose the first packet that
  came through it and wrote two lines to the relay machine's log every few minutes.

## [0.19.2] - 2026-12-24

This release connects to 0.19 and 0.18, so the machines, the Hub and the computers that sign the site
can take it in any order.

- Two machines that send each other nothing are measured much less: one probe in the tunnel every 10
  seconds instead of every second, and one of each other path every 5 minutes. A path that breaks
  meanwhile is still left within about 12 seconds, before anyone needs it, and the first packet
  brings the full measurement back.
- A relay a pair left because it lost packets is no longer probed every second after the pair has
  returned to its direct path.
- A machine that is off costs the others little: the longer nothing comes from it, the less often its
  paths are probed, down to once every 30 seconds instead of about once a second for as long as it was
  off. It is found at once when it sends anything, and so are all machines when the network of the
  machine that looks for them comes back. The paths tried meanwhile no longer fill the log and the
  list of recent events.
- When the relay a pair uses stops, the pair goes straight to another relay's UDP port if that
  answers. Now and then it went to that relay over TLS first and moved again at once, which could
  lose the first packets of a new connection.
- A pair that leaves a lossy path for TLS, the only path measured to lose almost nothing, stays there
  until another is measured so. In 0.19.1 it could move at once to a relay's UDP port that had just
  been found lossy as well, and leave that again seconds later.

## [0.19.1] - 2026-12-23

This release connects to 0.19.0 and 0.18, so the machines, the Hub and the computers that sign the
site can take it in any order.

- A connection whose path steadily loses 15% of its packets or more moves within seconds to a path
  measured to lose almost none; at 20% that took minutes, and sometimes it stayed. Two machines on
  this release compare how many bytes WireGuard sent at one end and received at the other. With a
  machine on an earlier release, or with little traffic, probes measure the loss, which takes about
  15 seconds at 20%.

## [0.19.0] - 2026-12-22

This release connects to 0.18, so the machines, the Hub and the computers that sign the site can take
it in any order.

- The log no longer has a "peers applied" line for every new key, up to several thousand a day on a
  machine with a few peers. The line stands for a new desired state or a change in who the peers are.
- Releases carry a second signature, SLH-DSA, beside the Ed25519 one, and what nett installs from this
  release on needs both. Neither a flaw in one of the two methods nor a quantum computer is then
  enough to forge a release. Upgrading to this release needs nothing new: a machine or a Hub on 0.18
  checks the signature it knows. `keys/README.md` shows how to check both by hand (ADR 0040).
- The Hub's backups are sealed with X25519 and ML-KEM-768 together, so that a copy kept today stays
  closed unless both are broken. A site linked before this release has a key of the earlier kind, and
  its backups stay as they are until `nett site backup-key` replaces it, once the Hub and every
  computer that signs the site run this release: an earlier `nett site` cannot read a site with the
  new key. `nett site status` says so while the key is of the earlier kind. Keep the new line in
  `backup.key` where you kept the old one, and the old one until every machine holds a new backup,
  about 6 hours.
- `nett site backup-key` also replaces a backup key that leaked.
- People who sign their own releases need a key pair of each kind: `NETT_RELEASE_PUBLIC_KEYS` takes at
  least one Ed25519 and one SLH-DSA public key, and each program needs its `.minisig2` beside it.

## [0.18.0] - 2026-12-21

**This release does not connect to any earlier one**, neither machines with each other nor machines
with the Hub. Approve it for the machines first (`nett site upgrade <machine>...`), check that each
one runs it, then approve it for the Hub (`nett site upgrade --hub`), and last install it on the
computer that signs the site. A machine is cut off from those on the other release until both run
this one. Approving it for the Hub first leaves the machines without a Hub to fetch it from; they
then take it from the website with the install script and `sudo nett install`.

- Connections between machines, from machines to the Hub and from `nett site` to the Hub agree on
  their keys with X25519 and ML-KEM-768 together, so traffic recorded today stays closed unless both
  are broken. There is no fallback: a pair that cannot agree on such a key is not connected, and
  `nett status` says why (ADR 0039).
- The reverse proxy in front of a Hub has to offer the TLS group X25519MLKEM768, as Caddy does by
  default.
- A device's configuration has a preshared key for each machine. Configurations exported by earlier
  releases do not connect: `nett site device peers <device>` prints the new peers, or remove the
  device and add it again.
- `nett status <peer>` shows when the pair's key was agreed.
- A machine on a slow line keeps its connection to the Hub while the Hub sends it a program. Up to
  0.17.1 the Hub did not read what the machine sent meanwhile, could take it for silent after 75
  seconds and disconnect it, and the download started again from the beginning. The Hub needs this
  release for it.
- On a TLS relay path, uploading over a line whose upstream is full no longer slows the download: on a
  simulated line with 2 Mbit/s up and 50 Mbit/s down, 49 Mbit/s of download remain instead of 4. The
  machine that uploads needs this release for it, and the relay for the opposite case, a full
  downstream that slows the upload.
- A TLS relay connection whose line goes dead without a word, as when the home router restarts or the
  machine changes networks, is replaced within 20 seconds. Up to 0.17.1 nett used it until the
  system gave up on it, about a quarter of an hour later, and a machine with no other path was cut off
  for that long. The machine that connects needs this release for it.
- Two machines behind NAT that move to another relay together are connected again at once. Up to
  0.17.1 it could take seconds when both also kept a TLS connection to that relay, and one of the two
  could stay behind when the Hub sent it a new configuration in the same moment.
- A machine behind NAT that loses its direct path and changes between two ports of a relay within a
  second is connected again at once. Up to 0.17.1 the relay took a new address from a machine only
  once a second, which could add about 2 seconds. The relay needs this release for it.

## [0.17.1] - 2026-12-20

- `sudo nett trust` lists what a machine has accepted: the trust anchors, members, access rules,
  routes, devices and revocations, each with the key that signed it. It reads the machine's own trust
  store, verifies every signature again and asks neither the Hub nor the nett service.
- `sudo nett block` refuses new connections from the mesh on the machine it runs on, whatever the
  signed access rules allow: on ports (`22/tcp`), to the networks behind the machine (`routes`) or
  all of them (`all`). Neither the Hub nor a signature lifts it, only `sudo nett unblock` there.
  `nett status` and `nett site status` show it. The limits are in `limits.json` in nett's directory,
  which exists only once there are some, and `sudo nett leave` deletes it (ADR 0037).
- `nett site path <machine> <machine>` chooses the path two machines use: `--direct`, `--relay
  <machine>`, `--transport udp|obfs|tls`, or a way and a transport. They use another path while the
  chosen one does not work and return once it does; `--auto` leaves the path to measurement again,
  and `nett site paths` lists the choices. The Hub and every machine need this release first
  (ADR 0038).
- After `nett-hub restore`, the next `nett site` command lists what was signed since the backup and
  pushes it back to the Hub once you confirm, also when the command only shows the site, as
  `nett site status` does. Up to 0.17.0 only the next change brought it back, and until then the Hub
  stayed at the backup without a word. Run it first on the computer that made the latest change.
- `nett doctor` and `nett status` report that nett-relay has not asked for its ports only on a relay
  that serves TLS. On a relay with UDP only, which has no nett-relay, `nett doctor` reported a
  problem where there was none.
- nett writes a machine's desired state readable by root only (`0600`) in every case. Up to 0.17.0 a
  machine that joined a Hub gave the file mode `0640` when it had to create it again; it lies in a
  directory only root can enter.

## [0.17.0] - 2026-12-20

- A Mac can be a smart gateway: `nett site routes <mac> <address>` works as on Linux and Synology
  DSM, for hosts on the Mac's LAN and for virtual machines on it that have an address of their own.
  It forwards TCP connections and UDP flows, so those hosts answer on their ports but not to `ping`,
  and needs no system setting. Up to 0.16 a Mac whose routes were signed reported that it could not
  forward them.

## [0.16.0] - 2026-12-19

- `nett doctor` warns when ufw, denying incoming connections, has no rule that lets a reverse proxy
  in a container reach nett-relay behind it, and no connection shows that the proxy gets through;
  it gives the `ufw allow` line to add. The troubleshooting guide and the Hub's Caddy example say
  the same.
- `nett doctor` run without root, which cannot read ufw's rules, says to run it with `sudo` to check
  them, where it reported that ufw drops the mesh.
- A device, a phone or computer with a standard WireGuard client, is trusted and permitted like a
  machine (ADR 0008). It has a WireGuard session of its own with each machine it talks to, through a
  relay that forwards ciphertext, so no machine on the way can read its traffic or act as it; up to
  0.15 one machine, its mobile gateway, could do both. It reaches only what rules allow: the rule
  that let devices reach every machine and route is gone, and so are `--gateway`, `--limited` and
  the `gateway` role. A machine opens a connection to a device only when a rule allows it.
- `nett site device add <name>` takes `--relay <machine>`, left out when the site has one relay or
  its devices use one, and `--dns <machine>`, any machine, which adds a rule for `53/udp`. The
  exported configuration has a peer for each machine, all with the relay's endpoint.
  `nett site device peers <name>` prints those peers as they are now, for machines and routes added
  since.
- A change of networks interrupts a device's connections for a moment: the relay follows the
  device's data instead of waiting for its next handshake.
- A connection to a machine that restarted recovers in about a second where it could stop for 4: the
  other machine no longer drops the handshake the restarted one has just begun. A machine with an
  obfuscated port starts its own handshake with a restarted peer from that port, where it used its
  WireGuard port, which a network that blocks WireGuard drops.
- To upgrade a site with devices: upgrade the Hub and the machines first, then the computer that
  signs. Its next change lists what goes: the `gateway` role, and the access of devices to every
  machine. Add the rules the devices need (`nett site allow <device> <machine> <ports>`), and start a
  relay (`nett site relay <machine>`) on the machine that was their gateway when it has none. Then
  replace the one peer in each device's configuration with those `nett site device peers` prints; the
  device keeps its key and address. Until then it reaches only its former gateway's machine, as rules
  allow.

## [0.15.0] - 2026-12-14

- On a `public` machine whose `dial-only` peer comes in through a relay, `nett status` shows that
  relay as the path, where it showed `direct (obfs)` with the relay's address.
- `nett status` names the peers that measure and choose the path with this machine, whose RTT and
  LOSS it shows as `-`.
- Several computers can sign a site that has a Hub, each with a key of its own (ADR 0036). On the
  new computer `nett site signer key` prints its key line; on a computer that holds the recovery
  key `nett site signer add <name> <key>` adds it and prints a link code, which
  `nett site link <code>` takes on the new computer. `nett site signer remove <name>` ends that
  key and its Hub token, and signs again with the recovery key what it signed; `nett site signers`
  lists them. Only the recovery key changes the list, and `--recovery <file>` names a copy of it
  kept elsewhere. Every machine needs this version before the first signing computer is added,
  which `nett site signer add` checks.
- With a Hub, the site lives on the Hub: a change is pushed before the computer writes it, so a
  change made while the Hub is unreachable is refused and nothing changes on the computer. When
  another computer changed the site meanwhile, the command starts again from the Hub's site and
  asks again. Each push is signed and numbered, and the computer keeps a copy of the site, which
  the Hub takes back after it is rebuilt from an older backup.

## [0.14.1] - 2026-12-13

- A relay whose TLS certificate is lost while its key remains gets the same certificate back,
  so members keep reaching it with the fingerprint they have. This holds for certificates
  created from this version on; an existing certificate is kept as it is.
- Two processes writing the same file at once each publish only their own complete content,
  and `sudo nett uninstall` and `sudo nett leave` also remove the temporary files an
  interrupted write left. `nett site init` refuses a directory where `recovery.pk8` or
  `state.json` exists, even as a broken link, and nett-node does not write its desired state
  through a symbolic link.
- When a change of access rules removes the connection between two machines, each removes the
  other as a WireGuard peer, and what was open between them ends at once. Each kept the other as a
  peer with the address it had learned, so a `dial-only` machine went on sending it a keepalive
  every 25 seconds and handshaking every 2 minutes until one of them restarted, and `nett status`
  showed the pair connected.
- A failed upgrade stays in the 16-entry history even when higher releases have already
  failed. The Hub and the node keep the highest other releases by version number, and the
  program before an upgrade and the one after read each other's history.
- When several upgrades fail, `nett doctor` reports the highest failed version. For example,
  it selects 0.10.0 ahead of 0.9.0.

## [0.14.0] - 2026-12-11

- Docker containers on a gateway, a machine that advertises routes or carries devices, reach other
  members again: nett's forwarding chain passes the replies to connections already established. In
  0.13.0 it dropped the replies to every connection a container opened into the mesh, so each one
  timed out, while the machine's own programs were not affected.
- A Linux machine without nftables, such as a Synology NAS, can be a smart gateway: it forwards the
  TCP connections and UDP flows the access rules allow to the routes it advertises, through its own
  TCP stack, with its own LAN address as the source. ICMP is not forwarded, so a host behind it
  answers on its ports but not to `ping`. Such a machine listed its routes as a failed data plane
  operation and forwarded nothing.
- A burst of new connections to a served port waits in its listen queue, which now holds as many
  as the 1024 connections the port forwards at once (macOS caps it at 128). Behind the queue of 128
  it had, a client in a burst beyond it could count itself connected while nett had no connection
  until the client sent again, so a protocol whose server speaks first, such as SSH, waited.
- An upgrade that brings a changed unit for nett-relay restarts nett-relay once, after the new
  version has settled, on the new program with the new unit. It restarted nett-relay as soon as the
  new version started and again once it settled, so the relay's TLS connections closed twice, the
  first time before the new version had proved it works.
- A path left for its loss is taken back only once its probes have shown the loss low for a minute
  and a loss check, 40 probes in 2 seconds, then finds it clean. The minute alone, judged again at
  every probe, came out low by chance over time: a direct path losing 20% was taken back within a
  day nine times in ten, and one losing 15% within about half an hour, each time only to be left
  again seconds later.

## [0.13.0] - 2026-12-10

- The nett service raises its limit on open files to the hard limit when it starts, and nett-relay
  and the Hub do the same. launchd starts a service on macOS with a limit of 256, below what the
  connections a served port forwards hold at two descriptors each: once the limit was reached, every
  new connection to a served port was reset, and a web page that loads many files at once through one
  failed to load. Where the hard limit is below what nett's bounds hold, `nett status` lists it as a
  problem.
- Served ports forward up to 1024 connections at once, and a connection beyond them waits until one
  closes. They forwarded 256 and closed each connection beyond them, which a reverse proxy in front of
  the port answered with an error: a page loaded in two browsers at once could reach that.
- The command nett gives for reading its log on macOS selects `process BEGINSWITH "nett"`. The system
  log names a process after the file its version first ran from on the machine, such as a downloaded
  `nett-0.12.2-aarch64-apple-darwin`, and the command with `process == "nett"` then found nothing.
- A smart gateway forwards to the routes it advertises every connection the access rules allow, from
  members and devices as from Edge addresses, with its own LAN address as the source; it forwarded
  only connections from Edge addresses. Connections from the mesh to its own containers' published
  ports pass as on any member: a gateway dropped those from members. On a Linux gateway whose system
  `filter FORWARD` chain drops forwarded traffic, as Docker's does, nett adds rules at the top of
  that chain accepting traffic from `nett0` and the replies to it, and removes them with the routes;
  the LAN opens no new connection into the mesh through the gateway. A gateway with IPv6
  forwarding off lists that as a problem when it advertises an IPv6 route. Advertise the hosts that
  need reaching, each as its own address, rather than the whole LAN.
- A member routes a prefix another machine advertises only when an access rule lets one of its own
  addresses, or a device it carries, reach an address in it, and never a prefix equal to or inside
  the network of one of its own interfaces. A member at home on the network a gateway advertised
  sent that network into the mesh, and one with no rule to the prefix lost what it reached there
  without the mesh. A route the system already has for a prefix stays: nett adds its own beside it
  and takes the prefix up within 10 seconds of the system's route going away. On Linux nett replaced
  such a route, and on Linux and macOS it removed the system's route with its own when the prefix
  was withdrawn.
- Names for devices and aliases: every machine resolves `<device>.nett.internal`, and `nett site
  alias <name> <machine or address>` gives a machine, or a host inside the routes a machine
  advertises, one more name under `nett.internal`; `nett site aliases` lists them. A machine
  resolves an alias only to a member it admitted or to an address inside a route it verified, so a
  name the Hub delivers cannot point outside the mesh. An alias goes with its machine, or with the
  routes that cover its address. The Hub and every machine need this release before the first
  alias is added.
- `nett site device add --dns` names the gateway as the device's DNS server in the configuration it
  writes, with `nett.internal` as its search domain, so `nas` alone resolves on the device. The
  gateway answers names under `nett.internal` and forwards its devices' other queries
  to the first server in its own `/etc/resolv.conf`, at most 256 at a time and 32 for one device,
  answering `SERVFAIL` after 5 seconds without a reply. A limited device added with `--dns` gets a
  rule to its gateway's DNS port. Like an alias, it needs this release on the Hub and every machine
  first. A device added earlier can add `DNS = <the gateway's mesh IPv4>, nett.internal` to its
  configuration by hand.
- `nett.internal` is a search domain on macOS and on Linux with systemd-resolved, so a machine's
  name alone resolves: `ssh nas` reaches `nas.nett.internal`. Other names resolve as before. It
  takes effect when the nett service starts again, as an upgrade does.
- A relay can sit behind the reverse proxy that holds its machine's TCP 443: `nett site relay
  <machine> --domain relay.example.com` prints the section that forwards the domain to nett-relay,
  which then listens on the machine's mesh address, port 41823 (`--listen` picks another local
  address). Members dial the machine's address with the domain as SNI and `Host`, and check the
  proxy's certificate against their system's CA certificates and the domain. A reload of the
  proxy closes the relay's connections, and members connect again with their next packet.
  `--domain none` moves the relay back to serving TLS itself. The Hub and every machine need this
  release first.
- A TLS relay connection that closes after it ran for more than a second is replaced with the next
  packet, and the new connection carries traffic once its handshakes complete: the mesh sends the
  probe that authenticates it at once. A member waited a second before it connected again, and its
  packets then waited until the mesh's own probes found the path broken, about two seconds in all
  each time the relay restarted or the connection dropped.
- A TLS relay that keeps failing for the same reason is logged at warning level when the reason
  appears and every 10 minutes while it lasts, with the number of attempts since. Every attempt was
  logged, as often as once a second while the mesh looked for a path.

## [0.12.3] - 2026-12-08

- The Hub handles 128 connections at a time besides the machines' sessions and closes one more as
  it accepts it. A connection carries one request, whose head is at most 16 KiB and arrives within
  30 seconds. The Hub kept any number of connections open for as long as their senders liked, each
  with up to 400 KB of unfinished request head: 300 of them held 130 MB, more than the 128 MB its
  service allows, so anyone who reached the Hub's port without a reverse proxy in front of it
  could have it killed. Where the Hub terminates TLS itself, a connection that did not start its
  handshake held up every other connection for 10 seconds, and a stopping Hub waited for such
  connections without limit; a handshake now runs beside the others, and the requests being
  answered get 5 seconds to finish.
- The Hub takes a link request of at most 64 KiB, reads 4 of them at a time, waits 10 seconds for
  each, and checks the owner token before it reads a request's body. It read up to 4 MiB of any
  request before it looked at the link code or the token, and a link request of that size took
  about 70 MB to parse: four at once, from anyone who reached the Hub's address, passed the 128 MB
  its service allows and the Hub was killed, which its service then started again. The mesh kept
  working meanwhile; changes to the site and machines joining waited for the Hub.

## [0.12.2] - 2026-12-07

- A node policy less than 7 days from expiry is signed again only by a modifying `nett site`
  command, which lists it and asks first. Every `nett site` command, `nett site status` too, signed
  it while recording what happened on the Hub, without listing it or asking, and pushed a new
  generation to every machine.
- The node policy of a machine waiting to join is signed again only when it changes, as with the new
  token `nett site invite` prints. Less than 7 days before it expired, a modifying command signed it
  again without a line in its listing, for a token that had ended 30 minutes after it was made.
- The Hub refuses JSON nested to overflow its stack. serde_json up to 1.0.156 read a value nested
  inside a string again without counting it against its depth limit (RUSTSEC-2026-0650), and the
  Hub parses a link request before it looks at the link code: one request of about 130 KB from
  anyone who reached the Hub's address ended the Hub, which its service then started again. The
  same parser reads the status a machine of the site reports. The mesh kept working meanwhile;
  changes to the site and machines joining waited for the Hub. `nett` is built without that part of
  serde_json.

## [0.12.1] - 2026-12-01

- `nett top` and `nett site top` end when their terminal hangs up, as when the screen or tmux
  session holding them closes; they kept a CPU busy until killed.
- A relay sends what other machines send a `public` machine to the address the site gives it, also
  after that machine took a path through the relay itself over the obfuscated or TLS transport. The
  relay took that transport's socket for the machine's address, where the machine drops what it did
  not ask for, and every handshake through the relay to it failed: a pair that tried the relay moved
  to it and back hundreds of times a day. The relay also keeps obfuscated addresses across its
  restarts, as it kept UDP ones.
- A machine answers no probe that reaches it on a transport port no path of its uses, where it drops
  WireGuard's packets: a peer measured a path through a relay as working while its handshakes there
  failed.
- A path that keeps failing is taken again, for being faster or to leave a lossy path, only once the
  wait its failures earn has passed, longer each time, as it already was when it is a better kind of
  path. A path whose probes passed while its handshakes failed was taken again every few minutes or
  sooner.
- The Hub learns a machine's public address from where it sees the machine connect, before the
  address the machine reports, and counts as public only an address the IANA special-purpose
  registries call globally reachable. A machine whose route to the Hub goes through a proxy app's
  tunnel reported the tunnel's address, such as 198.18.0.1, which the Hub took as public.
- The Hub, and `nett` in the container, show their own name in `ps`, `top` and systemd after running
  a newer version from their state directory, where they showed the number of the file descriptor it
  ran from, such as `3`.
- On macOS the nett service hands the memory it has freed back to the system every 30 seconds. The
  system's allocator kept it, and the service's footprint stayed around 9 MB, above its 8 MB budget,
  with about 1.4 MB of it allocated.

## [0.12.0] - 2026-11-25

- `nett top` shows this machine and its peers live, refreshed every second: state, path, traffic
  in and out, round-trip time and loss, short charts, and each peer's candidate paths and events.
  `nett site top` shows every machine and every link between them the same way through the Hub,
  refreshed every 2 seconds.
- Machines report their status to the Hub when it changes, and at least every 10 minutes; they
  sent it every 15 seconds, about 50 MB a day for a machine with five peers, since its traffic
  counts always moved. Counts and measurements reach the Hub with the 10-minute report, and every
  2 seconds only while a `nett site top` is open.
- `nett site status` no longer names a WireGuard port that answers no probe from machines that
  reach the machine over its obfuscated port, and names the machines the port does answer, for
  which only an obfuscated port helps.
- On a machine that offers an obfuscated port, `nett status` shows a peer that reaches it there as
  `direct (obfs)`, where it showed `direct`.
- The backup line of `nett site status` counts every machine that holds a copy and says how
  current the oldest is; it counted only the machines that held the newest copy, often just one.
- A machine's clock counts as synchronized while its time service keeps it so. It counted as not
  synchronized once the kernel's bound on its error passed 2 seconds, which happens about an hour
  after a synchronization on a clock milliseconds off, and the machine then gave up rotating by
  time slot and showed `clock not synchronized`.

## [0.11.2] - 2026-11-24

- When a machine on the userspace data plane restarts, as one that offers an obfuscated port does on
  Linux, the machines connected to it handshake again within about half a second, told through the
  Hub, where they waited about 15 seconds for WireGuard to handshake again by itself; without the
  Hub, about 3 seconds after its restart, once its paths answer again. In the lab Tailscale took
  1.0-1.2 seconds.
- Two machines that restart together, as when both are upgraded at once, no longer record the
  plain WireGuard port of the one that offers an obfuscated port as blocked: plain UDP that fails
  while obfuscated UDP to the same machine fails too is not taken for a block.
- A machine whose direct path to another is very fast, within 5 ms, now moves to that machine's
  new obfuscated port without a restart.

## [0.11.1] - 2026-11-24

- On Linux the userspace data plane receives and sends up to 64 datagrams per system call. In
  the lab, with everything on one CPU, a path to a machine's obfuscated port now carries 865-899
  Mbit/s on a 1 Gbit/s link, where plain kernel WireGuard carries 902-907.
- A pair on a machine's obfuscated port moves to a much faster relay over obfuscated UDP, as a
  pair on a plain direct path does; it never moves to a plain relay for speed.
- The first handshake of a path through a TLS or obfuscated transport is no longer refused while
  the transport opens its loopback port, which delayed such a path by WireGuard's 5-second retry;
  a change to the relays a machine reaches no longer drops the TLS connections of the others.
- `nett site status` names a public machine whose WireGuard port answers no probe from machines
  that reach it otherwise, with those machines, and suggests `nett site set <machine> --obfs`.
- A pair whose packets are lost on every path, for example at a machine flooded with handshakes,
  stays on its path instead of moving between relays, and still moves to a much faster one; and a
  relay that lost one probe by chance no longer stays passed over for minutes. Before a better
  score moves a pair, its paths get 40 probes each in 2 seconds, and each path's score counts the
  loss measured there: the pair leaves a path for its loss only for one that lost at most 1 of
  them, and compares paths that lose alike on latency. A relay left for its loss is taken back
  only once its loss has been low for about a minute.

## [0.11.0] - 2026-11-24

- The relay runs in the nett service of a machine that relays. A relay over UDP needs no second
  service, and nett-relay runs only as the relay's TLS entry, where the relay serves TLS; an
  upgrade removes `nett-relay.service` from a machine whose relay does not. TLS connections
  through a relay stay open across a restart of its nett service.
- On Linux the userspace data plane filters, translates Edge addresses and forwards with the
  kernel's nftables, as kernel WireGuard does: a machine on it can be an Edge host, advertise
  routes and carry devices.
- `nett site set <machine> --obfs` gives a public machine an obfuscated UDP port of its own beside
  its WireGuard port, on a random port unless `--obfs-port` gives one. The machine that decides a
  connection to it reaches it there first after the LAN paths, without a relay, so the first
  handshake is already obfuscated; `nett status` shows that path as `direct (obfs)`. A relay that
  offers obfuscated UDP reaches such a machine through its port too, so neither leg is plain. On
  Linux the machine runs nett's userspace data plane while it offers the port, and nett starts
  again once to change data plane when the port is added or removed; the change listing says so
  and names the port to open in its firewall. In the lab, with everything on one CPU, a path to
  such a port carried about 440-690 Mbit/s where plain kernel WireGuard carried 900. Offering it
  needs the Hub and every machine on this release; the command names the ones that are not.
- Obfuscated UDP through the relay on a peer's own machine ranks with the other paths through
  relays, after the plain direct path: the peer's own obfuscated port takes its place.

## [0.10.0] - 2026-11-24

- `nett site relay <machine> --obfs` also serves obfuscated UDP on the relay, for networks that
  block WireGuard: what it sends looks like random bytes. Members use it wherever it adds no hop:
  before plain UDP through that relay, and to reach the relay's own machine before the plain direct
  path, so the first handshake to it is already obfuscated. The change listing names the port to
  open in the machine's firewall. Offering it needs the Hub and every machine on this release; the
  command names the ones that are not.
- A machine that loses a plain UDP endpoint to a lasting block, one that answers nothing for
  5 minutes while obfuscated UDP works or fails again within the hour, keeps avoiding it, also
  after a restart, until the endpoint changes; `nett status` lists such a path as `blocked`.
- A machine's WireGuard port and relay ports can be any port but `41821`: the transports' loopback
  ports go around the machine's own ports instead of ruling `41830`-`41845` out.
- When several better paths answer again at once, a machine switches to the best of them, rather
  than to the first listed and then again.
- The TLS transport's loopback port asks for the same 1 MiB receive buffer as WireGuard's socket,
  so a burst WireGuard sends faster than the relay connection takes it is held rather than
  dropped.

## [0.9.5] - 2026-11-23

- The machine that decides the path to a relay's machine also reaches it through that relay over
  UDP, not only over TLS. Where a network drops UDP from the machine's WireGuard port but passes
  its relay port, as a censor does with a port it identified as WireGuard, the pair keeps a UDP
  path instead of carrying WireGuard over TCP.
- Each end of a TLS relay connection keeps the newest 32 packets waiting to be sent and drops the
  oldest, so a connection that falls behind sends fresh packets rather than stale ones.

## [0.9.4] - 2026-11-23

- Requests through a TLS relay take one round trip of the path instead of about two: nett-relay
  held each packet it sent to a member until the one before it was acknowledged.

## [0.9.3] - 2026-11-23

- `sudo nett install` on a Mac loads the nett service again when launchd still runs it with an
  older configuration, as after an upgrade that changed it, instead of reporting that nothing
  changed. The service logs a warning while it runs with an older configuration.

## [0.9.2] - 2026-11-23

- On macOS the nett service starts without the system allocator's nano zone, which kept about two
  megabytes of pages for a few kilobytes of small objects. launchd reads the new setting when it
  next loads the service: at the next start of the Mac, or after `sudo nett install`.

## [0.9.1] - 2026-11-23

- `nett site` lists what the Hub learned about a machine, such as the WireGuard port a `dial-only`
  machine was given when its service started, instead of an empty "From the Hub:".
- `sudo nett install` on a Mac linked to a Hub ends without telling to run it again after
  upgrades: they arrive through the Hub once approved.
- The operating system verifies the certificate of a Hub with a public certificate and of the
  website, as for any website. On macOS nett no longer reads every root certificate from the
  Keychain at each connection, which left several megabytes in the nett service each time.

## [0.9.0] - 2026-11-23

This release changes how nett runs on a machine, and a machine on 0.8 moves to it by hand: run
`sudo nett uninstall` with 0.8, install 0.9 with the install script, and run `sudo nett install`.
The keys, the desired state and the Hub configuration stay, and the machine comes back as the same
member. Upgrade the Hub first.

- nett runs as one service on every machine, `nett daemon`, as Tailscale runs `tailscaled`
  (ADR 0013): the mesh, the TLS transport and, with a Hub, the connection to it, in one process.
  On Linux it is `nett.service`, as root with only the network capabilities it uses; on macOS the
  launchd service `io.gotry.nett`; in the container the one process under `nett container`.
  nett-relay stays a service of its own on machines that relay. Logs are in `journalctl -u nett`
  on Linux. `nett-mesh.service`, `nett-node.service`, `nett-transport.service`, the launchd
  services `io.gotry.nett.mesh` and `io.gotry.nett.node`, the system user `nett` and
  `/etc/sysusers.d/nett.conf` are gone, and so are the commands `nett mesh`, `nett node` and
  `nett transport`. A machine set up with `nett join` runs `nett daemon --dir <directory>`.
- Upgrades restart that one service: the new program checks itself when it starts, and goes back
  to the previous one when it keeps exiting or its mesh does not answer within 60 seconds. On
  Linux connections continue through the restart; on macOS they pause until the service is back.
- A panic in the connection to the Hub ends only that part, on its own thread: the mesh keeps
  working, and the connection starts again after 5 seconds.
- `nett site` no longer checks that the Hub and the machines run 0.4, 0.6 or 0.8 before devices,
  upgrade approvals or served ports: every machine runs 0.9.

## [0.8.2] - 2026-11-22

- Right after two dial-only machines moved together to another relay through the Hub, the follower
  could still act on the outage it had measured on the relay they left: it waited for another
  proposal, then rotated through relays on its own and split the pair for several seconds. A
  switch both ends agreed on is now carried out before the follower measures.
- When the relay two dial-only machines were using stopped, the pair could be moved onto the same
  relay over TLS, which had stopped with it but still counted as working from an answer before the
  outage; the pair then stayed disconnected for several more seconds, and one end started rotating
  through relays on its own. The relay proposed through the Hub is now one that answered since the
  outage began, a path that stopped with it is not taken back on its earlier answers, and a better
  path is proposed through the tunnel only once that tunnel answers.
- Two dial-only machines could lose their connection for several seconds after a change on the
  Hub, such as a LAN address one of them reported: a new list of paths started one end over from the
  first relay while the other stayed on the relay both were using, and that end then rotated on its
  own. A pair now stays on the path it uses when its paths change, with what was measured of them.
- A path through a relay is measured end to end: with each probe of the relay, a member sends a
  through probe the relay forwards to the peer, and the peer's answer comes back through the relay
  (ADR 0029). Before, a member judged the path from the relay's answer and the peer's report of its
  own leg, which is over its last 10 probes, one every 5 seconds: when the peer's leg broke, for
  example when the peer's UDP was blocked, the member could move onto the broken path within
  seconds and lose every packet for about 4 seconds before moving back. A relay or peer on an older
  release does not answer through probes, and paths through it are judged as before.

## [0.8.1] - 2026-11-22

- `nett site status` kept listing a problem a machine reported when it applied a change after the
  problem had healed, such as a served port another program held until it was stopped. A machine's
  problems now come from the status it reports every 15 seconds.
- After a machine restarted while its peer reached it through the relay on that machine, the pair
  could stay disconnected for ten minutes, switching between the transports of another relay that
  only answered for its own leg. A path through a relay now has a round trip only once the peer has
  reported its leg: it is no better path to move to before that, and a failover tries the paths
  whose whole round trip is known first.
- The README, the Compose examples and the design say that upgrades start once you approve them
  with `nett site upgrade`.

## [0.8.0] - 2026-11-22

- A machine can serve a service that listens only on `127.0.0.1` to the mesh, as `tailscale serve`
  does for TCP: `nett site serve <machine> 8080/tcp` signs the port into the machine's node policy,
  and its mesh service forwards connections that arrive on its mesh address to the same port on
  `127.0.0.1`. Access rules decide who reaches the port, as for any other; the service sees every
  such connection come from `127.0.0.1`, so serve only services that trust loopback no more than
  the mesh. `nett status` shows the served ports. Every machine and the Hub need this release
  before a port is served; with a Hub, `nett site serve` checks.

## [0.7.1] - 2026-11-21

- `nett` and `nett-hub` end quietly when the reader of their output goes away, such as
  `nett status --json | jq` where jq is not installed, or `| head -1`, instead of panicking.

## [0.7.0] - 2026-11-19

- Machines on one LAN connect over it wherever the Hub runs: every LAN address a machine reports is
  tried by its peers and probes decide, as in Tailscale. Two dial-only containers on one Docker
  network, machines on a LAN the Hub is also on, and machines on routed LANs of one site (two VLANs)
  now connect directly. A probe is answered from any address once authenticated, and two dial-only
  machines learn the address the other's probes come from when another NAT sits inside the LAN.
- A better path that has never answered is probed every second only in its first minute, then every
  5 seconds while the pair is on a relay and every minute while it is direct (not at all when that
  direct path is within 5 ms), as in Tailscale.
- `nett status`, `nett whois` and `nett ping` need no sudo, as with Tailscale: every local user
  may read the status and probe, and only root may change what the mesh service does (`nett
  reload`). The status shows no keys or tokens; to an ordinary user it newly shows the members'
  public and LAN addresses, which Tailscale's status shows too.
- `nett ping` probes every path to the peer before each ping, so a path that just started working,
  such as after a firewall in the way was opened, is taken during the ping.
- The change listing of `nett site` says that two dial-only machines without a relay connect only
  over a LAN (`punch only; connects over a LAN, or once a relay is added: nett site relay
  <machine>`), and no longer lists LAN paths, which every pair tries.

## [0.6.0] - 2026-11-19

- Upgrades start when you approve them: the Hub holds each release, and `nett site status` shows
  it as available. `nett site upgrade` approves it for the Hub and every machine; `nett site
  upgrade <machine>` approves one machine first, and `--hub` the Hub alone. Nothing upgrades on
  its own. A site moving to this release still upgrades its Hub once by itself, as before; the
  machines then wait for the approval (ADR 0027). The computer that holds the site approves with
  `nett` 0.6.0: while it still runs an older one, approve once with the 0.6.0 program from the
  release (`./nett site upgrade`), which upgrades that computer's own `nett` with the rest.
- `nett site device add` writes the standard WireGuard configuration only: a client that takes
  WireGuard settings in a format of its own, such as a proxy app's WireGuard outbound, is set up
  from the same fields. The Surge configuration is no longer written.

## [0.5.0] - 2026-11-18

- The container: one image, `ghcr.io/gotry-io/nett`, for linux/amd64 and linux/arm64. Set
  `NETT_TOKEN` to the token from `nett site add`, keep `/var/lib/nett` in a volume, and run the
  service with `network_mode: service:nett`: it is reached at the member's mesh address and sees
  each caller's mesh address, on macOS too (design/container.md). The three-container Compose
  example is gone; a container member set up with it is removed with `nett site remove` and added
  again with the new image.
- The Hub and the container upgrade themselves with each release, the Hub before it relays the
  release: the program installed by root, or the one in the image, runs a newer version from the
  data directory or the volume once its release signature holds, and goes back to the version
  before when a new one does not settle (ADR 0026). `nett site status` shows the Hub's upgrade
  problem on its own line. The Hub's release files are named `nett-<version>-hub-<target>`, and its
  image is `ghcr.io/gotry-io/nett-hub`. A Hub before this release is upgraded by hand once.

## [0.4.0] - 2026-11-18

- Devices: a phone or computer that runs no nett joins with a standard WireGuard client or Surge.
  `nett site device add <name> --gateway <machine>` adds it through a public Linux machine, which
  is a mobile gateway while devices come through it, and writes the device's WireGuard and Surge
  configurations (and prints the QR code on a terminal); its private key is in those files only.
  Later devices come through the same gateway without `--gateway`. A device reaches every machine,
  or with `--limited` only what rules allow, such as `nett site allow <device> <machine> 8081/tcp`;
  `nett site device remove` revokes it. On a gateway
  whose system `filter FORWARD` chain drops forwarded traffic, as Docker sets it, nett adds one
  accept for `nett0` to `nett0` there. Devices need nett 0.4.0 on the Hub and every machine first,
  which `nett site` checks (design/devices.md).

## [0.3.21] - 2026-11-18

- macOS: every Mac installs with the install script, the one that holds the site too, and on a
  machine connected to a Hub nett-node upgrades the `nett` command together with the services, so
  the command always matches them. Homebrew is no longer a way to install nett: run
  `brew uninstall nett`, then the install script.
- Every nett program logs plain text, in a terminal too: the Hub's log in the journal carried
  terminal color codes.

## [0.3.20] - 2026-11-18

- Upgrades fetch the new program through the Hub (ADR 0025): the Hub keeps a verified copy of the
  current release's programs and relays a new release only once it holds them, and machines fetch
  the program over their connection to the Hub, falling back to the website when the Hub does not
  have it. Machines write the program to disk as it arrives instead of holding it in memory, and
  verify it as before. A program that could not be fetched is fetched again after 1 minute, then
  after twice as long each time up to an hour. A download that did not finish within 5 minutes
  marked the release as failed for good: a machine whose path to the website was slow never
  upgraded to it.
- `nett-hub` keeps the programs of the current release in `releases/` in its data directory.

## [0.3.19] - 2026-11-17

- Synology DSM 7 joins as a member: the install script and `sudo nett install <token>` as on
  other Linux machines. DSM's systemd is too old for nett's usual units, so nett writes units for
  it that run as root with bounded capabilities, and a Task Scheduler boot task starts them; the
  mesh process uses userspace WireGuard and carries the TLS transport itself (design/dsm.md).
  DSM loads the kernel's TUN driver only for packages that need it, so `nett install` loads it
  before it starts the services.
- Linux: when the kernel has no WireGuard, the mesh process uses the userspace data plane instead
  of failing to start.
- When a data plane update fails, the mesh process applies the desired state again after 1 second,
  then after twice as long each time up to 30 seconds, until it succeeds, and the failure stays in
  `nett status` and `nett site status` while it lasts. An interface that could not be created when
  the service started, for example because the system provided its TUN device later, stayed down
  until the next desired state or a restart, and after 5 minutes nothing showed the failure.

## [0.3.18] - 2026-11-16

- When a `public` member's WireGuard port or address changes, relays forward to the new one as
  soon as their assignment carries it. A relay kept the address it had bound before, also across
  its restarts, and learned the new one only from a handshake the member starts through it, which
  a member that only answers never does: every path to that member through a relay failed.

## [0.3.17] - 2026-11-16

- A pair that left a path because it was losing packets returns to it only once the path loses
  almost nothing for about a minute. A lossy path still answers most probes, and a pair went back
  to it after two replies, often within a second, and left again at the next burst of loss: tens
  of switches an hour, with most of the time spent on the lossy path.
- Linux: when a `public` member's WireGuard port changes while it runs, the probes on the
  WireGuard port move to the new port. They stayed on the old one until the mesh service
  restarted, so its direct path no longer answered probes and its relay legs were measured from
  a port the tunnel no longer used.

## [0.3.16] - 2026-11-16

- A pair moves to a better path, or to a relay much faster than its direct path, after the usual
  30 seconds even when two candidates of the same quality take turns at being the best; each turn
  started the 30 seconds again, so the pair could stay on the worse path.
- `nett status <peer>` shows the current path's round-trip time and loss as the tunnel measures them
  now; for a relay path the candidate table showed the values from before the switch.

## [0.3.15] - 2026-11-16

- A member measures its leg to a UDP relay from its WireGuard port, as the tunnel through that relay
  uses it. On a network that drops WireGuard's port toward a relay while other ports pass, the leg
  now shows as down, and the peer no longer moves onto that relay and back every minute or two.

## [0.3.14] - 2026-11-15

- Linux: one directory and one account. The trust store moves to `/etc/nett/state` and the relay's
  certificate to `/etc/nett/relay`, next to the keys, so `/var/lib/nett` and `/var/lib/nett-relay` go;
  the relay and the transport adapter run as users systemd allocates while they run, so the system
  users `nett-relay` and `nett-transport` go. The mesh process knows each helper by its systemd unit.
  The relay keeps its bindings in `/run/nett-relay` across restarts of the service. nett-node moves a
  machine to this layout after its upgrade: it copies first and keeps the old files until the upgrade
  has settled, then restarts once to remove them.

## [0.3.13] - 2026-11-15

- `sudo nett uninstall` removes everything nett placed on the machine except its identity, and says
  where that is: the services, the program, nett's own copy of the command, the upgrade records, the
  files of the running mesh, `/etc/resolver/nett.internal` on macOS, and on Linux also the `nett0`
  interface with nett's nftables tables and the system users with `/etc/sysusers.d/nett.conf`. The
  identity on Linux is given to root first. `sudo nett leave` also deletes the copy of the Hub's backup
  and the relay's certificate key. After both, nothing of nett remains. design/release.md section 8
  lists what nett places on each platform.
- Linux: the relay's and the transport adapter's units exist only while the desired state needs them;
  nett-node writes one when it starts the service and deletes it when it stops it.
- macOS: the services log only to the system log, an error that ends one and a panic included, so
  `/Library/Logs/nett` and `/etc/newsyslog.d/nett.conf` go. nett-node brings the launchd configuration
  up to the new program after an upgrade and reloads the mesh service with it; its own takes effect
  the next time launchd loads it, and the old log files go then.

## [0.3.12] - 2026-11-15

- macOS: the mesh service carries paths over TLS itself, as Tailscale does on macOS, so nett adds no
  account and no third service to a Mac. nett-node and `sudo nett install` remove the transport service
  of 0.3.11 together with its account and group `_nett-transport`, and the socket directory
  `/var/run/nett` is `0700` again. The TLS code now runs as root in the mesh process (ADR 0013).
- A relay's loopback port for TLS that cannot be opened, for example while another process still holds
  it, is tried again after 1 second and then at doubling intervals up to a minute. It stayed closed
  until the configuration changed, which would break the path over TLS on a Mac upgrading from 0.3.11.

## [0.3.11] - 2026-11-15

- macOS: paths over TLS work. The transport adapter runs as the launchd service
  `io.gotry.nett.transport` under its own hidden account, `_nett-transport`, which nett creates, and only
  while the machine has a path over TLS. Its connections leave through the physical interface like the
  mesh's own packets, so a proxy app's tunnel does not carry them. A Mac whose UDP to a relay is blocked
  now reaches it over TLS.
- `sudo nett install` with a new program also restarts a running relay and transport adapter, which
  otherwise kept the old program until the machine restarted.

## [0.3.10] - 2026-11-15

- A pair whose relay still answers but no longer reaches the other machine moves to another relay. It
  went back and forth between that relay's UDP and TLS paths, which share the broken leg, and stayed
  disconnected. A machine also reports a relay it has never reached as lost, so the other end does not
  move back to it.

## [0.3.9] - 2026-11-15

- The relay on a machine reaches that machine's WireGuard on loopback after an upgrade from 0.3.7. It kept
  the machine's public address it had learned, which works only where the cloud's network sends a
  machine's packets for its own public address back to it.

## [0.3.8] - 2026-11-15

- A machine that decides the path to a relay's machine also reaches it through that relay over TLS, which
  hands the packets to WireGuard there. The two stay connected when only TCP passes between them, for
  example when UDP across a border is blocked; before, every path between them crossed that UDP.

## [0.3.7] - 2026-11-15

- A stopping Hub says goodbye to every machine, which tries to connect again after about a second, and
  records when each was last seen and its disconnection. `nett site status` showed a machine that was
  online until the Hub restarted as last seen when it had connected, possibly hours before.
- A machine whose connection to the Hub breaks after more than a minute tries to connect again after
  about a second. It waited up to 90 seconds once earlier failures had lengthened its wait.

## [0.3.6] - 2026-11-15

- macOS: `nett` is signed with a Developer ID and notarized by Apple. macOS knows it as the same program
  across versions, so its firewall keeps letting other members reach the mesh process after an upgrade,
  and Gatekeeper accepts it.

## [0.3.5] - 2026-11-12

- On Linux, nett-relay and the transport adapter move to a new version once its upgrade has settled. They
  kept running the program they started with until the machine rebooted, through any number of upgrades.

## [0.3.4] - 2026-11-12

- A pair with little traffic moves to a relay that is much faster than its direct path, for example across
  a congested border: when the relay scores at most 70% of direct for 30 seconds. It returns to direct when
  direct comes close again or the pair carries more than 2 Mbit/s, so bulk transfers keep the direct path.
- On Linux, `nett doctor` says when `/etc/resolv.conf` names the upstream DNS servers instead of
  systemd-resolved's stub: programs then skip the routing of `nett.internal` to `nett0`, and only
  `resolvectl query` sees the names. It gives the command that points the file at the stub.

## [0.3.3] - 2026-11-11

- macOS: names under `nett.internal` resolve. The system resolver's queries to this machine's own mesh
  address are answered by the data plane, and other packets a Mac sends to its own mesh address get the
  checksum macOS leaves out for them, so local programs reach it over IPv6 as well as IPv4.
- `nett doctor` asks the DNS responder for this machine's own name, and reports a responder that does not
  answer as a problem rather than as a resolver setting.

## [0.3.2] - 2026-11-11

- macOS: a Mac reaches its own mesh address, and names under `nett.internal` resolve. The utun's address is
  point-to-point with itself, so macOS sent packets for it into the utun, and the system resolver's queries
  to the DNS responder timed out; the data plane now hands them back. `/etc/resolver` and its
  `nett.internal` file are readable by everyone.
- On Linux, `nett doctor` and `sudo nett install` say when ufw denies incoming connections without a rule
  for `nett0`: it drops what the mesh lets in, and other machines see this one as unreachable. The fix is
  `sudo ufw allow in on nett0`; nett filters the interface itself.
- Container members fall back to TLS when UDP is blocked: the Compose example runs the transport adapter
  as a third container in the mesh member's network namespace.

## [0.3.1] - 2026-11-11

- Container members: nett-node in its own container reads the mesh process's status and asks it to reload.
  The mesh process read a peer in another PID namespace as an error and closed the connection, so new
  desired states waited for the next restart and the site showed the machine as pending.
- A machine whose program nett-node does not install, such as a container member, counts the release it
  already runs as applied, and reports a newer one as available for its image to be upgraded.

## [0.3.0] - 2026-11-11

- Names: every machine answers as `<name>.nett.internal` (design/names-and-diagnostics.md). The mesh
  process answers `A` and `AAAA` for the site's machines on UDP 53 of its own mesh address and refuses
  every other name, so it never forwards. On macOS it writes `/etc/resolver/nett.internal`; on Linux the
  mesh service routes the suffix to `nett0` through systemd-resolved (`nett resolver`, run when the service
  starts) and does nothing without it. `sudo nett leave` removes the resolver file on macOS.
- `nett ping <peer>` sends probes through the tunnel and shows each round trip and, with sudo, the path it
  took; it works whatever the access rules allow. `sudo nett whois <address>` says which member, Edge or
  advertised prefix an address belongs to, from what this machine verified. `sudo nett doctor` checks the
  mesh service, the desired state, unreachable peers with their likely cause (closed WireGuard or relay
  ports), the clock, the relay, the TLS transport, the Hub connection, names, overriding units and failed
  upgrades, and exits with 1 when it finds a problem.
- The userspace data plane (macOS, and Linux members that use it) and relays ask for a 1 MiB receive buffer
  on their UDP sockets, which keeps short scheduling delays from dropping packets: in the lab the userspace
  data plane carries about 2.6 Gbit/s instead of 1.9, with no receive drops.

## [0.2.0] - 2026-11-11

- The Hub keeps an encrypted backup on every machine (design/hub.md section 8.2). `nett site link` creates
  `backup.key` in the site directory (keep a copy offline with `recovery.pk8`); the Hub seals a copy of its
  database and its identity key to it, and every machine fetches the latest copy into `hub-backup.enc` next
  to its configuration. When the Hub host is lost, `nett-hub restore --data <empty directory> hub-backup.enc`
  rebuilds it from any machine's copy with the `nett-backup-…` line, the machines connect to it on their own,
  and the next `nett site` command pushes what changed since. `nett site status` shows when the backup was
  made and how many machines keep it.
- Relays (design/site.md section 4.1, design/mesh.md section 5): `nett site relay <machine>` runs a relay on
  a public Linux machine, on UDP 41822 and TLS 443 unless `--port`, `--tls <port>` or `--no-tls` say
  otherwise, and `--off` stops it. Every connection then also goes through the relays other than its ends,
  over UDP and over TLS, and the path layer picks among them; a machine that cannot send UDP falls back to
  TLS. The relay creates its own certificate and the Hub learns its fingerprint; without a Hub, pass
  `--fingerprint` from `sudo nett status` on the relay. `nett relay` and `nett transport` are part of the
  Linux build and run as the system users `nett-relay` and `nett-transport`; nett-node starts them only
  while they are needed.
- When both ends of a connection are dial-only and their path breaks, they move to another relay together
  through the Hub within seconds, instead of waiting for the next time slot; the Hub only passes on messages
  the two members authenticate.
- Machines behind the same NAT connect over their LAN (design/mesh.md section 6): with a Hub, each machine's
  status lists its LAN addresses, and two connected machines on the same network get a LAN direct path.
- On Linux, nett's systemd units now live in `/usr/local/lib/systemd/system` and nett-node rewrites them
  when an upgrade changes them. A unit copied by hand to `/etc/systemd/system` would override them:
  `sudo nett install` stops and names it; move it away and run it again. The
  mesh service runs as the system user `nett` (created with systemd-sysusers), and `/etc/nett` belongs to its
  group, so the desired state is no longer readable by every user.
- `nett join <token> [--dir <directory>]` joins a machine that runs nett without nett's services, such as a
  container member: it does what `sudo nett install <token>` does and writes `hub.json` and `desired.json`
  in the directory; `nett leave --dir <directory>` undoes it. The container Compose example runs nett-node
  as a second container next to the member.
- The Hub limits what nodes can do to it (design/protocol.md section 11): 256 node connections, 16 handshakes
  at a time, 50 messages per second per session with bursts of 200. It keeps each machine's recent events
  (connections, applied and rejected changes, upgrades; 100 per machine for 30 days), and
  `nett site status <name>` shows the last ten. The Hub API is described by a generated OpenAPI document,
  `docs/api/openapi.json` (`nett-hub openapi`), with each operation's permission scope and risk level.
- `nett site status --json` prints only JSON; what was fetched from the Hub goes to standard error.
- Machines connected to a Hub upgrade themselves (design/release.md section 7). The Hub fetches
  `https://nett.gotry.io/release.json` every 6 hours (`nett-hub serve --releases <URL or file>`,
  `--releases off` to turn it off) and passes it on; nett-node downloads the program for its target,
  installs it only when the release signature verifies against the keys built into `nett` and the
  version is higher, restarts the mesh service, and rolls back to the previous program when the mesh
  service or the new nett-node does not come up. A version that failed is not tried again;
  `nett site status` shows each machine's version and the last upgrade problem. Releases also
  publish the bare program for each target. On Linux the program now lives in
  `/usr/local/lib/nett/nett` with the link `/usr/local/bin/nett`; `sudo nett install` and the install
  script set this up. The Hub's Compose example mounts the host's CA certificates.
- New machines join through the Hub (design/hub.md section 9, H2): with a Hub, `nett site add <name>` needs no
  `--keys`; it signs the node policy and prints one line to run on the new machine,
  `curl -fsSL https://nett.gotry.io/install.sh | sh && sudo nett install nett_enr_…`, the same on every
  platform. The install script only installs `nett` and checks it against the hash written in the script; the
  token carries an enrollment key, is valid for 30 minutes and works once, and `nett site invite <name>` prints a
  new one. A `--public` machine may leave out its public address: the Hub learns it (the global address the
  machine uses to reach the Hub, or the source address the Hub sees), and `nett site status <name>` shows the
  address and where it came from. `sudo nett leave` takes a machine out: it tells the Hub (every member then
  drops it) and removes the services, the mesh interface, and the machine's keys and configuration. Every
  `nett site` command first fetches what happened on the Hub (joins, departures, addresses) and records it in
  the site directory.
- Hub (design/hub.md section 9, H1): the new `nett-hub` (`serve`, `init`, `reset`; static Linux builds, a
  Compose example with Caddy in [packaging/hub/](packaging/hub/), a systemd unit for running it natively).
  `nett site link` links the site to a Hub; from then on every change is signed and pushed, and the Hub checks
  each signed artifact against the trust anchors pinned when linking (forged artifacts, older versions, the same
  version with other content, and bringing back a removed machine are refused whole) and composes each machine's
  desired state (identical to the file written without a Hub). The command waits up to 10 seconds and reports
  which machines applied the change and which rejected it or still have problems. `nett site invite <name>`
  prints `sudo nett install nett_enr_…` for an existing machine; it checks the node ID and trust anchors on the
  machine, writes the Hub configuration and starts the new `nett node` service (the control agent nett-node:
  connects to the Hub with Noise IK over WebSocket, writes the desired state file, asks the mesh process to
  reload it, reports its status; the mesh keeps working while the Hub is down). With a Hub, `nett site status`
  lists each machine's connection, version, acknowledgement and problems, and the state, path and round-trip
  time between each pair; `nett site status <name>` shows that machine's own status.
- On Linux, `sudo nett install` installs too: it puts `nett` in `/usr/local/bin`, creates or keeps the keys in
  `/etc/nett`, writes the systemd units built into it and starts them; `--config` imports the desired state,
  and a changed desired state is only reloaded. `sudo nett uninstall` stops and removes the services and keeps
  the keys and the desired state.
- Fixed: advertising routes again after removing all of them restarted the version at 1, which the mesh process
  rejected; the version now keeps counting.
- The site is kept with commands (design/site.md): `nett site add`, `set`, `remove`, `invite`, `edge`, `routes`,
  `allow`, `rules`, `status`. Every change first lists what will be signed (addresses and ports after selectors
  expand, connections added or removed), then signs once you confirm and rewrites the desired state of the
  machines it affects; pass `--yes` when not on a terminal. Which machines connect follows from the access rules:
  every pair a rule names, plus each dial-only machine with every public one; a pair of two dial-only machines
  is flagged as possibly unable to connect. Removing a machine also cleans up the rules that name it.
  `site.toml` and `nett site apply` are gone, and a 0.1.x site needs converting once; `nett keys` and
  `sudo nett install` print the line for `nett site add --keys`.
- The mesh process keeps a trust store on the machine (design/mesh.md section 4.2): the first accepted desired
  state pins this machine's trust anchors, and a desired state with different trust anchors is rejected as a
  whole; revocations and the applied versions of signed artifacts are written to disk, so after a restart
  older artifacts and revoked members are still refused; when the desired state file is rejected at start,
  the last state accepted as a whole is used. Machines that are already running build it from their current
  desired state on the first start after the upgrade, without losing connections. Location: `/var/lib/nett`
  on Linux — install the new `packaging/systemd/nett-mesh.service` (it adds `StateDirectory=nett`), otherwise
  `nett status` lists a "trust store" problem; `/Library/Application Support/nett/state` on macOS;
  `/etc/nett/state` in the mounted directory for the container image.
- `nett reload` reports a desired state for another node (a different node ID) as rejected and exits with 1.
  A new version of this machine's own node policy is refused once it has expired. The desired state file
  and its member and revocation counts are bounded.
- macOS: when the service configuration changes, `sudo nett install` unloads and reloads the service so the
  new configuration takes effect; it does not follow symbolic links when reading the desired state file.

## [0.1.5] - 2026-11-10

- Commands are regrouped by scope (`nett help` lists them by group; `--help` after any command shows its
  usage): commands for this machine are top-level, and `nett mesh` is only the mesh process run by the
  service manager. Renamed: `nett mesh install` / `uninstall` -> `nett install` / `uninstall`,
  `nett mesh keys` -> `nett keys`, `nett site build` -> `nett site apply`. Installed macOS services, systemd
  units and container images start `nett mesh` and keep working; update scripts and notes that use the old
  commands.
- New command `nett reload`: asks the mesh process to re-read its desired state file and shows whether it was
  accepted and what problems remain; it exits with 1 when the file is rejected. Container members use
  `docker exec <container> /nett reload`, Linux nodes `sudo nett reload`; on macOS, `sudo nett install` does
  this when the desired state changed. The 0.1.4 hint from `nett site build` said `docker kill -s HUP` for
  containers, which makes Docker treat the container as manually stopped, so an `unless-stopped` container
  no longer starts after the host restarts; if you followed it, run `docker restart <container>` once to
  clear that.
- macOS: `sudo nett install` prints the key line for the site description only while this machine has no
  desired state yet; later runs just report what happened.

## [0.1.4] - 2026-11-10

- New command `nett status`: this node's addresses and setup; for each peer whether it is connected, which
  path it uses, round-trip time and loss, and the last handshake; plus any rejected desired state, members
  or access rules. `nett status <peer>` shows the candidate paths and recent switches; `--json` prints the
  full status. It is read from the mesh process's local socket (`/run/nett/mesh.sock` on Linux and in
  containers, `/var/run/nett/mesh.sock` on macOS, `nett mesh --socket` to change it), which only root can
  read, so run `sudo nett status`. If you installed the systemd unit yourself, replace `nett-mesh.service`
  (it adds `RuntimeDirectory=nett`) and run `systemctl daemon-reload`; without it the mesh keeps working,
  the log has a warning and `nett status` cannot connect.
- `nett site build` puts node names into the desired state (unsigned, for display only). Earlier versions
  reject the field: upgrade nett on the nodes before giving them the new desired state; in the other order a
  node keeps using its previous desired state. Node names are at most 63 characters.
- Command-line messages and errors are in English only, and shorter.

## [0.1.3] - 2026-11-10

- A `dial-only` node's WireGuard port is picked by the system: the site description no longer sets
  `listen_port`, `ipv4` or `ipv6` for it, so a native member and a container member on the same host no
  longer compete for a port; `mesh interface ready` in the log shows the port in use. Earlier versions
  reject a desired state without a port: upgrade nett on `dial-only` nodes before giving them the new one.
- The WireGuard port cannot be one the mesh process uses itself (the probe port `41821` on mesh addresses,
  the TLS relay loopback ports `41830`–`41845`); `nett site build` reports it. Before, such a node stayed
  connected but sent and answered no probes, so it could not measure paths or notice failures.

## [0.1.2] - 2026-11-10

- A node in the site description can set `listen_port` for its own WireGuard port, so a native member and a
  container member on the same host each get one.
- The `nett site` directory defaults to `~/.config/nett` (following `$XDG_CONFIG_HOME`), so `--dir` is
  optional; `nett site init` makes the directory `0700`.
- `nett site build` writes each node's desired state to `nodes/<node>/desired.json` in the site directory.
- macOS: `sudo nett mesh install` finds this machine's desired state in the site directory of the user who
  ran sudo, so `--config` is only needed when the site is on another machine.
- macOS: `sudo nett mesh uninstall` reports the service as stopped only after its process has exited.

## [0.1.1] - 2026-11-09

- macOS: `sudo nett mesh install` does the whole setup: it creates this machine's keys and prints the line
  for the site description; with `--config <desired.json>` it checks that the desired state belongs to this
  machine, imports it and starts the service, and reloads without a restart when only the desired state changed.
- `nett mesh keys --dir` keeps existing keys and prints the same line again.
- The Homebrew caveats are in English only.

## [0.1.0] - 2026-11-09

First release: deploy a mesh with local signing before the Hub is ready.

- The mesh process: signed membership, automatic path selection and failover across direct, hole-punched
  and relayed paths; kernel WireGuard on Linux, a native member on macOS (userspace WireGuard and utun),
  and container members for container services on a Mac.
- Access is denied by default and opened by signed rules; the Edge address lets origin services see real
  client addresses.
- The signing tool `nett site`: keeps the recovery key on your own computer, signs nodes and rules, and
  writes each node's desired state.
- macOS: `brew install gotry-io/tap/nett`, then `sudo nett mesh install` installs the mesh service.
