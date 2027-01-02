# Failure classes

Every problem fixed in nett belongs to a class: a rule that must hold, which the same mechanism can break in more than one place. This page is the one list of those classes. Each one says what must hold, how it breaks, where the design holds it, and which tests guard it. Fixing one place and leaving the others leaves the class open, so a fix starts from its class (CLAUDE.md, "Handling problems").

- **Adding**: a fixed problem gets a test that reproduces it, and the test is listed under the problem's class. A problem whose mechanism no class covers starts a new class. Where and when the problem was found is not recorded here;
- **Converging**: when a fix adds a place to a class, check whether one general mechanism can replace the class's places. Before each minor version (0.4.0, 0.5.0, ...) every class is reviewed: two classes that share a mechanism become one, a rule enforced case by case moves to one mechanism, a guard that a broader one covers goes, and each "Not yet guarded" item gets a test or a reason;
- **Checked**: CI checks that every test named here exists and that every lab scenario and CI step named here runs in CI (`scripts/check-failure-classes.sh`). A guard that does not run does not guard.

Guards are written as `<crate>:<test function>`, `lab:<scenario>` (a `nett-lab run` scenario, design/prototype.md section 6), or `ci:<step name>` (a step of a CI workflow).

## 1. A measurement takes the path of what it judges

**Holds**: every measurement that chooses a path is taken on the port, transport and route the traffic it judges uses, and a reply counts only when it comes back the way its probe went. A path's state shown to the user is the measurement of that path as it carries traffic.

**Breaks when** a probe leaves from another socket than the tunnel (a network can treat ports differently, mesh.md section 7.1); when one end's probes stand in for a leg only the other end sees (the leg from a relay to the peer); when a value measured before a switch is shown after it; when what the Hub sees of two machines stands in for whether a path between them works (the address each reaches it from says nothing once the Hub is on their network); when a probe passes a guard that WireGuard's packets do not; when a value read on the machine stands in for one measured outside it (the address of its socket to the Hub for the address others reach it at); when a probe is smaller than what the traffic sends, and passes a path that takes no full-size packet.

**Where it holds**

- Probes of direct candidates and of UDP relays leave from the WireGuard port, and replies come back to it; probes of TLS relays travel inside the connection the tunnel uses (mesh.md section 7.1), and probes of obfuscated relays travel wrapped on the socket the tunnel uses, the relay's reply coming back to the port that sent the probe (obfuscation.md section 6);
- A path through a relay that failed while the relay still answered is broken beyond the relay; the relay counts as recovered only when the peer reports its leg without loss in a report covering the time since, and a relay the peer never reached is reported lost (mesh.md section 8.2);
- The current candidate shows the tunnel's measurement (status.md section 6);
- A path through a relay is measured end to end once a through probe has come back through that relay: the relay forwards it to the peer's WireGuard address and the peer answers, so neither the relay answering for its own leg nor a report of the peer's leg made before it broke makes the path look good; when through probes go unanswered and none has come back for 30 seconds while the relay answers, the path is judged from its segments again and held off as broken beyond the relay until the peer reports its leg working (mesh.md section 7.2, ADR 0029);
- Judged from its segments, a path through a relay has a round trip only with the peer's leg: until the peer reports it, and while the peer reports it down, this end's probes show only that the relay answers, so the path is no better path to move to and no loss check begins for it, whose result would outlast the report, and a failover takes it after the paths whose whole round trip is known, the relay on the peer's own machine among them (mesh.md section 7.2);
- Whether a LAN path works is found by probing it: every LAN address a peer reports is a candidate whatever the Hub sees of the two, an authenticated probe is answered from any address, the address the peer's probes come from is learned when another NAT sits inside the LAN, and both `dial-only` ends probe their LAN paths (mesh.md sections 6 and 7);
- A peer's obfuscated port is probed the way the tunnel reaches it, wrapped from the WireGuard port on the userspace data plane and through the obfuscated transport's loopback port on kernel WireGuard, and a reply counts only when it comes back that way; a probe on this machine's obfuscated port is answered through that port, so a peer that probes both of its ports measures each (obfuscation.md section 6);
- A direct or through probe that comes in from a transport's loopback port the data plane guards gets no answer, as WireGuard gets nothing from there; the prober takes the guarded ports from the engine when the data plane takes them (mesh.md section 5.3);
- A path over QUIC, which cannot fragment or resize a packet, is used only while it takes a full-size one: the connection measures its path's packet size before it carries anything, and closes when the path gets narrower (mesh.md section 5.3.1);
- The byte counts two ends compare to find the traffic's loss are read when the question and its answer pass, so they count the same packets (mesh.md section 7);
- A machine's public address is the one the Hub sees when that is globally reachable, and the machine's own report, its socket's address, only when the Hub sees it from the same network; which addresses are globally reachable follows the IANA special-purpose registries (hub.md section 5).

**Guards**

- `nett-transport:packets_cross_wrapped_and_only_the_relay_is_heard`
- `nett-relay:the_obfuscated_port_routes_between_plain_and_obfuscated_members`
- `nett-relay:a_member_with_its_own_obfuscated_port_is_reached_there_with_its_key`
- `nett-site:machines_the_hub_sees_on_their_own_lan_connect_over_it`
- `nett-site:every_lan_address_a_peer_reports_is_a_candidate`
- `nett-mesh:an_authenticated_probe_is_answered_from_any_address`
- `nett-mesh:a_lan_address_the_peers_probes_come_from_becomes_a_candidate`
- `nett-mesh:the_follower_takes_the_lan_path_that_answers`
- `nett-mesh:a_relay_that_failed_while_its_peer_restarted_is_taken_back_once_it_works`
- `nett-mesh:a_relay_whose_leg_to_the_peer_broke_is_not_taken_on_the_relays_answers`
- `nett-mesh:a_relay_whose_through_probes_stop_is_measured_from_its_segments_again`
- `nett-mesh:through_probes_lapse_only_when_some_were_not_answered`
- `nett-mesh:a_path_that_breaks_while_nobody_uses_it_is_left` (through replies that come minutes apart are no sign that they stopped)
- `nett-relay:through_probes_reach_the_peers_bound_address_and_one_reply_comes_back`
- `nett-relay:through_probes_need_the_senders_token_an_assigned_link_and_a_bound_receiver`
- `nett-mesh:idle_tls_ports_are_dropped` (a through reply from an idle TLS port still reaches the mesh on the userspace data plane, as the kernel's copy rule takes it before its guard)
- `nett-mesh:a_relay_the_followers_wireguard_port_cannot_reach_is_not_used`
- `nett-mesh:a_break_beyond_a_relay_moves_to_another_relay`
- `nett-mesh:a_relay_that_never_answered_is_reported_lost`
- `nett-mesh:a_relay_the_peer_reported_down_is_checked_once_its_leg_works`
- `nett-mesh:a_question_about_the_traffic_is_answered_with_the_counts_of_that_moment`
- `nett-mesh:the_answer_about_the_traffic_is_compared_with_the_counts_of_that_moment`
- `nett-mesh:the_traffic_is_asked_about_with_counts_of_that_moment`
- `nett-mesh:the_current_candidate_shows_the_tunnels_measurement`
- `nett-mesh:a_peers_obfuscated_port_is_probed_the_way_the_tunnel_reaches_it`
- `nett-mesh:a_probe_on_the_obfuscated_port_is_answered_through_it`
- `nett-mesh:probes_go_back_through_the_port_they_came_in_on`
- `nett-mesh:a_probe_from_a_guarded_loopback_port_is_not_answered`
- `nett-mesh:guards_tls_ports_nobody_uses` (the prober goes along with the data plane's guard)
- `nett-hub:the_address_the_hub_sees_comes_before_the_machines_report`
- `nett-hub:global_addresses_follow_the_special_purpose_registries`
- `nett-mesh:status_reports_peers_paths_and_no_secrets` (initial byte counters establish a baseline)
- `lab:admission` (both nodes see a counter change and report a connected peer with a path)
- `lab:quic-fallback` (transfers complete after the path narrows under a QUIC connection)
- `lab:wgport`, `lab:relay-far-leg`, `lab:relay-port-block`

## 2. What is derived from a source follows it when it changes

**Holds**: whatever is computed, bound, opened or started from configuration or from the program is redone when that source changes, while running and across restarts, and redone until it succeeds when setting it up failed: what made it fail, such as a device the system provides later, can pass with no source changing. A saved or learned copy never outranks a newer source.

**Breaks when** something is set up once at startup and the configuration changes later; a snapshot of the configuration taken before a batch of input is used for input that arrives after the configuration changed; saved state is restored over an assignment that changed while it was saved; a learned value is preferred to a configured one that has since changed, and the event that would teach the new value never comes; a member reaches one relay from two sockets, and the one it last used for a path of its own is taken for where every member reaches it; the one address a relay keeps for a member is a standby connection that its WireGuard takes nothing from, while both ends of a link meet over another; a limit on how often an address may change, meant for forged ones, also holds back a change its owner has proved; a helper process or a service manager keeps running the program or the unit it started with, or two mechanisms each restart it for the same change, one of them before the change has proved itself; a source that is starting and has not read its own configuration yet answers that there is nothing, and what depends on it takes that for the new state; a counter goes away with the artifact that carried it; what was set up for a connection outlives it, as a WireGuard peer that kept the endpoint it learned and its keepalive after the rules stopped connecting the pair.

**Where it holds**

- A relay keeps a `public` member at the address its assignment gives and moves it, with the sessions that went there, only when the assignment does; a handshake the member starts through the relay from another socket says where that session goes, not where the other members reach it. It restores a saved binding only for a member whose address it learns and while the assignment still gives the address it gave when saved, obfuscated addresses as UDP ones; the relay's own machine stays on loopback over saved and learned bindings (mesh.md sections 5.1 and 5.2);
- On Linux, the probes on the WireGuard port move with the port when it changes (mesh.md section 5.4);
- A desired state whose application hit a data plane failure is applied again, after 1 second and then twice as long each time up to 30 seconds, until it succeeds; the probe sockets and the DNS responder follow an interface that comes up later, and are retried the same way, as is a failure a smart gateway's periodic check of its forwarding finds (mesh.md sections 10.1 and 15);
- After an upgrade settles, and after `sudo nett install` brings a new program, the relay restarts on it, once; after an upgrade the nett service rewrites a unit or launchd configuration that differs from its program's, starts again with its own changed unit on Linux, and launchd reads the rewritten configuration when it next loads the service. The relay moves to a unit an upgrade rewrote in that same restart once the version has settled, and to one that differs outside an upgrade at once (release.md sections 4 and 7);
- A transport's loopback port that failed to open is opened again with backoff, without waiting for a configuration change, on the TLS and the obfuscated transport alike (mesh.md section 5.3);
- A record of a blocked endpoint ends once no candidate leads to that endpoint, so a peer that moved to another address or port is tried there (obfuscation.md section 5);
- The program of a release that could not be fetched is fetched again later, by nodes and by the Hub, after 1 minute and then twice as long each time up to an hour; a version is marked failed only when fetching again cannot change the outcome (release.md section 7);
- The version of a machine's advertised routes keeps counting after all of them are removed;
- A handshake between two `dial-only` members through a relay goes to where the other end's own handshake for that link came from, once there is one, rather than to its binding, which is one address for all its links (mesh.md section 5.2);
- A relay binds a `dial-only` member at once where its latest authenticated probes came from; only a change to another address, which may be forged, is limited to one a second (mesh.md section 5.2);
- A new desired state that changes a pair's candidates keeps the pair on the path it uses, with what was measured and reported of it, and a switch the two ends are settling, instead of starting the pair over: one end of a two-ended pair starting from the first relay, or forgetting a switch it has confirmed, while the other does its part splits the pair until it meets again (mesh.md section 8.4);
- A candidate a new desired state adds is probed every second for its first minute, as one at startup, also while the direct path in use is within 5 ms, where a candidate tried and never answered is left alone: a peer's new obfuscated port is taken without a restart (mesh.md section 7);
- `nett site status` lists the problems of a machine that applied the latest push from the status it reports when that changes, not from the reason it gave when applying, which describes that moment only (hub.md section 3.4);
- launchd keeps the configuration it loaded: `sudo nett install` compares the fingerprint the loaded service carries with the current configuration, not the file, which the service itself rewrites after an upgrade (release.md section 7);
- On Linux the data plane follows the desired state: the daemon starts on the userspace data plane when the desired state it starts from gives the machine an obfuscated port and on kernel WireGuard otherwise, and an accepted desired state that needs the other one is saved and the daemon exits to start on it; the userspace data plane takes over the interface and probe copy rules kernel WireGuard left (userspace.md section 4.2);
- The limits the user set on a machine are read with every reading of the desired state, whether that state is accepted or not, and before any peer at a start; a file that cannot be read keeps the limits in effect, or refuses everything when there are none yet (mesh.md section 12.2);
- The DNS responder judges each query by the names and the devices in effect once the query has arrived, also among the queries it reads in one batch: a device's query sent after the machine learned the device is forwarded;
- Until the daemon has read its desired state and its relay has opened the hand-off port, it answers nett-relay that it cannot tell yet, and only a relay that serves no TLS ends nett-relay: members' TLS connections stay open while the daemon restarts (status.md section 3.1);
- A status that lacks the relay's certificate or the WireGuard port, as one sent right after the daemon starts does, leaves what the Hub learned of them; only a status without a relay clears the certificate (hub.md section 5);
- A member is a WireGuard peer only while the desired state connects the pair, and goes with its learned endpoint, session and keepalive when the connection does (mesh.md section 4).

**Guards**

- `nett-relay:a_member_whose_assigned_address_changed_is_bound_there`
- `nett-relay:a_saved_binding_yields_to_a_changed_assignment`
- `nett-relay:the_relays_own_machine_stays_on_loopback`
- `nett-relay:a_session_a_public_member_starts_from_another_socket_leaves_its_binding`
- `nett-relay:a_public_members_tls_session_moves_to_its_next_connection`
- `nett-relay:two_members_that_left_their_standby_connections_meet`
- `nett-relay:only_the_other_ends_own_handshake_moves_this_one`
- `nett-relay:a_member_moves_at_once_to_where_its_probe_came_from`
- `nett-relay:obfuscated_addresses_survive_a_restart`
- `nett-mesh:a_starting_daemon_does_not_withdraw_the_tls_entry`
- `nett-mesh:whether_the_relay_serves_tls_is_unknown_until_the_desired_state_is_read`
- `nett-relay:nett_relay_outlasts_a_daemon_that_starts_again`
- `nett-node:a_new_version_that_keeps_exiting_is_rolled_back` (the relay restarts once per settled upgrade)
- `nett-node:an_upgrade_restarts_the_relay_once_with_its_new_unit`
- `nett-transport:a_port_held_by_another_process_is_opened_once_free`
- `nett-mesh:a_failed_interface_comes_up_on_a_retry`
- `nett-mesh:a_new_desired_state_replaces_a_pending_retry`
- `nett-mesh:a_gateway_whose_forwarding_breaks_lists_it_until_a_retry_succeeds`
- `nett-node:a_program_not_fetched_yet_is_fetched_again_later`
- `nett-node:a_program_whose_signature_does_not_hold_is_marked_failed`
- `nett-node:a_transfer_from_the_hub_that_breaks_off_is_fetched_from_the_hub_again`
- `nett-hub:only_verified_programs_are_served`
- `nett-site:advertised_routes_keep_counting_after_they_are_removed`
- `nett-cli:problems_after_applying_follow_the_reported_status`
- `nett-mesh:dial_only_pair_stays_together_when_one_ends_candidates_change`
- `nett-mesh:a_confirmed_switch_survives_a_new_desired_state`
- `nett-mesh:a_proposal_survives_a_new_desired_state`
- `nett-mesh:a_new_candidate_list_keeps_the_path_in_use`
- `nett-mesh:a_better_candidate_added_while_direct_is_fast_is_tried`
- `nett-mesh:a_blocked_record_ends_when_its_endpoint_changes`
- `ci:sudo nett install <token> (join the Hub, needs root)` (the service rewrites a launchd configuration that differs)
- `nett-node:the_loaded_service_shows_the_fingerprint_of_its_configuration`
- `ci:Full flow of sudo nett install (needs root)` (an older configuration loaded with the file current is loaded again)
- `nett-mesh:a_desired_state_for_the_other_data_plane_is_saved_and_asks_for_a_restart`
- `nett-mesh:a_machine_forwards_for_its_devices_only` (a query sent right after the machine learned its device)
- `nett-hub:a_relay_that_starts_again_keeps_its_learned_certificate_and_port`
- `nett-mesh:a_peer_goes_with_its_connection`
- `nett-mesh:limits_are_installed_on_their_own_and_fail_closed`
- `lab:port-change`, `lab:relay-restart`, `lab:machine-obfs`, `lab:hub-relay`, `lab:limits` (each data plane)

**Not yet guarded**: the restart of the relay by `sudo nett install` with a new program. It needs a second, different build of nett installed as root in one CI job, which the install flow does not build; until it does, it is watched when each release is installed on real machines.

## 3. A switch acts on evidence that covers its reason

**Holds**: a pair leaves a path only for a failure that another path can help, and returns only on evidence that covers the condition it left for. A hold waits on the improvement, not on one candidate. A re-handshake counts as done only when WireGuard confirms it.

**Breaks when** queueing is read as loss (every path shares the bottleneck); a loss at one end of the pair, or on a link every path shares, is read as the current path's, a candidate's few probes look clean by chance, and the pair leaves for it and a better score brings it back; a candidate's sparse probes keep a loss it had by chance, which holds a much faster path back; a peer that restarts makes plain UDP fail twice within the hour while obfuscated UDP fails too, and the plain endpoint is recorded as blocked; a peer that restarts loses its sessions, its paths answer their probes again, and the pair moves between its direct paths with the dead session until WireGuard handshakes again by itself; a peer that restarted has no preshared key, or both ends have a new one and start at the same time, so that their handshakes cancel each other and WireGuard waits 5 seconds, or start on two relays and neither reaches the other, or agree on another key while the handshake with the first is on its way, which undoes it; a lossy path answers a few probes and looks recovered, or a minute of its probes comes back clean by chance, as some minute does over hours when the rule is judged again at every probe; a path that steadily loses a fifth of its packets is judged by ten probes, which show it only when a window comes out high by chance, and the pair stays on it for minutes; a check from before the loss began counts as one that found another path clean during it; a loss that only the pair's own load meets, in a queue or at a limit that probes pass, is read as the path's, and the load takes it along from path to path; a loss that comes in bursts moves the pair at each of them; two equal candidates take turns at being the best and each turn starts a hold again; a late packet on the old path or a peer under load makes a re-handshake miss, and the miss is read as a failure; a failover target is chosen on replies from before the failure, so the relay that stopped with the current path is taken again over its other transport; a two-ended switch is proposed through a tunnel that has not answered on the current path, and the decider switches alone; an outage the follower measured on the path it is leaving is acted on after it carried out the decider's proposal, and it waits for another proposal and then rotates away on its own; a path whose probes pass while WireGuard does not is taken back each time it answers, by a rule that does not wait out its failures; the pair leaves a loss for the one path measured clean, and a rule that prefers a type, and does not look at what was measured, takes it on to another that loses.

**Where it holds**

- Late replies are queueing, not loss, and a path whose peer's packets still arrive has not failed (mesh.md sections 7 and 8.2);
- Before a candidate's score decides a switch, a check of 40 probes measures the candidates and the current path alike, and a candidate's score counts the loss it showed there: the pair leaves for loss only for a candidate measured clean twice in a row, and compares one that loses alike without the loss, so a loss every path shares moves nothing, a much faster path is still taken, and a loss a candidate had by chance does not hold it back (mesh.md section 8.2);
- The loss a path is left for is that of the pair's own traffic, hundreds of packets a second counted at both ends, when the path's own probes meet it too in each of two checks in a row, and where there is too little traffic to tell, that of those probes (mesh.md sections 7 and 8.2);
- A path left for its loss again within 10 minutes shows it low for 5 minutes before it is taken back (mesh.md section 8.2);
- A path left while losing packets returns, by whichever rule, only once at most 2 of its last 60 probes are lost and a loss check begun since then finds it clean (mesh.md section 8.2);
- A path of a better type that was not clean in the checks a loss was left on returns the same way, so the type decides only among paths not known to lose (mesh.md section 8.2);
- The 30-second holds last while some candidate qualifies, and the switch goes to the best one when they end (mesh.md section 8.2);
- A path that answers its probes while its tunnel does not has lost its session, not its way: the handshake is redone once on it, as soon as it answers, before any switch, with a new preshared key agreed first (mesh.md section 8.2);
- Two members without a common preshared key agree on one before their handshake: a machine that started asks, or says through the Hub that it has none, and its peer asks at once. Only the end that received the answer starts the handshake, both go on over the path the exchange took, and a relay lets the handshake follow it (mesh.md sections 4.3, 5.2 and 8.4);
- A re-handshake, which leaves WireGuard without a session until it completes, asks for no new preshared key, and one that overlapped a key exchange is redone once both ends have the new key (mesh.md sections 4.3 and 8.4);
- After a re-handshake, completion is confirmed and the handshake repeated once on the same relay; a peer under load gets the time WireGuard's cookie retry needs (mesh.md section 8.4);
- A failover, and the relay a `dial-only` decider proposes through the Hub, take only a path that answered since the failure was suspected, and the earlier replies of the paths that did not answer no longer make them a better path (mesh.md sections 8.2 and 8.4);
- A `dial-only` decider proposes a better path through the tunnel only once the tunnel has answered since the pair moved onto the current path (mesh.md section 8.4);
- A `dial-only` end carries out a switch both ends agreed on before it measures in the same step, so what it measures is about the path the pair is on (mesh.md section 8.4);
- When several better types answer, the switch goes to the best of them, not through each in turn, and a failover goes where that rule would take the pair next, so an outage costs one move and one handshake: both choose by the same rule (mesh.md section 8.2);
- A plain endpoint is recorded as blocked, and avoided from then on, only once its failure lasts: 5 minutes without an answer while obfuscated UDP carries the pair, or a second failure within the hour; one failure it recovers from, such as a first handshake lost at start-up, records nothing, and a failure of obfuscated UDP to the same peer ends the suspicion, as the peer or the network was down (obfuscation.md section 5);
- A pair on the obfuscated path to the peer's own port moves to a much faster relay only over obfuscated UDP: being faster never gives up obfuscation (mesh.md section 8.2, obfuscation.md section 5);
- A path the user chose is of a better type than every other, under the same rules: it is left when it fails, returns on its own answers and waits out its failures, and only being faster never takes the pair off it (mesh.md section 8.6);
- A path that keeps failing waits, longer each time, before any rule that moves the pair to a better path takes it again; a failover takes it only when nothing else answered, and leaving for loss never does (mesh.md section 8.2).

**Guards**

- `nett-mesh:stays_on_a_congested_relay_path`
- `nett-mesh:stays_on_a_congested_direct_path`
- `nett-mesh:tail_drops_while_queueing_do_not_switch`
- `nett-mesh:fails_over_when_only_the_peers_packets_arrive`
- `nett-mesh:late_tunnel_replies_keep_a_congested_path`
- `nett-mesh:a_loss_every_path_shares_does_not_move_the_pair`
- `nett-mesh:one_clean_check_does_not_move_the_pair_off_a_shared_loss`
- `nett-mesh:a_loss_every_path_shares_leaves_the_comparison_to_latency`
- `nett-mesh:a_chance_loss_on_a_sparsely_probed_relay_does_not_hold_it_back`
- `nett-mesh:a_faster_relay_that_loses_is_measured_once_a_minute`
- `nett-mesh:a_direct_path_that_loses_a_fifth_of_the_traffic_is_left_within_seconds`
- `nett-mesh:without_the_traffics_loss_the_probes_show_a_lossy_path`
- `nett-mesh:traffic_that_loses_less_keeps_the_path`
- `nett-mesh:checks_a_minute_apart_are_not_in_a_row`
- `nett-mesh:checks_in_a_row_begin_close_to_each_other`
- `nett-mesh:a_new_loss_is_checked_at_once_whatever_an_earlier_check_found`
- `nett-mesh:a_loss_only_the_tunnel_meets_is_left_too`
- `nett-mesh:a_loss_only_the_load_meets_does_not_move_the_pair`
- `nett-mesh:a_loss_that_has_ended_does_not_move_the_pair`
- `nett-mesh:a_loss_is_left_for_a_clean_path_and_not_for_a_broken_one`
- `nett-mesh:a_path_left_for_its_loss_again_is_held_longer`
- `nett-mesh:a_switch_starts_the_measured_loss_afresh`
- `nett-mesh:what_one_end_sent_and_the_other_did_not_receive_was_lost`
- `nett-mesh:little_traffic_tells_nothing`
- `nett-mesh:counts_that_start_again_are_no_loss`
- `nett-mesh:a_lost_answer_loses_no_traffic`
- `nett-mesh:a_path_that_loses_the_traffic_is_left_for_what_the_peer_counted`
- `nett-mesh:a_path_left_for_loss_returns_once_its_loss_is_low`
- `nett-mesh:a_lossy_path_whose_probes_look_clean_for_a_minute_is_not_taken_back`
- `nett-mesh:a_relay_left_for_loss_returns_only_once_its_loss_is_low`
- `nett-mesh:a_path_left_for_a_faster_relay_while_lossy_is_held_too`
- `nett-mesh:a_loss_is_not_left_for_a_lossy_path_of_a_better_type`
- `nett-mesh:a_better_type_not_taken_for_another_reason_than_its_loss_is_not_held_for_it`
- `nett-mesh:a_lossy_path_of_the_type_taken_is_probed_as_the_others`
- `nett-mesh:a_faster_relay_from_the_obfuscated_direct_path_is_an_obfuscated_one`
- `nett-mesh:two_equally_fast_relays_do_not_restart_the_hold`
- `nett-mesh:two_equally_better_paths_do_not_restart_the_hold`
- `nett-mesh:retries_a_rehandshake_that_did_not_complete`
- `nett-mesh:retries_an_incomplete_rehandshake_only_once`
- `nett-mesh:a_re_handshake_asks_for_no_key`
- `nett-mesh:a_handshake_that_crossed_a_new_key_is_redone`
- `nett-mesh:a_completed_rehandshake_is_not_repeated_and_one_of_an_idle_pair_is`
- `nett-mesh:only_a_handshake_after_the_rehandshake_confirms_it`
- `nett-mesh:waits_for_the_cookie_retry_when_the_peer_is_under_load`
- `nett-mesh:waits_for_at_most_two_cookie_rounds`
- `nett-mesh:a_lost_pair_moves_to_a_relay_that_answered_since_the_failure`
- `nett-mesh:a_lost_pair_does_not_return_to_a_path_that_went_down_with_it`
- `nett-mesh:a_pair_proposes_through_the_tunnel_only_once_it_answers`
- `nett-mesh:a_proposal_carried_out_with_an_outage_of_the_path_left_is_not_undone`
- `nett-mesh:a_recovery_goes_to_the_best_type_that_answers`
- `nett-mesh:a_failover_goes_to_the_type_the_pair_would_move_to_next`
- `nett-mesh:one_failure_that_recovers_records_no_block`
- `nett-mesh:a_second_failure_within_the_hour_records_the_block`
- `nett-mesh:a_peer_that_restarts_records_no_block`
- `nett-mesh:a_peer_that_restarts_is_handshaken_again_as_soon_as_it_answers`
- `nett-mesh:a_machine_that_started_tells_the_peers_it_has_no_key_with`
- `nett-mesh:a_peer_that_restarted_is_asked_for_a_key`
- `nett-mesh:an_end_that_restarts_gets_a_new_key_at_once`
- `nett-mesh:a_dial_only_end_that_restarts_meets_the_other_again`
- `nett-mesh:both_asking_at_once_end_on_one_key_and_one_path`
- `nett-mesh:a_request_that_crossed_another_is_given_up`
- `nett-mesh:a_restart_notice_after_the_exchange_changes_nothing`
- `nett-mesh:a_pair_without_a_session_exchanges_again`
- `nett-relay:a_pair_starts_where_the_key_exchange_went`
- `nett-mesh:a_restart_notice_authenticates_expires_and_is_no_switch_message`
- `nett-mesh:only_plain_udp_given_up_for_obfuscated_udp_counts_as_blocked`
- `nett-mesh:a_relay_that_never_carries_traffic_is_not_retaken_for_its_score`
- `nett-mesh:a_loss_does_not_keep_moving_the_pair_to_a_relay_that_never_carries_traffic`
- `nett-mesh:a_chosen_relay_is_used_while_it_works_and_taken_back`
- `nett-mesh:a_chosen_relay_broken_beyond_is_left_and_not_tried_at_once`
- `nett-mesh:a_much_faster_path_does_not_replace_a_chosen_one`
- `lab:congestion`, `lab:lossy-direct`, `lab:faster-relay`, `lab:chosen-path`, `lab:wg-cookie`, `lab:wg-rehandshake`, `lab:wireguard-block`, `lab:obfs-restart`, `lab:hub-restart`, `lab:key-exchange`

## 4. Waits are bounded and nothing slow holds up a loop that must keep going

**Holds**: every wait has a total time limit, and a backoff starts over once things work again; a transfer whose length depends on the link instead stops when it makes no progress, and holds up nothing while it runs. A slow disk, a slow client or a flood never stalls forwarding or a server: costly work runs off the loop, and floods are capped per source before it. A process that stops lets its sessions finish and record their end.

**Breaks when** disk writes run in the forwarding loop; a join or another wait runs on the thread the relay forwards on; a time limit applies to each read instead of the whole request; every handshake is handled before any limit; a connection's handshake runs in the loop that accepts connections, so one that says nothing holds up the others; a loop that waits for a connection to take what it sends does not read it meanwhile, so a peer that speaks counts as silent, or one way of a tunnel stops the other; a connection whose line went dead without a word is held until the system gives up on it; a connection or a request anyone can send is kept however many arrive and however slowly; a server waits without limit for such connections before it stops; a loop that always finds more on its socket never lets the other tasks of its thread run, since waiting for a socket and then taking from it in a batch counts nothing against the runtime's budget; a reconnect wait only grows; a wait that grows with each attempt is shared by several paths, so the one that works gets its turn late; a new connection waits for what another component sends on its own schedule; a command reports done while the service is still exiting; a server exits under its long-lived connections.

**Where it holds**

- The relay saves its state on a blocking thread, one save at a time (mesh.md section 5.2);
- The relay shares the nett daemon's runtime (ADR 0032): what the daemon does as it stops that waits (joining the local sockets' threads, which wait out their poll, and stopping the mesh's thread) runs on blocking threads, and the relay stops last, so a restart interrupts the connections through it only for the restart itself;
- The loops of the relay and the transports let the other tasks of the nett daemon's runtime run after every 32 datagrams (ADR 0041);
- The local socket gives each request and the input after it a total time limit (status.md section 4);
- The userspace data plane caps handshake messages per source and in total before the session layer (userspace.md section 4.1);
- The Hub handles a bounded number of connections, each in a task of its own off the loop that accepts them, with a time limit on its TLS handshake and on its request head; a connection carries one request, so none is kept open idle; the Hub reads a few link requests at a time, each within a time limit; and when it stops, a connection that has sent nothing ends and the requests being answered get a bounded time (hub.md sections 4 and 8, protocol.md section 11);
- The Hub reads a node's session while what it sends waits for the node's connection, with a bound on what waits and a time limit on a connection that takes nothing; nett-node gives a message up after a time limit (protocol.md sections 8 and 11);
- Each way of a TLS relay connection goes on by itself, at the member and at nett-relay, so a full upstream does not hold up the download (mesh.md section 5.3);
- A TLS or QUIC relay connection on which nothing comes back is replaced by the member after 15 seconds and dropped by nett-relay after 75, and one whose relay alone answers nothing, as while its daemon restarts, is kept (mesh.md sections 5.3 and 5.3.1); the Hub's sessions have their own keepalive (protocol.md section 8), and forwarded connections TCP's (mesh.md section 12.1);
- nett-node's reconnect wait starts over after a session that outlasted the longest wait (protocol.md section 8);
- Key requests of a pair that starts go round its paths, and the wait grows with each round, not with each request (mesh.md section 4.3);
- A TLS relay connection that closes after it ran for more than a second is replaced with the next packet, and the mesh sends the probe that authenticates a new connection when the TLS transport asks, rather than at its next probe of that relay (mesh.md section 5.3);
- nett-node runs on a thread of its own in the nett daemon: a panic there ends that run only, the mesh keeps working, and nett-node starts again after 5 seconds; stopping the service ends it and the wait before its next run (ADR 0013);
- A program download is abandoned after 60 seconds without data, from the Hub or the website, and runs in its own task beside the session (release.md section 7);
- `sudo nett uninstall` waits until launchd no longer has the service;
- The Hub says goodbye to each session and waits for it to record its end before exiting (hub.md section 8);
- A `nett site` command waits at most 2 seconds for the site directory's lock, then says another command holds it.

**Guards**

- `nett-relay:a_stuck_state_write_does_not_hold_up_forwarding`
- `lab:relay-restart` (the pair stays on the restarted relay, and no gap within 3 s of the restart lasts more than 0.5 s)
- `nett-relay:other_tasks_run_while_packets_wait`
- `nett-mesh:a_slow_client_cannot_hold_the_socket_past_the_time_limit`
- `nett-mesh:handshake_floods_are_capped_per_source_and_in_total`
- `nett-mesh:answers_about_the_traffic_are_for_members_and_bounded`
- `nett-mesh:a_loss_no_path_helps_against_is_checked_once_a_minute`
- `nett-mesh:over_budget_handshakes_get_no_response`
- `nett-hub:a_connection_that_says_nothing_holds_up_no_other`
- `nett-hub:connections_over_the_limit_are_closed_as_they_are_accepted`
- `nett-hub:a_request_head_that_does_not_arrive_ends_the_connection`
- `nett-hub:a_connection_carries_one_request`
- `nett-hub:stopping_does_not_wait_for_a_connection_that_says_nothing`
- `nett-hub:link_requests_over_the_count_limit_are_refused`
- `nett-hub:a_link_request_that_does_not_arrive_is_given_up`
- `nett-hub:a_machine_is_heard_while_a_program_waits_for_its_line`
- `nett-hub:what_waits_for_a_node_arrives_whole_and_in_order`
- `nett-hub:answers_wait_for_a_node_in_a_bounded_number`
- `nett-hub:a_connection_stalls_only_while_it_takes_nothing`
- `nett-node:sending_to_a_line_that_takes_nothing_is_given_up`
- `nett-transport:the_relay_is_read_while_what_goes_to_it_waits`
- `nett-relay:a_member_is_read_while_what_goes_to_it_waits`
- `nett-transport:a_relay_connection_gone_silent_is_given_up`
- `nett-transport:a_relay_connection_that_is_only_quiet_is_kept`
- `nett-transport:a_relay_connection_that_is_slow_is_kept`
- `nett-relay:a_member_gone_silent_gives_up_its_place`
- `nett-transport:a_connection_is_silent_when_nothing_follows_a_probe`
- `nett-relay:a_member_hears_the_line_while_the_relay_answers_nothing`
- `nett-node:reconnecting_starts_over_after_a_lasting_session`
- `nett-relay:a_closed_relay_connection_is_replaced_at_once_and_authenticated_on_request`
- `nett-mesh:a_new_tls_connection_gets_its_probe_at_once`
- `nett-mesh:every_path_is_asked_before_the_wait_grows`
- `lab:relay-proxy` (a reload of the reverse proxy leaves no gap of 1 s in the probe stream, and a connection the NAT router loses without a word none of 20 s)
- `nett-node:a_panicking_run_starts_again`
- `nett-node:stopping_ends_a_run_and_the_wait_before_the_next`
- `nett-node:what_the_hub_does_not_deliver_is_unavailable`
- `nett-hub:a_stopping_hub_says_goodbye_and_records_the_disconnection`
- `nett-lab:a_sender_connects_once_its_receiver_appears`
- `nett-site:a_command_waits_for_the_site_lock_for_a_bounded_time`
- `ci:Full flow of sudo nett install (needs root)`

## 5. Platform behavior is tested on the platform

**Holds**: what nett assumes about an operating system (where a packet to the machine's own address goes, which checksums it fills and expects, which socket options apply, how a service manager hands over credentials, what a peer in another PID namespace looks like) is tested on that system, as root where it needs root.

**Breaks when** behavior is reasoned from another platform or from documentation, code is built only against another C library than the one releases link, or a kernel is expected to refuse an option it does not know, where an older one ignores it, and only the real system shows the difference.

**Where it holds**

- On macOS, a packet to the machine's own mesh address goes back into the utun with its checksum filled in, and a DNS query to that address is answered in the data plane (userspace.md section 4);
- On macOS, a dual-stack underlay socket sets only `IPV6_BOUND_IF`, which also binds its IPv4 traffic (userspace.md section 6.2);
- On macOS, a connection a smart gateway redirects to its forwarding port is delivered through the utun, and the replies come back through it for the data plane to translate, with checksums the member accepts (mesh.md section 10.2);
- The peer of a local socket in another PID namespace, which the kernel reports with PID 0, is identified by its user ID;
- On Synology DSM the unit uses only directives its systemd 219 implements, taken from its source, because it accepts any other with a warning and does not apply it (dsm.md section 3);
- On Synology DSM, which loads the TUN driver only for packages that need it, `nett install` loads it before it starts the services (dsm.md section 6.2);
- A kernel without the WireGuard family gets the userspace data plane, and tearing down there leaves nftables alone: only the kernel data plane makes nett's tables, and a kernel without nftables may not answer at all (dsm.md section 5).
- On macOS a public certificate is verified by the system, and no root certificates are read into the nett service: reading them through the Security framework leaves several megabytes in the allocator at each connection, which Linux returns (hub.md section 4).
- Calls into the C library are built for musl, which releases link, as well as for glibc, which the tests and the lab run on: the two declare some arguments differently, such as the flags of `recvmmsg` (userspace.md section 4);
- A socket sends runs of datagrams as one segmented send only where the kernel says it knows the option: one before Linux 4.18, as on Synology DSM, ignores it and sends the run as one large datagram (ADR 0041);
- A frame of TCP segments the Linux userspace data plane coalesces carries the checksum start Linux expects, over the whole TCP length: the machine's own TCP takes a wrong one unseen, and a gateway that splits the frame to forward it sends segments nobody accepts (ADR 0041);
- On macOS the nett service runs without the allocator's nano zone, which keeps a page per size and CPU it has used and held megabytes for kilobytes of live objects; the running service is checked for it, since only the system shows which zones a process uses (architecture.md section 13.1);
- On macOS the allocator keeps the heap pages a burst freed, counted in the footprint: until it is told to let them go on macOS 15, until the system runs short of memory on macOS 27. The nett service hands them back every 30 seconds and starts with the allocator set not to keep them, a test measures the footprint fall to what is still in use with the service's settings, and CI runs it on both systems (architecture.md section 13.1);
- On a Docker host a container's connection into the mesh leaves behind Docker's masquerade, and its replies arrive on `nett0` to be forwarded to the container; a drop in any base chain is final, whatever accepts other tables hold, so nett's forwarding chain passes connections already established before it drops anything, and the lab runs containers behind a smart gateway and on a member beside it (mesh.md section 10.1);
- nett's rules in the system's `filter FORWARD` chain are written as `iptables-nft` writes them, the state of a connection with the xtables `conntrack` match: iptables, and Docker through it, cannot read a chain that holds nftables' own `ct state`, and the lab reads the chain with iptables (mesh.md section 10.1).

**Guards**

- `nett-mesh:a_packet_to_this_machines_own_address_goes_back_with_its_checksum`
- `nett-mesh:this_machines_own_dns_query_is_answered_in_the_data_plane`
- `nett-mesh:fills_in_a_checksum_the_system_left_out`
- `nett-mesh:a_socket_that_does_not_know_segmented_sends_gets_none`
- `nett-mesh:gro_coalesces_v4_and_v6_and_roundtrips_through_gso_split`
- `nett-mesh:underlay_follows_the_physical_interface_for_ipv4_too`
- `nett-mesh:a_mac_forwards_to_the_routes_it_advertises`
- `nett-mesh:a_peer_in_another_pid_namespace_is_identified`
- `nett-node:the_dsm_unit_uses_only_what_systemd_219_implements`
- `nett-mesh:a_kernel_without_the_wireguard_family_means_userspace`
- `nett-mesh:teardown_leaves_nftables_alone_without_kernel_wireguard`
- `nett-cli:tun_is_prepared_before_the_services_start`
- `nett-node:a_connector_for_a_public_certificate_loads_no_root_store`
- `nett-mesh:freed_heap_pages_go_back_to_the_system`
- `nett-node:the_plist_is_valid_and_runs_the_copy`
- `ci:utun, addresses, routes and forwarding (needs root)`
- `ci:Build this version and 99.0.0 of nett and nett-hub, statically linked`
- `ci:Full flow of sudo nett install (needs root)`
- `lab:gateway` (a transfer goes through a gateway whose card computes no checksums; iptables reads the `FORWARD` chain with nett's rules in it; containers on both gateways reach other members)

## 6. A mechanism some roles skip is not what all roles rely on

**Holds**: when a behavior depends on a side effect of a mechanism (probing, upgrading), every role that skips the mechanism gets the side effect another way.

**Breaks when** a role is added or changed (a follower that does not probe, a program that cannot replace itself) and keeps relying on what the skipped mechanism did; or a mechanism comes to run less often than what relies on it allows for (a link nobody uses is probed every 5 minutes, while the relay took a TLS connection silent for 2 as gone).

**Where it holds**

- A `dial-only` follower probes its TLS relays every 5 seconds, which keeps the standby connections authenticated (mesh.md section 5.3);
- The keepalives of a TLS relay connection, which nett-relay answers, are passed on to the relay, so it keeps a standby connection on which nothing else comes, however rarely its member probes (mesh.md section 5.3);
- A machine without an upgrader (set up with `nett join` under another service manager) applies a release it already runs and reports a newer one as available;
- The Hub and the container cannot replace the program they are started from, and upgrade through their state directory instead, with the same verification and rollback as machines (ADR 0026);
- On Linux the userspace data plane applies the kernel data plane's nftables rules on its TUN, so a machine on it keeps its filter, Edge and forwarding, and hands the kernel what it decrypts only once those rules are in place (userspace.md section 4.2);
- A device runs plain WireGuard, so it has neither the filter every member applies to what reaches it nor the path layer: the machine that opens a connection to a device applies the rules as it leaves, the relay follows a device's data when it changes networks, and a `dial-only` machine's probes tell the relay where its devices' handshakes go (devices.md sections 5 to 7);
- A relay without a TLS port has no nett-relay in front of it: `nett doctor` and `nett status` judge whether nett-relay asks for its ports only on a relay that serves TLS (names-and-diagnostics.md section 6).

**Guards**

- `nett-mesh:a_connection_to_a_device_needs_a_rule`
- `nett-mesh:rules_that_name_a_device_as_destination_decide_on_connections_to_it`
- `nett-mesh:a_linked_device_is_a_peer_of_its_own`
- `nett-mesh:a_dial_only_machine_reaches_its_devices_through_their_relay`
- `nett-relay:a_device_reaches_a_dial_only_member_where_its_probes_come_from`
- `nett-relay:a_roaming_devices_sessions_follow_its_data`
- `nett-mesh:the_dial_only_follower_keeps_its_tls_relays_authenticated`
- `nett-relay:a_quiet_members_connection_stays_its_address`
- `nett-relay:a_connection_nothing_comes_from_is_forgotten`
- `nett-mesh:with_netfilter_the_kernel_decides_what_comes_in`
- `lab:access`, `lab:devices` (each also on the userspace data plane)
- `nett-cli:a_relay_without_tls_needs_no_nett_relay`
- `nett-cli:only_a_relay_with_tls_shows_whether_nett_relay_asked`
- `nett-node:node_envelopes_omit_the_wall_clock`
- `nett-hub:hub_envelopes_include_whole_unix_seconds`
- `nett-node:a_machine_without_an_upgrader_reports_only_a_newer_release`
- `nett-node:a_new_version_that_does_not_settle_goes_back_to_the_one_before`
- `nett-node:failure_history_keeps_the_latest_attempt_and_the_highest_other_versions`
- `nett-node:recording_a_failure_replaces_unreadable_history`
- `nett-node:only_higher_versions_for_this_target_are_planned`
- `nett-hub:the_hub_relays_and_upgrades_only_as_approved`
- `ci:Join, reach a service beside a container over the LAN, upgrade in place, roll back (needs Docker)`
- `lab:dial-only-switch`

## 7. Input is checked where it enters

**Holds**: configuration and files are validated at the boundary, against what the machine itself uses, before anything acts on them.

**Breaks when** a value is valid on its own but collides with something nett uses (a port); a release starts reserving a port a site already gives a machine, and the machine then rejects the desired state it saved and starts without its mesh; a file is checked and then opened, so what is opened is not what was checked; or a parser reads a value nested inside its input again without counting it against its depth limit, so a request anyone can send overflows the stack and ends the process; or the Hub reads a request up to the size its largest request has before it knows the sender, so a few such requests fill the memory its service allows and the Hub is killed.

**Where it holds**

- The probe port, the one port nett binds that a WireGuard or relay port may not be, is rejected when the desired state is built and when it is applied; the transports' loopback ports go around the machine's own WireGuard and relay ports instead of forbidding them, and a WireGuard port the system assigns avoids them (site.md section 4, mesh.md sections 5.3 and 5.4);
- `sudo nett install`, running as root, opens the desired state from the user's directory without following links or blocking, and checks the file it opened;
- A file read checks for an extra byte without overflowing when the limit is the largest possible byte count;
- The TLS and obfuscated transports check a configuration from the mesh before applying it, and one they refuse leaves the running transports as they are: they may be the machine's only path (mesh.md section 5.3);
- The target names of a release manifest are checked before the Hub names files after them, and the version and target a node asks for are only compared with what the Hub holds, never used as a path (release.md section 7);
- A TLS connection nett-relay hands to the relay in the daemon gets nothing forwarded and no answer until an authenticated probe identifies its member, and nett-relay closes one the relay has not answered within 30 seconds (mesh.md section 5.3);
- Every datagram on a machine's obfuscated port is opened with its key before WireGuard or the mesh reads it, and what does not open, a replay among it, gets no answer; which port a peer is answered through is learned only from a packet WireGuard authenticated, so a forged source address moves no peer's replies between the ports (userspace.md section 4.1);
- JSON from outside is bounded in size before it is parsed and in depth while it is: the link request, which the Hub parses before it looks at the link code, a machine's status report and signed payloads go through one parser whose depth limit counts every level, those of a value it reads again included;
- What the Hub reads before it knows the sender is as large as that request gets: a request head is at most 16 KiB, a link request at most 64 KiB, and on every other route the Hub checks the owner token, which is in the headers, before it reads the body (hub.md section 4, protocol.md section 11).

**Guards**

- `nett-mesh:listen_port_avoids_the_ports_nett_uses_itself`
- `nett-mesh:loopback_ports_go_around_the_machines_own_ports`
- `nett-mesh:automatic_port_skips_the_ports_nett_uses_itself`
- `nett-cli:reads_only_regular_files_without_following_links_or_blocking`
- `nett-core:a_maximum_file_limit_still_reads_the_contents`
- `nett-transport:a_refused_configuration_keeps_the_running_ports`
- `nett-trust:manifests_and_versions_from_the_network_are_checked`
- `nett-hub:nodes_fetch_the_program_of_a_release_from_the_hub`
- `nett-relay:the_transport_adapter_accepts_the_certificate_by_fingerprint`
- `nett-relay:a_handed_over_tls_connection_authenticates_and_carries_its_member`
- `nett-mesh:an_obfuscated_port_carries_the_tunnel_wrapped_both_ways`
- `nett-mesh:an_obfuscated_port_carries_the_tunnel_and_the_probes`
- `nett-hub:a_link_request_nested_without_bound_is_refused`
- `nett-hub:a_request_head_over_the_size_limit_is_refused`
- `nett-hub:a_link_request_over_the_size_limit_is_refused_unparsed`
- `nett-hub:a_site_request_without_the_token_is_refused_before_its_body_is_read`

**Not yet guarded**: a machine's status report and a signed payload nested the same way. They reach the one build of the parser the Hub links, so the link request's guard fails for them too when that parser stops counting the levels of a nested value.

## 8. Output says what happened and what to do

**Holds**: machine-readable output stays machine-readable; an error names what was being done and the likely cause; a diagnostic tests the component itself, not a proxy for it; output shows what the reader needs at that point (architecture.md section 14.3).

**Breaks when** a report goes to standard output beside JSON; a write to a reader that has gone panics; an error is wrapped as a generic one; a check asks a different component than the one it judges; a message names a next step that does not do what it says; output repeats what was needed only once.

**Where it holds**

- With `--json`, reports go to standard error;
- `nett doctor` asks the DNS responder for this machine's own name and tells apart the ways a resolver can bypass it (names-and-diagnostics.md section 6);
- `nett doctor` judges ufw's rules only when it can read them, which only root does, and names ufw dropping a reverse proxy in a container on its way to nett-relay unless an established connection shows the proxy gets through (names-and-diagnostics.md section 6);
- `nett doctor` and the Hub choose the highest failed upgrade by its numeric version, including across 0.9 and 0.10;
- The command `nett-hub restore` gives as the next step does what it says: `nett site status`, like every `nett site` command, says that the restored Hub is behind this computer's copy, lists what it lacks and pushes it back once confirmed, rather than showing the copy as if the Hub had it (hub.md section 8.2);
- A download over the upgrade limit names the URL and the limit;
- `sudo nett install` prints the machine's keys only while it has no desired state;
- A data plane failure stays listed while its retries fail, also after the 5 minutes a single failure is listed, and goes once a retry succeeds (status.md section 6);
- A TLS relay that keeps failing for one reason is warned about when the reason appears and every 10 minutes while it lasts, with the attempts in between, though the mesh's probes make the transport try as often as once a second (mesh.md section 5.3);
- The log says that peers were applied when a desired state is applied or the set of peers changes, not at the new key each pair in use agrees on every 2 minutes (mesh.md section 4.3);
- Logs are plain text: the log formatter is built without color support, so no program writes terminal color codes into the journal or a log file;
- The change listing says that two `dial-only` machines without a relay connect only over a LAN, and gives the command that adds one (site.md section 6);
- The change listing names what the Hub learned about a machine that its reachability line does not show (its WireGuard port, LAN addresses, relay certificate), so that a change fetched from the Hub is never an empty report (site.md section 7);
- The change listing names a relay's obfuscated port, which the user opens in the machine's firewall, and `nett site relay --obfs` names the Hub and the machines on a release too old for it (site.md section 4.1, obfuscation.md section 5);
- `nett site status` names a public machine whose WireGuard port answers no probe from machines that reach it otherwise and not over its obfuscated port, with those machines, the machines it does answer, and what to do, rather than leaving each machine's view to be read one by one (hub.md section 3.4);
- A follower's path comes from WireGuard's current endpoint, and an endpoint that came in on the machine's obfuscated port shows as `direct_obfs`: the peer sends from the same address over plain and obfuscated UDP, so only the port the data plane records tells them apart; an endpoint that is a relay's own address, where a relay sends to a `public` member, shows that relay (status.md section 6);
- `nett status` names the peers that measure the path with this machine, whose `RTT` and `LOSS` it shows as `-` (status.md section 7.1);
- A command whose reader has gone ends quietly with success, a message that cannot be written leaves the exit status alone, and any other failure to write the output says why: the programs write through `nett_core::output`, and the workspace lints deny `println!` and its kin, which panic instead (architecture.md section 14.3);
- A program the installed one runs through its open file names its process after the installed program, not after the file descriptor's number (release.md section 7);
- The command nett gives for its log on macOS finds the service's lines whatever file the build first ran from on the machine, which the system log names the process after: it selects names beginning with `nett`, and every message that gives it takes it from one place (userspace.md section 6.3);
- A live view whose terminal hung up, as when the screen or tmux session holding it closes without SIGHUP reaching it, ends with success: it reads the terminal itself, as crossterm's event reader reads an ended input in a loop it never leaves, and it skips ratatui's restoring and the terminal's drop, which report with `eprintln!` (top.md section 7).

**Guards**

- `nett-cli:doctor_reports_the_highest_failed_upgrade_by_version`
- `nett-cli:a_restored_hub_behind_the_copy_is_reported_and_keeps_it`
- `lab:hub` (a Hub restored from a backup older than the last change gets that change back from a command that only shows the site)
- `nett-cli:a_responder_that_does_not_answer_its_own_name_is_a_problem`
- `nett-cli:a_resolv_conf_past_systemd_resolved_is_named`
- `nett-cli:ufw_rules_this_user_cannot_read_are_not_judged`
- `nett-cli:ufw_that_drops_the_proxy_before_a_relay_is_named`
- `nett-cli:an_established_connection_is_read_from_the_kernel_table`
- `nett-mesh:a_data_plane_failure_is_listed_until_a_retry_succeeds`
- `nett-mesh:a_new_key_for_the_same_peers_is_not_reported_as_peers`
- `nett-transport:a_relay_failing_the_same_way_is_warned_about_once_per_reason`
- `lab:relay-proxy` (a certificate for another name, tried every second for 20 s, is warned about once)
- `nett-hub:logs_carry_no_terminal_color_codes`
- `nett-site:every_lan_address_a_peer_reports_is_a_candidate`
- `nett-site:what_the_hub_learns_about_a_machine_is_listed`
- `nett-site:relay_changes_are_listed_with_the_paths_they_change`
- `nett-cli:a_wireguard_port_others_cannot_reach_is_named`
- `nett-cli:a_wireguard_port_obfuscation_carries_is_not_named`
- `nett-mesh:a_follower_reached_at_its_obfuscated_port_shows_it`
- `nett-mesh:a_follower_reached_through_a_relay_shows_that_relay`
- `nett-cli:the_overview_names_the_peers_that_measure_the_path`
- `nett-cli:a_closed_output_ends_the_command_quietly`
- `nett-cli:a_terminal_whose_far_end_closed_ends_the_view`
- `nett-cli:a_closed_error_output_keeps_the_failure`
- `nett-node:a_program_run_through_its_file_keeps_its_name`
- `nett-cli:a_full_output_says_why_and_fails`
- `nett-hub:a_closed_output_ends_the_command_quietly`
- `ci:Full flow of sudo nett install (needs root)`

**Not yet guarded**: JSON output of `nett site status --json` while a command records what happened on the Hub, which needs a Hub that serves those updates to the command line in a test; the error for a download over the size limit, since the client fetches only `https://` URLs verified by the operating system, which a test cannot serve (the limit itself is guarded by `nett-node:a_program_larger_than_any_release_is_refused`, and the error is one message naming the URL and the limit).

## 9. What a tunnel carries goes out as it arrives

**Holds**: every TCP connection that carries a tunnel's packets or a forwarded stream sends each write at once: as the UDP path would for a tunnel, and as the two ends would see it without a forwarder in between. Every UDP socket that carries a tunnel's packets holds a burst, so a short delay in reading it drops nothing.

**Breaks when** a socket keeps Nagle's algorithm: a small packet waits until the one before it is acknowledged, and with probes and keepalives sharing the connection most requests through it wait a round trip and the peer's delayed acknowledgement more; or a UDP socket keeps the system's default receive buffer, which holds less than 2 ms at gigabit rates, and TCP inside the tunnel reads the drops as congestion; or WireGuard is pointed at a loopback port its transport has not opened yet, and the first handshake is refused and waits for WireGuard's retry 5 seconds later; or what was held while a relay could not be reached goes out first once it can, and the relay refuses the old probe and the connection with it; or a loop queues one batch after another for a connection before the connection gets to send any, and a burst longer than the queue loses all but its end; or an error about one destination drops what goes to the others in the same batch; or a change to some transport targets starts every target again and drops their connections.

**Where it holds**

- Both ends of a TLS relay connection turn Nagle's algorithm off: the TLS transport when it connects, nett-relay when it accepts (mesh.md section 5.3);
- A served port's forwarder turns it off on both of its connections;
- A TLS relay connection that falls behind sends its newest packets: each end's send queue keeps 32 and drops the oldest, and the probe that opens the connection goes first and is never dropped (mesh.md section 5.3). The loop that fills the queue lets the connection take each batch before the next, and the same holds for a QUIC connection (section 5.3.1);
- Every socket that carries tunnel traffic asks for a 1 MiB receive buffer: the WireGuard port socket, the relay's sockets, and the transports' loopback ports and the obfuscated transport's socket to its relay (userspace.md section 4);
- What waits for a TLS relay connection is dropped after 10 seconds (mesh.md section 5.3);
- The mesh opens each new loopback port of the transports before it points WireGuard at it, and the transports take it from there; targets that stay keep their task and connection when others change (mesh.md section 5.3);
- On Linux the userspace data plane, the relay and the obfuscated transport receive and send in batches, in order per socket, so a burst costs a system call per batch; a datagram longer than 2048 bytes is not a tunnel's and is dropped, and one that cannot go out holds back none of the others (userspace.md section 4, ADR 0041).

**Guards**

- `nett-relay:both_ends_of_a_tls_relay_connection_send_each_packet_at_once`
- `nett-transport:a_full_send_queue_drops_its_oldest_packet`
- `nett-transport:the_opening_message_goes_first_and_is_never_dropped`
- `nett-mesh:the_buffer_never_shrinks`
- `nett-mesh:a_new_port_is_open_before_its_transport_takes_it`
- `nett-mesh:loopback_ports_are_opened_before_wireguard_is_pointed_at_them`
- `nett-transport:a_packet_sent_before_the_transport_starts_is_not_lost`
- `nett-transport:a_packet_held_too_long_is_not_sent`
- `nett-transport:a_target_that_stays_keeps_its_task_when_others_change`
- `nett-mesh:a_batch_takes_what_is_queued_and_leaves_out_what_is_too_long`
- `nett-mesh:datagrams_go_out_in_order_batch_after_batch`
- `nett-mesh:a_destination_that_fails_holds_back_nothing_for_the_others`
- `nett-relay:a_burst_longer_than_the_queues_crosses_a_tls_connection`

**Not yet guarded**: the served port's forwarder. Its two sockets live inside the task that copies one to the other, and a test sees only their far ends, whose setting says nothing about the forwarder's; the setting sits beside the copy, in one place. The same holds for each transport's request for a larger receive buffer, one call beside the socket it opens; the throughput scenario (design/obfuscation.md section 9) shows a missing one as retransmissions, and runs before releases that change a transport rather than in CI, since its numbers need a quiet machine.

## 10. A secret is readable only where it is meant to go

**Holds**: private keys, tokens, obfuscation keys and the site's relay key are written out only where they are meant to go: the files that keep them (`0600`, ADR 0035), and the messages that deliver them to the process that uses them. Everywhere else, a log line, an error, an event file or a `Debug` print, they read as redacted (hard rule 10).

**Breaks when** a type that holds a secret derives `Debug` or `Serialize`, and a structure that contains it is logged or written to an event file whole.

**Where it holds**

- Lab command errors and report details redact join tokens, Hub link codes and owner tokens, while each command's output still passes whole to the next step;
- Each key type prints as redacted: the mesh's private key, probe tokens, obfuscation keys, the relay key and the backup key;
- The transport configuration, which the lab's event file writes whole, serializes its obfuscation keys as redacted; it goes to the transport in memory only;
- A file that keeps a key is written to a temporary file of its own, `0600` from creation, and published whole; a key, a recovery key and the first site state are published only where no entry has the name, a link included, so concurrent creators never mix one's key with the other's certificate; removing such a file also removes the temporary copies interrupted writes of it left (ADR 0035);
- A private file, the desired state included, takes nothing from what it replaces: neither the mode of the file before it nor, through a link, the place or the permissions of another file.

**Guards**

- `nett-core:removing_a_file_also_removes_what_interrupted_writes_left`
- `nett-relay:concurrent_creators_load_the_same_relay_identity`
- `nett-core:only_one_creator_can_publish_a_private_file`
- `nett-core:a_failed_replacement_leaves_only_the_original_entry`
- `nett-site:initializing_a_site_leaves_existing_directory_entries_alone`
- `nett-cli:replacing_a_program_never_removes_an_unrelated_temporary_file`
- `nett-core:a_private_file_takes_nothing_from_what_it_replaces`
- `nett-node:the_desired_state_is_written_private`
- `nett-core:a_serialized_configuration_carries_no_key`
- `nett-mesh:loads_wireguard_keys_with_strict_permissions`
- `nett-mesh:relay_credentials_are_redacted_in_desired_state_debug_output`
- `nett-mesh:the_obfuscation_key_stays_out_of_debug_output`
- `nett-site:the_site_relay_key_stays_out_of_debug_output`
- `nett-trust:the_key_line_round_trips_and_is_not_printed`
- `nett-relay:the_certificate_is_created_once_and_kept`
- `nett-cli:site_and_node_hub_files_are_private_and_reject_each_other`
- `nett-relay:a_damaged_key_is_kept_when_the_certificate_is_missing`
- `nett-relay:a_relay_assignment_hides_its_probe_token`
- `nett-lab:reports_and_command_errors_hide_tokens`
- `nett-proto:link_credentials_stay_out_of_debug_output`
- `nett-cli:join_prefers_an_explicit_token_and_keeps_both_inputs_out_of_errors`
- `nett-proto:the_enrollment_key_round_trips_and_stays_out_of_debug_output`

## 11. What is sent on a change is a change in meaning

**Holds**: what a machine sends because something changed is judged on the values that mean a change, not on counts, measurements and times that move at every reading. What moves at every reading goes at a slow pace, fast only while something needs it, and the fast pace ends when that does: it neither keeps itself up nor outlives its reason.

**Breaks when** a change is judged by comparing a whole document whose counts move, so that on change becomes always (the whole status every 15 seconds, about 50 MB a day for a machine with five peers); when a measurement that turns with single probes counts as a change (a candidate's answers across a lossy border, the NAT type); when a faster pace asked for a viewer outlives the viewer; when a fast pace is judged on counts it moves itself, so that it never ends (the mesh's own probes and WireGuard's keepalives taken for traffic of the pair's users, so every pair was measured as one in use); when a state that asks for a fast pace is cleared only by an event that need not come (a relay left for its loss, probed every second until the pair moved back to it, on a pair that had long returned to its direct path); when a search with no end goes on at the pace of its first seconds (every path of a pair whose peer is off, probed again as soon as the last round failed, more often than those of a pair in use, for as long as the machine was off; each move of that search asked for a key again, past the longest wait between key requests, and left a line in the log and an entry among the 32 recent events).

**Where it holds**

- nett-node reports its status when it changes, judged without its counts and measurements, the answers of candidates other than the current one, the NAT it measures and the times that move with them, and at least every 10 minutes (hub.md section 5);
- Samples go only while a `SampleRequest` lasts, which the Hub renews only while a live view's stream is open, and which a machine holds to at least 1 second apart and at most 60 seconds (hub.md section 5, top.md section 6);
- The Hub passes samples and reports only to open streams, and keeps none;
- A pair is measured as one in use only while its users send something: the mesh's own messages in the tunnel, and WireGuard's keepalives and handshakes, alone or together as they come, are subtracted from the byte counts first (mesh.md section 7);
- A path left for its loss is probed every second only while the pair could go back to it, and until its loss is measured low (mesh.md section 8.2);
- The rounds of probes that look for a working path to a peer wait a tenth of the time nothing has come from it, at most 30 seconds, and start at once when something does; the moves of the search ask for no key and are no events (mesh.md sections 4.3 and 7).

**Guards**

- `nett-node:reports_go_when_the_status_changes_not_when_counts_move`
- `nett-node:sampling_follows_requests_within_bounds`
- `nett-hub:streams_are_counted_and_capped`
- `nett-hub:an_open_stream_brings_the_machines_samples`
- `nett-mesh:what_the_mesh_and_wireguard_send_by_themselves_is_no_use`
- `nett-mesh:a_message_read_on_either_side_of_its_count_is_no_use`
- `nett-mesh:a_users_packet_is_use_at_the_next_reading`
- `nett-mesh:a_handshake_without_a_session_is_use`
- `nett-mesh:counts_that_start_again_are_use_once`
- `nett-mesh:a_message_is_counted_with_its_headers_and_padding`
- `nett-mesh:only_what_its_users_send_makes_a_pair_active`
- `nett-mesh:a_pair_nobody_uses_is_probed_rarely_until_someone_does`
- `nett-mesh:an_idle_pair_is_probed_every_ten_seconds_and_leaves_a_broken_path`
- `nett-mesh:an_idle_pair_probes_a_new_candidate_for_a_minute`
- `nett-mesh:a_relay_left_for_loss_is_probed_as_the_others_on_a_direct_path`
- `nett-mesh:a_relay_whose_loss_ended_is_probed_as_the_others`
- `nett-mesh:a_silent_peer_is_probed_in_proportion_to_its_silence`
- `nett-mesh:a_silent_peer_is_probed_at_once_on_request`
- `nett-mesh:a_peer_that_is_off_is_probed_rarely`
- `nett-mesh:a_network_that_comes_back_finds_every_peer_at_once`
- `nett-mesh:a_new_address_of_a_silent_peer_is_probed_at_once`
- `nett-mesh:a_follower_probes_the_lan_paths_of_a_silent_peer`
- `nett-mesh:a_silent_peer_is_looked_for_on_one_path_a_round`
- `nett-mesh:dial_only_pair_meets_after_a_long_outage`
- `lab:idle` (on kernel WireGuard and on the userspace data plane)
- `lab:away` (on kernel WireGuard and on the userspace data plane)

**Not yet guarded**: the bytes a site's machines send in a day with no view open, which depends on how often their paths really change; it is measured on real machines after each release that changes what a status holds.

## 12. A bound is not the value it bounds

**Holds**: a decision that needs a value reads the value, or a state that implies it, and says which; a worst-case bound on the value is not taken for the value.

**Breaks when** the kernel's maximum clock error, which grows by the worst drift from the last synchronization, is read as the clock's error: a clock milliseconds off counts as unsynchronized about an hour after its time service last set it, gives up time slots and shows `clock not synchronized`.

**Where it holds**

- The clock counts as synchronized while the system's time service keeps it so: the bound below the kernel's own limit, and on macOS the kernel not reporting it unsynchronized (mesh.md section 8.4).

**Guards**

- `nett-mesh:a_synchronized_clock_is_trusted_whatever_its_bound`

**Not yet guarded**: reading the kernel's values, one system call on each platform beside the rule; the lab's clock scenario (17) sets whether a clock is trusted rather than reading it.

## 13. The user's key signs what the user was shown

**Holds**: a new version of an artifact that no change calls for is signed only by a modifying command, which lists what it signs and asks first (site.md section 7). A step that asks nothing signs only what it has to: the artifacts changed by what it records, which is narrowing, or the keys of a machine that joined with a token the user signed (hub.md section 4).

**Breaks when** a step that asks nothing calls the signing a modifying command uses, and so signs everything that command would: a command that only shows the site signs every node policy close to expiry again and pushes a new generation to every machine; when a modifying command signs an artifact the listing has no line for (the node policy of a machine waiting to join, signed again close to expiry).

**Where it holds**

- A modifying command signs the artifacts its change touches and a new version of each member's node policy less than 7 days from expiry, lists them and asks before it saves or pushes; the node policy of a machine waiting to join is signed only when it changes (site.md section 7);
- The fetch from the Hub that starts every `nett site` command signs only the artifacts its recording changed: the access rule set, when a machine that left took rules with it, and with hybrid keys the node policy of a machine that joined, which then holds the keys its proof showed (hub.md section 4).

**Guards**

- `nett-cli:recording_the_hubs_events_signs_only_what_they_change`
- `nett-site:every_policy_signed_again_before_it_expires_is_listed`
- `nett-site:a_policy_without_served_ports_keeps_its_stored_input_digest`
- `nett-site:a_recorded_enrollment_makes_the_machine_a_member_without_signing_again`
- `nett-site:recording_an_enrollment_signs_the_machines_keys_and_nothing_else`

**Not yet guarded**: the line of a kind of signed artifact added later. The listing compares each kind it knows, and each kind signed today has its line; a new kind needs one, with a test like the one above that the site is otherwise as it was.

## 14. A route into the mesh takes only what the mesh delivers, and leaves the machine's own

**Holds**: a member routes into the mesh only an advertised prefix that an allow rule lets one of its sources reach, outside the networks of its own interfaces, and its routes sit beside the system's: nett changes and removes only the routes it added.

**Breaks when** a route is added for every advertised prefix whatever the rules say, so traffic the machine sent over its LAN goes into the mesh and is dropped at the gateway; a prefix equal to or inside a network the machine is on is routed into the mesh; adding a route replaces one the system has with the same prefix and priority, and removing nett's later leaves the system none; a route the kernel already had is taken for nett's and deleted with nett's.

**Where it holds**

- A member routes an advertised prefix only when an allow rule names one of its sources (its mesh addresses, its Edge address) and an address in the prefix; the gateway's peer keeps every advertised prefix in its `AllowedIPs` (mesh.md section 10);
- A member reads its interfaces when it applies a desired state and every 10 seconds, and routes no prefix on their networks (mesh.md section 10);
- On Linux nett's routes are added only where the main table has no route with the same prefix and priority, and only the routes on the mesh interface with protocol `static` are listed and removed; on macOS a destination the kernel already routes is never counted as nett's; a prefix held back by the system's route is tried again at each check (mesh.md section 10).

**Guards**

- `nett-mesh:a_member_routes_only_the_prefixes_its_rules_let_it_reach`
- `nett-mesh:a_member_leaves_its_own_networks_and_the_systems_routes_alone`
- `ci:utun, addresses, routes and forwarding (needs root)` (a route the system has on `lo0` stays)
- `lab:gateway` (also with the gateway on the userspace data plane)

## 15. A bound holds the use it is for

**Holds**: what a program's bounds let it hold at once (connections, sockets) is sized from the use it serves and fits in the limits the system and the service manager give its process, and a limit the program may raise itself is raised before the bound is needed rather than inherited from a default sized for other programs. At a full bound, a connection nett carries for another program waits for a place instead of being refused (hard rule 14).

**Breaks when** a bound is sized on its own, or fails what arrives beyond it. launchd starts a service with 256 open files, fewer than the connections of the served ports need at two descriptors each: a daemon that keeps that limit runs out well below its bound and resets each connection beyond that unread, as when a web page loads a hundred files at once. A bound in bytes is sized for what it held when it was set, and what goes in grows: with signatures of 11 KB, a Hub backup limited to 4 MiB would have stopped at about 130 signed artifacts. A bound that closes each connection beyond it fails the same way at a busier moment: the reverse proxy in front of the port answers the request with an error, where waiting only makes the page load more slowly. A queue in front of the bound that is shorter than it loses what the bound would hold: in a burst longer than the queue, such as the 128 of the standard library, some connections are open on the member and absent on the gateway until the member sends again or closes them. A bound on connections counts requests whose sender anyone can forge, and a handful of datagrams keeps out everyone else.

**Where it holds**

- Each nett service raises its soft limit on open files to the hard limit when it starts, and knows what its bounds hold at once; a hard limit below that is listed as a problem by the nett daemon and logged as an error by nett-relay and the Hub (architecture.md section 13.2, status.md section 6).
- Served ports forward 1024 connections at once, and one beyond waits until another closes; the relay's public entry and the Hub refuse a connection over their bound at once, since their clients are nett's own programs, which retry (architecture.md section 13.2).
- A QUIC connection request takes one of nett-relay's places only once its sender has returned the token sent to its address, as one over TCP has by completing the handshake (mesh.md section 5.3.1).
- A smart gateway without nftables forwards 1024 connections at once, within the same bound as served ports, and drops the first packet of one beyond, so the member's TCP sends it again until a place frees (mesh.md section 10.2).
- nett asks for a listen queue as long as the bound for a served port and for the forwarding port, so a burst of handshakes the bound lets through waits in it, up to the system's own cap (4096 by default on Linux, 128 on macOS); behind a shorter queue the system answers the burst with SYN cookies and drops a final ACK that finds the queue full, and the client stays connected to nothing until it sends again (architecture.md section 13.2).
- A bound on what holds signed artifacts is sized for hybrid signatures, 11 KB each: the desired state and the trust store hold 256 members, and a Hub backup, which holds the site twice, 100 members and 50 devices (mesh.md section 17, hub.md section 8.2).
- A set of access rules goes to nftables as one transaction whatever its size: the send buffer grows to hold it, and only its last change asks for an acknowledgement, so that the kernel's answers fit in the receive buffer. A refusal of any part, or of the whole when it is committed, is an error, and new connections stay refused (mesh.md section 12).

**Guards**

- `nett-mesh:a_service_started_with_launchds_limit_forwards_every_connection_its_bound_allows`
- `nett-mesh:a_connection_beyond_the_bound_waits_until_one_closes`
- `nett-relay:a_connection_over_the_bound_is_closed_as_it_is_accepted`
- `nett-relay:requests_from_forged_addresses_take_no_places`
- `nett-relay:the_relay_bounds_its_own_handshake_work`
- `nett-mesh:a_desired_relay_list_stops_at_the_site_member_limit`
- `nett-hub:connections_over_the_limit_are_closed_as_they_are_accepted`
- `nett-mesh:a_full_table_makes_new_connections_wait`
- `nett-mesh:the_listen_queue_holds_as_many_handshakes_as_the_bound`
- `nett-site:a_site_with_hybrid_signatures_fits_its_bounds`
- `nett-mesh:a_batch_holds_only_when_nothing_in_it_was_refused`
- `lab:access` (a machine whose access rules become 3840 filter rules, close to the most it takes)
- `lab:gateway-forwarding` (1100 connections at once through the gateway, each forwarded)
- `ci:Full flow of sudo nett install (needs root)` (the service launchd starts raises its limit)

## 16. What one release writes, the others read

**Holds**: what a release writes to disk or sends stays readable for the next one, and a change of a format leaves what did not change in the form it had: a Hub, a machine and a signing computer are upgraded one after another, go back to the version before when an upgrade does not settle, and start on what the other version saved.

**Breaks when** a field gets a new type whose text form differs for the values it already had, and the tests read only what the new type wrote: the site's backup key, 32 bytes in unpadded base64url, read as padded base64, would have kept the upgraded Hub and `nett site` from reading any site linked before; a state with a new kind of value reaches a program that does not know the kind; or a message between machines grows, and the machine on the earlier release, which checks its length, does not answer it, so a working path looks dead.

**Where it holds**

- The site state of an earlier release is read, and written back unchanged until a command changes it; keys are base64url in it whatever their kind (site.md section 8);
- A backup key of the earlier kind stays in use, and what was sealed to it opens, until `nett site backup-key` replaces it. The new kind reaches only a Hub that knows it (hub.md section 8.2);
- A field an earlier release does not know goes beside what it reads: the SLH-DSA signature in a `ProgramPart` of its own, and beside the program on the website rather than in the release manifest, which refuses unknown fields (release.md section 7);
- The records of an upgrade written by another version are read, by the program that takes over and by the one that takes back (release.md section 7);
- A site keeps keys of the earlier kind, and every program reads both kinds, until `nett site recovery-key` replaces them. The new kind reaches only a Hub and machines that know it: the command asks the Hub which release each one runs, and changes nothing while one is older or has never connected (site.md section 3.2). `nett site relay --quic` asks the same before QUIC enters a site (site.md section 4.1). A token for a site with earlier keys has the form earlier releases read;
- What machines ask each other anew is a message of its own, which an earlier release ignores, and the asker goes on without the answer (mesh.md section 7.2);
- What the command line asks a Hub anew is a request of its own, which a Hub on an earlier release answers with 404, and the command goes on with what that Hub holds (release.md section 7).

**Guards**

- `nett-site:a_site_of_an_earlier_release_is_read_and_written_back_the_same` (a file 0.18.0 wrote)
- `nett-trust:a_backup_of_an_earlier_release_still_opens` (a backup 0.18.0 sealed)
- `nett-trust:a_hybrid_site_of_0_20_is_still_read` (key files, a handover, a token's secret and admission material 0.20.0 made)
- `nett-cli:what_an_earlier_release_cannot_read_waits_for_every_member`
- `nett-proto:the_enrollment_key_round_trips_and_stays_out_of_debug_output`
- `nett-hub:a_new_machine_joins_a_site_of_the_earlier_kind`
- `lab:recovery-key`
- `nett-trust:the_public_key_round_trips_in_the_site_state`
- `nett-hub:replacing_the_backup_key_changes_what_opens_the_next_backup`
- `nett-node:files_written_by_another_version_are_read`
- `nett-node:the_installer_reads_existing_pending_and_failed_upgrades`
- `nett-mesh:in_tunnel_probes_keep_their_length`
- `nett-mesh:a_peer_that_does_not_answer_about_the_traffic_changes_nothing`
- `nett-cli:an_upgrade_goes_on_with_what_the_hub_holds`

**Not yet guarded**: an upgrade from the release before to this one with both real programs. CI builds each version it upgrades between from the sources under test; the earlier program would have to be built from its tag with this test's keys. Until it is, the upgrade is rehearsed that way before each release that changes a format.
