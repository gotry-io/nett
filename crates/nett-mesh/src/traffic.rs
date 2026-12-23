//! What WireGuard's byte counts for a peer say of the pair's traffic (design/mesh.md section 7): its
//! packet loss, as what one end sent and the other did not receive was lost, and whether its users
//! sent anything, once what keeps the link itself is subtracted.

use std::collections::VecDeque;
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// The loss is taken over the answers of this long.
pub(crate) const WINDOW: Duration = Duration::from_secs(5);
/// A direction shows its loss once it carried this much within [`WINDOW`]: about 100 full packets,
/// which tell a loss of 20% from one of 10%.
pub(crate) const LEAST_BYTES: u64 = 128 * 1024;
const QUESTION_INTERVAL: Duration = Duration::from_secs(1);
/// Upper limit of the answers kept: one a second over [`WINDOW`], and room.
const MAX_ANSWERS: usize = 8;

/// WireGuard's byte counts for a peer, as one end shows them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Counts {
    pub rx: u64,
    pub tx: u64,
}

/// What both ends had counted at one question and its answer. Both travel in the tunnel behind the
/// packets they count.
#[derive(Debug, Clone, Copy)]
struct Answer {
    at: Instant,
    /// Sent by this end when it asked, and received by the peer when the question came.
    ours: (u64, u64),
    /// Sent by the peer when it answered, and received by this end when the answer came.
    theirs: (u64, u64),
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Loss {
    /// The loss rate of the direction that loses more, among those that carried enough to tell.
    pub rate: f64,
    /// Both directions carried enough to tell.
    pub both: bool,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct TrafficLoss {
    seq: u32,
    /// The latest question: when it was asked, and the bytes this end had sent.
    asked: Option<(Instant, u64)>,
    answers: VecDeque<Answer>,
}

impl TrafficLoss {
    /// The sequence number of a question to send now, when one is due; `sent` is what this end has
    /// sent so far.
    pub fn ask(&mut self, now: Instant, sent: u64) -> Option<u32> {
        if self
            .asked
            .is_some_and(|(at, _)| now.saturating_duration_since(at) < QUESTION_INTERVAL)
        {
            return None;
        }
        self.seq = self.seq.wrapping_add(1);
        self.asked = Some((now, sent));
        Some(self.seq)
    }

    /// The answer to question `seq` is awaited, with the bytes this end had sent when it asked: an
    /// answer to an earlier question, or a second one, no longer goes with the counts kept.
    fn awaited(&self, seq: u32) -> Option<u64> {
        let (asked, sent) = self.asked.filter(|_| seq == self.seq)?;
        let answered = self.answers.back().is_some_and(|a| a.at >= asked);
        (!answered).then_some(sent)
    }

    pub fn awaits(&self, seq: u32) -> bool {
        self.awaited(seq).is_some()
    }

    /// The peer's answer to question `seq`, with its counts, and what this end has received so far.
    pub fn on_answer(&mut self, seq: u32, peer: Counts, received: u64, now: Instant) {
        let Some(sent) = self.awaited(seq) else {
            return;
        };
        let answer = Answer {
            at: now,
            ours: (sent, peer.rx),
            theirs: (peer.tx, received),
        };
        // A count that goes back starts at zero again: the peer was removed and added at one end
        if self.answers.back().is_some_and(|last| {
            answer.ours.0 < last.ours.0
                || answer.ours.1 < last.ours.1
                || answer.theirs.0 < last.theirs.0
                || answer.theirs.1 < last.theirs.1
        }) {
            self.answers.clear();
        }
        self.answers.push_back(answer);
        while self.answers.len() > MAX_ANSWERS
            || self
                .answers
                .front()
                .is_some_and(|a| now.saturating_duration_since(a.at) > WINDOW)
        {
            self.answers.pop_front();
        }
    }

    /// The loss over the latest answers, when some direction carried enough to tell.
    pub fn loss(&self, now: Instant) -> Option<Loss> {
        let last = self
            .answers
            .back()
            .filter(|a| now.saturating_duration_since(a.at) <= WINDOW)?;
        let first = self.answers.front()?;
        let rate = |from: (u64, u64), to: (u64, u64)| {
            let sent = to.0.saturating_sub(from.0);
            let received = to.1.saturating_sub(from.1);
            (sent >= LEAST_BYTES).then(|| sent.saturating_sub(received) as f64 / sent as f64)
        };
        let ours = rate(first.ours, last.ours);
        let theirs = rate(first.theirs, last.theirs);
        Some(Loss {
            rate: match (ours, theirs) {
                (Some(a), Some(b)) => a.max(b),
                (a, b) => a.or(b)?,
            },
            both: ours.is_some() && theirs.is_some(),
        })
    }

    /// Starts afresh: the pair changed path, or its session.
    pub fn clear(&mut self) {
        self.asked = None;
        self.answers.clear();
    }
}

/// What WireGuard adds to a packet it carries, and the whole of a keepalive.
const WG_OVERHEAD: i64 = 32;
/// The lengths of WireGuard's handshake messages.
const WG_INITIATION: i64 = 148;
const WG_RESPONSE: i64 = 92;
/// What WireGuard sends by itself between two readings, in one direction: a keepalive, half a
/// handshake, or both. A keepalive that finds the session old goes out under it and starts the
/// handshake, which another keepalive completes.
const WG_OWN: [i64; 6] = [
    WG_OVERHEAD,
    WG_RESPONSE,
    WG_INITIATION,
    WG_RESPONSE + WG_OVERHEAD,
    WG_INITIATION + WG_OVERHEAD,
    WG_INITIATION + 2 * WG_OVERHEAD,
];

/// What WireGuard counts for a UDP message of `len` bytes to or from the mesh address `ip`.
pub(crate) fn counted(ip: IpAddr, len: usize) -> u64 {
    let headers = if ip.is_ipv4() { 20 + 8 } else { 40 + 8 };
    let packet = (len + headers) as u64;
    (packet.div_ceil(16) * 16).saturating_add_signed(WG_OVERHEAD)
}

/// Whether a pair is used: its counts grow by more than the mesh's own messages in the tunnel and
/// WireGuard's.
#[derive(Debug, Clone, Default)]
pub(crate) struct Usage {
    counts: Option<Counts>,
    received: Ledger,
    sent: Ledger,
}

/// One direction.
#[derive(Debug, Clone, Copy, Default)]
struct Ledger {
    /// The mesh's messages since the latest reading.
    own: i64,
    /// All that WireGuard counted less all the mesh's messages, at the latest readings, newest first.
    rest: [i64; 5],
}

impl Ledger {
    fn note(&mut self, bytes: u64) {
        self.own = self.own.saturating_add_unsigned(bytes);
    }

    /// A reading counted `new` more bytes: whether something neither the mesh nor WireGuard sent by
    /// itself was among them or those of the reading before.
    ///
    /// WireGuard counts a message before the mesh receives it, and after the mesh sent it, so what is
    /// left can be too high or too low for one reading: of each two readings the lower one holds, and
    /// it has to rise above the last few.
    fn read(&mut self, new: u64) -> bool {
        let rest = self.rest[0]
            .saturating_add_unsigned(new)
            .saturating_sub(std::mem::take(&mut self.own));
        self.rest.rotate_right(1);
        self.rest[0] = rest;
        let held = |i: usize| self.rest[i].min(self.rest[i + 1]);
        let grown = held(0) - held(1).max(held(2)).max(held(3));
        grown > 0 && !WG_OWN.contains(&grown)
    }
}

impl Usage {
    /// The mesh received a message of `len` bytes from the peer's mesh address through the tunnel.
    pub fn received(&mut self, from: IpAddr, len: usize) {
        self.received.note(counted(from, len));
    }

    /// The mesh sends a message of `len` bytes to the peer's mesh address through the tunnel.
    pub fn sent(&mut self, to: IpAddr, len: usize) {
        self.sent.note(counted(to, len));
    }

    /// The counts of a regular reading: whether the pair's users sent something. `session`:
    /// WireGuard has a session with the peer; without one, whatever it sends was asked for.
    pub fn read(&mut self, counts: Counts, session: bool) -> bool {
        let last = self.counts.replace(counts);
        // Counts that go back start at zero again: the peer was removed and added
        let Some(last) = last.filter(|last| counts.rx >= last.rx && counts.tx >= last.tx) else {
            (self.received, self.sent) = Default::default();
            return counts != Counts { rx: 0, tx: 0 };
        };
        let (rx, tx) = (counts.rx - last.rx, counts.tx - last.tx);
        // Both ledgers go on, whatever the first one finds
        let used = [self.received.read(rx), self.sent.read(tx)].contains(&true);
        used || (!session && rx + tx > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: Duration = Duration::from_secs(1);

    /// Asks and answers once a second: this end sends `ours` a second of which `ours_lost` are lost,
    /// the peer `theirs`.
    struct Pair {
        loss: TrafficLoss,
        now: Instant,
        own: Counts,
        peer: Counts,
    }

    impl Pair {
        fn new() -> Self {
            Self {
                loss: TrafficLoss::default(),
                now: Instant::now(),
                own: Counts { rx: 0, tx: 0 },
                peer: Counts { rx: 0, tx: 0 },
            }
        }

        fn carry(&mut self, (sent, received): (u64, u64), (peer_sent, peer_received): (u64, u64)) {
            self.own.tx += sent;
            self.peer.rx += received;
            self.peer.tx += peer_sent;
            self.own.rx += peer_received;
        }

        fn ask(&mut self) {
            let seq = self.loss.ask(self.now, self.own.tx).expect("due");
            self.loss.on_answer(seq, self.peer, self.own.rx, self.now);
        }

        fn run(&mut self, seconds: u32, ours: (u64, u64), theirs: (u64, u64)) {
            for _ in 0..seconds {
                self.now += S;
                self.carry(ours, theirs);
                self.ask();
            }
        }
    }

    #[test]
    fn what_one_end_sent_and_the_other_did_not_receive_was_lost() {
        let mut p = Pair::new();
        p.ask();
        p.run(3, (100_000, 80_000), (5_000, 5_000));
        let loss = p.loss.loss(p.now).expect("enough traffic");
        assert!((loss.rate - 0.2).abs() < 1e-9, "{loss:?}");
        assert!(!loss.both, "the peer sent too little to tell: {loss:?}");

        // The direction that loses more counts
        let mut p = Pair::new();
        p.ask();
        p.run(3, (100_000, 100_000), (200_000, 150_000));
        let loss = p.loss.loss(p.now).expect("enough traffic");
        assert_eq!((loss.rate, loss.both), (0.25, true));
    }

    #[test]
    fn little_traffic_tells_nothing() {
        let mut p = Pair::new();
        p.ask();
        p.run(20, (20_000, 10_000), (20_000, 10_000));
        assert_eq!(p.loss.loss(p.now), None);
    }

    #[test]
    fn the_loss_is_that_of_the_last_five_seconds() {
        let mut p = Pair::new();
        p.ask();
        p.run(10, (100_000, 50_000), (0, 0));
        p.run(5, (100_000, 100_000), (0, 0));
        assert_eq!(p.loss.loss(p.now).map(|l| l.rate), Some(0.0));
        // And stands no longer than that without a new answer
        assert!(p.loss.loss(p.now + WINDOW).is_some());
        assert_eq!(p.loss.loss(p.now + WINDOW + S), None);
    }

    /// A question or an answer that was lost leaves no gap: the next answer covers what it would have.
    #[test]
    fn a_lost_answer_loses_no_traffic() {
        let mut p = Pair::new();
        p.ask();
        p.run(1, (100_000, 90_000), (0, 0));
        p.now += S;
        p.carry((100_000, 90_000), (0, 0));
        p.loss.ask(p.now, p.own.tx).expect("due");
        p.run(1, (100_000, 90_000), (0, 0));
        let loss = p.loss.loss(p.now).expect("enough traffic");
        assert!((loss.rate - 0.1).abs() < 1e-9, "{loss:?}");
    }

    /// The peer is removed and added again on a re-handshake, at either end, and its counts start at
    /// zero: nothing was lost.
    #[test]
    fn counts_that_start_again_are_no_loss() {
        for own in [true, false] {
            let mut p = Pair::new();
            p.ask();
            p.run(3, (100_000, 100_000), (100_000, 100_000));
            let counts = if own { &mut p.own } else { &mut p.peer };
            *counts = Counts { rx: 0, tx: 0 };
            p.run(1, (100_000, 100_000), (100_000, 100_000));
            assert_eq!(p.loss.loss(p.now), None, "measured afresh");
            p.run(2, (100_000, 100_000), (100_000, 100_000));
            assert_eq!(p.loss.loss(p.now).map(|l| l.rate), Some(0.0));
        }
    }

    const PEER: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(100, 88, 0, 2));

    /// A pair whose WireGuard counts start at zero, read once.
    fn read_once() -> (Usage, Counts) {
        let mut usage = Usage::default();
        let counts = Counts { rx: 0, tx: 0 };
        assert!(!usage.read(counts, true));
        (usage, counts)
    }

    #[test]
    fn what_the_mesh_and_wireguard_send_by_themselves_is_no_use() {
        let (mut usage, mut counts) = read_once();
        for second in 0..600u32 {
            // A probe of 13 bytes and its reply, and the peer's probe and the reply to it
            for _ in 0..2 {
                usage.sent(PEER, 13);
                usage.received(PEER, 13);
                counts.tx += 48 + 32;
                counts.rx += 48 + 32;
            }
            // Its timer starts again at anything WireGuard sends
            if second % 25 == 0 && second % 30 != 0 {
                counts.tx += 32;
            }
            if second % 25 == 7 {
                counts.rx += 32;
            }
            // This end starts a handshake, then the peer does
            if second % 120 == 0 {
                counts.tx += 148;
                counts.rx += 92;
            }
            if second % 120 == 60 {
                counts.rx += 148;
                counts.tx += 92 + 32;
            }
            // One started by a keepalive, which goes out under the old session, ends with another
            if second % 120 == 30 {
                counts.tx += 32 + 148 + 32;
                counts.rx += 92;
            }
            if second % 120 == 90 {
                counts.rx += 32 + 148 + 32;
                counts.tx += 92;
            }
            assert!(!usage.read(counts, true), "at {second}");
        }
    }

    /// WireGuard's counts and the mesh's own messages come from different places: one can be read
    /// before the other has it, by one reading.
    #[test]
    fn a_message_read_on_either_side_of_its_count_is_no_use() {
        let (mut usage, mut counts) = read_once();
        for _ in 0..5 {
            // Counted before the mesh read it from its socket
            counts.rx += 80;
            assert!(!usage.read(counts, true));
            usage.received(PEER, 13);
            assert!(!usage.read(counts, true));
            // Handed to the system and counted later
            usage.sent(PEER, 13);
            assert!(!usage.read(counts, true));
            counts.tx += 80;
            assert!(!usage.read(counts, true));
            assert!(!usage.read(counts, true));
        }
    }

    #[test]
    fn a_users_packet_is_use_at_the_next_reading() {
        for (rx, tx) in [(0, 80), (80, 0), (0, 1312), (64, 64)] {
            let (mut usage, mut counts) = read_once();
            // Among the mesh's own
            usage.sent(PEER, 13);
            usage.received(PEER, 13);
            counts.rx += 80 + rx;
            counts.tx += 80 + tx;
            let used = usage.read(counts, true) || usage.read(counts, true);
            assert!(used, "{rx} received, {tx} sent");
            assert!(!usage.read(counts, true), "once");
        }
        // A message of the mesh that never got out covers for a user's only for a few readings
        let (mut usage, mut counts) = read_once();
        usage.sent(PEER, 13);
        for _ in 0..5 {
            assert!(!usage.read(counts, true));
        }
        counts.tx += 80;
        assert!(usage.read(counts, true) || usage.read(counts, true));
    }

    /// Without a session WireGuard only sends a handshake when something is to be sent.
    #[test]
    fn a_handshake_without_a_session_is_use() {
        let (mut usage, mut counts) = read_once();
        counts.tx += 148;
        assert!(usage.read(counts, false));
        assert!(!usage.read(counts, false), "nothing since");
    }

    /// A peer removed and added again counts from zero: what it counted since cannot be told apart.
    #[test]
    fn counts_that_start_again_are_use_once() {
        let (mut usage, _) = read_once();
        let read = |usage: &mut Usage, rx, tx| usage.read(Counts { rx, tx }, true);
        read(&mut usage, 0, 5_000);
        read(&mut usage, 0, 5_000);
        assert!(!read(&mut usage, 0, 5_000));
        assert!(read(&mut usage, 0, 148));
        for _ in 0..5 {
            assert!(!read(&mut usage, 92, 148));
        }
    }

    #[test]
    fn only_the_answer_to_the_latest_question_counts() {
        let mut p = Pair::new();
        p.ask();
        p.now += S;
        p.carry((200_000, 100_000), (0, 0));
        let early = p.loss.ask(p.now, p.own.tx).expect("due");
        assert_eq!(p.loss.ask(p.now, p.own.tx), None, "one a second");
        p.now += S;
        p.carry((200_000, 200_000), (0, 0));
        let seq = p.loss.ask(p.now, p.own.tx).expect("due");
        p.loss.on_answer(early, p.peer, p.own.rx, p.now);
        assert_eq!(p.loss.loss(p.now), None);
        p.loss.on_answer(seq, p.peer, p.own.rx, p.now);
        assert_eq!(p.loss.loss(p.now).map(|l| l.rate), Some(0.25));
        let again = Counts { rx: 0, tx: 0 };
        p.loss.on_answer(seq, again, p.own.rx, p.now);
        assert_eq!(p.loss.loss(p.now).map(|l| l.rate), Some(0.25));
    }
}
