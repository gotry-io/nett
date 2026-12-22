//! The packet loss of a pair's own traffic, from WireGuard's byte counts at both ends
//! (design/mesh.md section 7): what one end sent and the other did not receive was lost.

use std::collections::VecDeque;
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
