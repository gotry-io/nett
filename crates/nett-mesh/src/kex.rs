//! Key exchange between two members (design/mesh.md section 4.3, ADR 0039): two messages outside the
//! tunnel agree on a key with X25519 and ML-KEM-768 together, which WireGuard takes as the pair's
//! preshared key. Without one, a member is no WireGuard peer.
//!
//! This module holds the messages and one pair's state; the prober chooses the path they take, and
//! the engine hands the key to the data plane.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use nett_core::kem::{self, CIPHERTEXT_LEN, DecapsulationKey, ENCAPSULATION_KEY_LEN};
use nett_trust::keys::X25519PublicKey;
use ring::rand::{SecureRandom as _, SystemRandom};
use ring::{digest, hkdf};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::key::{PresharedKey, PrivateKey, same};
use crate::probe::{KeyId, MAC_LEN, ProbeKey};

pub const KEY_REQUEST: u8 = 0x94;
pub const KEY_RESPONSE: u8 = 0x95;

/// The member whose path layer decides the pair's path starts a new exchange this long after the
/// last one, as WireGuard renews its sessions.
const RENEW_AFTER: Duration = Duration::from_secs(120);
/// The other member does so when none came for this long, as when the decider's requests do not
/// reach it or its clock went back.
const RENEW_AFTER_OTHER: Duration = Duration::from_secs(180);
/// WireGuard drops a session this long after its handshake (REJECT_AFTER_TIME).
pub const SESSION_LIFE: Duration = Duration::from_secs(180);
/// How long WireGuard gets to make a session with a key before the two exchange again: while the
/// pair has traffic, one still missing then may mean that the two hold different keys.
pub const SETTLE: Duration = Duration::from_secs(15);
/// The wait after the first request without a response until the same path is asked again, doubled
/// each time that happens.
const RETRY_FIRST: Duration = Duration::from_secs(1);
/// The longest wait for a response before another path is asked: the one that works may be the last,
/// and a response may take a second or two.
const RETRY_ELSEWHERE: Duration = Duration::from_secs(4);
const RETRY_MAX: Duration = Duration::from_secs(15);
/// The longest wait while nothing at all is heard from the peer, as when it is switched off.
const RETRY_SILENT: Duration = Duration::from_secs(60);
/// The same request is sent again for this long, so a response slower than the retry still counts;
/// then a fresh one takes its place.
const REQUEST_LIFE: Duration = Duration::from_secs(10);
/// An answered request is answered again for this long: as long as its sender sends it, which is up to
/// [`REQUEST_LIFE`] and, where two requests crossed, as long again. Later it is a recorded one.
const ANSWER_LIFE: Duration = Duration::from_secs(20);

const X25519_LEN: usize = 32;
const PSK_LABEL: &[u8] = b"nett preshared key v1";

// Offsets both messages share
const STARTS_AT: usize = 1;
const SENDER_AT: usize = 4;
const RECEIVER_AT: usize = 12;
const NUMBER_AT: usize = 20;
const TIME_AT: usize = 28;
const X25519_AT: usize = 36;
const KEM_AT: usize = X25519_AT + X25519_LEN;

const REQUEST_MAC_AT: usize = KEM_AT + ENCAPSULATION_KEY_LEN;
/// A request sent directly; one for a relay carries the relay's checksum after it.
pub const REQUEST_LEN: usize = REQUEST_MAC_AT + MAC_LEN;
pub const RELAYED_REQUEST_LEN: usize = REQUEST_LEN + MAC_LEN;
const RESPONSE_MAC_AT: usize = KEM_AT + CIPHERTEXT_LEN;
pub const RESPONSE_LEN: usize = RESPONSE_MAC_AT + MAC_LEN;

/// The unauthenticated header of a request or response, for choosing the keys to check it with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyHeader {
    pub kind: u8,
    /// The sender had no key for this pair when it made the message, and so no WireGuard session.
    pub starts: bool,
    pub sender: KeyId,
    pub receiver: KeyId,
    /// Drawn at random for each request, and echoed in its response.
    pub number: u64,
    /// The sender's clock, in Unix milliseconds.
    pub sent_ms: u64,
}

impl KeyHeader {
    pub fn peek(b: &[u8]) -> Option<Self> {
        let kind = *b.first()?;
        let fits = match kind {
            KEY_REQUEST => matches!(b.len(), REQUEST_LEN | RELAYED_REQUEST_LEN),
            KEY_RESPONSE => b.len() == RESPONSE_LEN,
            _ => false,
        };
        if !fits || b[STARTS_AT] > 1 || b[STARTS_AT + 1..SENDER_AT] != [0; 2] {
            return None;
        }
        let eight = |at: usize| <[u8; 8]>::try_from(&b[at..at + 8]).ok();
        Some(Self {
            kind,
            starts: b[STARTS_AT] == 1,
            sender: KeyId(eight(SENDER_AT)?),
            receiver: KeyId(eight(RECEIVER_AT)?),
            number: u64::from_be_bytes(eight(NUMBER_AT)?),
            sent_ms: u64::from_be_bytes(eight(TIME_AT)?),
        })
    }

    /// Writes the header at the start of `b`, a whole message.
    pub fn write(&self, b: &mut [u8]) {
        b[0] = self.kind;
        b[STARTS_AT] = u8::from(self.starts);
        b[SENDER_AT..RECEIVER_AT].copy_from_slice(&self.sender.0);
        b[RECEIVER_AT..NUMBER_AT].copy_from_slice(&self.receiver.0);
        b[NUMBER_AT..TIME_AT].copy_from_slice(&self.number.to_be_bytes());
        b[TIME_AT..X25519_AT].copy_from_slice(&self.sent_ms.to_be_bytes());
    }
}

/// `request` for a relay: with the checksum under this member's token for that relay.
pub fn relayed(request: &[u8], relay: &ProbeKey) -> Vec<u8> {
    let mut b = request.to_vec();
    b.extend_from_slice(&relay.mac(request));
    b
}

/// The relay's check of a request: its sender holds the token. The receiver judges its age.
pub fn verify_relay(b: &[u8], relay: &ProbeKey) -> bool {
    b.first() == Some(&KEY_REQUEST)
        && b.len() == RELAYED_REQUEST_LEN
        && relay.verify(&b[..REQUEST_LEN], &b[REQUEST_LEN..])
}

/// This member's request awaiting its response.
struct Request {
    number: u64,
    /// The path it takes: a request belongs to one, so that both ends know which it was.
    path: SocketAddr,
    starts: bool,
    bytes: Vec<u8>,
    x25519: StaticSecret,
    kem: DecapsulationKey,
    made: Instant,
    /// When this end answered a request of the peer's that crossed this one. The peer may have
    /// answered this one before and have its key, so it goes out again as it is for a while, where it
    /// went, to get that answer; a peer that did not get it is served by the other exchange.
    crossed: Option<Instant>,
}

/// When the last request left, and the wait until a path is asked again.
#[derive(Debug, Clone, Copy)]
struct Retry {
    sent: Instant,
    wait: Duration,
}

/// What the prober knows of the pair as it asks for a request ([`Exchange::poll`]).
#[derive(Debug, Clone, Copy)]
pub struct Pair {
    /// Where the request would go.
    pub path: SocketAddr,
    /// A request went there already, and since then to every other path there is to try.
    pub again: bool,
    /// The pair has traffic.
    pub active: bool,
    /// WireGuard had a session with the peer within [`SETTLE`]: a re-handshake ends the session until it
    /// completes, and a new key meanwhile would undo it.
    pub session: bool,
    /// Something authenticated came from the peer lately.
    pub heard: bool,
}

/// A key both ends hold now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Agreed {
    pub key: PresharedKey,
    /// One of the two had no key before: any WireGuard session the other has is dead, and the pair
    /// starts on the path this exchange took. Both ends see the same.
    pub starts: bool,
}

/// The key exchanges with one member.
pub struct Exchange {
    auth: ProbeKey,
    own: X25519PublicKey,
    peer: X25519PublicKey,
    /// When the key in use was agreed, or when this mesh started for one WireGuard still had then;
    /// `None` while there is none.
    keyed: Option<Instant>,
    /// The time from `keyed` to a new exchange started here.
    renew_after: Duration,
    /// Set when a new exchange is wanted at once.
    forced: bool,
    request: Option<Request>,
    retry: Option<Retry>,
    /// When the first request since the last agreement left.
    waiting_since: Option<Instant>,
    /// The peer's clock when it sent the latest message accepted: an older request was recorded.
    peer_ms: Option<u64>,
    /// The request answered last, its response, for when the response was lost, and when it was first
    /// answered.
    answered: Option<(u64, Vec<u8>, Instant)>,
}

impl Exchange {
    /// `None` when the peer's public key is of small order.
    pub fn new(own: &PrivateKey, peer: &X25519PublicKey) -> Option<Self> {
        Some(Self {
            auth: ProbeKey::key_exchange(own, peer)?,
            own: own.public_key(),
            peer: *peer,
            keyed: None,
            renew_after: RENEW_AFTER_OTHER,
            forced: false,
            request: None,
            retry: None,
            waiting_since: None,
            peer_ms: None,
            answered: None,
        })
    }

    pub fn set_decides(&mut self, decides: bool) {
        self.renew_after = if decides {
            RENEW_AFTER
        } else {
            RENEW_AFTER_OTHER
        };
    }

    /// WireGuard still has a key for the peer from before this mesh started: connections continue
    /// with it, and the decider asks for a new one at once.
    pub fn resume(&mut self, now: Instant) {
        if self.keyed.is_none() {
            self.keyed = Some(now);
            self.forced |= self.renew_after == RENEW_AFTER;
        }
    }

    pub fn has_key(&self) -> bool {
        self.keyed.is_some()
    }

    /// A new exchange at once: the peer restarted, or WireGuard's handshake with it does not complete.
    pub fn renew(&mut self) {
        self.forced = true;
        self.hurry();
    }

    /// The peer is heard again: a request that waits for its response goes out now.
    pub fn hurry(&mut self) {
        self.retry = None;
    }

    /// The pair has no path of its own yet, because this end has no key: each request then tries
    /// another path.
    pub fn starting(&self) -> bool {
        self.keyed.is_none()
    }

    /// A request goes out again the way it went before, whatever path the pair is on now.
    pub fn repeats(&self) -> bool {
        self.request.as_ref().is_some_and(|r| r.crossed.is_some())
    }

    /// The latest message accepted from the peer left it at or after `their_ms` on its clock.
    pub fn heard_since(&self, their_ms: u64) -> bool {
        self.peer_ms.is_some_and(|at| at >= their_ms)
    }

    /// When the key in use was agreed; `None` while there is none.
    pub fn keyed_at(&self) -> Option<Instant> {
        self.keyed
    }

    /// Since when requests wait for a response; `None` while none does.
    pub fn waiting_since(&self) -> Option<Instant> {
        self.waiting_since
    }

    fn due(&self, now: Instant, pair: &Pair) -> bool {
        let Some(keyed) = self.keyed else {
            return true;
        };
        if self.forced || self.request.is_some() {
            return true;
        }
        let age = now.saturating_duration_since(keyed);
        pair.active && (age >= self.renew_after || (!pair.session && age >= SETTLE))
    }

    /// The request to send now, if one is due: without the checksum a relay needs ([`relayed`]).
    pub fn poll(&mut self, now: Instant, now_ms: u64, pair: &Pair) -> Option<Vec<u8>> {
        let longest = match (pair.again, pair.heard) {
            (false, _) => RETRY_ELSEWHERE,
            (true, true) => RETRY_MAX,
            (true, false) => RETRY_SILENT,
        };
        if self.request.as_ref().is_some_and(|r| {
            r.crossed
                .is_some_and(|t| self.forced || now.saturating_duration_since(t) >= REQUEST_LIFE)
        }) {
            self.request = None;
            self.retry = None;
        }
        let repeats = self.repeats();
        // The pair's path changed: what went out on the old one is not waited for, unless the pair is
        // looking for a silent peer on one path after the other
        let moved = !repeats
            && pair.heard
            && !self.starting()
            && self.request.as_ref().is_some_and(|r| r.path != pair.path);
        let waits = !moved
            && self
                .retry
                .is_some_and(|r| now.saturating_duration_since(r.sent) < r.wait.min(longest));
        if waits || !self.due(now, pair) {
            return None;
        }
        let usable = repeats
            || self.request.as_ref().is_some_and(|r| {
                r.path == pair.path && now.saturating_duration_since(r.made) < REQUEST_LIFE
            });
        if !usable {
            self.request = Some(self.make_request(now, now_ms, pair.path)?);
        }
        let wait = match self.retry {
            None => RETRY_FIRST,
            Some(r) if pair.again => (r.wait * 2).min(RETRY_SILENT),
            Some(r) => r.wait,
        };
        self.retry = Some(Retry { sent: now, wait });
        if !repeats {
            self.waiting_since.get_or_insert(now);
        }
        self.request.as_ref().map(|r| r.bytes.clone())
    }

    /// `None` when the system gives no random numbers; tried again with the next poll.
    fn make_request(&self, now: Instant, now_ms: u64, path: SocketAddr) -> Option<Request> {
        let starts = self.starting();
        let number = u64::from_be_bytes(random()?);
        let x25519 = StaticSecret::from(random()?);
        let (kem, encapsulation) = kem::generate().ok()?;
        let mut bytes = vec![0u8; REQUEST_LEN];
        self.header(KEY_REQUEST, starts, number, now_ms)
            .write(&mut bytes);
        bytes[X25519_AT..KEM_AT].copy_from_slice(PublicKey::from(&x25519).as_bytes());
        bytes[KEM_AT..REQUEST_MAC_AT].copy_from_slice(&encapsulation);
        let mac = self.auth.mac(&bytes[..REQUEST_MAC_AT]);
        bytes[REQUEST_MAC_AT..].copy_from_slice(&mac);
        Some(Request {
            number,
            path,
            starts,
            bytes,
            x25519,
            kem,
            made: now,
            crossed: None,
        })
    }

    fn header(&self, kind: u8, starts: bool, number: u64, sent_ms: u64) -> KeyHeader {
        KeyHeader {
            kind,
            starts,
            sender: KeyId::of(self.own.as_bytes()),
            receiver: KeyId::of(self.peer.as_bytes()),
            number,
            sent_ms,
        }
    }

    /// The peer's request: the response to send back, and the key it agreed on unless this request
    /// was answered before. `None` when it does not authenticate or was recorded earlier.
    pub fn on_request(
        &mut self,
        data: &[u8],
        now: Instant,
        now_ms: u64,
    ) -> Option<(Vec<u8>, Option<Agreed>)> {
        let head = KeyHeader::peek(data).filter(|h| h.kind == KEY_REQUEST)?;
        // Through a relay the request carries the relay's checksum too, which is not this end's
        let data = &data[..REQUEST_LEN];
        if !self.is_for_us(&head)
            || !self
                .auth
                .verify(&data[..REQUEST_MAC_AT], &data[REQUEST_MAC_AT..])
        {
            return None;
        }
        if let Some((number, response, at)) = &self.answered
            && *number == head.number
            && now.saturating_duration_since(*at) < ANSWER_LIFE
        {
            return Some((response.clone(), None));
        }
        // As WireGuard judges initiations: newer than the one before, whatever the clocks say
        if self.peer_ms.is_some_and(|latest| head.sent_ms <= latest) {
            return None;
        }

        let theirs: [u8; X25519_LEN] = data[X25519_AT..KEM_AT].try_into().ok()?;
        let encapsulation = data[KEM_AT..REQUEST_MAC_AT].try_into().ok()?;
        let (ciphertext, kem_secret) = kem::encapsulate(encapsulation).ok()?;
        let x25519 = StaticSecret::from(random()?);
        let shared = x25519.diffie_hellman(&PublicKey::from(theirs));
        if !shared.was_contributory() {
            return None;
        }
        let mut response = vec![0u8; RESPONSE_LEN];
        self.header(KEY_RESPONSE, self.keyed.is_none(), head.number, now_ms)
            .write(&mut response);
        response[X25519_AT..KEM_AT].copy_from_slice(PublicKey::from(&x25519).as_bytes());
        response[KEM_AT..RESPONSE_MAC_AT].copy_from_slice(&ciphertext);
        let mac = self.response_mac(&response[..RESPONSE_MAC_AT], data);
        response[RESPONSE_MAC_AT..].copy_from_slice(&mac);

        let agreed = Agreed {
            key: self.derive(&kem_secret[..], shared.as_bytes(), data, &response),
            starts: head.starts || self.keyed.is_none(),
        };
        self.peer_ms = Some(head.sent_ms);
        self.answered = Some((head.number, response.clone(), now));
        // Both asked at once: the request of the smaller mesh public key stands. When the larger end
        // answered it, that is the key both end on, so the smaller end still takes the response
        if self.own.as_bytes() > self.peer.as_bytes() {
            self.request = None;
        }
        self.agreed(now);
        if let Some(request) = self.request.as_mut() {
            request.crossed = Some(now);
            self.retry = Some(Retry {
                sent: now,
                wait: RETRY_FIRST,
            });
        }
        Some((response, Some(agreed)))
    }

    /// The peer's response to the request that waits for it, and the key it agreed on.
    /// Returned with the path the exchange took.
    pub fn on_response(&mut self, data: &[u8], now: Instant) -> Option<(Agreed, SocketAddr)> {
        let head = KeyHeader::peek(data).filter(|h| h.kind == KEY_RESPONSE)?;
        let request = self.request.as_ref().filter(|r| r.number == head.number)?;
        let mac = self.response_mac(&data[..RESPONSE_MAC_AT], &request.bytes);
        if !self.is_for_us(&head) || !same(&mac, &data[RESPONSE_MAC_AT..]) {
            return None;
        }
        let theirs: [u8; X25519_LEN] = data[X25519_AT..KEM_AT].try_into().ok()?;
        let shared = request.x25519.diffie_hellman(&PublicKey::from(theirs));
        if !shared.was_contributory() {
            return None;
        }
        let ciphertext = data[KEM_AT..RESPONSE_MAC_AT].try_into().ok()?;
        let kem_secret = request.kem.decapsulate(ciphertext);
        let agreed = Agreed {
            key: self.derive(&kem_secret[..], shared.as_bytes(), &request.bytes, data),
            starts: request.starts || head.starts,
        };
        let path = request.path;
        // It answers this request, so it is fresh, and its clock is what its requests are judged by
        // from now on: also after that clock went back
        self.peer_ms = Some(head.sent_ms);
        self.request = None;
        self.agreed(now);
        Some((agreed, path))
    }

    fn is_for_us(&self, head: &KeyHeader) -> bool {
        head.sender == KeyId::of(self.peer.as_bytes())
            && head.receiver == KeyId::of(self.own.as_bytes())
    }

    fn agreed(&mut self, now: Instant) {
        self.keyed = Some(now);
        self.forced = false;
        self.retry = None;
        self.waiting_since = None;
    }

    /// The response's checksum covers the request as well: it answers that one alone.
    fn response_mac(&self, response: &[u8], request: &[u8]) -> [u8; MAC_LEN] {
        self.auth.mac(&[response, request].concat())
    }

    /// Both secrets go in, so whoever wants the key has to break both, and both messages and
    /// identities, so it belongs to this exchange of this pair.
    fn derive(
        &self,
        kem_secret: &[u8],
        x25519_secret: &[u8],
        request: &[u8],
        response: &[u8],
    ) -> PresharedKey {
        let mut transcript = digest::Context::new(&digest::SHA256);
        transcript.update(request);
        transcript.update(response);
        let transcript = transcript.finish();
        let (lo, hi) = if self.own.as_bytes() <= self.peer.as_bytes() {
            (&self.own, &self.peer)
        } else {
            (&self.peer, &self.own)
        };
        let info: [&[u8]; 4] = [PSK_LABEL, transcript.as_ref(), lo.as_bytes(), hi.as_bytes()];
        let secrets = Zeroizing::new([kem_secret, x25519_secret].concat());
        let mut key = Zeroizing::new([0u8; 32]);
        hkdf::Salt::new(hkdf::HKDF_SHA256, &[])
            .extract(&secrets)
            .expand(&info, hkdf::HKDF_SHA256)
            .and_then(|okm| okm.fill(&mut key[..]))
            .expect("32 bytes is one block of HKDF-SHA256");
        PresharedKey::from_bytes(*key)
    }
}

fn random<const N: usize>() -> Option<[u8; N]> {
    let mut b = [0u8; N];
    SystemRandom::new().fill(&mut b).ok()?;
    Some(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two members; `a` has the smaller mesh public key.
    fn pair() -> (Exchange, Exchange) {
        let (x, y) = (
            PrivateKey::from_bytes([1; 32]),
            PrivateKey::from_bytes([2; 32]),
        );
        let (a, b) = if x.public_key().as_bytes() < y.public_key().as_bytes() {
            (x, y)
        } else {
            (y, x)
        };
        (
            Exchange::new(&a, &b.public_key()).expect("exchange"),
            Exchange::new(&b, &a.public_key()).expect("exchange"),
        )
    }

    fn secs(s: u64) -> Duration {
        Duration::from_secs(s)
    }

    fn path(n: u8) -> SocketAddr {
        SocketAddr::from(([192, 0, 2, n], 41820))
    }

    /// A pair without traffic or a session, whose peer is heard.
    fn idle() -> Pair {
        Pair {
            path: path(1),
            again: true,
            active: false,
            session: false,
            heard: true,
        }
    }

    fn in_use() -> Pair {
        Pair {
            active: true,
            session: true,
            ..idle()
        }
    }

    /// `from` asks, `to` answers, and both hold what is returned.
    fn exchange(from: &mut Exchange, to: &mut Exchange, now: Instant, now_ms: u64) -> Agreed {
        let request = from.poll(now, now_ms, &in_use()).expect("a request is due");
        let (response, theirs) = to.on_request(&request, now, now_ms).expect("answered");
        let (ours, over) = from.on_response(&response, now).expect("a key");
        assert_eq!((Some(&ours), over), (theirs.as_ref(), path(1)));
        ours
    }

    #[test]
    fn both_ends_agree_and_each_exchange_gives_another_key() {
        let (mut a, mut b) = pair();
        let now = Instant::now();
        let first = exchange(&mut a, &mut b, now, 1_000);
        let second = exchange(&mut b, &mut a, now + secs(200), 201_000);
        assert_ne!(first.key, second.key);
        assert!(first.starts && !second.starts);
        assert!(a.has_key() && b.has_key());
    }

    #[test]
    fn the_messages_keep_their_size() {
        let (mut a, mut b) = pair();
        let now = Instant::now();
        let request = a.poll(now, 1, &idle()).expect("request");
        assert_eq!(request.len(), 1268);
        let (response, _) = b.on_request(&request, now, 1).expect("answered");
        assert_eq!(response.len(), 1172);
        // Through a relay: within the largest outer packet with its IPv6 and UDP headers
        let token = ProbeKey::from_token(&[7; 32]);
        let through = relayed(&request, &token);
        assert_eq!(through.len(), 1284);
        assert!(verify_relay(&through, &token));
        assert!(!verify_relay(&through, &ProbeKey::from_token(&[8; 32])));
        assert!(!verify_relay(&request, &token));
        // The receiver takes it with the relay's checksum
        let (mut a, mut b) = pair();
        let request = a.poll(now, 1, &idle()).expect("request");
        assert!(b.on_request(&relayed(&request, &token), now, 1).is_some());
    }

    #[test]
    fn what_was_changed_on_the_way_or_comes_from_someone_else_gets_no_answer() {
        let (mut a, mut b) = pair();
        let now = Instant::now();
        let request = a.poll(now, 1, &idle()).expect("request");
        for at in [
            STARTS_AT,
            STARTS_AT + 1,
            SENDER_AT,
            RECEIVER_AT,
            NUMBER_AT,
            TIME_AT,
            X25519_AT,
            KEM_AT,
            REQUEST_LEN - 1,
        ] {
            let mut changed = request.clone();
            changed[at] ^= 1;
            assert!(b.on_request(&changed, now, 1).is_none(), "byte {at}");
        }
        assert!(b.on_request(&request[1..], now, 1).is_none());
        // A third member's request to b names itself, or a, whose key it does not have
        let stranger = PrivateKey::from_bytes([3; 32]);
        let mut c = Exchange::new(&stranger, &b.own).expect("exchange");
        let mut forged = c.poll(now, 1, &idle()).expect("request");
        assert!(b.on_request(&forged, now, 1).is_none());
        forged[SENDER_AT..RECEIVER_AT].copy_from_slice(&KeyId::of(a.own.as_bytes()).0);
        assert!(b.on_request(&forged, now, 1).is_none());

        let (response, _) = b.on_request(&request, now, 1).expect("answered");
        for at in [
            STARTS_AT,
            SENDER_AT,
            NUMBER_AT,
            TIME_AT,
            X25519_AT,
            KEM_AT,
            RESPONSE_LEN - 1,
        ] {
            let mut changed = response.clone();
            changed[at] ^= 1;
            assert!(a.on_response(&changed, now).is_none(), "byte {at}");
        }
        assert!(a.on_response(&response, now).is_some());
        assert!(
            a.on_response(&response, now).is_none(),
            "each request is answered once"
        );
    }

    #[test]
    fn a_lost_response_is_sent_again_and_changes_no_key() {
        let (mut a, mut b) = pair();
        let now = Instant::now();
        let request = a.poll(now, 1_000, &idle()).expect("request");
        let (lost, key) = b.on_request(&request, now, 1_000).expect("answered");
        let early = now + Duration::from_millis(900);
        assert!(a.poll(early, 1_900, &idle()).is_none());
        let again = a.poll(now + secs(1), 2_000, &idle()).expect("sent again");
        assert_eq!(again, request);
        let (response, unchanged) = b
            .on_request(&again, now + secs(1), 2_000)
            .expect("answered");
        assert_eq!((&response, unchanged), (&lost, None));
        // Later only a recording repeats it, which says nothing
        assert!(b.on_request(&request, now + ANSWER_LIFE, 22_000).is_none());
        let (agreed, _) = a.on_response(&response, now + secs(1)).expect("a key");
        assert_eq!(Some(agreed), key);
    }

    #[test]
    fn requests_wait_longer_each_time_and_are_renewed() {
        let sent = |pair_: Pair, until: u64| {
            let (mut a, _) = pair();
            let start = Instant::now();
            let mut sent = Vec::new();
            for s in 0..=until {
                if let Some(r) = a.poll(start + secs(s), s * 1_000, &pair_) {
                    sent.push((s, r));
                }
            }
            (a, start, sent)
        };
        let times = |sent: &[(u64, Vec<u8>)]| sent.iter().map(|(s, _)| *s).collect::<Vec<_>>();
        let (mut a, start, heard) = sent(idle(), 60);
        assert_eq!(times(&heard), [0, 1, 3, 7, 15, 30, 45, 60]);
        // Repeated for up to 10 seconds, so a slow response still finds it; then a fresh one
        assert_eq!(heard[0].1, heard[3].1);
        assert_ne!(heard[3].1, heard[4].1);
        assert_eq!(a.waiting_since(), Some(start));
        // A peer heard again is asked at once
        a.hurry();
        assert!(a.poll(start + secs(61), 61_000, &idle()).is_some());
        assert!(a.poll(start + secs(62), 62_000, &idle()).is_some());

        // A peer that is switched off is asked once a minute, and at once when it is heard again
        let silent = Pair {
            heard: false,
            ..idle()
        };
        let (mut a, start, sent) = sent(silent, 200);
        assert_eq!(times(&sent), [0, 1, 3, 7, 15, 31, 63, 123, 183]);
        assert!(a.poll(start + secs(201), 201_000, &idle()).is_some());
    }

    /// The wait doubles once every path was asked, so the one that works is not long in coming, also
    /// when it is the last of many or starts to work later.
    #[test]
    fn every_path_is_asked_before_the_wait_grows() {
        let (mut a, _) = pair();
        let start = Instant::now();
        let mut sent = Vec::new();
        for s in 0..60 {
            let pair = Pair {
                path: path(1 + u8::try_from(sent.len() % 3).expect("small")),
                again: sent.len() >= 3 && sent.len() % 3 == 0,
                heard: false,
                ..idle()
            };
            if a.poll(start + secs(s), s * 1_000, &pair).is_some() {
                sent.push(s);
            }
        }
        assert_eq!(sent, [0, 1, 2, 3, 5, 7, 9, 13, 17, 21, 25, 29, 37, 41, 45]);
    }

    /// A request that waits moves to the pair's new path at once, as a fresh one: the two ends know a
    /// request by the path it took.
    #[test]
    fn a_changed_path_does_not_wait_for_the_retry() {
        let (mut a, mut b) = pair();
        let now = Instant::now();
        exchange(&mut a, &mut b, now, 1_000);
        a.renew();
        let old = a.poll(now, 2_000, &in_use()).expect("request");
        let soon = now + Duration::from_millis(100);
        assert!(a.poll(soon, 2_100, &in_use()).is_none());
        let moved = Pair {
            path: path(2),
            ..in_use()
        };
        let new = a.poll(soon, 2_100, &moved).expect("on the new path");
        assert_ne!(old, new);
        assert!(a.poll(soon, 2_100, &moved).is_none());
    }

    /// Both ask at once, and the request of the smaller key, which stands, is lost: it goes out again
    /// the way it went, for the case that only its response was, and is then given up. The two keep
    /// the key they have, and the exchange does not count as failing.
    #[test]
    fn a_request_that_crossed_another_is_given_up() {
        let (mut a, mut b) = pair();
        if a.own.as_bytes() > b.own.as_bytes() {
            std::mem::swap(&mut a, &mut b);
        }
        let start = Instant::now();
        let lost = a.poll(start, 1_000, &idle()).expect("request");
        let request = b.poll(start, 1_010, &idle()).expect("request");
        let (response, theirs) = a.on_request(&request, start, 1_020).expect("answered");
        let (ours, _) = b.on_response(&response, start).expect("a key");
        assert_eq!(Some(ours), theirs);
        assert!(!a.starting());
        let mut again = Vec::new();
        for s in 1..100 {
            let (at, ms) = (start + secs(s), 1_000 + s * 1_000);
            if let Some(r) = a.poll(at, ms, &idle()) {
                assert!(r == lost, "{s}");
                assert!(b.on_request(&r, at, ms).is_none(), "{s}");
                again.push(s);
            }
            assert_eq!(a.waiting_since(), None);
        }
        assert_eq!(again, [1, 3, 7]);
        assert!(!a.repeats());
    }

    #[test]
    fn a_recorded_request_is_refused_whatever_the_clocks_say() {
        let (mut a, mut b) = pair();
        let now = Instant::now();
        // a's clock is years behind b's: both still agree
        let request = a.poll(now, 5_000, &idle()).expect("request");
        let (response, _) = b
            .on_request(&request, now, 1_700_000_000_000)
            .expect("answered");
        a.on_response(&response, now).expect("key");
        a.renew();
        let later = now + secs(1);
        let next = a.poll(later, 6_000, &in_use()).expect("request");
        b.on_request(&next, later, 1_700_000_001_000)
            .expect("answered");
        assert!(b.on_request(&request, later, 1_700_000_002_000).is_none());
    }

    /// a's clock went back an hour: b takes a's requests for recorded ones until b asks itself, and the
    /// response tells it a's clock.
    #[test]
    fn a_clock_that_went_back_recovers_when_the_other_end_asks() {
        let (mut a, mut b) = pair();
        a.set_decides(true);
        b.set_decides(false);
        let now = Instant::now();
        exchange(&mut a, &mut b, now, 3_600_000);
        let late = now + secs(120);
        let request = a.poll(late, 120_000, &in_use()).expect("a renews");
        assert!(b.on_request(&request, late, 3_720_000).is_none());
        assert!(b.poll(late, 3_720_000, &in_use()).is_none());
        let later = now + secs(180);
        let request = b.poll(later, 3_780_000, &in_use()).expect("b asks");
        let (response, _) = a.on_request(&request, later, 180_000).expect("answered");
        b.on_response(&response, later).expect("key");
        a.renew();
        let request = a
            .poll(later + secs(1), 181_000, &in_use())
            .expect("request");
        assert!(b.on_request(&request, later + secs(1), 3_781_000).is_some());
    }

    /// One end of a pair that starts: its exchange, and what it took from the last agreement.
    struct End {
        exchange: Exchange,
        /// The path it asks over next.
        next: u8,
        /// Where its latest request went.
        asked: Option<SocketAddr>,
        key: Option<PresharedKey>,
        path: Option<SocketAddr>,
    }

    impl End {
        fn new(exchange: Exchange, next: u8) -> Self {
            Self {
                exchange,
                next,
                asked: None,
                key: None,
                path: None,
            }
        }

        fn take(&mut self, agreed: Agreed, over: SocketAddr) {
            self.key = Some(agreed.key);
            if agreed.starts || self.path.is_none() {
                self.path = Some(over);
            }
        }

        /// As the prober does: from path to path while the pair starts, then on its path.
        fn ask(
            &mut self,
            session: bool,
            now: Instant,
            now_ms: u64,
        ) -> Option<(Vec<u8>, SocketAddr)> {
            let over = match (self.asked, self.path) {
                (Some(path), _) if self.exchange.repeats() => path,
                (_, Some(path)) if !self.exchange.starting() => path,
                _ => path(1 + self.next % 2),
            };
            let pair = Pair {
                path: over,
                again: self.next >= 2,
                active: true,
                session,
                ..idle()
            };
            let request = self.exchange.poll(now, now_ms, &pair)?;
            self.next += 1;
            self.asked = Some(over);
            Some((request, over))
        }

        fn answer(
            &mut self,
            (request, over): &(Vec<u8>, SocketAddr),
            now: Instant,
            now_ms: u64,
        ) -> Option<Vec<u8>> {
            let (response, agreed) = self.exchange.on_request(request, now, now_ms)?;
            if let Some(agreed) = agreed {
                self.take(agreed, *over);
            }
            Some(response)
        }

        fn hear(&mut self, response: &[u8], now: Instant) {
            if let Some((agreed, over)) = self.exchange.on_response(response, now) {
                self.take(agreed, over);
            }
        }
    }

    /// Both ask at once, each over another path: whatever is lost or overtaken on the way, both end on
    /// the same key and the same path.
    #[test]
    fn both_asking_at_once_end_on_one_key_and_one_path() {
        let now = Instant::now();
        // Which of the first eight messages arrive, in two rounds: a's request, b's request, b's
        // response, a's response
        for arrives in 0..=255u8 {
            for order in 0..4u8 {
                let (a, b) = pair();
                let (mut a, mut b) = (End::new(a, 0), End::new(b, 1));
                // As the prober asks while nothing is agreed, and once WireGuard had its time for a
                // session
                let mut settled = None;
                for (round, s) in (0u8..).zip([0, 1, 3, 7, 9, 25, 41]) {
                    let (at, ms) = (now + secs(s), 1_000 + s * 1_000);
                    let on = |bit: u8| round >= 2 || arrives & (1 << (round * 4 + bit)) != 0;
                    let same = a.key.is_some() && a.key == b.key;
                    let (from_a, from_b) = (a.ask(same, at, ms), b.ask(same, at, ms));
                    let (mut to_a, mut to_b) = (None, None);
                    let b_first = order & (1 << (round % 2)) != 0;
                    for who in [b_first, !b_first] {
                        if who && on(1) {
                            to_b = from_b.as_ref().and_then(|q| a.answer(q, at, ms));
                        }
                        if !who && on(0) {
                            to_a = from_a.as_ref().and_then(|q| b.answer(q, at, ms));
                        }
                    }
                    if on(2)
                        && let Some(response) = &to_a
                    {
                        a.hear(response, at);
                    }
                    if on(3)
                        && let Some(response) = &to_b
                    {
                        b.hear(response, at);
                    }
                    // A pair that has its key keeps it: another one would start it over
                    if settled.is_some() {
                        assert!(a.key == settled, "{arrives:08b} {order:02b} {s}");
                    } else if a.key == b.key {
                        settled.clone_from(&a.key);
                    }
                }
                assert!(a.key.is_some(), "{arrives:08b} {order:02b}");
                assert!(a.key == b.key, "{arrives:08b} {order:02b}");
                assert_eq!(a.path, b.path, "{arrives:08b} {order:02b}");
            }
        }
    }

    /// The peer restarted and lost its key: its request says so, and this end's session is dead.
    #[test]
    fn a_member_that_lost_its_key_says_so() {
        let (mut a, mut b) = pair();
        let now = Instant::now();
        exchange(&mut a, &mut b, now, 1_000);
        let (mut again, _) = pair();
        assert!(exchange(&mut again, &mut b, now + secs(5), 6_000).starts);
        assert!(!exchange(&mut again, &mut b, now + secs(200), 201_000).starts);
        // The other way round: the response says it
        let (_, mut again) = pair();
        assert!(exchange(&mut a, &mut again, now + secs(205), 206_000).starts);
    }

    #[test]
    fn the_decider_renews_after_two_minutes_and_the_other_end_after_three() {
        let (mut a, mut b) = pair();
        a.set_decides(true);
        b.set_decides(false);
        let now = Instant::now();
        exchange(&mut a, &mut b, now, 1_000);
        let polls = |e: &mut Exchange, s: u64, active: bool| {
            let pair = Pair { active, ..in_use() };
            e.poll(now + secs(s), s * 1_000, &pair).is_some()
        };
        assert!(!polls(&mut a, 119, true));
        assert!(!polls(&mut a, 120, false), "an idle pair waits for traffic");
        assert!(polls(&mut a, 120, true));
        assert!(!polls(&mut b, 179, true));
        assert!(polls(&mut b, 180, true));
    }

    /// The two hold different keys, so WireGuard makes no session: they exchange again without
    /// waiting for the renewal. While a session lives, or nothing is sent, they do not.
    #[test]
    fn a_pair_without_a_session_exchanges_again() {
        let (mut a, mut b) = pair();
        let now = Instant::now();
        exchange(&mut a, &mut b, now, 1_000);
        let stuck = Pair {
            session: false,
            ..in_use()
        };
        assert!(a.poll(now + secs(14), 15_000, &stuck).is_none());
        let late = now + secs(15);
        assert!(a.poll(late, 16_000, &idle()).is_none());
        assert!(a.poll(late, 16_000, &in_use()).is_none());
        assert!(a.poll(late, 16_000, &stuck).is_some());
    }

    /// WireGuard in the kernel kept the key across a restart of the mesh.
    #[test]
    fn a_key_from_before_the_start_is_renewed_by_the_decider() {
        let (mut a, mut b) = pair();
        a.set_decides(true);
        b.set_decides(false);
        let now = Instant::now();
        a.resume(now);
        b.resume(now);
        assert!(a.has_key() && b.has_key());
        assert!(b.poll(now, 1_000, &in_use()).is_none());
        assert!(!exchange(&mut a, &mut b, now, 1_000).starts);
    }
}
