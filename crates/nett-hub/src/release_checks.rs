//! Where the Hub's check for a release stands (design/release.md section 7): `releases` makes the
//! checks, and the API asks for one and waits for it here.

use std::time::Duration;

use nett_proto::api::{ReleaseCheck, ReleaseFetch};
use nett_trust::release::Version;
use tokio::sync::watch;

/// The Hub's checks for a release: one at a time, whoever asks for it.
pub struct Checks(watch::Sender<State>);

#[derive(Default)]
struct State {
    /// The Hub follows a source of releases; without one, no check is ever made.
    following: bool,
    /// Asked for since the last check began.
    wanted: bool,
    running: bool,
    fetching: Option<ReleaseFetch>,
    /// How many checks have ended, and what the last one did not get.
    ended: u64,
    problem: Option<String>,
}

impl Default for Checks {
    fn default() -> Self {
        Self(watch::channel(State::default()).0)
    }
}

impl Checks {
    /// Has a check made now, or joins the one under way, and waits for it to end at most `wait`;
    /// then tells how far it is. `None` when the Hub follows no releases.
    pub async fn now(&self, wait: Duration) -> Option<ReleaseCheck> {
        let mut state = self.0.subscribe();
        let mut before = None;
        self.0.send_if_modified(|s| {
            before = s.following.then_some(s.ended);
            let asks = s.following && !s.running && !s.wanted;
            s.wanted |= asks;
            asks
        });
        let before = before?;
        let _ = tokio::time::timeout(wait, state.wait_for(|s| s.ended > before)).await;
        let s = self.0.borrow();
        let running = s.ended == before;
        Some(ReleaseCheck {
            running,
            fetching: s.fetching.clone().filter(|_| running),
            problem: s.problem.clone().filter(|_| !running),
        })
    }

    /// The running check is through with `done` of the release's `programs`.
    pub(crate) fn fetching(&self, version: Version, done: usize, programs: usize) {
        self.0.send_modify(|s| {
            s.fetching = Some(ReleaseFetch {
                version: version.to_string(),
                done,
                programs,
            });
        });
    }

    /// The Hub follows releases from here on.
    pub(crate) fn start(&self) {
        self.0.send_modify(|s| s.following = true);
    }

    pub(crate) fn begin(&self) {
        self.0.send_modify(|s| {
            s.wanted = false;
            s.running = true;
            s.fetching = None;
        });
    }

    /// The check has ended, without what `problem` names.
    pub(crate) fn end(&self, problem: Option<String>) {
        self.0.send_modify(|s| {
            s.running = false;
            s.ended += 1;
            s.problem = problem;
        });
    }

    /// Completes when a check is asked for, or after `wait`.
    pub(crate) async fn asked(&self, wait: Duration) {
        let mut state = self.0.subscribe();
        let _ = tokio::time::timeout(wait, state.wait_for(|s| s.wanted)).await;
    }
}
