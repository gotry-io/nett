//! The recovery key is replaced (design/site.md section 3.2): the Hub takes the new trust anchors
//! only through a handover both keys signed, and hands it on to machines that hold the earlier ones.

mod common;

use axum::http::StatusCode;
use common::*;
use nett_site::dir::new_signer_id;
use nett_site::signers;
use nett_site::state::State;
use nett_trust::encoding::Timestamp;
use nett_trust::keys::KeyKind;
use nett_trust::payload::PayloadDoc;
use nett_trust::signing::{PayloadSigner, RecoveryKeyPair, SignerKeyPair};
use nett_trust::update::accept_update;

fn replace(state: &mut State, present: &RecoveryKeyPair) -> RecoveryKeyPair {
    let next = RecoveryKeyPair::generate().expect("key");
    signers::replace_recovery_key(state, present, &next, None, Timestamp::now()).expect("replaced");
    next
}

async fn pushed(
    app: &axum::Router,
    token: &str,
    state: &State,
    revision: u64,
    key: &impl PayloadSigner,
) -> (StatusCode, String) {
    let (status, body) = push_signed(app, token, state, revision, key).await;
    (status, String::from_utf8_lossy(&body).into_owned())
}

#[tokio::test]
async fn the_hub_follows_a_handover_and_hands_it_on() {
    let present = RecoveryKeyPair::generate_earlier().expect("key");
    let (hub, app, token, _site, mut state, _tmp) = linked_of("handover", URL, &present).await;
    let laptop = SignerKeyPair::generate_earlier().expect("key");
    let id = new_signer_id().expect("id");
    signers::add(
        &mut state,
        &present,
        id.clone(),
        name("laptop"),
        laptop.public_key(),
    )
    .expect("added");
    let (status, body) = pushed(&app, &token, &state, 1, &present).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let held = state.trust_anchors.clone();

    let old = state.clone();
    let next = replace(&mut state, &present);

    // The list with the new key, in an update that only the present key signed
    let mut alone = state.clone();
    let payload = PayloadDoc::TrustUpdate {
        v: 1,
        anchors: state.trust_anchors.clone(),
    };
    alone.trust_handovers.clear();
    alone.trust_update = Some(
        present
            .sign(payload.to_canonical().expect("payload"))
            .expect("signed"),
    );
    let (status, body) = pushed(&app, &token, &alone, 2, &next).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    // The handover, with an artifact only the present key signed
    let mut mixed = state.clone();
    mixed.machine_mut(&name("mac")).expect("mac").policy =
        old.machine(&name("mac")).expect("mac").policy.clone();
    let (status, body) = pushed(&app, &token, &mixed, 2, &next).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert!(body.contains("mac"), "{body}");

    let (status, body) = pushed(&app, &token, &state, 2, &next).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let row = hub.db.hub().await.expect("read").expect("hub");
    let anchors = row.trust_anchors.expect("anchors");
    assert!(!anchors.contains(id.as_str()) && anchors.contains("SLH-DSA"));

    // A machine that holds the earlier list gets what leads from it to the new one
    let current = hub.site().await.expect("site");
    let mac = state.machine(&name("mac")).expect("mac").node_id.clone();
    let doc = desired(&current, &mac);
    assert_eq!(doc.trust_anchors.kind(), KeyKind::Hybrid);
    accept_update(
        &held,
        &doc.trust_anchors,
        &doc.trust_handovers,
        doc.trust_update.as_ref(),
    )
    .expect("the machine follows");

    // The key it replaced, and the computer that left, sign nothing any more
    let (status, body) = pushed(&app, &token, &old, 3, &present).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    let (status, body) = pushed(&app, &token, &state, 3, &next).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// A Hub restored from a backup made before two handovers follows both from a computer's copy.
#[tokio::test]
async fn a_restored_hub_follows_every_handover() {
    let first = RecoveryKeyPair::generate_earlier().expect("key");
    let (hub, app, token, _site, mut state, _tmp) = linked_of("handovers", URL, &first).await;
    let (status, body) = pushed(&app, &token, &state, 1, &first).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    hub.db.set_restored().await.expect("restored");

    let second = replace(&mut state, &first);
    let third = replace(&mut state, &second);
    // Without the first of them it cannot follow
    let mut gap = state.clone();
    gap.trust_handovers.remove(0);
    let (status, body) = pushed(&app, &token, &gap, 6, &third).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    let (status, body) = pushed(&app, &token, &state, 6, &third).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let held = hub.site().await.expect("site").state.trust_anchors.clone();
    assert_eq!(held, state.trust_anchors);
}
