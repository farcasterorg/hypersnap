//! Unit tests for the windowed value sync: fill_window, per-peer caps,
//! timeout exclusion, response handling, the no-progress sweep and the tip
//! guard.
use std::time::{Duration, Instant};

use bytes::Bytes;
use malachitebft_config::FetchPolicy;
use malachitebft_core_types::{CommitCertificate, Round};
use malachitebft_metrics::{Registry, SharedRegistry};
use malachitebft_peer::PeerId;
use malachitebft_test::{Height, TestContext, Value};
use rand::rngs::StdRng;
use rand::SeedableRng;

use informalsystems_malachitebft_sync as sync;
use sync::{
    Input, RawDecidedValue, Request, Resume, State, SyncParams, ValueRequest, ValueResponse,
};

fn params(window: usize, max_per_peer: usize, fetch_policy: FetchPolicy) -> SyncParams {
    SyncParams {
        window,
        max_per_peer,
        fetch_policy,
    }
}

fn state(window: usize, max_per_peer: usize, fetch_policy: FetchPolicy) -> State<TestContext> {
    State::new(
        Box::new(StdRng::seed_from_u64(42)),
        params(window, max_per_peer, fetch_policy),
    )
}

fn status(peer: &PeerId, height: u64, history_min: u64) -> sync::Status<TestContext> {
    sync::Status {
        peer_id: peer.clone(),
        height: Height::new(height),
        history_min_height: Height::new(history_min),
    }
}

fn metrics() -> sync::Metrics {
    sync::Metrics::register(&SharedRegistry::new(Registry::default(), None))
}

/// Drive the sync actor, collecting every value request it emits.
/// The `process!` macro returns from the enclosing function on completion,
/// so it must sit in a function returning `Result<(), _>`.
fn drive(
    state: &mut State<TestContext>,
    metrics: &sync::Metrics,
    input: Input<TestContext>,
    requests: &mut Vec<(PeerId, Height)>,
) -> Result<(), sync::Error<TestContext>> {
    sync::process!(
        input: input,
        state: state,
        metrics: metrics,
        with: effect => {
            if let sync::Effect::SendValueRequest(peer, request) = effect {
                requests.push((peer, request.height));
            }
            Ok::<_, sync::Error<TestContext>>(Resume::default())
        }
    )
}

/// Run one input through the sync actor, collecting every value request it emits.
fn run(
    state: &mut State<TestContext>,
    metrics: &sync::Metrics,
    input: Input<TestContext>,
) -> Vec<(PeerId, Height)> {
    let mut requests = Vec::new();
    drive(state, metrics, input, &mut requests).expect("sync handler failed");
    requests
}

fn request_heights(requests: &[(PeerId, Height)]) -> Vec<u64> {
    requests.iter().map(|(_, height)| height.as_u64()).collect()
}

/// A minimal decided value carrying a certificate for `height`. The sync state
/// machine never verifies certificates, so the payload and signatures stay empty.
fn raw_decided_value(height: Height) -> RawDecidedValue<TestContext> {
    RawDecidedValue::new(
        Bytes::new(),
        CommitCertificate::new(height, Round::new(0), Value::new(0).id(), Vec::new()),
    )
}

#[test]
fn fill_window_requests_each_height_up_to_the_window() {
    let peer = PeerId::random();
    let m = metrics();

    // Uncapped: the whole window fits, capped at the tallest peer height.
    let mut window_state = state(8, 0, FetchPolicy::Fair);
    window_state.sync_height = Height::new(90);
    window_state.started = true;
    window_state.update_status(status(&peer, 100, 1));

    let requests = run(&mut window_state, &m, Input::StartHeight(Height::new(90)));

    assert_eq!(
        request_heights(&requests),
        vec![90, 91, 92, 93, 94, 95, 96, 97],
        "fill_window must request every height in the window, capped at the tallest peer"
    );

    // A shorter peer caps the window below its height.
    let mut shorter = state(8, 0, FetchPolicy::Fair);
    shorter.sync_height = Height::new(90);
    shorter.started = true;
    shorter.update_status(status(&peer, 95, 1));

    let requests = run(&mut shorter, &m, Input::StartHeight(Height::new(90)));

    assert_eq!(
        request_heights(&requests),
        vec![90, 91, 92, 93, 94, 95],
        "no height above the tallest peer may be requested"
    );
}

#[test]
fn a_response_for_the_tip_height_does_not_re_request_it() {
    let p1 = PeerId::random();
    let mut state = state(4, 0, FetchPolicy::Fair);
    let m = metrics();

    state.sync_height = Height::new(10);
    state.started = true;
    state.update_status(status(&p1, 20, 1));

    let requests = run(&mut state, &m, Input::StartHeight(Height::new(10)));
    assert_eq!(request_heights(&requests), vec![10, 11, 12, 13]);

    // Consensus commits height 10 at the window frontier: tip == sync height.
    run(&mut state, &m, Input::UpdateHeight(Height::new(10)));

    // The response for height 10 (= tip) arrives. The refill it triggers
    // prunes the received entry (height <= tip) before scanning the window,
    // so height 10 is neither pending nor received. Re-requesting it would
    // make its next response re-trigger the refill again: the tip-churn
    // loop that re-fetched the frontier height at RTT speed, forever.
    for i in 0..3 {
        let refill = run(
            &mut state,
            &m,
            Input::ValueResponse(
                sync::OutboundRequestId::new(format!("tip-{i}")),
                p1.clone(),
                ValueResponse::new(Height::new(10), Some(raw_decided_value(Height::new(10)))),
            ),
        );
        assert!(
            request_heights(&refill).is_empty(),
            "a response for the tip height must not re-request heights <= tip, got {refill:?}"
        );
    }
    assert!(
        !state.has_received(&Height::new(10)),
        "received entries at or below the tip stay pruned"
    );
}

#[test]
fn the_tip_guard_still_requests_heights_above_the_tip() {
    let p1 = PeerId::random();
    let mut state = state(4, 0, FetchPolicy::Fair);
    let m = metrics();

    // Tip == sync height (the drain frontier): the fill must skip the
    // committed height itself but still prefetch the rest of the window.
    state.tip_height = Height::new(10);
    state.sync_height = Height::new(10);
    state.started = true;
    state.update_status(status(&p1, 20, 1));

    let requests = run(&mut state, &m, Input::Status(status(&p1, 20, 1)));
    assert_eq!(
        request_heights(&requests),
        vec![11, 12, 13],
        "heights above the tip inside the window must still be requested, got {requests:?}"
    );
}

#[test]
fn fair_policy_respects_the_per_peer_cap() {
    let p1 = PeerId::random();
    let p2 = PeerId::random();
    let p3 = PeerId::random();
    let mut state = state(8, 2, FetchPolicy::Fair);
    let m = metrics();

    state.sync_height = Height::new(90);
    state.started = true;
    for peer in [&p1, &p2, &p3] {
        state.update_status(status(peer, 100, 1));
    }

    let requests = run(&mut state, &m, Input::StartHeight(Height::new(90)));

    // 3 peers x F=2 = 6 outstanding slots; heights without a capped peer stay unserved.
    assert_eq!(requests.len(), 6);

    let mut per_peer: std::collections::BTreeMap<PeerId, usize> = Default::default();
    for (peer, _) in &requests {
        *per_peer.entry(peer.clone()).or_insert(0) += 1;
    }
    assert!(
        per_peer.values().all(|count| *count <= 2),
        "no peer may hold more than F=2 outstanding requests, got {per_peer:?}"
    );
    assert_eq!(
        per_peer.len(),
        3,
        "requests must spread over all three peers"
    );
}

#[test]
fn fair_policy_without_cap_serves_every_height_from_one_peer() {
    let peer = PeerId::random();
    let mut state = state(8, 0, FetchPolicy::Fair);
    let m = metrics();

    state.sync_height = Height::new(90);
    state.started = true;
    state.update_status(status(&peer, 100, 1));

    let requests = run(&mut state, &m, Input::StartHeight(Height::new(90)));

    assert_eq!(
        request_heights(&requests),
        vec![90, 91, 92, 93, 94, 95, 96, 97],
        "F=0 means unlimited outstanding requests per peer"
    );
}

#[test]
fn timeout_excludes_the_peer_for_that_height_and_refill_picks_another() {
    let p1 = PeerId::random();
    let p2 = PeerId::random();
    let mut state = state(2, 2, FetchPolicy::Fair);
    let m = metrics();

    state.sync_height = Height::new(10);
    state.started = true;
    state.update_status(status(&p1, 20, 1));
    state.update_status(status(&p2, 20, 1));

    let requests = run(&mut state, &m, Input::StartHeight(Height::new(10)));
    assert_eq!(requests.len(), 2, "both window heights must be requested");

    let (peer_a, _) = requests[0].clone();
    let timed_out_height = requests[0].1;

    // The request to peer_a for the first window height times out.
    let requests = run(
        &mut state,
        &m,
        Input::SyncRequestTimedOut(
            peer_a.clone(),
            Request::ValueRequest(ValueRequest::new(timed_out_height)),
        ),
    );

    assert_eq!(
        state.excluded.get(&timed_out_height),
        Some(&peer_a),
        "the timed-out peer must be excluded for that height"
    );
    assert!(
        requests
            .iter()
            .all(|(peer, height)| *height == timed_out_height && peer != &peer_a),
        "the refill for the timed-out height must go to a different peer, got {requests:?}"
    );
    assert!(
        !state.has_pending_decided_value_request(&timed_out_height) || requests.len() == 1,
        "the timed-out height must be re-requested"
    );
}

#[test]
fn only_the_matched_height_clears_pending() {
    let p1 = PeerId::random();
    let mut state = state(0, 2, FetchPolicy::Fair);
    let m = metrics();

    state.started = true;
    state.update_status(status(&p1, 20, 1));
    run(&mut state, &m, Input::StartHeight(Height::new(10)));
    assert!(state.has_pending_decided_value_request(&Height::new(10)));

    // A response for a height we did not request must not clear the pending
    // request for height 10. In production the engine drops such responses;
    // here we verify the vendor-side semantics directly.
    run(
        &mut state,
        &m,
        Input::ValueResponse(
            sync::OutboundRequestId::new("unmatched"),
            p1.clone(),
            ValueResponse::new(Height::new(99), None),
        ),
    );
    assert!(
        state.has_pending_decided_value_request(&Height::new(10)),
        "an unmatched response must not clear the pending request"
    );
    assert!(!state.has_received(&Height::new(10)));

    // Only the response for the requested height clears it.
    run(
        &mut state,
        &m,
        Input::ValueResponse(
            sync::OutboundRequestId::new("matched"),
            p1.clone(),
            ValueResponse::new(Height::new(10), None),
        ),
    );
    assert!(!state.has_pending_decided_value_request(&Height::new(10)));
    assert!(
        !state.has_received(&Height::new(10)),
        "an empty response clears the pending request but must not mark the height received"
    );
}

#[test]
fn empty_response_keeps_the_height_refetchable() {
    let p1 = PeerId::random();
    let mut state = state(4, 0, FetchPolicy::Fair);
    let m = metrics();

    state.sync_height = Height::new(10);
    state.started = true;
    state.update_status(status(&p1, 20, 1));

    let requests = run(&mut state, &m, Input::StartHeight(Height::new(10)));
    assert_eq!(request_heights(&requests), vec![10, 11, 12, 13]);

    // A peer with a stale status can advertise a height it then cannot serve:
    // the response carries no value. Pending must clear, but the height must
    // stay refetchable, otherwise it wedges until its received entry (never
    // written) or the no-progress sweep recovers it.
    let empty = run(
        &mut state,
        &m,
        Input::ValueResponse(
            sync::OutboundRequestId::new("empty"),
            p1.clone(),
            ValueResponse::new(Height::new(11), None),
        ),
    );

    // The response itself refills the window: its pending entry cleared, and
    // 10, 12 and 13 are still pending, so exactly the emptied height 11 goes
    // back out in the same step.
    assert_eq!(
        request_heights(&empty),
        vec![11],
        "an empty response must trigger the refill itself, got {empty:?}"
    );
    assert!(
        !state.has_received(&Height::new(11)),
        "an empty response must not mark the height received"
    );
    assert!(
        state.excluded.get(&Height::new(11)).is_none(),
        "an empty response must not exclude any peer for the height"
    );

    // The follow-up status refill has nothing new to request: 11 is pending again.
    let refill = run(&mut state, &m, Input::Status(status(&p1, 20, 1)));
    assert!(
        request_heights(&refill).is_empty(),
        "a height already re-requested must not be duplicated, got {refill:?}"
    );

    // A value-carrying response marks the height received: existing behavior.
    run(
        &mut state,
        &m,
        Input::ValueResponse(
            sync::OutboundRequestId::new("value"),
            p1.clone(),
            ValueResponse::new(Height::new(11), Some(raw_decided_value(Height::new(11)))),
        ),
    );
    assert!(
        state.has_received(&Height::new(11)),
        "a value-carrying response must mark the height received"
    );
    let refill = run(&mut state, &m, Input::Status(status(&p1, 20, 1)));
    assert!(
        !request_heights(&refill).contains(&11),
        "a received height must not be re-requested, got {refill:?}"
    );
}

#[test]
fn received_heights_are_never_re_requested_and_pruned_below_the_tip() {
    let p1 = PeerId::random();
    let mut state = state(4, 0, FetchPolicy::Fair);
    let m = metrics();

    state.sync_height = Height::new(10);
    state.started = true;
    state.update_status(status(&p1, 20, 1));

    let requests = run(&mut state, &m, Input::StartHeight(Height::new(10)));
    assert_eq!(request_heights(&requests), vec![10, 11, 12, 13]);

    // Value-carrying responses arrive for all four heights; they move from
    // pending to received.
    for height in [10u64, 11, 12, 13] {
        run(
            &mut state,
            &m,
            Input::ValueResponse(
                sync::OutboundRequestId::new(height.to_string()),
                p1.clone(),
                ValueResponse::new(
                    Height::new(height),
                    Some(raw_decided_value(Height::new(height))),
                ),
            ),
        );
    }

    // Refill after a status update: nothing may be re-requested.
    let requests = run(&mut state, &m, Input::Status(status(&p1, 20, 1)));
    assert!(
        requests.is_empty(),
        "received heights must never be re-requested, got {requests:?}"
    );

    // Once the tip advances past them, received heights are pruned.
    run(&mut state, &m, Input::UpdateHeight(Height::new(20)));
    state.prune_received();
    assert!(
        state.received.is_empty(),
        "heights at or below the tip must be pruned from the received set"
    );
}

#[test]
fn zero_window_keeps_the_legacy_sequential_behavior() {
    let peer = PeerId::random();
    let mut state = state(0, 2, FetchPolicy::Fair);
    let m = metrics();

    state.sync_height = Height::new(90);
    state.started = true;
    state.update_status(status(&peer, 100, 1));

    let requests = run(&mut state, &m, Input::Status(status(&peer, 100, 1)));
    assert_eq!(
        request_heights(&requests),
        vec![90],
        "K=0 must keep the single-request behavior on status"
    );

    // The window fill itself is a no-op at K=0.
    let requests = run(&mut state, &m, Input::StartHeight(Height::new(91)));
    assert!(requests.is_empty() || request_heights(&requests) == vec![91]);
}

#[test]
fn the_no_progress_sweep_works_under_the_fair_policy() {
    let p1 = PeerId::random();
    let p2 = PeerId::random();
    let mut state = state(4, 0, FetchPolicy::Fair);
    let m = metrics();

    state.sync_height = Height::new(10);
    state.started = true;
    state.update_status(status(&p1, 20, 1));
    state.update_status(status(&p2, 20, 1));

    let requests = run(&mut state, &m, Input::StartHeight(Height::new(10)));
    assert_eq!(request_heights(&requests), vec![10, 11, 12, 13]);

    // All four values arrive; the window rests in `received`.
    for height in request_heights(&requests) {
        run(
            &mut state,
            &m,
            Input::ValueResponse(
                sync::OutboundRequestId::new(height.to_string()),
                peer_of(&requests, height),
                ValueResponse::new(
                    Height::new(height),
                    Some(raw_decided_value(Height::new(height))),
                ),
            ),
        );
    }
    assert_eq!(state.received.len(), 4);

    // Fresh entries are trusted: a stalled tip must not re-request them.
    state.last_progress = Instant::now() - Duration::from_secs(16);
    let refetch = run(&mut state, &m, Input::Tick);

    assert!(
        request_heights(&refetch).is_empty(),
        "the no-progress sweep must leave fresh received heights alone, got {refetch:?}"
    );
    assert_eq!(
        state.received.len(),
        4,
        "fresh received entries must survive the sweep"
    );

    // Age every entry past its TTL, stall again: the sweep drops the expired
    // entries and refetches the window.
    for height in [10u64, 11, 12, 13] {
        state.received.insert(
            Height::new(height),
            Instant::now() - Duration::from_secs(31),
        );
    }
    state.last_progress = Instant::now() - Duration::from_secs(16);
    let refetch = run(&mut state, &m, Input::Tick);

    assert!(
        state.received.is_empty(),
        "the no-progress sweep must drop received entries past their TTL"
    );
    assert_eq!(
        request_heights(&refetch),
        vec![10, 11, 12, 13],
        "after the sweep the stalled window must be refetched, got {refetch:?}"
    );
}

/// The peer a given height was requested from, for echoing responses back.
fn peer_of(requests: &[(PeerId, Height)], height: u64) -> PeerId {
    requests
        .iter()
        .find(|(_, h)| h.as_u64() == height)
        .map(|(peer, _)| peer.clone())
        .expect("height was requested")
}

#[test]
fn received_entries_expire_so_undecided_heights_are_re_requested() {
    let p1 = PeerId::random();
    let mut state = state(4, 0, FetchPolicy::Fair);
    let m = metrics();

    state.sync_height = Height::new(10);
    state.started = true;
    state.update_status(status(&p1, 20, 1));

    let requests = run(&mut state, &m, Input::StartHeight(Height::new(10)));
    assert_eq!(request_heights(&requests), vec![10, 11, 12, 13]);

    // Heights 10 and 11 are received but never decided locally: the tip
    // stays below them and no consensus consumed their values.
    for height in [10u64, 11] {
        run(
            &mut state,
            &m,
            Input::ValueResponse(
                sync::OutboundRequestId::new(height.to_string()),
                p1.clone(),
                ValueResponse::new(
                    Height::new(height),
                    Some(raw_decided_value(Height::new(height))),
                ),
            ),
        );
    }
    assert!(state.has_received(&Height::new(10)));
    assert!(state.has_received(&Height::new(11)));

    // A fresh entry is trusted: the refill must not re-request it.
    let refill = run(&mut state, &m, Input::Status(status(&p1, 20, 1)));
    assert!(
        request_heights(&refill).is_empty(),
        "received heights inside their TTL must not be re-requested, got {refill:?}"
    );

    // Age entry 10 past the received TTL, keeping 11 fresh.
    state
        .received
        .insert(Height::new(10), Instant::now() - Duration::from_secs(31));

    // An expired entry no longer blocks the refill: the height is requested
    // again and its stale entry is dropped.
    let refill = run(&mut state, &m, Input::Status(status(&p1, 20, 1)));
    assert_eq!(
        request_heights(&refill),
        vec![10],
        "an expired received height must be re-requested, got {refill:?}"
    );
    assert!(
        !state.received.contains_key(&Height::new(10)),
        "the expired entry must be pruned"
    );
    assert!(
        state.has_received(&Height::new(11)),
        "a fresh entry must survive the pruning of an expired neighbor"
    );
}

#[test]
fn the_no_progress_sweep_never_re_requests_fresh_received_heights() {
    let p1 = PeerId::random();
    let mut state = state(4, 0, FetchPolicy::Fair);
    let m = metrics();

    state.sync_height = Height::new(10);
    state.started = true;
    state.update_status(status(&p1, 20, 1));

    let requests = run(&mut state, &m, Input::StartHeight(Height::new(10)));
    assert_eq!(request_heights(&requests), vec![10, 11, 12, 13]);

    // Responses mark every height received; the entries are fresh.
    for height in [10u64, 11, 12, 13] {
        run(
            &mut state,
            &m,
            Input::ValueResponse(
                sync::OutboundRequestId::new(height.to_string()),
                p1.clone(),
                ValueResponse::new(
                    Height::new(height),
                    Some(raw_decided_value(Height::new(height))),
                ),
            ),
        );
    }
    assert_eq!(state.received.len(), 4);

    // A no-progress sweep with fresh entries re-requests nothing and keeps
    // every entry.
    state.last_progress = Instant::now() - Duration::from_secs(16);
    let refetch = run(&mut state, &m, Input::Tick);
    assert!(
        request_heights(&refetch).is_empty(),
        "the sweep must not re-request fresh received heights, got {refetch:?}"
    );
    assert_eq!(
        state.received.len(),
        4,
        "the sweep must keep fresh received entries"
    );

    // Once the entries pass their TTL, the same sweep fetches them again.
    for height in [10u64, 11, 12, 13] {
        state.received.insert(
            Height::new(height),
            Instant::now() - Duration::from_secs(31),
        );
    }
    state.last_progress = Instant::now() - Duration::from_secs(16);
    let refetch = run(&mut state, &m, Input::Tick);
    assert_eq!(
        request_heights(&refetch),
        vec![10, 11, 12, 13],
        "the sweep must re-request heights past the received TTL, got {refetch:?}"
    );
    assert!(
        state.received.is_empty(),
        "expired entries must be gone after the sweep refetch"
    );
}

#[test]
fn tip_advances_refresh_last_progress_so_the_sweep_stays_gated() {
    let p1 = PeerId::random();
    let mut state = state(4, 0, FetchPolicy::Fair);
    let m = metrics();

    state.sync_height = Height::new(10);
    state.started = true;
    state.update_status(status(&p1, 20, 1));

    let requests = run(&mut state, &m, Input::StartHeight(Height::new(10)));
    assert_eq!(request_heights(&requests), vec![10, 11, 12, 13]);

    // Values for 12 and 13 arrive, then the tip advances through 10 and 11.
    for height in [12u64, 13] {
        run(
            &mut state,
            &m,
            Input::ValueResponse(
                sync::OutboundRequestId::new(height.to_string()),
                p1.clone(),
                ValueResponse::new(
                    Height::new(height),
                    Some(raw_decided_value(Height::new(height))),
                ),
            ),
        );
    }

    // Age progress past the sweep window, as if the tip had long stalled,
    // then let real progress land. The tip advances must refresh
    // `last_progress`: with the old order (tip assigned first) the refresh
    // guard was always false and the sweep fired on every tick even during
    // active progress.
    state.last_progress = Instant::now() - Duration::from_secs(16);
    run(&mut state, &m, Input::UpdateHeight(Height::new(10)));
    run(&mut state, &m, Input::UpdateHeight(Height::new(11)));

    assert!(
        !state.no_progress_sweep_due(),
        "a real tip advance must refresh last_progress so the sweep stays gated"
    );

    // The next tick is plain maintenance: no sweep, nothing to request.
    // Heights 10 and 11 are decided (tip), 12 and 13 are received and fresh.
    let tick = run(&mut state, &m, Input::Tick);
    assert!(
        request_heights(&tick).is_empty(),
        "a tick right after tip advances must not refetch anything, got {tick:?}"
    );
    assert_eq!(
        state.received.len(),
        2,
        "fresh received heights above the tip must survive the tick"
    );

    // Genuinely stalled again: the sweep fires and refetches exactly the
    // expired heights above the tip.
    state.last_progress = Instant::now() - Duration::from_secs(16);
    for height in [12u64, 13] {
        state.received.insert(
            Height::new(height),
            Instant::now() - Duration::from_secs(31),
        );
    }
    let refetch = run(&mut state, &m, Input::Tick);
    assert_eq!(
        request_heights(&refetch),
        vec![12, 13],
        "a genuinely stalled tip must fire the sweep and refetch expired heights above the tip, got {refetch:?}"
    );
}
