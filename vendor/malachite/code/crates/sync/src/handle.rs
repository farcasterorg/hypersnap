use core::cmp::max;
use core::marker::PhantomData;

use derive_where::derive_where;
use thiserror::Error;
use tracing::{debug, error, info, trace, warn};

use malachitebft_core_types::{CertificateError, CommitCertificate, Context, Height, Round};

use crate::co::Co;
use crate::{
    perform, InboundRequestId, Metrics, OutboundRequestId, PeerId, RawDecidedValue, Request, State,
    Status, ValueRequest, ValueResponse, VoteSetRequest, VoteSetResponse,
};

#[derive_where(Debug)]
#[derive(Error)]
pub enum Error<Ctx: Context> {
    /// The coroutine was resumed with a value which
    /// does not match the expected type of resume value.
    #[error("Unexpected resume: {0:?}, expected one of: {1}")]
    UnexpectedResume(Resume<Ctx>, &'static str),
}

#[derive_where(Debug)]
pub enum Resume<Ctx: Context> {
    Continue(PhantomData<Ctx>),
}

impl<Ctx: Context> Default for Resume<Ctx> {
    fn default() -> Self {
        Self::Continue(PhantomData)
    }
}

#[derive_where(Debug)]
pub enum Effect<Ctx: Context> {
    /// Broadcast our status to our direct peers
    BroadcastStatus(Ctx::Height),

    /// Send a ValueSync request to a peer
    SendValueRequest(PeerId, ValueRequest<Ctx>),

    /// Send a response to a ValueSync request
    SendValueResponse(InboundRequestId, ValueResponse<Ctx>),

    /// Retrieve a value from the application
    GetDecidedValue(InboundRequestId, Ctx::Height),

    /// Send a VoteSet request to a peer
    SendVoteSetRequest(PeerId, VoteSetRequest<Ctx>),
}

#[derive_where(Debug)]
pub enum Input<Ctx: Context> {
    /// A tick has occurred
    Tick,

    /// A status update has been received from a peer
    Status(Status<Ctx>),

    /// Consensus just started a new height
    StartHeight(Ctx::Height),

    /// Consensus just decided on a new value
    UpdateHeight(Ctx::Height),

    /// A ValueSync request has been received from a peer
    ValueRequest(InboundRequestId, PeerId, ValueRequest<Ctx>),

    /// A ValueSync response has been received
    ValueResponse(OutboundRequestId, PeerId, ValueResponse<Ctx>),

    /// Got a response from the application to our `GetValue` request
    GotDecidedValue(InboundRequestId, Ctx::Height, Option<RawDecidedValue<Ctx>>),

    /// A request for a value or vote set timed out
    SyncRequestTimedOut(PeerId, Request<Ctx>),

    /// We received an invalid [`CommitCertificate`]
    InvalidCertificate(PeerId, CommitCertificate<Ctx>, CertificateError<Ctx>),

    /// Consensus needs a vote set for the height and round for recovery.
    GetVoteSet(Ctx::Height, Round),

    /// A VoteSet request has been received from a peer
    VoteSetRequest(InboundRequestId, PeerId, VoteSetRequest<Ctx>),

    /// Got a response from consensus for an incoming request
    GotVoteSet(InboundRequestId, Ctx::Height, Round),

    /// A VoteSet response has been received
    VoteSetResponse(OutboundRequestId, PeerId, VoteSetResponse<Ctx>),
}

pub async fn handle<Ctx>(
    co: Co<Ctx>,
    state: &mut State<Ctx>,
    metrics: &Metrics,
    input: Input<Ctx>,
) -> Result<(), Error<Ctx>>
where
    Ctx: Context,
{
    match input {
        Input::Tick => on_tick(co, state, metrics).await,

        Input::Status(status) => on_status(co, state, metrics, status).await,

        Input::StartHeight(height) => on_start_height(co, state, metrics, height).await,

        Input::UpdateHeight(height) => on_update_height(co, state, metrics, height).await,

        Input::ValueRequest(request_id, peer_id, request) => {
            on_value_request(co, state, metrics, request_id, peer_id, request).await
        }
        Input::ValueResponse(request_id, peer_id, response) => {
            on_value_response(co, state, metrics, request_id, peer_id, response).await
        }
        Input::GotDecidedValue(request_id, height, value) => {
            on_value(co, state, metrics, request_id, height, value).await
        }
        Input::SyncRequestTimedOut(peer_id, request) => {
            on_sync_request_timed_out(co, state, metrics, peer_id, request).await
        }
        Input::InvalidCertificate(peer, certificate, error) => {
            on_invalid_certificate(co, state, metrics, peer, certificate, error).await
        }
        Input::GetVoteSet(height, round) => {
            on_get_vote_set(co, state, metrics, height, round).await
        }
        Input::VoteSetRequest(request_id, peer_id, request) => {
            on_vote_set_request(co, state, metrics, request_id, peer_id, request).await
        }

        Input::VoteSetResponse(request_id, peer_id, response) => {
            on_vote_set_response(co, state, metrics, request_id, peer_id, response).await
        }

        Input::GotVoteSet(request_id, height, round) => {
            on_vote_set_response_sent(co, state, metrics, request_id, height, round).await
        }
    }
}

#[tracing::instrument(skip_all)]
pub async fn on_tick<Ctx>(
    co: Co<Ctx>,
    state: &mut State<Ctx>,
    metrics: &Metrics,
) -> Result<(), Error<Ctx>>
where
    Ctx: Context,
{
    debug!(height.tip = %state.tip_height, "Broadcasting status");

    perform!(co, Effect::BroadcastStatus(state.tip_height));

    if state.params.window > 0 {
        // The no-progress sweep is tick-gated: on validators the status
        // tick fires every 10 s (status_update_interval), so this 15 s window
        // effectively fires at most once per tick.
        if state.no_progress_sweep_due() {
            warn!(
                height.tip = %state.tip_height,
                "No sync progress lately, expiring stale received heights for refetch"
            );
            // Sweep discipline: drop only received entries past their TTL.
            // Fresh entries survive, so the refill below goes through the same
            // pending/received guard as any other fill and never re-requests a
            // height whose response just arrived.
            state.prune_received();
            state.last_progress = std::time::Instant::now();
        }

        fill_window(&co, state, metrics).await?;
    }

    Ok(())
}

#[tracing::instrument(
    skip_all,
    fields(
        height.sync = %state.sync_height,
        height.tip = %state.tip_height
    )
)]
pub async fn on_status<Ctx>(
    co: Co<Ctx>,
    state: &mut State<Ctx>,
    metrics: &Metrics,
    status: Status<Ctx>,
) -> Result<(), Error<Ctx>>
where
    Ctx: Context,
{
    debug!(%status.peer_id, %status.height, "Received peer status");

    let peer_height = status.height;

    state.update_status(status);

    if !state.started {
        // Consensus has not started yet, no need to sync (yet).
        return Ok(());
    }

    if peer_height > state.tip_height {
        warn!(
            height.tip = %state.tip_height,
            height.sync = %state.sync_height,
            height.peer = %peer_height,
            "SYNC REQUIRED: Falling behind"
        );

        // We are lagging behind one of our peer at least,
        // request sync from any peer already at or above that peer's height.
        dispatch_value_requests(&co, state, metrics).await?;
    }

    Ok(())
}

#[tracing::instrument(skip_all)]
pub async fn on_value_request<Ctx>(
    co: Co<Ctx>,
    _state: &mut State<Ctx>,
    metrics: &Metrics,
    request_id: InboundRequestId,
    peer: PeerId,
    request: ValueRequest<Ctx>,
) -> Result<(), Error<Ctx>>
where
    Ctx: Context,
{
    debug!(%request.height, %peer, "Received request for value");

    metrics.decided_value_request_received(request.height.as_u64());

    perform!(co, Effect::GetDecidedValue(request_id, request.height));

    Ok(())
}

#[tracing::instrument(skip_all)]
pub async fn on_value_response<Ctx>(
    co: Co<Ctx>,
    state: &mut State<Ctx>,
    metrics: &Metrics,
    request_id: OutboundRequestId,
    peer: PeerId,
    response: ValueResponse<Ctx>,
) -> Result<(), Error<Ctx>>
where
    Ctx: Context,
{
    debug!(%response.height, %request_id, %peer, "Received response");

    // Only clear the pending request for the height the engine forwarded.
    // A mismatched response never reaches here: the engine drops it and
    // waits for that request's own timeout.
    state.remove_pending_decided_value_request(response.height);
    state.record_response(&peer, response.height, response.value.is_some());

    metrics.decided_value_response_received(response.height.as_u64());

    // Refill promptly on every response: an empty response leaves its height
    // unrequested and unreceived, and under the fair policy no sweep used to
    // pick it up until the next status or tick.
    if state.params.window > 0 {
        fill_window(&co, state, metrics).await?;
    }

    Ok(())
}

pub async fn on_start_height<Ctx>(
    co: Co<Ctx>,
    state: &mut State<Ctx>,
    metrics: &Metrics,
    height: Ctx::Height,
) -> Result<(), Error<Ctx>>
where
    Ctx: Context,
{
    debug!(height.sync = %height, "Starting new height");

    state.started = true;
    state.sync_height = height;

    // Check if there is any peer already at or above the height we just started,
    // and request sync from that peer in order to catch up.
    dispatch_value_requests(&co, state, metrics).await?;

    Ok(())
}

pub async fn on_update_height<Ctx>(
    _co: Co<Ctx>,
    state: &mut State<Ctx>,
    _metrics: &Metrics,
    height: Ctx::Height,
) -> Result<(), Error<Ctx>>
where
    Ctx: Context,
{
    if state.tip_height < height {
        debug!(height.tip = %height, "Updating tip height");

        // Refresh progress BEFORE assigning the new tip: `note_progress`
        // compares against the current tip. Called after the assignment its
        // guard was always false, `last_progress` never refreshed on real
        // progress, and the no-progress sweep fired on every tick even while
        // the tip advanced.
        state.note_progress(height);
        state.tip_height = height;
        state.remove_pending_decided_value_request(height);
    }

    Ok(())
}

pub async fn on_value<Ctx>(
    co: Co<Ctx>,
    _state: &mut State<Ctx>,
    metrics: &Metrics,
    request_id: InboundRequestId,
    height: Ctx::Height,
    value: Option<RawDecidedValue<Ctx>>,
) -> Result<(), Error<Ctx>>
where
    Ctx: Context,
{
    let response = match value {
        None => {
            error!(%height, "Received empty value response from host");
            None
        }
        Some(value) if value.certificate.height != height => {
            error!(
                %height, value.height = %value.certificate.height,
                "Received value response for wrong height"
            );
            None
        }
        Some(value) => {
            info!(%height, "Received value response from host, sending it out");
            Some(value)
        }
    };

    perform!(
        co,
        Effect::SendValueResponse(request_id, ValueResponse::new(height, response))
    );

    metrics.decided_value_response_sent(height.as_u64());

    Ok(())
}

pub async fn on_sync_request_timed_out<Ctx>(
    co: Co<Ctx>,
    state: &mut State<Ctx>,
    metrics: &Metrics,
    peer_id: PeerId,
    request: Request<Ctx>,
) -> Result<(), Error<Ctx>>
where
    Ctx: Context,
{
    match request {
        Request::ValueRequest(value_request) => {
            let height = value_request.height;
            warn!(%peer_id, %height, "Value request timed out");
            state.remove_pending_decided_value_request(height);
            state.exclude_peer_for(height, &peer_id);
            metrics.decided_value_request_timed_out(height.as_u64());

            // Refill promptly: the timed-out height is excluded from this peer
            // and the rest of the window is already partially in flight.
            if state.params.window > 0 {
                fill_window(&co, state, metrics).await?;
            }
        }
        Request::VoteSetRequest(vote_set_request) => {
            let height = vote_set_request.height;
            let round = vote_set_request.round;
            warn!(%peer_id, %height, %round, "Vote set request timed out");
            state.remove_pending_vote_set_request(height, round);
            metrics.vote_set_request_timed_out(height.as_u64(), round.as_i64());
        }
    };

    Ok(())
}

/// If there are no pending requests for the sync height,
/// and there is peer at a higher height than our sync height,
/// then sync from that peer.
async fn request_value<Ctx>(
    co: &Co<Ctx>,
    state: &mut State<Ctx>,
    metrics: &Metrics,
) -> Result<(), Error<Ctx>>
where
    Ctx: Context,
{
    let sync_height = state.sync_height;

    if state.has_pending_decided_value_request(&sync_height) {
        warn!(height.sync = %sync_height, "Already have a pending value request for this height");
        return Ok(());
    }

    if let Some(peer) = state.random_peer_with_value(sync_height) {
        request_value_from_peer(co, state, metrics, sync_height, peer).await?;
    } else {
        warn!(height.sync = %sync_height, "No peer to request sync from");
    }

    Ok(())
}

/// Issue value requests for the heights we are missing, windowed when enabled.
///
/// With `window > 0`, fills the window `[sync_height, sync_height + window - 1]`
/// capped at the tallest peer height, requesting every height that is neither
/// pending nor already received. With `window == 0`, falls back to the legacy
/// sequential single-request behavior.
async fn dispatch_value_requests<Ctx>(
    co: &Co<Ctx>,
    state: &mut State<Ctx>,
    metrics: &Metrics,
) -> Result<(), Error<Ctx>>
where
    Ctx: Context,
{
    if state.params.window > 0 {
        fill_window(co, state, metrics).await
    } else {
        request_value(co, state, metrics).await
    }
}

/// Fill the sync window: for each height in the window that we have neither
/// pending nor received, pick a peer according to the fetch policy and
/// request the value from it.
async fn fill_window<Ctx>(
    co: &Co<Ctx>,
    state: &mut State<Ctx>,
    metrics: &Metrics,
) -> Result<(), Error<Ctx>>
where
    Ctx: Context,
{
    if state.params.window == 0 {
        // Windowed sync disabled: keep the legacy behavior.
        return Ok(());
    }

    // Heights at or below the tip are decided locally, stop remembering them.
    state.prune_received();

    let Some(window_end) = state.window_end() else {
        return Ok(());
    };

    // Never request a height at or below the tip: those values are already
    // decided locally. Without this bound the drain frontier loops forever:
    // `prune_received` above just dropped the received entry of the height
    // that committed last (height == tip), leaving it neither pending nor
    // received yet inside the window, so the fill re-requested it and each
    // response re-triggered the fill at network RTT speed, past closure.
    let mut height = max(state.sync_height, state.tip_height.increment());
    while height <= window_end {
        if !state.has_pending_decided_value_request(&height) && !state.has_received(&height) {
            if let Some(peer) = state.select_peer_for(height) {
                request_value_from_peer(co, state, metrics, height, peer).await?;
            }
        }
        height = height.increment();
    }

    Ok(())
}

async fn request_value_from_peer<Ctx>(
    co: &Co<Ctx>,
    state: &mut State<Ctx>,
    metrics: &Metrics,
    height: Ctx::Height,
    peer: PeerId,
) -> Result<(), Error<Ctx>>
where
    Ctx: Context,
{
    info!(height.sync = %height, %peer, "Requesting sync value from peer");

    perform!(
        co,
        Effect::SendValueRequest(peer.clone(), ValueRequest::new(height))
    );

    metrics.decided_value_request_sent(height.as_u64());
    state.store_pending_decided_value_request(height, peer.clone());
    state.record_request(&peer);

    Ok(())
}

async fn on_invalid_certificate<Ctx>(
    co: Co<Ctx>,
    state: &mut State<Ctx>,
    metrics: &Metrics,
    from: PeerId,
    certificate: CommitCertificate<Ctx>,
    error: CertificateError<Ctx>,
) -> Result<(), Error<Ctx>>
where
    Ctx: Context,
{
    error!(%error, %certificate.height, %certificate.round, "Received invalid certificate");
    trace!("Certificate: {certificate:#?}");

    info!(height.sync = %certificate.height, "Requesting sync from another peer");
    state.remove_pending_decided_value_request(certificate.height);

    let Some(peer) = state.random_peer_with_value_except(certificate.height, from) else {
        error!(height.sync = %certificate.height, "No other peer to request sync from");
        return Ok(());
    };

    request_value_from_peer(&co, state, metrics, certificate.height, peer).await
}

pub async fn on_get_vote_set<Ctx>(
    co: Co<Ctx>,
    state: &mut State<Ctx>,
    metrics: &Metrics,
    height: Ctx::Height,
    round: Round,
) -> Result<(), Error<Ctx>>
where
    Ctx: Context,
{
    if state.has_pending_vote_set_request(height, round) {
        debug!(%height, %round, "Vote set request pending for this height and round");
        return Ok(());
    }

    let Some(peer) = state.random_peer_for_votes(height, round) else {
        warn!(%height, %round, "No peer to request vote set from");
        return Ok(());
    };

    request_vote_set_from_peer(co, state, metrics, height, round, peer).await?;

    Ok(())
}

async fn request_vote_set_from_peer<Ctx>(
    co: Co<Ctx>,
    state: &mut State<Ctx>,
    metrics: &Metrics,
    height: Ctx::Height,
    round: Round,
    peer: PeerId,
) -> Result<(), Error<Ctx>>
where
    Ctx: Context,
{
    debug!(%height, %round, %peer, "Requesting vote set from peer");

    perform!(
        co,
        Effect::SendVoteSetRequest(peer, VoteSetRequest::new(height, round))
    );

    metrics.vote_set_request_sent(height.as_u64(), round.as_i64());

    state.store_pending_vote_set_request(height, round, peer);

    Ok(())
}

#[tracing::instrument(skip_all)]
pub async fn on_vote_set_request<Ctx>(
    _co: Co<Ctx>,
    _state: &mut State<Ctx>,
    metrics: &Metrics,
    request_id: InboundRequestId,
    peer: PeerId,
    request: VoteSetRequest<Ctx>,
) -> Result<(), Error<Ctx>>
where
    Ctx: Context,
{
    debug!(
        %request.height, %request.round, %request_id, %peer,
        "Received request for vote set"
    );

    metrics.vote_set_request_received(request.height.as_u64(), request.round.as_i64());

    Ok(())
}

pub async fn on_vote_set_response_sent<Ctx>(
    _co: Co<Ctx>,
    _state: &mut State<Ctx>,
    metrics: &Metrics,
    request_id: InboundRequestId,
    height: Ctx::Height,
    round: Round,
) -> Result<(), Error<Ctx>>
where
    Ctx: Context,
{
    debug!(%height, %round, %request_id, "Vote set response sent");

    metrics.vote_set_response_sent(height.as_u64(), round.as_i64());

    Ok(())
}

#[tracing::instrument(skip_all)]
pub async fn on_vote_set_response<Ctx>(
    _co: Co<Ctx>,
    state: &mut State<Ctx>,
    metrics: &Metrics,
    request_id: OutboundRequestId,
    peer: PeerId,
    response: VoteSetResponse<Ctx>,
) -> Result<(), Error<Ctx>>
where
    Ctx: Context,
{
    debug!(
        %request_id, %peer,
        height = %response.height, round = %response.round,
        votes.count = response.vote_set.len(),
        "Received vote set response"
    );

    state.remove_pending_vote_set_request(response.height, response.round);
    metrics.vote_set_response_received(response.height.as_u64(), response.round.as_i64());

    Ok(())
}
