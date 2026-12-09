use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use rand::seq::IteratorRandom;

use malachitebft_config::FetchPolicy;
use malachitebft_core_types::{Context, Height, Round};
use malachitebft_peer::PeerId;
use tracing::warn;

use crate::Status;

/// Tunables for the windowed value sync, mirroring `ValueSyncConfig`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SyncParams {
    /// Number of heights to request in parallel when catching up.
    /// `0` disables windowed sync.
    pub window: usize,

    /// Maximum number of outstanding value requests per peer. `0` means unlimited.
    pub max_per_peer: usize,

    /// How peers are selected when filling the sync window.
    /// The fair policy is the only fetch policy.
    pub fetch_policy: FetchPolicy,
}

impl Default for SyncParams {
    fn default() -> Self {
        Self {
            window: 0,
            max_per_peer: 2,
            fetch_policy: FetchPolicy::Fair,
        }
    }
}

/// How long the tip may fail to advance before the no-progress sweep drops
/// the received entries whose TTL has expired so their heights are fetched
/// again. Entries inside their TTL survive the sweep and are never
/// re-requested by it.
const NO_PROGRESS_WINDOW: Duration = Duration::from_secs(15);

/// How long a received height stays trusted before it expires. A height that
/// was received but never decided (for example its value failed commit-time
/// validation or was lost downstream) becomes refetchable once its entry
/// expires, instead of waiting for the sweep.
const RECEIVED_TTL: Duration = Duration::from_secs(30);

pub struct State<Ctx>
where
    Ctx: Context,
{
    rng: Box<dyn rand::RngCore + Send>,

    /// Windowed sync parameters
    pub params: SyncParams,

    /// Consensus has started
    pub started: bool,

    /// Height of last decided value
    pub tip_height: Ctx::Height,

    /// Height currently syncing.
    pub sync_height: Ctx::Height,

    /// Decided value requests for these heights have been sent out to peers.
    pub pending_decided_value_requests: BTreeMap<Ctx::Height, PeerId>,

    /// Vote set requests for these heights and rounds have been sent out to peers.
    pub pending_vote_set_requests: BTreeMap<(Ctx::Height, Round), PeerId>,

    /// Heights whose decided values we have already received, with the time we
    /// received them. Pruned to heights above the tip height inside
    /// `fill_window`; entries also expire after [`RECEIVED_TTL`].
    pub received: BTreeMap<Ctx::Height, Instant>,

    /// For each height, a peer to exclude from refills after a timed-out request.
    pub excluded: BTreeMap<Ctx::Height, PeerId>,

    /// Number of outstanding value requests per peer.
    pub outstanding: BTreeMap<PeerId, usize>,

    /// Last peer picked by the round-robin cursor.
    pub rr_last: Option<PeerId>,

    /// Last time the tip height advanced, used by the no-progress sweep.
    pub last_progress: Instant,

    /// The set of peers we are connected to in order to get values, certificates and votes.
    /// TODO - For now value and vote sync peers are the same. Might need to revise in the future.
    pub peers: BTreeMap<PeerId, Status<Ctx>>,
}

impl<Ctx> State<Ctx>
where
    Ctx: Context,
{
    pub fn new(rng: Box<dyn rand::RngCore + Send>, params: SyncParams) -> Self {
        Self {
            rng,
            params,
            started: false,
            tip_height: Ctx::Height::ZERO,
            sync_height: Ctx::Height::ZERO,
            pending_decided_value_requests: BTreeMap::new(),
            pending_vote_set_requests: BTreeMap::new(),
            received: BTreeMap::new(),
            excluded: BTreeMap::new(),
            outstanding: BTreeMap::new(),
            rr_last: None,
            last_progress: Instant::now(),
            peers: BTreeMap::new(),
        }
    }

    pub fn update_status(&mut self, status: Status<Ctx>) {
        self.peers.insert(status.peer_id, status);
    }

    /// Record that the tip height advanced.
    pub fn note_progress(&mut self, height: Ctx::Height) {
        if self.tip_height < height {
            self.last_progress = Instant::now();
        }
    }

    /// Whether the no-progress sweep should fire: the tip has not advanced for
    /// [`NO_PROGRESS_WINDOW`].
    pub fn no_progress_sweep_due(&self) -> bool {
        self.last_progress.elapsed() >= NO_PROGRESS_WINDOW
    }

    /// Record a value request being sent to a peer.
    pub fn record_request(&mut self, peer: &PeerId) {
        *self.outstanding.entry(peer.clone()).or_insert(0) += 1;
    }

    /// Record a value response received from a peer for the given height:
    /// with an actual value, mark the height as received (refreshing its
    /// expiry); always clear its exclusion and settle the peer's outstanding
    /// count.
    pub fn record_response(&mut self, peer: &PeerId, height: Ctx::Height, has_value: bool) {
        // An empty response must not mark the height received: nothing was
        // fetched, and a received height is not re-requested, so the height
        // would wedge until its entry expired. Leave it out of `received`;
        // `fill_window` re-requests it instead.
        if has_value {
            self.received.insert(height, Instant::now());
        }
        self.excluded.remove(&height);
        if let Some(count) = self.outstanding.get_mut(peer) {
            *count = count.saturating_sub(1);
        }
    }

    /// Exclude a peer from further requests for the given height (timeout handling).
    pub fn exclude_peer_for(&mut self, height: Ctx::Height, peer: &PeerId) {
        if let Some(count) = self.outstanding.get_mut(peer) {
            *count = count.saturating_sub(1);
        }
        self.excluded.insert(height, peer.clone());
    }

    /// Prune received heights at or below the tip height: those are already decided locally.
    /// Also drop entries expired past [`RECEIVED_TTL`]: a height that was received but never
    /// decided becomes refetchable again.
    pub fn prune_received(&mut self) {
        self.received.retain(|height, received_at| {
            *height > self.tip_height && received_at.elapsed() < RECEIVED_TTL
        });
    }

    /// Whether `height` was received and its entry has not expired yet.
    pub fn has_received(&self, height: &Ctx::Height) -> bool {
        self.received
            .get(height)
            .is_some_and(|received_at| received_at.elapsed() < RECEIVED_TTL)
    }

    /// The tallest height any connected peer claims to have.
    fn tallest_peer_height(&self) -> Option<Ctx::Height> {
        self.peers.values().map(|status| status.height).max()
    }

    /// Whether `peer` is eligible to serve `height`:
    /// it is at or above that height and still has it in its history.
    fn is_eligible_for(&self, peer: &PeerId, height: Ctx::Height) -> bool {
        let Some(status) = self.peers.get(peer) else {
            return false;
        };
        status.height >= height && status.history_min_height <= height
    }

    /// Whether `peer` may take on another outstanding request (per-peer cap).
    fn has_capacity(&self, peer: &PeerId) -> bool {
        if self.params.max_per_peer == 0 {
            // Unlimited
            return true;
        }
        self.outstanding.get(peer).copied().unwrap_or(0) < self.params.max_per_peer
    }

    /// Select a peer to serve `height` with the fair policy, the only fetch
    /// policy. The exhaustive match keeps the compiler on guard should a
    /// policy ever be added.
    /// Returns `None` when no eligible peer is currently available.
    pub fn select_peer_for(&mut self, height: Ctx::Height) -> Option<PeerId> {
        match self.params.fetch_policy {
            FetchPolicy::Fair => self.select_peer_fair(height),
        }
    }

    /// Round-robin over eligible peers, skipping peers
    /// with too many outstanding requests and the peer excluded for this height.
    fn select_peer_fair(&mut self, height: Ctx::Height) -> Option<PeerId> {
        let excluded = self.excluded.get(&height).cloned();
        let rr_last = self.rr_last.clone();

        let ordered: Vec<PeerId> = self.peers.keys().cloned().collect();
        let start = rr_last
            .and_then(|last| ordered.iter().position(|peer| *peer == last))
            .map(|pos| pos + 1)
            .unwrap_or(0);

        let chosen = (0..ordered.len())
            .map(|offset| ordered[(start + offset) % ordered.len()].clone())
            .filter(|peer| {
                Some(peer.clone()) != excluded
                    && self.is_eligible_for(peer, height)
                    && self.has_capacity(peer)
            })
            .next();

        if let Some(peer) = &chosen {
            self.rr_last = Some(peer.clone());
        }

        chosen
    }

    /// Select at random a peer that is currently running consensus at `height` and round >= `round`
    /// TODO - currently this is inferred from the fact that status was sent with height - 1
    /// Potentially extend Status to include consensus height and round.
    pub fn random_peer_for_votes(&mut self, height: Ctx::Height, _round: Round) -> Option<PeerId> {
        let Some(tip_height) = height.decrement() else {
            warn!(%height, "Failed to decrement");
            return None;
        };

        self.random_peer_with_value(tip_height)
    }

    /// Select at random a peer that that we know is at or above the given height.
    pub fn random_peer_with_value(&mut self, height: Ctx::Height) -> Option<PeerId> {
        self.peers
            .iter()
            .filter_map(move |(&peer, status)| (status.height >= height).then_some(peer))
            .choose_stable(&mut self.rng)
    }

    /// Select at random a peer that that we know is at or above the given height,
    /// except the given one.
    pub fn random_peer_with_value_except(
        &mut self,
        height: Ctx::Height,
        except: PeerId,
    ) -> Option<PeerId> {
        self.peers
            .iter()
            .filter_map(move |(&peer, status)| (status.height >= height).then_some(peer))
            .filter(|&peer| peer != except)
            .choose_stable(&mut self.rng)
    }

    pub fn store_pending_decided_value_request(&mut self, height: Ctx::Height, peer: PeerId) {
        self.pending_decided_value_requests.insert(height, peer);
    }

    pub fn remove_pending_decided_value_request(&mut self, height: Ctx::Height) {
        self.pending_decided_value_requests.remove(&height);
    }

    pub fn has_pending_decided_value_request(&self, height: &Ctx::Height) -> bool {
        self.pending_decided_value_requests.contains_key(height)
    }

    pub fn store_pending_vote_set_request(
        &mut self,
        height: Ctx::Height,
        round: Round,
        peer: PeerId,
    ) {
        self.pending_vote_set_requests.insert((height, round), peer);
    }

    pub fn remove_pending_vote_set_request(&mut self, height: Ctx::Height, round: Round) {
        self.pending_vote_set_requests.remove(&(height, round));
    }

    pub fn has_pending_vote_set_request(&self, height: Ctx::Height, round: Round) -> bool {
        self.pending_vote_set_requests
            .contains_key(&(height, round))
    }

    /// The upper bound of the sync window: the window size counted from the sync height,
    /// capped at the tallest peer height.
    pub fn window_end(&self) -> Option<Ctx::Height> {
        if self.params.window == 0 {
            return None;
        }

        let start = self.sync_height;
        let cap = self.tallest_peer_height()?;
        let window_end = start.increment_by(self.params.window.saturating_sub(1) as u64);

        Some(if window_end > cap { cap } else { window_end })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use malachitebft_test::{Height, TestContext};
    use rand::rngs::StdRng;
    use rand::SeedableRng;

    fn status(peer: &PeerId, height: u64, min: u64) -> Status<TestContext> {
        Status {
            peer_id: peer.clone(),
            height: Height::new(height),
            history_min_height: Height::new(min),
        }
    }

    fn params(window: usize, max_per_peer: usize) -> SyncParams {
        SyncParams {
            window,
            max_per_peer,
            fetch_policy: FetchPolicy::Fair,
        }
    }

    fn rng() -> Box<dyn rand::RngCore + Send> {
        Box::new(StdRng::seed_from_u64(0))
    }

    #[test]
    fn window_end_caps_at_tallest_peer() {
        let mut state = State::<TestContext>::new(rng(), params(8, 2));
        assert!(state.window_end().is_none(), "no peers, no window");

        let p1 = PeerId::random();
        state.update_status(status(&p1, 100, 1));
        state.sync_height = Height::new(90);

        assert_eq!(state.window_end(), Some(Height::new(97)));

        state.sync_height = Height::new(99);
        assert_eq!(state.window_end(), Some(Height::new(100)));
    }
}
