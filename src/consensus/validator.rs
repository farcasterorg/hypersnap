use super::consensus::ValidatorSetConfig;
use crate::consensus::proposer::{BlockProposer, Proposer, ShardProposer};
use crate::core::consensus_keys::ConsensusPublicKey;
use crate::core::types::{
    Address, Height, ShardId, SnapchainShard, SnapchainValidator, SnapchainValidatorContext,
    SnapchainValidatorSet, WellFormedProposal,
};
use crate::proto::{full_proposal, Commits, ShardHash};
use crate::storage::store::node_local_state::LocalStateStore;
use crate::utils::statsd_wrapper::StatsdClientWrapper;
use informalsystems_malachitebft_core_consensus::ProposedValue;
use informalsystems_malachitebft_core_types::{Round, ValidatorSet, Validity};
use std::cmp::PartialEq;
use std::time::Duration;
use tracing::{error, info, warn};

#[derive(Debug, PartialEq, Clone)]
pub enum ProposalSource {
    Consensus,
    Sync,
}

pub struct StoredValidatorSets {
    shard_id: u32,
    sets: Vec<StoredValidatorSet>,
}

impl StoredValidatorSets {
    pub fn new(shard_id: u32, sets: Vec<StoredValidatorSet>) -> Self {
        Self { shard_id, sets }
    }

    fn set_at(&self, height: u64) -> &StoredValidatorSet {
        let mut result = &self.sets[0];
        for config in &self.sets {
            if config.shard_ids.contains(&self.shard_id)
                && config.effective_at <= height
                && config.effective_at > result.effective_at
            {
                result = config;
            }
        }
        result
    }

    pub fn get_validator_set(&self, height: u64) -> SnapchainValidatorSet {
        self.set_at(height).validators.clone()
    }

    /// Whether `address` is in the validator set at `height`, without cloning the set.
    pub fn contains(&self, height: u64, address: &Address) -> bool {
        self.set_at(height)
            .validators
            .validators
            .iter()
            .any(|validator| validator.address == *address)
    }

    /// Every validator in any set this shard can use, across all `effective_at` heights.
    pub fn all_validators(&self) -> impl Iterator<Item = &SnapchainValidator> {
        self.sets
            .iter()
            .enumerate()
            // `get_validator_set` falls back to the first set when none applies to the shard.
            .filter(|(i, config)| *i == 0 || config.shard_ids.contains(&self.shard_id))
            .flat_map(|(_, config)| config.validators.validators.iter())
    }
}

pub struct StoredValidatorSet {
    pub effective_at: u64,
    pub validators: SnapchainValidatorSet,
    pub shard_ids: Vec<u32>,
}

impl StoredValidatorSet {
    pub fn new(shard_id: SnapchainShard, config: &ValidatorSetConfig) -> Self {
        let mut validators = SnapchainValidatorSet::new(vec![]);
        for address in &config.validator_public_keys {
            let validator = SnapchainValidator::new(
                shard_id,
                ConsensusPublicKey::from_config(address).expect("valid validator key binding"),
                None,
                config.effective_at,
            );
            if let Some(first) = validators.validators.first() {
                assert_eq!(
                    first.public_key.falcon.is_some(),
                    validator.public_key.falcon.is_some(),
                    "a validator set must use one consensus signature scheme"
                );
            }
            if let Some(falcon) = &validator.public_key.falcon {
                assert!(
                    validators
                        .validators
                        .iter()
                        .all(|other| other.public_key.falcon.as_ref() != Some(falcon)),
                    "duplicate Falcon identity in validator set"
                );
            }
            assert!(
                validators.add(validator),
                "duplicate validator identity in configuration"
            );
        }

        Self {
            validators,
            effective_at: config.effective_at,
            shard_ids: config.shard_ids.clone(),
        }
    }
}
pub struct ShardValidator {
    pub(crate) shard_id: SnapchainShard,

    #[allow(dead_code)] // TODO
    address: Address,

    validator_sets: StoredValidatorSets,
    current_round: Round,
    proposal_source: ProposalSource,
    current_height: Option<Height>,
    current_proposer: Option<Address>,
    height_started_at: Option<std::time::Instant>,
    proposed_at: Option<std::time::Instant>,
    // This should be proposer: Box<dyn Proposer> but that doesn't implement Send which is required for the actor system.
    // TODO: Fix once we remove the actor system
    block_proposer: Option<BlockProposer>,
    shard_proposer: Option<ShardProposer>,
    pub started: bool,
    local_state_store: LocalStateStore,
    pub statsd: StatsdClientWrapper,
}

impl ShardValidator {
    pub fn new(
        address: Address,
        shard: SnapchainShard,
        validator_set: Vec<ValidatorSetConfig>,
        block_proposer: Option<BlockProposer>,
        shard_proposer: Option<ShardProposer>,
        local_state_store: LocalStateStore,
        statsd: StatsdClientWrapper,
    ) -> ShardValidator {
        ShardValidator {
            shard_id: shard.clone(),
            address: address.clone(),
            validator_sets: StoredValidatorSets::new(
                shard.shard_id(),
                validator_set
                    .iter()
                    .map(|config| StoredValidatorSet::new(shard, &config))
                    .collect(),
            ),
            current_height: None,
            proposal_source: ProposalSource::Consensus,
            current_round: Round::new(0),
            height_started_at: None,
            proposed_at: None,
            current_proposer: None,
            block_proposer,
            shard_proposer,
            started: false,
            local_state_store,
            statsd,
        }
    }

    pub fn get_validator_set(&self, height: u64) -> SnapchainValidatorSet {
        self.validator_sets.get_validator_set(height)
    }

    /// Whether `full_proposal` names the validator selected to propose at its height and round.
    pub fn is_expected_proposer(&self, full_proposal: &WellFormedProposal) -> bool {
        let height = full_proposal.height();
        self.get_validator_set(height.as_u64())
            .proposer(height, full_proposal.round())
            .is_some_and(|validator| validator.address == *full_proposal.proposer_address())
    }

    /// Every validator this shard has had or will have, across all configured validator sets.
    pub fn all_validators(&self) -> impl Iterator<Item = &SnapchainValidator> {
        self.validator_sets.all_validators()
    }

    pub fn validator_count(&self, height: u64) -> usize {
        self.get_validator_set(height).count()
    }

    pub fn get_address(&self) -> Address {
        self.address.clone()
    }

    pub fn get_current_height(&self) -> Height {
        if let Some(p) = &self.block_proposer {
            return p.get_confirmed_height();
        } else if let Some(p) = &self.shard_proposer {
            return p.get_confirmed_height();
        }
        panic!("No proposer set on validator");
    }

    pub fn get_min_height(&self) -> Height {
        if let Some(p) = &self.block_proposer {
            return p.get_min_height();
        } else if let Some(p) = &self.shard_proposer {
            return p.get_min_height();
        }
        panic!("No proposer set on validator");
    }

    pub fn start(&mut self) {
        self.started = true;
    }

    /// Whether this node may build and sign a proposal. A data shard whose committed state runs
    /// past its certified tip may not until a certified chunk proves that state.
    pub fn can_propose(&self) -> bool {
        self.shard_proposer
            .as_ref()
            .map_or(true, |proposer| proposer.can_propose())
    }

    /// Apply a certified chunk retained by an earlier run, before consensus starts a height.
    pub async fn resume_pending_commit(&mut self) {
        if let Some(shard_proposer) = &mut self.shard_proposer {
            shard_proposer.resume_pending_commit().await;
        }
    }

    pub fn start_round(&mut self, height: Height, round: Round, proposer: Address) {
        if self.current_height.is_none() || self.current_height.unwrap() != height {
            self.height_started_at = Some(std::time::Instant::now());
        }
        self.current_height = Some(height);
        self.current_round = round;
        self.current_proposer = Some(proposer);
        self.proposed_at = None;
        self.proposal_source = ProposalSource::Consensus;
        if let Some(shard_proposer) = &mut self.shard_proposer {
            shard_proposer.start_round(height, round);
        }
    }

    pub fn next_height_delay(&self, target_block_time: u64) -> Duration {
        if self.height_started_at.is_none() {
            return Duration::from_secs(0);
        }
        if self.proposal_source == ProposalSource::Sync {
            // Don't sleep if we're syncing
            return Duration::from_secs(0);
        }
        // The network has already proposed the next height, so this node is behind.
        // Do not sleep, catch up.
        if let Some(current_height) = self.current_height {
            if self.has_proposed_value_for_height(current_height.increment()) {
                return Duration::ZERO;
            }
        }
        let last_height_start_time = self.height_started_at.unwrap();
        let current_time = std::time::Instant::now();
        let duration = current_time.duration_since(last_height_start_time);
        let target_duration = Duration::from_millis(target_block_time);
        if duration < target_duration {
            // If we're ahead of schedule, wait until the target duration
            target_duration - duration
        } else {
            // If we're behind schedule, don't wait to start next block
            Duration::from_secs(0)
        }
    }

    /// Whether the proposer holds a value proposed for `height`.
    fn has_proposed_value_for_height(&self, height: Height) -> bool {
        if let Some(block_proposer) = &self.block_proposer {
            block_proposer.has_proposed_value_for_height(height)
        } else if let Some(shard_proposer) = &self.shard_proposer {
            shard_proposer.has_proposed_value_for_height(height)
        } else {
            panic!("No proposer set");
        }
    }

    pub async fn decide(&mut self, commits: Commits) {
        if self.proposed_at.is_some() {
            let duration = self.proposed_at.unwrap().elapsed();
            // Time spent in achieving consensus (just after the app proposes to just before it commits)
            self.statsd.time_with_shard(
                self.shard_id.shard_id(),
                "consensus_time",
                duration.as_millis() as u64,
            );
        }
        let received_shard_id = commits.height.unwrap().shard_index;
        if self.shard_id.shard_id() != received_shard_id {
            warn!(
                "Received commits for shard {} on shard {}",
                received_shard_id,
                self.shard_id.shard_id()
            );
            panic!("Received commits for wrong shard");
        }
        if let Some(block_proposer) = &mut self.block_proposer {
            block_proposer.decide(commits.clone()).await;
        } else if let Some(shard_proposer) = &mut self.shard_proposer {
            shard_proposer.decide(commits.clone()).await;
        } else {
            panic!("No proposer set");
        }
        // Delete all proposals for this height, this node might have proposed for earlier rounds
        if let Err(err) = self
            .local_state_store
            .delete_proposals(self.shard_id.shard_id(), commits.height.unwrap())
        {
            error!("Error deleting proposal {}", err.to_string())
        }
        self.current_height = commits.height;
        self.current_round = Round::Nil;
        if let Some(height_started_at) = self.height_started_at {
            let duration = height_started_at.elapsed();
            self.statsd.time_with_shard(
                self.shard_id.shard_id(),
                "block_time",
                duration.as_millis() as u64,
            );
        }
        self.statsd.gauge_with_shard(
            self.shard_id.shard_id(),
            "round",
            commits.round.unsigned_abs(),
        );
    }

    pub async fn get_decided_value(
        &self,
        height: Height,
    ) -> Option<(Commits, full_proposal::ProposedValue)> {
        if let Some(block_proposer) = &self.block_proposer {
            return block_proposer.get_decided_value(height).await;
        } else if let Some(shard_proposer) = &self.shard_proposer {
            return shard_proposer.get_decided_value(height).await;
        }
        panic!("No proposer set");
    }

    /// Validates a proposal from consensus or sync.
    pub fn add_proposed_value(
        &mut self,
        full_proposal: &WellFormedProposal,
        proposal_source: ProposalSource,
    ) -> ProposedValue<SnapchainValidatorContext> {
        let value = full_proposal.shard_hash().clone();
        let proposal_shard = full_proposal.height().shard_index;
        let validity = if self.shard_id.shard_id() != proposal_shard {
            warn!(
                "Received proposal for shard {} on shard {}",
                proposal_shard,
                self.shard_id.shard_id()
            );
            Validity::Invalid
        } else if let Some(block_proposer) = &mut self.block_proposer {
            block_proposer.add_proposed_value(full_proposal)
        } else if let Some(shard_proposer) = &mut self.shard_proposer {
            if proposal_source == ProposalSource::Sync {
                shard_proposer.add_certified_value(full_proposal)
            } else {
                shard_proposer.add_proposed_value(full_proposal)
            }
        } else {
            panic!("No proposer set");
        };
        // Rejected or ahead-of-tip gossip must not turn a synced commit into a
        // live commit: that would add the normal block-time sleep during catch-up.
        if validity.is_valid() {
            self.proposal_source = proposal_source;
        }

        ProposedValue {
            height: full_proposal.height(),
            round: full_proposal.round(),
            valid_round: Round::Nil,
            proposer: full_proposal.proposer_address().clone(),
            value,
            validity,
        }
    }

    pub async fn propose_value(
        &mut self,
        height: Height,
        round: Round,
        timeout: Duration,
    ) -> WellFormedProposal {
        // Preserve an exact-round body first: substituting a different value
        // for a round already on disk could conflict with votes in the WAL.
        let stored = match self.local_state_store.get_proposal(
            self.shard_id.shard_id(),
            height,
            round,
        ) {
            Ok(Some(proposal)) => match WellFormedProposal::try_from(proposal) {
                Ok(proposal) => Some(proposal),
                Err(err) => {
                    error!("Ignoring malformed proposal stored in db: {}", err);
                    None
                }
            },
            Ok(None) => {
                match self
                    .local_state_store
                    .get_earlier_proposal(height, round, &self.address)
                {
                    Ok(proposal) => proposal,
                    Err(err) => {
                        error!(%height, error = %err, "Unable to recover earlier proposed body from disk");
                        None
                    }
                }
            }
            Err(err) => {
                error!("Unable to retrieve proposal from db {}", err.to_string());
                None
            }
        };
        if let Some(stored) = stored {
            if let Ok(proposal) = stored.for_round(round, self.address.clone()) {
                // Both GetValue and RestreamValue need the body in the
                // proposer's cache before the commit callback can use it.
                if self
                    .add_proposed_value(&proposal, ProposalSource::Consensus)
                    .validity
                    .is_valid()
                {
                    if let Err(err) = self.local_state_store.put_proposal(&proposal) {
                        error!(%height, error = %err, "Unable to store recovered proposed body");
                    }
                    self.proposed_at = Some(std::time::Instant::now());
                    info!(%height, %round, value = %proposal.shard_hash(), "Reusing stored proposed body");
                    return proposal;
                }
                error!(%height, %round, "Stored proposed body failed validation during GetValue recovery");
            }
        }
        let proposal = if let Some(block_proposer) = &mut self.block_proposer {
            block_proposer.propose_value(height, round, timeout).await
        } else if let Some(shard_proposer) = &mut self.shard_proposer {
            shard_proposer.propose_value(height, round, timeout).await
        } else {
            panic!("No proposer set");
        };

        if let Err(err) = self.local_state_store.put_proposal(&proposal) {
            error!("Unable to store proposal {}", err.to_string());
        };

        self.proposed_at = Some(std::time::Instant::now());
        proposal
    }

    pub fn get_proposed_value(&mut self, shard_hash: &ShardHash) -> Option<WellFormedProposal> {
        let cached = if let Some(block_proposer) = &mut self.block_proposer {
            block_proposer.get_proposed_value(shard_hash)
        } else if let Some(shard_proposer) = &mut self.shard_proposer {
            shard_proposer.get_proposed_value(shard_hash)
        } else {
            panic!("No proposer set");
        };
        if cached.is_some() {
            return cached;
        }

        let height = self.get_current_height().increment();
        let proposal = match self
            .local_state_store
            .get_proposal_by_hash(height, shard_hash)
        {
            Ok(proposal) => proposal?,
            Err(err) => {
                error!(%height, error = %err, "Unable to recover proposed body from disk");
                return None;
            }
        };
        // Revalidate against the current committed state and repopulate the
        // proposer's cache, which the later commit path also needs.
        if self
            .add_proposed_value(&proposal, self.proposal_source.clone())
            .validity
            .is_valid()
        {
            Some(proposal)
        } else {
            error!(%height, "Stored proposed body failed validation during recovery");
            None
        }
    }
}
