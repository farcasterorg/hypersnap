use super::account::{
    fold_channel_register_replica, get_channel_keys_by_owner_address, IntoU8,
    OnchainEventStorageError, UserDataStore, UsernameProofStore,
};
use crate::connectors::onchain_events;
use crate::consensus::proposer::ProposalSource;
use crate::core::{
    error::HubError,
    message::HubEventExt,
    types::Height,
    util::{expected_transactions_root, shard_transactions_hash, FarcasterTime},
    validations,
    validations::verification,
};
use crate::hyper::StateContext;
use crate::mempool::mempool::MempoolMessagesRequest;
use crate::proto::message_data::Body;
use crate::proto::shard_trie_entry_with_message::TrieMessage;
use crate::proto::BlockEvent;
use crate::proto::{
    self, hub_event, FarcasterNetwork, HubEvent, HubEventType, MessageType, OnChainEvent,
    OnChainEventType, Protocol, ShardChunk, ShardTrieEntryWithMessage, Transaction, UserDataType,
    UserNameProof,
};
use crate::storage::db::{PageOptions, RocksDB, RocksDbTransactionBatch};
use crate::storage::store::account::{
    drop_unknown_data_fields, BlockEventStorageError, CastStore, ChannelMemberStore,
    ChannelModerateStore, ChannelPinStore, ChannelUpdateStore, DerivedIndexGate, MergeContext,
    MessagesPage, StorageLendStore, StoreOptions, VerificationStore,
};
use crate::storage::store::engine_metrics::Metrics;
use crate::storage::store::mempool_poller::{MempoolMessage, MempoolPoller, MempoolPollerError};
use crate::storage::store::migrations::{MigrationContext, MigrationRunner};
use crate::storage::store::node_local_state;
use crate::storage::store::stores::{StoreLimits, Stores};
use crate::storage::trie::{self, merkle_trie};
use crate::utils::statsd_wrapper::StatsdClientWrapper;
use crate::version::version::{EngineVersion, ProtocolFeature};
use alloy_primitives::hex::FromHex;
use alloy_primitives::Address;
use informalsystems_malachitebft_core_types::Round;
use itertools::Itertools;
use merkle_trie::TrieKey;
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::str;
use std::string::ToString;
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::sync::{broadcast, mpsc, oneshot};
use tracing::{debug, error, info, warn};

/// How often a certified chunk waiting on shard zero re-checks shard zero's committed height.
const SHARD_ZERO_DEPENDENCY_POLL_INTERVAL: Duration = Duration::from_millis(100);
/// How often that wait is reported. The wait has no deadline: the chunk is certified, so the only
/// way forward is to apply it once shard zero has committed the block whose events it consumes.
/// Elapsed time drives alerts, never a give-up.
const SHARD_ZERO_DEPENDENCY_ALERT_INTERVAL: Duration = Duration::from_secs(30);
/// Upper bound on the post-fork shard-zero events one proposal consumes. A data shard that fell
/// behind the shard-zero log catches up over successive chunks.
pub const MAX_FORK_EVENTS_PER_CHUNK: u64 = 256;

fn unix_seconds_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[derive(Error, Debug)]
pub enum EngineError {
    #[error(transparent)]
    TrieError(#[from] trie::errors::TrieError),

    #[error(transparent)]
    StoreError(#[from] HubError),

    #[error("unsupported message type")]
    UnsupportedMessageType(MessageType),

    #[error("merkle trie root hash mismatch")]
    HashMismatch,

    #[error("Unable to get usage count")]
    UsageCountError,

    #[error(transparent)]
    MergeOnchainEventError(#[from] OnchainEventStorageError),

    #[error(transparent)]
    EngineMessageValidationError(#[from] MessageValidationError),

    #[error(transparent)]
    MempoolPollerError(#[from] MempoolPollerError),

    #[error(transparent)]
    BlockEventStoreError(#[from] BlockEventStorageError),

    #[error(
        "fork block event {seqnum} from block {block_number} is not committed on shard zero yet"
    )]
    MissingForkBlockEvent { seqnum: u64, block_number: u64 },

    #[error(
        "fork block event {seqnum} is absent from shard-zero block {block_number}, which this node has committed"
    )]
    ForkBlockEventAbsent { seqnum: u64, block_number: u64 },

    #[error("certified shard chunk is malformed: {0}")]
    MalformedCertifiedChunk(String),

    #[error("committed shard state disagrees with certified history: {0}")]
    CommittedStateDiverged(String),

    #[error("unable to persist commit: {0}")]
    CommitPersistError(String),

    #[error("Replicator merge error: {0}")]
    ReplicatorError(String),
}

#[derive(Error, Debug, Clone)]
pub enum MessageValidationError {
    #[error("message has no data")]
    NoMessageData,

    #[error("unknown fid")]
    MissingFid,

    #[error("invalid signer")]
    MissingSigner,

    #[error("message type {msg_type} is not in the scope of the gasless signer")]
    GaslessKeyOutOfScope { msg_type: i32 },

    #[error(transparent)]
    MessageValidationError(#[from] validations::error::ValidationError),

    #[error("invalid message type")]
    InvalidMessageType(i32),

    #[error(transparent)]
    StoreError(#[from] HubError),

    #[error("fname is not registered for fid")]
    MissingFname,

    #[error("invalid ethereum address")]
    InvalidEthereumAddress,

    #[error("invalid solana address")]
    InvalidSolanaAddress,

    #[error("address is not part of any verification")]
    AddressNotPartOfVerification,

    #[error("invalid seqnum for block event")]
    InvalidSeqnumForBlockEvent,

    #[error("block event missing body")]
    BlockEventMissingBody,
}

pub struct MergedReplicatorMessage {
    pub fid: u64,
    pub trie_keys: Vec<Vec<u8>>,
    pub hub_event: HubEvent,
}

// Shard state root and the transactions
#[derive(Clone)]
pub struct ShardStateChange {
    pub shard_id: u32,
    pub timestamp: FarcasterTime,
    pub new_state_root: Vec<u8>,
    pub transactions: Vec<Transaction>,
    pub events: Vec<HubEvent>,
    pub version: EngineVersion,
    pub max_block_event_seqnum: u64,
}

#[derive(Clone)]
pub struct Senders {
    pub events_tx: broadcast::Sender<HubEvent>,
}

impl Senders {
    pub fn new() -> Senders {
        let (events_tx, _events_rx) = broadcast::channel::<HubEvent>(10_000); // About 10s of events with full blocks
        Senders { events_tx }
    }
}

#[derive(Debug)]
pub struct PostCommitMessage {
    pub shard_id: u32,
    pub header: proto::ShardHeader,
    pub channel: oneshot::Sender<bool>,
}

#[derive(Clone)]
struct CachedTransaction {
    shard_root: Vec<u8>,
    events: Vec<HubEvent>,
    max_block_event_seqnum: u64,
    block_events_hash: Vec<u8>,
    transactions_hash: Vec<u8>,
    txn: RocksDbTransactionBatch,
}

/// How a `MergeMessage` BlockEvent's message is merged into a data shard's local store.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ReplayMerge {
    /// The ordinary LWW merge, identical to live admission.
    Normal,
    /// Supersede whatever the local store holds for the message's logical key, without comparing
    /// timestamps: shard 0's consensus order is the last write. Reserved for BlockEvent replay.
    Forced,
}

pub struct ShardEngine {
    shard_id: u32,
    pub network: FarcasterNetwork,
    pub db: Arc<RocksDB>,
    senders: Senders,
    stores: Stores,
    /// Shadow stores using Hyper key prefixes. When present, every merge
    /// is dual-written here (same RocksDB, different key space). Pruning
    /// is skipped so the hyper stores retain all historical data.
    hyper_stores: Option<Stores>,
    metrics: Metrics,
    pending_txn: Option<CachedTransaction>,
    /// Whether a stale `ShardHalt` record from a previous run has been cleared
    /// yet. Checked once, on the first successful commit after start, so a
    /// resolved halt stops being reported without costing a read per block.
    halt_record_checked: bool,
    /// Set by `check_committed_state` when the database holds state past its certified tip.
    /// Until the next certified chunk proves that state, the engine endorses nothing.
    ahead_of_certified_tip: Option<AheadOfCertifiedTip>,
    fname_signer_address: Option<alloy_primitives::Address>,
    post_commit_tx: Option<mpsc::Sender<PostCommitMessage>>,
    pub mempool_poller: MempoolPoller,
}

/// State written by a commit whose chunk never landed: a binary from before commits were atomic
/// crashed between the two writes, or a snapshot was taken between them. The state (and any
/// storage-lending or key event it consumed) is already applied, so it must be proven by the next
/// certified chunk rather than replayed a second time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AheadOfCertifiedTip {
    /// Stored tip, the last height certified history accounts for.
    pub certified_height: u64,
    /// Last post-fork event the certified history up to the tip consumed.
    pub certified_fork_seqnum: u64,
    /// Last post-fork event the database has applied.
    pub local_fork_seqnum: u64,
}

/// Result of checking the committed state against certified history at startup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommittedStateCheck {
    /// The stored tip, the applied event cursor and the state root agree.
    Consistent,
    /// Retained history does not reach a post-fork event, so the cursor could not be checked.
    Unverifiable { reason: String },
    /// The database holds state beyond the certified tip. The engine will not sign values until
    /// the next certified chunk proves it.
    AheadOfCertifiedTip(AheadOfCertifiedTip),
}

impl ShardEngine {
    pub async fn new(
        db: Arc<RocksDB>,
        network: proto::FarcasterNetwork,
        trie: merkle_trie::MerkleTrie,
        shard_id: u32,
        store_limits: StoreLimits,
        statsd_client: StatsdClientWrapper,
        max_messages_per_block: u32,
        messages_request_tx: Option<mpsc::Sender<MempoolMessagesRequest>>,
        fname_signer_address: Option<alloy_primitives::Address>,
        post_commit_tx: Option<mpsc::Sender<PostCommitMessage>>,
    ) -> Result<ShardEngine, HubError> {
        Self::new_with_opts(
            db,
            network,
            trie,
            shard_id,
            store_limits,
            statsd_client,
            max_messages_per_block,
            messages_request_tx,
            fname_signer_address,
            post_commit_tx,
            StoreOptions::default(),
        )
        .await
    }

    pub async fn new_with_opts(
        db: Arc<RocksDB>,
        network: proto::FarcasterNetwork,
        trie: merkle_trie::MerkleTrie,
        shard_id: u32,
        store_limits: StoreLimits,
        statsd_client: StatsdClientWrapper,
        max_messages_per_block: u32,
        messages_request_tx: Option<mpsc::Sender<MempoolMessagesRequest>>,
        fname_signer_address: Option<alloy_primitives::Address>,
        post_commit_tx: Option<mpsc::Sender<PostCommitMessage>>,
        store_opts: StoreOptions,
    ) -> Result<ShardEngine, HubError> {
        let stores = Stores::new_with_opts(
            db.clone(),
            shard_id,
            trie,
            store_limits,
            network,
            statsd_client.clone(),
            store_opts,
        );

        // No migrations on devnet (during tests)
        if network != proto::FarcasterNetwork::Devnet {
            let migration_context = MigrationContext {
                db: db.clone(),
                stores: stores.clone(),
            };
            let runner = MigrationRunner::new(migration_context);
            let migration_handle = runner.run_pending_migrations().await?;

            // If there are background migrations, we can optionally store the handle
            // for later checking or cancellation if needed
            if let Some(_background_handle) = migration_handle {
                // Background migrations are running, but we don't block startup
                info!(shard_id, "Background migrations started");
            }
        }

        let hyper_stores = Some(stores.with_state_context(StateContext::Hyper));

        Ok(ShardEngine {
            shard_id,
            network,
            hyper_stores,
            stores,
            mempool_poller: MempoolPoller {
                shard_id,
                max_messages_per_block,
                messages_request_tx,
                network,
                statsd_client: statsd_client.clone(),
            },
            senders: Senders::new(),
            db,
            metrics: Metrics {
                statsd_client,
                shard_id,
            },
            pending_txn: None,
            halt_record_checked: false,
            ahead_of_certified_tip: None,
            fname_signer_address,
            post_commit_tx,
        })
    }

    pub fn shard_id(&self) -> u32 {
        self.shard_id
    }

    pub fn with_native_registration(
        mut self,
        config: crate::native_registration::Config,
        authority: Arc<RocksDB>,
    ) -> Self {
        self.stores.native_registration = config.clone();
        self.stores.native_authority = Some(authority.clone());
        if let Some(hyper) = &mut self.hyper_stores {
            hyper.native_registration = config;
            hyper.native_authority = Some(authority);
        }
        self
    }

    pub fn get_stores(&self) -> Stores {
        self.stores.clone()
    }

    pub fn stores_with_state_context(&self, ctx: StateContext) -> Stores {
        self.stores.with_state_context(ctx)
    }

    /// Get the hyper shadow stores, if enabled.
    pub fn get_hyper_stores(&self) -> Option<Stores> {
        self.hyper_stores.clone()
    }

    pub fn get_senders(&self) -> Senders {
        self.senders.clone()
    }

    pub(crate) fn trie_root_hash(&self) -> Vec<u8> {
        self.stores.trie.root_hash().unwrap()
    }

    pub fn is_read_only(&self) -> bool {
        // For a read-only node, we will never pull from the mempool, so Engines are constructed without a
        // messages_request_tx for read-only nodes
        self.mempool_poller.for_read_node()
    }

    fn prepare_proposal(
        &mut self,
        trie_ctx: &merkle_trie::Context,
        txn_batch: &mut RocksDbTransactionBatch,
        shard_id: u32,
        messages: Vec<MempoolMessage>,
        timestamp: &FarcasterTime,
    ) -> Result<ShardStateChange, EngineError> {
        let _fid_encoding = crate::native_registration::FidEncodingScope::enter(
            self.stores.native_registration.active(
                shard_id,
                self.get_confirmed_height().block_number.saturating_add(1),
            ),
        );
        self.metrics.count(
            "prepare_proposal.recv_messages",
            messages.len() as u64,
            vec![],
        );

        let version = self.version_for(timestamp);
        let messages = self.with_fork_events_from_log(messages, version)?;
        let mut snapchain_txns = MempoolPoller::create_transactions_from_mempool(messages)?
            .into_iter()
            .filter_map(|mut transaction| {
                // TODO(aditi): In the future, this seems like it should just be a part of the validation logic in replay_snapchain_txn.
                let pending_onchain_events: Vec<OnChainEvent> = transaction
                    .system_messages
                    .iter()
                    .filter_map(|vm| vm.on_chain_event.clone())
                    .collect();

                let maybe_onchainevents =
                    if version.is_enabled(ProtocolFeature::DependentMessagesInBulkSubmit) {
                        pending_onchain_events.as_slice()
                    } else {
                        &[]
                    };

                let storage_slot = self
                    .stores
                    .get_storage_slot_for_fid(transaction.fid, version, true, maybe_onchainevents)
                    .ok()?;

                // Drop events if storage slot is inactive
                if !self.stores.storage_limits_disabled() && !storage_slot.is_active() {
                    transaction.user_messages = vec![];
                }

                if transaction.system_messages.is_empty() && transaction.user_messages.is_empty() {
                    return None;
                } else {
                    return Some(transaction);
                }
            })
            .collect_vec();

        let _signatures = validations::signature_verification::VerificationScope::prepare(
            &self.db,
            txn_batch,
            &snapchain_txns,
            version,
        );
        let mut events = vec![];
        let mut validation_error_count = 0;
        let mut max_block_event_seqnum = self.stores.block_event_store.max_seqnum()?;
        for snapchain_txn in &mut snapchain_txns {
            let (account_root, txn_events, validation_errors, last_block_event_seqnum) = self
                .replay_snapchain_txn(
                    trie_ctx,
                    &snapchain_txn,
                    txn_batch,
                    ProposalSource::Propose,
                    version,
                    timestamp,
                    max_block_event_seqnum,
                )?;
            snapchain_txn.account_root = account_root;
            events.extend(txn_events);
            validation_error_count += validation_errors.len();
            max_block_event_seqnum = last_block_event_seqnum;
        }

        self.metrics
            .publish_transaction_counts(&snapchain_txns, ProposalSource::Propose);

        self.metrics.count(
            "validation_errors",
            validation_error_count as u64,
            Metrics::proposal_source_tags(ProposalSource::Propose),
        );

        let new_root_hash = self.stores.trie.root_hash()?;
        let result = ShardStateChange {
            shard_id,
            timestamp: timestamp.clone(),
            version,
            new_state_root: new_root_hash.clone(),
            transactions: snapchain_txns,
            events,
            max_block_event_seqnum,
        };

        Ok(result)
    }

    pub fn version_for(&self, timestamp: &FarcasterTime) -> EngineVersion {
        EngineVersion::version_for(timestamp, self.network)
    }

    pub fn start_round(&mut self, height: Height, _round: Round) {
        self.pending_txn = None;
        self.stores
            .event_handler
            .set_current_height(height.block_number);
    }

    /// Post-fork events come from the certified shard-zero log, not the mempool: take the next
    /// consecutive run after this shard's committed cursor, at most `MAX_FORK_EVENTS_PER_CHUNK`,
    /// stopping at the first seqnum shard zero has not committed. Reading the log removes
    /// nothing, so events an unsuccessful round proposed stay eligible until a chunk commits them.
    /// Copies the mempool offers are dropped in favour of the log's.
    fn with_fork_events_from_log(
        &self,
        mut messages: Vec<MempoolMessage>,
        version: EngineVersion,
    ) -> Result<Vec<MempoolMessage>, EngineError> {
        let base = crate::native_registration::FORK_EVENT_BASE;
        messages.retain(|message| {
            !matches!(message, MempoolMessage::BlockEvent { message, .. } if message.seqnum() > base)
        });
        if !version.is_enabled(ProtocolFeature::ReadDataFromShardZero) {
            return Ok(messages);
        }
        let next_height = self
            .stores
            .shard_store
            .max_block_number()
            .map_err(|e| HubError::internal_db_error(&e.to_string()))?
            .saturating_add(1);
        if !self
            .stores
            .native_registration
            .active(self.shard_id, next_height)
        {
            return Ok(messages);
        }
        let Some(authority) = &self.stores.native_authority else {
            return Ok(messages);
        };
        let log = crate::storage::store::account::BlockEventStore::new(authority.clone());
        let cursor = self.stores.block_event_store.max_seqnum()?.max(base);
        let mut proposal = Vec::with_capacity(messages.len() + 8);
        for seqnum in cursor + 1..=cursor + MAX_FORK_EVENTS_PER_CHUNK {
            let Some(event) = log.get_block_event_by_seqnum(seqnum)? else {
                break;
            };
            proposal.push(MempoolMessage::BlockEvent {
                for_shard: self.shard_id,
                message: event,
            });
        }
        proposal.extend(messages);
        Ok(proposal)
    }

    pub fn propose_state_change(
        &mut self,
        shard: u32,
        messages: Vec<MempoolMessage>,
        timestamp: Option<FarcasterTime>,
    ) -> ShardStateChange {
        let now = std::time::Instant::now();
        let mut txn = RocksDbTransactionBatch::new();

        let count_fn = self.metrics.make_count_fn();
        let count_callback = move |read_count: (u64, u64)| {
            count_fn("trie.db_get_count.total", read_count.0, vec![]);
            count_fn("trie.db_get_count.for_propose", read_count.0, vec![]);
            count_fn("trie.mem_get_count.total", read_count.1, vec![]);
            count_fn("trie.mem_get_count.for_propose", read_count.1, vec![]);
        };
        let timestamp = timestamp.unwrap_or_else(FarcasterTime::current);
        let result = self
            .prepare_proposal(
                &merkle_trie::Context::with_callback(count_callback),
                &mut txn,
                shard,
                messages,
                &timestamp,
            )
            .unwrap(); //TODO: don't unwrap()

        // TODO: this should probably operate automatically via drop trait
        self.stores.trie.reload(&self.db).unwrap();

        let block_events_hash = Self::compute_block_events_hash(&result.transactions);
        let transactions_hash = shard_transactions_hash(&result.transactions);

        self.pending_txn = Some(CachedTransaction {
            shard_root: result.new_state_root.clone(),
            events: result.events.clone(),
            txn,
            max_block_event_seqnum: result.max_block_event_seqnum,
            block_events_hash,
            transactions_hash,
        });

        let proposal_duration = now.elapsed();
        self.metrics
            .time_with_shard("propose_time", proposal_duration.as_millis() as u64);

        self.metrics.count("propose.invoked", 1, vec![]);
        result
    }

    fn txn_summary(txn: &Transaction) -> String {
        let mut summary = String::new();
        let fid = format!("fid: {}\n", txn.fid);
        summary += fid.as_str();
        for message in &txn.user_messages {
            let msg_type = message.msg_type().as_str_name();
            let message_summary = format!(
                "message_type: {}, msg_hash: {}\n",
                msg_type,
                hex::encode(&message.hash)
            );
            summary += message_summary.as_str()
        }

        for message in &txn.system_messages {
            let onchain_event_summary = match &message.on_chain_event {
                Some(onchain_event) => {
                    format!(
                        "message_type: onchain_event, type: {}, tx_hash: {}, log_index: {}\n",
                        onchain_event.r#type().as_str_name(),
                        hex::encode(&onchain_event.transaction_hash),
                        onchain_event.log_index
                    )
                }
                None => "".to_string(),
            };
            summary += onchain_event_summary.as_str();

            let fname_transfer_summary =
                match &message.fname_transfer {
                    Some(fname_transfer) => {
                        format!(
                        "message_type: fname_transfer, from_fid: {}, to_fid: {}, username: {:#?}",
                        fname_transfer.from_fid,
                        fname_transfer.id,
                        fname_transfer.proof.as_ref().map(|proof| proof.name.clone())
                    )
                    }
                    None => "".to_string(),
                };
            summary += fname_transfer_summary.as_str()
        }
        summary
    }

    fn txns_summary(transactions: &[Transaction]) -> String {
        let mut summary = String::new();
        for snapchain_txn in transactions {
            summary += Self::txn_summary(snapchain_txn).as_str()
        }
        summary
    }

    fn replay_proposal(
        &mut self,
        trie_ctx: &merkle_trie::Context,
        txn_batch: &mut RocksDbTransactionBatch,
        transactions: &[Transaction],
        shard_root: &[u8],
        source: ProposalSource,
        version: EngineVersion,
        timestamp: &FarcasterTime,
        height: Height,
    ) -> Result<(Vec<HubEvent>, u64), EngineError> {
        let _fid_encoding = crate::native_registration::FidEncodingScope::enter(
            self.stores
                .native_registration
                .active(self.shard_id, height.block_number),
        );
        let now = std::time::Instant::now();
        let mut events = vec![];
        let mut max_block_event_seqnum = self.stores.block_event_store.max_seqnum()?;
        // Validate that the trie is in a good place to start with
        match self.get_last_shard_chunk() {
            None => { // There are places where it's hard to provide a parent hash-- e.g. tests so make this an option and skip validation if not present
            }
            Some(shard_chunk) => match self.stores.trie.root_hash() {
                Err(err) => {
                    warn!(
                        source = source.to_string(),
                        "Unable to compute trie root hash {:#?}", err
                    )
                }
                Ok(root_hash) => {
                    let parent_shard_root = shard_chunk.header.unwrap().shard_root;
                    if root_hash != parent_shard_root {
                        warn!(
                            shard_id = self.shard_id,
                            our_shard_root = hex::encode(&root_hash),
                            parent_shard_root = hex::encode(parent_shard_root),
                            source = source.to_string(),
                            "Parent shard root mismatch"
                        );
                    }
                }
            },
        }

        let _signatures = validations::signature_verification::VerificationScope::prepare(
            &self.db,
            txn_batch,
            transactions,
            version,
        );
        for snapchain_txn in transactions {
            let (account_root, txn_events, _, last_block_event_seqnum) = self
                .replay_snapchain_txn(
                    trie_ctx,
                    snapchain_txn,
                    txn_batch,
                    source.clone(),
                    version,
                    timestamp,
                    max_block_event_seqnum,
                )?;
            // Reject early if account roots fail to match (shard roots will definitely fail)
            if &account_root != &snapchain_txn.account_root {
                warn!(
                    fid = snapchain_txn.fid,
                    new_account_root = hex::encode(&account_root),
                    tx_account_root = hex::encode(&snapchain_txn.account_root),
                    source = source.to_string(),
                    summary = Self::txn_summary(snapchain_txn),
                    num_system_messages = snapchain_txn.system_messages.len(),
                    num_user_messages = snapchain_txn.user_messages.len(),
                    "Account root mismatch"
                );
                return Err(EngineError::HashMismatch);
            }
            events.extend(txn_events);
            max_block_event_seqnum = last_block_event_seqnum;
        }

        let root1 = self.stores.trie.root_hash()?;
        if &root1 != shard_root {
            warn!(
                shard_id = self.shard_id,
                new_shard_root = hex::encode(&root1),
                tx_shard_root = hex::encode(shard_root),
                source = source.to_string(),
                summary = Self::txns_summary(transactions),
                num_txns = transactions.len(),
                "Shard root mismatch"
            );
            return Err(EngineError::HashMismatch);
        }

        let elapsed = now.elapsed();
        self.metrics
            .time_with_shard("replay_proposal_time", elapsed.as_millis() as u64);
        Ok((events, max_block_event_seqnum))
    }

    pub(crate) fn replay_replicator_message(
        &self,
        txn_batch: &mut RocksDbTransactionBatch,
        trie_message: &ShardTrieEntryWithMessage,
        channel_messages_enabled: bool,
    ) -> Result<MergedReplicatorMessage, EngineError> {
        let native_key =
            crate::storage::store::account::encoded_fid_len(&trie_message.trie_key, 1) == Some(12);
        let raw_fid = match &trie_message.trie_message {
            Some(TrieMessage::UserMessage(message)) => message.fid(),
            Some(TrieMessage::OnChainEvent(event)) => event.fid,
            Some(TrieMessage::FnameTransfer(transfer)) => {
                transfer.proof.as_ref().map_or(0, |p| p.fid)
            }
            Some(TrieMessage::NativeRegistration(record)) => record.fid,
            Some(TrieMessage::PostQuantumState(row)) => row.fid,
            None => 0,
        };
        let _fid_encoding = crate::native_registration::FidEncodingScope::enter(
            native_key || !crate::native_registration::is_native_fid(raw_fid),
        );
        let (hub_event, fid) = match &trie_message.trie_message {
            Some(TrieMessage::PostQuantumState(row)) => {
                crate::post_quantum::registry::import_row(txn_batch, row, &trie_message.trie_key)?;
                (
                    HubEvent::new_event(
                        proto::HubEventType::MergeMessage,
                        proto::hub_event::Body::MergeMessageBody(proto::MergeMessageBody {
                            post_quantum_changes: vec![proto::PostQuantumStateChange {
                                before: None,
                                after: Some(row.clone()),
                            }],
                            ..Default::default()
                        }),
                    ),
                    row.fid,
                )
            }
            Some(TrieMessage::NativeRegistration(record)) => {
                if !native_key {
                    return Err(HubError::validation_failure(
                        "native receipt requires a full-width trie key",
                    )
                    .into());
                }
                crate::native_registration::validate_record_proof(
                    &self.stores.native_registration,
                    record,
                    self.network,
                )?;
                if trie_message.trie_key != crate::native_registration::trie_key(record) {
                    return Err(HubError::validation_failure(
                        "native receipt does not match trie key",
                    )
                    .into());
                }
                crate::native_registration::apply_record(&self.db, txn_batch, record)?;
                let mut event = crate::native_registration::event(
                    &self.stores.event_handler,
                    txn_batch,
                    record,
                )?;
                if let Some(proto::hub_event::Body::MergeMessageBody(body)) = &mut event.body {
                    body.post_quantum_changes.clear();
                }
                (event, record.fid)
            }
            Some(TrieMessage::UserMessage(m)) => {
                let events = self.merge_message(m, txn_batch, channel_messages_enabled)?;
                self.merge_message_hyper(m, txn_batch);
                // This is only expected for deleted
                if events.len() != 1 {
                    return Err(EngineError::ReplicatorError(format!(
                        "Message generated incorrect number of hub events. Message:{:?}\nHubEvents {:?}",
                        trie_message, events
                    )));
                }
                (events[0].clone(), m.fid())
            }
            Some(TrieMessage::OnChainEvent(oe)) => {
                let event = self
                    .stores
                    .onchain_event_store
                    .merge_onchain_event(oe.clone(), txn_batch)?;

                (event, oe.fid)
            }
            Some(TrieMessage::FnameTransfer(f)) => match &f.proof {
                None => {
                    return Err(EngineError::ReplicatorError(format!(
                        "FnameTransfer proof is missing for fname message {:?}",
                        f
                    )));
                }
                Some(p) => {
                    let event = UserDataStore::merge_username_proof(
                        &self.stores.user_data_store,
                        p,
                        txn_batch,
                    )?;
                    (event, p.fid)
                }
            },
            _ => {
                return Err(EngineError::ReplicatorError(format!(
                    "Unknown trie_message type {:?}",
                    trie_message
                )))
            }
        };

        let (inserts, deletes) = TrieKey::for_hub_event(&hub_event);

        if !deletes.is_empty() {
            warn!(
                "Message generated deletes, ignoring them. Message {:?}\nHubEvent {:?}",
                trie_message, hub_event
            );
        }

        Ok(MergedReplicatorMessage {
            fid,
            trie_keys: inserts,
            hub_event,
        })
    }

    // Reset the event id generator to 0. This is used when doing replication, when we're merging in events from another node
    // and not from blocks (so no blockheight to use)
    pub(crate) fn reset_event_id(&self) {
        self.stores.event_handler.set_current_height(0);
    }

    #[cfg(test)]
    pub(crate) fn commit_replicator_message_for_test(
        &mut self,
        message: &proto::Message,
        channel_messages_enabled: bool,
    ) -> Result<(), EngineError> {
        let trie_message = ShardTrieEntryWithMessage {
            falcon_public_key: vec![],
            trie_message: Some(TrieMessage::UserMessage(message.clone())),
            ..Default::default()
        };
        let mut txn_batch = RocksDbTransactionBatch::new();
        let merged = self.replay_replicator_message(
            &mut txn_batch,
            &trie_message,
            channel_messages_enabled,
        )?;
        self.update_trie(
            &merkle_trie::Context::new(),
            &merged.hub_event,
            &mut txn_batch,
        )?;
        self.db
            .commit(txn_batch)
            .map_err(HubError::from)
            .map_err(EngineError::StoreError)?;
        self.stores.trie.reload(&self.db)?;
        Ok(())
    }

    /// The verification message types successfully merged by a block-event replay, which must
    /// feed the same post-loop prune pass as live merges so a fid's combined pre-V24 + replayed
    /// rows converge to its storage cap.
    ///
    /// Read from the replayed `BlockEvent` rather than from the emitted events, mirroring the
    /// live-merge site, which enrolls `msg.msg_type()` on a successful merge without inspecting
    /// what that merge emitted. Callers must only apply this on the dispatch's `Ok` arm.
    fn replayed_message_type(block_event: &proto::BlockEvent) -> Option<MessageType> {
        match block_event.data.as_ref()?.body.as_ref()? {
            proto::block_event_data::Body::MergeMessageEventBody(body) => {
                Some(body.message.as_ref()?.msg_type())
            }
            _ => None,
        }
    }

    /// Message-type label for a replayed BlockEvent, for logs and metric tags.
    /// A body that carries no message (or a malformed one) reports as `UNKNOWN`
    /// rather than being attributed to a type it may not have.
    fn replayed_message_type_label(block_event: &proto::BlockEvent) -> &'static str {
        Self::replayed_message_type(block_event)
            .map_or("UNKNOWN", |msg_type| msg_type.as_str_name())
    }

    fn replayed_verification_prune_type(block_event: &proto::BlockEvent) -> Option<MessageType> {
        match Self::replayed_message_type(block_event)? {
            msg_type @ (MessageType::VerificationAddEthAddress
            | MessageType::VerificationRemove) => Some(msg_type),
            _ => None,
        }
    }

    fn handle_block_event(
        &mut self,
        trie_ctx: &merkle_trie::Context,
        block_event: &proto::BlockEvent,
        txn_batch: &mut RocksDbTransactionBatch,
        data_shard_block_version: EngineVersion,
    ) -> Result<Vec<HubEvent>, EngineError> {
        let body = block_event
            .data
            .as_ref()
            .ok_or(MessageValidationError::NoMessageData)?
            .body
            .as_ref()
            .ok_or(MessageValidationError::BlockEventMissingBody)?;
        match body {
            proto::block_event_data::Body::MergeMessageEventBody(merge_message_event) => {
                let message = &merge_message_event
                    .message
                    .as_ref()
                    .ok_or(MessageValidationError::BlockEventMissingBody)?;
                let msg_type = message.msg_type();
                if msg_type == MessageType::NativeOnboard {
                    if message.signature_scheme == proto::SignatureScheme::Falcon512 as i32
                        && !EngineVersion::version_for(
                            &FarcasterTime::new(block_event.block_timestamp()),
                            self.network,
                        )
                        .is_enabled(ProtocolFeature::PostQuantumSignatures)
                    {
                        return Err(HubError::validation_failure(
                            "Falcon registration predates activation",
                        )
                        .into());
                    }
                    let record = merge_message_event
                        .native_registration
                        .as_ref()
                        .ok_or_else(|| {
                            HubError::validation_failure(
                                "native registration event missing receipt",
                            )
                        })?;
                    if !self
                        .stores
                        .native_registration
                        .active(0, block_event.block_number())
                        || record.block_number != block_event.block_number()
                        || record.registration.as_ref() != Some(*message)
                    {
                        return Err(HubError::validation_failure(
                            "invalid native registration receipt or fork height",
                        )
                        .into());
                    }
                    let authority = self.stores.native_authority.as_ref().ok_or_else(|| {
                        HubError::invalid_internal_state(
                            "native registration authority unavailable",
                        )
                    })?;
                    if crate::native_registration::account(
                        authority,
                        &RocksDbTransactionBatch::new(),
                        record.fid,
                    )?
                    .as_ref()
                        != Some(record)
                    {
                        return Err(HubError::validation_failure(
                            "native receipt is not committed on shard zero yet",
                        )
                        .into());
                    }
                    crate::native_registration::apply_record(&self.db, txn_batch, record)?;
                    let event = crate::native_registration::event(
                        &self.stores.event_handler,
                        txn_batch,
                        record,
                    )?;
                    self.update_trie(trie_ctx, &event, txn_batch)?;
                    return Ok(vec![event]);
                }
                // Fork events are authenticated against shard 0 before this
                // replay. Legacy custody exists only on the account's owning
                // data shard, so other shards consume the event without trying
                // to merge a legacy key against a nonexistent local identity.
                // Native registry records are replicated everywhere, and their
                // key events continue to merge on every shard.
                if block_event.seqnum() > crate::native_registration::FORK_EVENT_BASE
                    && (matches!(msg_type, MessageType::KeyAdd | MessageType::KeyRemove)
                        || crate::post_quantum::is_control(msg_type))
                    && !crate::native_registration::is_native_fid(message.fid())
                {
                    let num_shards = self
                        .stores
                        .native_registration
                        .activation_heights
                        .len()
                        .saturating_sub(1) as u32;
                    if num_shards > 0 {
                        use crate::mempool::routing::MessageRouter;
                        if (crate::mempool::routing::ShardRouter {})
                            .route_fid(message.fid(), num_shards)
                            != self.shard_id
                        {
                            return Ok(vec![]);
                        }
                    }
                }
                if crate::post_quantum::is_control(msg_type)
                    || (matches!(msg_type, MessageType::KeyAdd | MessageType::KeyRemove)
                        && (matches!(message.signature_scheme, 3 | 4)
                            || crate::post_quantum::registry::custody(
                                &self.db,
                                txn_batch,
                                message.fid(),
                            )?
                            .is_some()))
                {
                    let version = EngineVersion::version_for(
                        &FarcasterTime::new(block_event.block_timestamp()),
                        self.network,
                    );
                    if !version.is_enabled(ProtocolFeature::PostQuantumSignatures) {
                        return Err(HubError::validation_failure(
                            "Falcon upgrade not active for source block",
                        )
                        .into());
                    }
                    // Legacy FID custody lives only on its owning data shard.
                    // This also works when Falcon is activated independently
                    // of the native-registration fork configuration.
                    if !crate::native_registration::is_native_fid(message.fid())
                        && self
                            .stores
                            .onchain_event_store
                            .get_custody_address(message.fid(), Some(txn_batch))?
                            .is_none()
                    {
                        return Ok(vec![]);
                    }
                    let mut event = crate::post_quantum::registry::merge(
                        &self.db,
                        &self.stores.onchain_event_store,
                        message,
                        txn_batch,
                        block_event.block_timestamp(),
                        true,
                    )?;
                    self.stores
                        .event_handler
                        .commit_transaction(txn_batch, &mut event)?;
                    self.update_trie(trie_ctx, &event, txn_batch)?;
                    return Ok(vec![event]);
                }
                // Per-msg-type feature gating and merge strategy for shard-0-hosted user
                // messages, decided together so the two can never disagree about a type. Any
                // future shard-0 feature whose merges propagate via a `MergeMessage` BlockEvent
                // should add its arm here, not at the call site — the call site
                // unconditionally invokes `handle_block_event` so this match is the single
                // place that knows which feature owns which message type. Returning
                // `InvalidMessageType` mirrors `validate_user_message`'s response to the
                // analogous live-admission case, so a pre-feature replay surfaces a `warn!`
                // through the caller's error arm and a downgraded validator never silently
                // merges into a store the rest of the code can't reason about.
                //
                // `Forced` is replay-only and must stay that way: unlike KEY_ADD / KEY_REMOVE,
                // verifications also merge live and via the replicator, and both of those go
                // through `merge_message`'s ordinary LWW path. Shard-0 consensus order is
                // authoritative only for what shard 0 actually ordered.
                let (feature_gate, merge_strategy) = match msg_type {
                    MessageType::LendStorage => {
                        (Some(ProtocolFeature::StorageLending), ReplayMerge::Normal)
                    }
                    MessageType::KeyAdd | MessageType::KeyRemove => {
                        (Some(ProtocolFeature::GaslessSigners), ReplayMerge::Normal)
                    }
                    MessageType::VerificationAddEthAddress | MessageType::VerificationRemove => (
                        Some(ProtocolFeature::VerificationsOnShardZero),
                        ReplayMerge::Forced,
                    ),
                    // Channel messages replay through their slot stores' consensus-order merge.
                    // The BlockEvent timestamp is the authoritative feature-gate input; the
                    // original message timestamp never decides replay reachability.
                    MessageType::ChannelUpdate
                    | MessageType::ChannelMember
                    | MessageType::ChannelPin
                    | MessageType::ChannelModerate => {
                        (Some(ProtocolFeature::ChannelMessages), ReplayMerge::Normal)
                    }
                    _ => (None, ReplayMerge::Normal),
                };
                let mut channel_messages_enabled = false;
                if let Some(feature) = feature_gate {
                    let block_ts = block_event.block_timestamp();
                    let version =
                        EngineVersion::version_for(&FarcasterTime::new(block_ts), self.network);
                    if !version.is_enabled(feature) {
                        warn!(
                            msg_type = msg_type.into_u8(),
                            seqnum = block_event.seqnum(),
                            block_timestamp = block_ts,
                            "Skipping BlockEvent replay: feature not yet active for block timestamp"
                        );
                        return Err(
                            MessageValidationError::InvalidMessageType(msg_type as i32).into()
                        );
                    }
                    channel_messages_enabled = matches!(
                        msg_type,
                        MessageType::ChannelUpdate
                            | MessageType::ChannelMember
                            | MessageType::ChannelPin
                            | MessageType::ChannelModerate
                    );
                }
                let mut hub_events = match merge_strategy {
                    ReplayMerge::Forced => {
                        let events = self.merge_replayed_verification(message, txn_batch)?;
                        self.merge_replayed_verification_hyper(message, txn_batch);
                        events
                    }
                    ReplayMerge::Normal => {
                        let events =
                            self.merge_message(message, txn_batch, channel_messages_enabled)?;
                        self.merge_message_hyper(message, txn_batch);
                        events
                    }
                };
                for event in &hub_events {
                    self.update_trie(trie_ctx, event, txn_batch)?;
                }
                if merge_strategy == ReplayMerge::Forced {
                    // Verification-caused hints belong to the forced replay leg: after V24,
                    // shard-0-routed verifications reach a data shard only here. Append them only
                    // after merge + trie success and never route them through `update_trie`.
                    // `data_shard_block_version` is the block clock already threaded through
                    // `replay_snapchain_txn`, matching the former live-merge call site and the
                    // emitter's internal ChannelOwnershipEvents gate.
                    //
                    // TWO CLOCKS MEET HERE, and only a version-schedule coincidence keeps them
                    // interchangeable. The feature gate above derives its version from the SHARD-0
                    // block timestamp (VerificationsOnShardZero); this call passes the DATA-SHARD
                    // block version (gating ChannelOwnershipEvents). `version::version_test::
                    // test_channel_features_activate_together` pins both features to V24, which is
                    // what makes the pair safe today -- no behavioral test would catch them
                    // drifting apart. If the two features ever activate at different versions,
                    // revisit this: a shard-0 event minted just after one activation can replay
                    // into a data-shard block on the other side of the other.
                    hub_events.extend(self.emit_channel_owner_hints_for_verification(
                        message,
                        txn_batch,
                        data_shard_block_version,
                    ));
                }
                Ok(hub_events)
            }
            proto::block_event_data::Body::MergeOnChainEventEventBody(merge_on_chain_event) => {
                let on_chain_event = merge_on_chain_event
                    .on_chain_event
                    .as_ref()
                    .ok_or(MessageValidationError::BlockEventMissingBody)?;
                // Same gating home as the MergeMessage arm above: any shard-0-fanned BlockEvent
                // type gates here, not at the call site. The inactive path returns
                // `InvalidMessageType` (mirroring the MergeMessage arm) so a pre-feature replay
                // surfaces a `warn!` through the caller's error arm instead of merging into a
                // store the rest of the code can't reason about. The gate ships WITH the type:
                // a type that can merge before its gate exists is a permanent replay divergence.
                let block_ts = block_event.block_timestamp();
                let version =
                    EngineVersion::version_for(&FarcasterTime::new(block_ts), self.network);
                if !version.is_enabled(ProtocolFeature::ChannelOwnershipEvents) {
                    warn!(
                        onchain_event_type = on_chain_event.r#type,
                        seqnum = block_event.seqnum(),
                        block_timestamp = block_ts,
                        "Skipping MergeOnChainEvent BlockEvent replay: feature not yet active for block timestamp"
                    );
                    return Err(
                        MessageValidationError::InvalidMessageType(on_chain_event.r#type).into(),
                    );
                }
                // Feature active: fold the fanned-out event into this shard's own replica.
                // Shard 0 only fans channel-register events today; anything else is warned
                // and dropped (the arm must not assume that forever).
                if on_chain_event.r#type() != OnChainEventType::EventTypeChannelRegister {
                    warn!(
                        onchain_event_type = on_chain_event.r#type,
                        seqnum = block_event.seqnum(),
                        "Skipping MergeOnChainEvent BlockEvent replay: unexpected onchain event type"
                    );
                    return Ok(vec![]);
                }
                // Replica fold: secondary indexes only against this shard's OnchainEventStore
                // — no primary-event write, no trie mutation (the hint contributes zero trie
                // keys, pinned by merkle_trie tests). `Err` propagates to the caller, which
                // warns and continues — same surface as the MergeMessage arm.
                //
                // route_fid(0) is the one data shard that ALSO merges this event via the
                // system-message path, so it folds the event into this same store twice. The
                // LWW comparator is strict `<`: re-applying at the SAME chain position rewrites
                // byte-identical values and still reports the change, so the single-event (and
                // latest-in-a-burst) case hints here exactly as on every fan-out-only shard.
                // But the system-message path leads the fan-out, so for a rapid same-channel
                // burst it can advance this shard's owner index PAST an earlier fanned event;
                // that earlier event then loses the strict-`<` LWW here, writes nothing, and
                // emits no hint on THIS shard (it still hinted on every shard that applies the
                // fan-out alone). Final owner state converges regardless, and the outcome is
                // deterministic per chain history. This per-shard coalescing is exactly what
                // the hint consumer contract documents (see hub_event.proto): the latest update
                // hints everywhere, but no single shard's stream is guaranteed to carry every
                // hint — consumers subscribe to all shards and treat hints as re-read triggers.
                let fold_outcome = match fold_channel_register_replica(
                    &self.stores.onchain_event_store.db,
                    txn_batch,
                    on_chain_event,
                ) {
                    Ok(outcome) => outcome,
                    Err(err) => {
                        // Off-trie replica fold: unlike the trie-backed MergeMessage arm, a
                        // failure here leaves NO shard-root mismatch, so consensus can't flag
                        // the resulting ownership-index drift. Count it and log at error! so
                        // silent divergence is detectable in aggregate rather than buried in
                        // the caller's generic block-event warn. Still propagates to the
                        // caller's warn-and-continue path (control flow unchanged); whether a
                        // fold failure should instead force block-event re-replay is a separate,
                        // consensus-sensitive decision left out of this change.
                        self.metrics
                            .count("channel_owner_replica_fold_failed", 1, vec![]);
                        error!(
                            seqnum = block_event.seqnum(),
                            block_number = on_chain_event.block_number,
                            log_index = on_chain_event.log_index,
                            onchain_event_type = on_chain_event.r#type,
                            "channel-owner replica fold failed; ownership index may be stale on this shard: {}",
                            err.to_string()
                        );
                        return Err(err.into());
                    }
                };
                match fold_outcome {
                    None => Ok(vec![]),
                    Some(change) => {
                        // Emit exactly one hint. `commit_transaction` assigns its event id
                        // (a normal incrementing seq via HubEventIdGenerator's wildcard arm)
                        // and persists it, exactly as the store merge paths do for their
                        // events — so the hint is subscriber-visible on this shard's stream.
                        let mut hint = HubEvent::new_event(
                            HubEventType::ChannelOwnerChangeHint,
                            hub_event::Body::ChannelOwnerChangeHintBody(
                                proto::ChannelOwnerChangeHintBody {
                                    channel_key: change.channel_key,
                                    owner_address: change.owner_address,
                                    cause: change.cause as i32,
                                },
                            ),
                        );
                        let id = match self
                            .stores
                            .event_handler
                            .commit_transaction(txn_batch, &mut hint)
                        {
                            Ok(id) => id,
                            Err(err) => {
                                // The owner index already advanced in this txn_batch, but the
                                // hint — the re-read trigger — failed to persist. If nothing
                                // else touches this channel, consumers get no signal to re-read,
                                // so surface it at error! with a distinct counter. Propagates as
                                // before (caller warns and continues).
                                self.metrics
                                    .count("channel_owner_hint_commit_failed", 1, vec![]);
                                error!(
                                    seqnum = block_event.seqnum(),
                                    block_number = on_chain_event.block_number,
                                    log_index = on_chain_event.log_index,
                                    "channel-owner hint persist failed; owner index advanced but no hint emitted on this shard: {}",
                                    err.to_string()
                                );
                                return Err(err.into());
                            }
                        };
                        hint.id = id;
                        Ok(vec![hint])
                    }
                }
            }
            proto::block_event_data::Body::HeartbeatEventBody(_) => Ok(vec![]),
        }
    }

    /// Per-verification cap on channel-owner hints. An unbounded fan-out could let a
    /// single verification exhaust the shared 16384/block HubEvent id budget (see the
    /// hook's SHARED-BUDGET COUPLING note). One verification's hints must stay a small
    /// fraction of that budget so a single message can never approach exhaustion; 256
    /// is ~1.6% of the budget, far above any plausible single-owner channel count, and
    /// well below the block-safety threshold. An address owning more than this has its
    /// hint set truncated in ascending key order (deterministic across nodes);
    /// consumers reconcile the full set via `GetChannelOwner`.
    pub(crate) const MAX_CHANNEL_OWNER_HINTS_PER_VERIFICATION: usize = 256;

    /// Emit `ChannelOwnerChangeHint` HubEvents for a just-merged Ethereum
    /// verification whose verified address owns one or more channels, by scanning
    /// THIS shard's own ByOwnerAddress replica (the trie-free ownership index built
    /// by the channel-register block-event fold). Called only after a successful forced
    /// verification replay and its trie update.
    ///
    /// STRUCTURAL SAFETY CONTRACT (the rule this hook lives or dies by): this
    /// hook never sees the merge result, `validation_errors`, or the trie, so it
    /// cannot change what merged or the shard root *directly*. Its effects are: (1) the
    /// `Vec<HubEvent>` it returns, which the caller `events.extend(...)`s, and (2) the
    /// trie-free hint events it commits into the caller's `txn_batch` via
    /// `commit_transaction`. Every error — a missing/malformed body, a replica
    /// read/decode error, an event-persist error — is swallowed with a `warn!` and
    /// yields fewer hints, never an `Err`, never a panic on message/body data. Do NOT
    /// add a `?`, an `Err` early-return, or an unwrap on message/body data here. (The
    /// one non-message panic path, `commit_transaction`'s poisoned-mutex
    /// `lock().unwrap()`, is shared with the whole merge/replay machinery and would already have
    /// aborted upstream — this hook adds no new panic surface.)
    ///
    /// SHARED-BUDGET COUPLING — bounded by a per-verification cap. Effect (2) advances
    /// the block-scoped, 14-bit `HubEventIdGenerator` sequence (`SEQUENCE_BITS`, 16384
    /// events/block) that this hook SHARES with the replay loop and the mandatory
    /// `BlockConfirmed` commit. An
    /// unbounded fan-out (one verification → N hints for N owned channels) would let a
    /// single verification against an address owning ~16k channels exhaust that shared
    /// budget within the block — failing later merges (`commit_transaction(...)?`) and
    /// tripping `BlockConfirmed`'s `.unwrap()`. So the fan-out is capped at
    /// `MAX_CHANNEL_OWNER_HINTS_PER_VERIFICATION`: one verification can never draw more
    /// than a small fraction of the block budget, restoring the property that flooding
    /// requires many independently rate-limited messages. Truncation is contract-legal
    /// — the amended `hub_event.proto` already tells consumers a shard may not carry
    /// every hint; they reconcile via `GetChannelOwner`. Hints emit in ascending key
    /// order, so WHICH channels survive truncation is deterministic across all nodes.
    /// (The pre-existing `BlockConfirmed` `.unwrap()` fragility is a separate,
    /// out-of-scope follow-up.)
    ///
    /// Hints are deliberately NOT trie-indexed. The sibling `merge_events` flow
    /// through the `update_trie` loop at the call site; these hints are appended to
    /// `events` strictly AFTER that loop and never reach `update_trie`.
    /// `for_hub_event` pins `ChannelOwnerChangeHintBody` to zero trie keys, so a
    /// hint contributes nothing to the shard root (asserted by the trie-discipline
    /// test). The address is Ethereum-only: the replica stores validated 20-byte EVM
    /// addresses, and Solana verifications never own channels, so they take no hint.
    ///
    /// `pub(crate)` only so tests can pin the two edges unreachable through any
    /// running network: the pre-V24 gate and the Solana-protocol skip. The V24 fork
    /// both opens the gate AND enables the replica fold, so no live network ever has
    /// a populated replica with the feature off — that state exists only when the
    /// hook is called directly with an explicit pre-V24 `version`. Its single production caller
    /// is the successful forced-verification replay leg.
    pub(crate) fn emit_channel_owner_hints_for_verification(
        &self,
        msg: &proto::Message,
        txn_batch: &mut RocksDbTransactionBatch,
        version: EngineVersion,
    ) -> Vec<HubEvent> {
        self.emit_channel_owner_hints_for_verification_capped(
            msg,
            txn_batch,
            version,
            Self::MAX_CHANNEL_OWNER_HINTS_PER_VERIFICATION,
        )
    }

    /// Cap-parameterized body of [`Self::emit_channel_owner_hints_for_verification`].
    /// `max` is `MAX_CHANNEL_OWNER_HINTS_PER_VERIFICATION` in the single production
    /// call (the public wrapper above); it is a parameter, and this is `pub(crate)`,
    /// ONLY so a test can drive the truncation path at a small `max` without
    /// registering hundreds of channels. Do not call this from production with any
    /// other value.
    pub(crate) fn emit_channel_owner_hints_for_verification_capped(
        &self,
        msg: &proto::Message,
        txn_batch: &mut RocksDbTransactionBatch,
        version: EngineVersion,
        max: usize,
    ) -> Vec<HubEvent> {
        if !version.is_enabled(ProtocolFeature::ChannelOwnershipEvents) {
            return vec![];
        }

        // Extract (verified address, cause) for Ethereum verification add/remove
        // only. Any missing/malformed body warns and skips; a non-Ethereum protocol
        // (or any other message type) silently takes no hint.
        let body = msg.data.as_ref().and_then(|data| data.body.as_ref());
        let (address, cause) = match msg.msg_type() {
            MessageType::VerificationAddEthAddress => match body {
                Some(Body::VerificationAddAddressBody(add)) => {
                    if add.protocol() != Protocol::Ethereum {
                        return vec![];
                    }
                    (
                        add.address.clone(),
                        proto::ChannelOwnerChangeCause::VerificationAdd,
                    )
                }
                _ => {
                    warn!(
                        fid = msg.fid(),
                        hash = msg.hex_hash(),
                        "Skipping channel-owner hints: VerificationAdd with missing/malformed body"
                    );
                    return vec![];
                }
            },
            MessageType::VerificationRemove => match body {
                Some(Body::VerificationRemoveBody(remove)) => {
                    if remove.protocol() != Protocol::Ethereum {
                        return vec![];
                    }
                    (
                        remove.address.clone(),
                        proto::ChannelOwnerChangeCause::VerificationRemove,
                    )
                }
                _ => {
                    warn!(
                        fid = msg.fid(),
                        hash = msg.hex_hash(),
                        "Skipping channel-owner hints: VerificationRemove with missing/malformed body"
                    );
                    return vec![];
                }
            },
            _ => return vec![],
        };

        // Scan this shard's own ByOwnerAddress replica in ascending key order — the
        // pinned deterministic hint order — emitting at most `max` hints. The cap
        // bounds the fan-out so one verification can never approach the shared
        // 16384/block event-id budget; truncation is contract-legal and, because
        // emission is ascending-key, deterministic across nodes. Every read/persist
        // error is swallowed with a `warn!`: the merge has
        // already committed and stays untouchable.
        let mut hints = vec![];
        let mut page_token: Option<Vec<u8>> = None;
        'scan: loop {
            let page_options = PageOptions {
                page_token: page_token.take(),
                ..PageOptions::default()
            };
            let (channel_keys, next_page_token) = match get_channel_keys_by_owner_address(
                &self.stores.onchain_event_store.db,
                &address,
                &page_options,
            ) {
                Ok(page) => page,
                Err(err) => {
                    warn!(
                        fid = msg.fid(),
                        hash = msg.hex_hash(),
                        "Skipping remaining channel-owner hints: replica scan failed: {:?}",
                        err
                    );
                    break;
                }
            };

            for channel_key in channel_keys {
                // Cap the fan-out. `hints.len()` counts hints ACTUALLY emitted — a
                // persist failure doesn't consume an event id, so it doesn't count
                // toward the budget the cap protects. On reaching the cap, `warn!`
                // once and stop the scan; the merge is unaffected and consumers
                // reconcile the untruncated ownership set via `GetChannelOwner`.
                if hints.len() >= max {
                    // Signal that a verified address owns more channels than the
                    // per-verification cap, so the aggregate-budget pressure behind
                    // this cap is observable before it ever approaches a block-level
                    // event-id exhaustion (see `block_hub_event_total`).
                    self.metrics
                        .count("channel_owner_hints.truncated", 1, vec![]);
                    warn!(
                        fid = msg.fid(),
                        hash = msg.hex_hash(),
                        owner_address = hex::encode(&address),
                        cap = max,
                        "Truncating channel-owner hints: verified address owns more channels than the per-verification cap"
                    );
                    break 'scan;
                }

                let mut hint = HubEvent::new_event(
                    HubEventType::ChannelOwnerChangeHint,
                    hub_event::Body::ChannelOwnerChangeHintBody(
                        proto::ChannelOwnerChangeHintBody {
                            channel_key,
                            owner_address: address.clone(),
                            cause: cause as i32,
                        },
                    ),
                );
                // `commit_transaction` assigns the id (a normal incrementing seq via
                // HubEventIdGenerator's wildcard arm) and persists the hint so it is
                // subscriber-visible — the same machinery every store merge path uses.
                // A persist error skips just this hint; it never propagates.
                match self
                    .stores
                    .event_handler
                    .commit_transaction(txn_batch, &mut hint)
                {
                    Ok(_) => hints.push(hint),
                    Err(err) => {
                        warn!(
                            fid = msg.fid(),
                            hash = msg.hex_hash(),
                            "Skipping a channel-owner hint: event persist failed: {:?}",
                            err
                        );
                    }
                }
            }

            // A present token means "call again" but does not guarantee more results
            // (a page that fills exactly on the last entry yields one final empty
            // page); a `None` token means the sequence was fully enumerated. The
            // token strictly advances past the last scanned key, so this terminates.
            match next_page_token {
                Some(token) => page_token = Some(token),
                None => break,
            }
        }

        // Fan-out size of this single emission (channels owned by the verified
        // address, capped at `max`). Emitted as a distribution so p95/max show how
        // large real emissions get — the leading indicator for aggregate event-id
        // budget pressure, and a superset of the truncation counter (max nears the
        // cap before anything truncates). Recorded on every reached-scan emission,
        // including the common zero-hint case (address owns no channels).
        self.metrics
            .time_with_shard("channel_owner_hints.per_emission", hints.len() as u64);

        hints
    }

    pub(crate) fn replay_snapchain_txn(
        &mut self,
        trie_ctx: &merkle_trie::Context,
        snapchain_txn: &Transaction,
        txn_batch: &mut RocksDbTransactionBatch,
        source: ProposalSource,
        version: EngineVersion,
        timestamp: &FarcasterTime,
        mut last_block_event_seqnum: u64,
    ) -> Result<(Vec<u8>, Vec<HubEvent>, Vec<MessageValidationError>, u64), EngineError> {
        let _fid_encoding = crate::native_registration::FidEncodingScope::or_next(
            &self.stores.native_registration,
            self.shard_id,
            || self.get_confirmed_height().block_number.saturating_add(1),
        );
        let now = std::time::Instant::now();
        let total_user_messages = snapchain_txn.user_messages.len();
        let total_system_messages = snapchain_txn.system_messages.len();
        let mut user_messages_count = 0;
        let mut system_messages_count = 0;
        let mut onchain_events_count = 0;
        let mut merged_fnames_count = 0;
        let mut merged_messages_count = 0;
        let mut pruned_messages_count = 0;
        let mut revoked_messages_count = 0;
        let mut events = vec![];
        let mut message_types_to_prune = HashSet::new();
        let mut revoked_signers = HashSet::new();

        let mut validation_errors = vec![];

        // System messages first, then user messages and finally prunes

        // Sort system_messages to process OnChainEvents first in their canonical order,
        // followed by FnameTransfers sorted by timestamp.
        let mut sorted_system_messages = snapchain_txn.system_messages.clone();
        sorted_system_messages.sort_by(|a, b| {
            if let (Some(a), Some(b)) = (&a.block_event, &b.block_event) {
                if a.seqnum() > crate::native_registration::FORK_EVENT_BASE
                    || b.seqnum() > crate::native_registration::FORK_EVENT_BASE
                {
                    return a.seqnum().cmp(&b.seqnum());
                }
            }
            match (&a.on_chain_event, &b.on_chain_event) {
                (Some(event_a), Some(event_b)) => {
                    // Both are OnChainEvents, sort by block_number then log_index.
                    (event_a.block_number, event_a.log_index)
                        .cmp(&(event_b.block_number, event_b.log_index))
                }
                (Some(_), None) => Ordering::Less, // OnChainEvents come before FnameTransfers.
                (None, Some(_)) => Ordering::Greater, // FnameTransfers come after OnChainEvents.
                (None, None) => Ordering::Equal,   // Both are FnameTransfers, sort equal
            }
        });
        for msg in sorted_system_messages {
            if let Some(onchain_event) = &msg.on_chain_event {
                if onchain_event.r#type() == OnChainEventType::EventTypeTierPurchase
                    && !version.is_enabled(ProtocolFeature::FarcasterPro)
                {
                    warn!("Saw tier purchase while feature isn't active");
                    continue;
                }

                if onchain_event.r#type() == OnChainEventType::EventTypeChannelRegister
                    && !version.is_enabled(ProtocolFeature::ChannelRegistrations)
                {
                    warn!(
                        block_number = onchain_event.block_number,
                        log_index = onchain_event.log_index,
                        chain_id = onchain_event.chain_id,
                        "Saw channel register event while feature isn't active"
                    );
                    continue;
                }

                if version.is_enabled(ProtocolFeature::UniqueOnchainEventTrieKeys)
                    && self.stores.trie.exists(
                        trie_ctx,
                        &self.db,
                        &TrieKey::for_onchain_event(onchain_event),
                    )?
                {
                    if source != ProposalSource::Simulate {
                        warn!(
                            fid = onchain_event.fid,
                            block_number = onchain_event.block_number,
                            log_index = onchain_event.log_index,
                            "Skipping onchain event whose trie key is already present"
                        );
                    }
                    continue;
                }

                let event = self
                    .stores
                    .onchain_event_store
                    .merge_onchain_event(onchain_event.clone(), txn_batch);

                match event {
                    Ok(hub_event) => {
                        onchain_events_count += 1;
                        self.update_trie(trie_ctx, &hub_event, txn_batch)?;
                        events.push(hub_event.clone());
                        system_messages_count += 1;
                        match &onchain_event.body {
                            Some(proto::on_chain_event::Body::SignerEventBody(signer_event)) => {
                                if Self::should_revoke_signer(&signer_event, version) {
                                    revoked_signers.insert(signer_event.key.clone());
                                }
                            }
                            _ => {}
                        }
                    }
                    Err(err) => {
                        if source != ProposalSource::Simulate {
                            warn!("Error merging onchain event: {:?}", err);
                        }
                    }
                }
            }
            if let Some(fname_transfer) = &msg.fname_transfer {
                match &fname_transfer.proof {
                    None => {
                        if source != ProposalSource::Simulate {
                            warn!(
                                fid = snapchain_txn.fid,
                                id = fname_transfer.id,
                                "Fname transfer has no proof"
                            );
                        }
                    }
                    Some(proof) => {
                        match verification::validate_fname_transfer(
                            fname_transfer,
                            self.network,
                            self.fname_signer_address,
                        ) {
                            Ok(_) => {
                                let event = UserDataStore::merge_username_proof(
                                    &self.stores.user_data_store,
                                    proof,
                                    txn_batch,
                                );
                                match event {
                                    Ok(hub_event) => {
                                        merged_fnames_count += 1;
                                        self.update_trie(
                                            &merkle_trie::Context::new(),
                                            &hub_event,
                                            txn_batch,
                                        )?;
                                        events.push(hub_event.clone());
                                        system_messages_count += 1;
                                    }
                                    Err(err) => {
                                        if source != ProposalSource::Simulate {
                                            warn!("Error merging fname transfer: {:?}", err);
                                        }
                                    }
                                }
                                // If the name was transfered from an existing fid, we need to make sure to revoke any existing username UserDataAdd
                                if fname_transfer.from_fid > 0 {
                                    let existing_username = self.get_user_data_by_fid_and_type(
                                        fname_transfer.from_fid,
                                        proto::UserDataType::Username,
                                    );
                                    if existing_username.is_ok() {
                                        let existing_username = existing_username.unwrap();
                                        let event = self
                                            .stores
                                            .user_data_store
                                            .revoke(&existing_username, txn_batch);
                                        match event {
                                            Ok(hub_event) => {
                                                revoked_messages_count += 1;
                                                self.update_trie(
                                                    &merkle_trie::Context::new(),
                                                    &hub_event,
                                                    txn_batch,
                                                )?;
                                                events.push(hub_event.clone());
                                            }
                                            Err(err) => {
                                                if source != ProposalSource::Simulate {
                                                    warn!(
                                                        "Error revoking existing username: {:?}",
                                                        err
                                                    );
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            Err(err) => {
                                if source != ProposalSource::Simulate {
                                    warn!("Error validating fname transfer: {:?}", err);
                                }
                            }
                        }
                    }
                }
            }

            if let Some(block_event) = &msg.block_event {
                if block_event.seqnum() > crate::native_registration::FORK_EVENT_BASE
                    && !self.stores.native_registration.active(
                        self.shard_id,
                        self.stores
                            .shard_store
                            .max_block_number()
                            .map_err(|e| HubError::internal_db_error(&e.to_string()))?
                            .saturating_add(1),
                    )
                {
                    return Err(HubError::validation_failure(
                        "post-fork block event before data-shard fork",
                    )
                    .into());
                }
                // TODO(aditi): Validate hash and insert into any other relevant stores and trie if the message is relevant
                if version.is_enabled(ProtocolFeature::ReadDataFromShardZero) {
                    // Switch streams only on the first authenticated post-fork event,
                    // so replaying earlier data-shard blocks still consumes legacy events.
                    if block_event.seqnum() > crate::native_registration::FORK_EVENT_BASE {
                        let authority = self.stores.native_authority.as_ref().ok_or_else(|| {
                            HubError::invalid_internal_state("fork event authority unavailable")
                        })?;
                        let committed =
                            crate::storage::store::account::BlockEventStore::new(authority.clone())
                                .get_block_event_by_seqnum(block_event.seqnum())?;
                        let committed =
                            committed.ok_or_else(|| EngineError::MissingForkBlockEvent {
                                seqnum: block_event.seqnum(),
                                block_number: block_event.block_number(),
                            })?;
                        if &committed != block_event {
                            return Err(HubError::validation_failure(
                                "fork block event differs from the committed shard-zero event",
                            )
                            .into());
                        }
                        last_block_event_seqnum = last_block_event_seqnum
                            .max(crate::native_registration::FORK_EVENT_BASE);
                    }
                    if block_event.seqnum() > crate::native_registration::FORK_EVENT_BASE
                        && block_event.seqnum() != last_block_event_seqnum + 1
                    {
                        return Err(HubError::validation_failure(&format!(
                            "post-fork block events must be consecutive: expected {}, received {} from shard-zero block {}",
                            last_block_event_seqnum + 1,
                            block_event.seqnum(),
                            block_event.block_number()
                        ))
                        .into());
                    }
                    if block_event.seqnum() == last_block_event_seqnum + 1 {
                        if block_event.seqnum() > crate::native_registration::FORK_EVENT_BASE {
                            let next = self
                                .stores
                                .shard_store
                                .max_block_number()
                                .map_err(|e| HubError::internal_db_error(&e.to_string()))?
                                .saturating_add(1);
                            if !self.stores.native_registration.active(self.shard_id, next) {
                                return Err(HubError::validation_failure(
                                    "native account event before data-shard fork",
                                )
                                .into());
                            }
                            let merged =
                                self.handle_block_event(trie_ctx, block_event, txn_batch, version)?;
                            self.stores
                                .block_event_store
                                .put_block_event(block_event, txn_batch)?;
                            last_block_event_seqnum += 1;
                            events.extend(merged);
                            continue;
                        }
                        if let Err(err) = self
                            .stores
                            .block_event_store
                            .put_block_event(block_event, txn_batch)
                        {
                            error!(
                                seqnum = block_event.seqnum().to_string(),
                                "Error merging block event: {}",
                                err.to_string()
                            );
                        } else {
                            last_block_event_seqnum += 1;
                        }

                        // Per-feature merge gating lives inside `handle_block_event` (one match
                        // arm per shard-0-hosted user-message type); adding a new shard-0
                        // feature edits the dispatch function, not this site.
                        //
                        // Pruning is the one exception: only verifications are enrolled below,
                        // because they are the only replayed shard-0 type with a live prune arm
                        // (`prune_messages` already no-ops LendStorage and keys, so enrolling
                        // those would be inert rather than harmful). A new shard-0 type that
                        // gains a prune arm must opt in here too.
                        match self.handle_block_event(trie_ctx, block_event, txn_batch, version) {
                            Ok(hub_events) => {
                                message_types_to_prune
                                    .extend(Self::replayed_verification_prune_type(block_event));
                                info!(
                                    num_hub_events = hub_events.len(),
                                    seqnum = block_event.seqnum(),
                                    fid = snapchain_txn.fid,
                                    "Merged block event"
                                );
                                events.extend(hub_events)
                            }
                            Err(err) => {
                                // A dropped replay is not recoverable: the seqnum has
                                // already advanced, and nothing re-drives a decided
                                // shard-0 event. If every node fails identically the
                                // shard roots still agree, so consensus cannot flag the
                                // resulting replica gap — this log and counter are the
                                // only signal that a data shard is now missing a row
                                // shard 0 holds. If the failure is node-local instead
                                // (transient I/O, a corrupt counter on one host), the
                                // skipped `update_trie` moves this shard's root and the
                                // node fails validation against its peers, so the
                                // structured fields below are what connect that mismatch
                                // back to its cause.
                                //
                                // Log-and-continue is the settled behavior here, not a
                                // deferral. Propagating instead — a replica refusing to
                                // commit an event it cannot apply — was considered and
                                // rejected on two grounds. A deterministic failure fails
                                // identically on every node, so propagating would halt the
                                // chain rather than isolate one bad replica; and a
                                // node-local failure already self-reports, because the
                                // skipped `update_trie` diverges this node's root from its
                                // peers'. Reaching this arm at all is expected to be
                                // vanishingly rare, which is what makes an error-level
                                // signal proportionate to it. Revisit only with evidence
                                // that it fires in practice.
                                let msg_type = Self::replayed_message_type_label(block_event);
                                self.metrics.count(
                                    "block_event.replay_failed",
                                    1,
                                    vec![("msg_type", msg_type)],
                                );
                                error!(
                                    seqnum = block_event.seqnum(),
                                    block_timestamp = block_event.block_timestamp(),
                                    msg_type,
                                    fid = snapchain_txn.fid,
                                    "Error merging block event; this shard's replica is now missing a row shard 0 holds: {}",
                                    err.to_string()
                                );
                            }
                        }
                    } else {
                        // Terminal for replay on this shard, not a single dropped row:
                        // `last_block_event_seqnum` never advances past a gap, so every
                        // later event fails this same check. The shard keeps serving
                        // reads while its shard-0-derived state is frozen at this point,
                        // which is why this is an error! with its own counter rather
                        // than sharing the merge-failure signal above.
                        self.metrics.count(
                            "block_event.replay_out_of_order",
                            1,
                            vec![("msg_type", Self::replayed_message_type_label(block_event))],
                        );
                        error!(
                            seqnum = block_event.seqnum(),
                            last_block_event_seqnum,
                            fid = snapchain_txn.fid,
                            "Block event is not next in sequence; block event replay on this shard is stalled from here"
                        )
                    }
                }
            }
        }

        for key in revoked_signers {
            // Revoke from hyper stores too — signer revocation is semantic,
            // not a storage limit, so revoked messages should be gone from both.
            if let Some(ref hyper) = self.hyper_stores {
                let _ = hyper.revoke_messages(snapchain_txn.fid, &key, txn_batch);
            }

            let result = self
                .stores
                .revoke_messages(snapchain_txn.fid, &key, txn_batch);
            match result {
                Ok(revoke_events) => {
                    for event in revoke_events {
                        revoked_messages_count += 1;
                        self.update_trie(trie_ctx, &event, txn_batch)?;
                        events.push(event.clone());
                    }
                }
                Err(err) => {
                    if source != ProposalSource::Simulate {
                        warn!(
                            fid = snapchain_txn.fid,
                            key = hex::encode(key),
                            "Error revoking signer: {:?}",
                            err
                        );
                    }
                }
            }
        }

        // Sort the user messages so that all dependent messages are processed in order
        let mut sorted_user_messages = snapchain_txn.user_messages.clone();
        // Older nodes drop added fields from `data` when they decode a block, so they store and
        // emit its messages without them. Do the same, so these messages match.
        for data in sorted_user_messages
            .iter_mut()
            .filter_map(|msg| msg.data.as_mut())
        {
            drop_unknown_data_fields(data, version);
        }
        sorted_user_messages.sort_by(|a, b| {
            fn get_message_priority(msg: &proto::Message) -> u8 {
                let msg_type = msg.msg_type();
                match msg_type {
                    MessageType::VerificationAddEthAddress => 1,
                    MessageType::UsernameProof => 2,
                    MessageType::UserDataAdd => {
                        if let Some(Body::UserDataBody(body)) = &msg.data.as_ref().unwrap().body {
                            let user_data_type = body.r#type();
                            if user_data_type == UserDataType::Username
                                || user_data_type == UserDataType::UserDataPrimaryAddressEthereum
                                || user_data_type == UserDataType::UserDataPrimaryAddressSolana
                            {
                                return 3; // Dependent UserData types
                            }
                        }
                        4 // Other UserDataAdd types
                    }
                    _ => 5, // All other message types
                }
            }

            let priority_a = get_message_priority(a);
            let priority_b = get_message_priority(b);

            // Message priority first, then timestamp. Messages without `data` sort first and are
            // rejected by validation below.
            priority_a.cmp(&priority_b).then_with(|| {
                let timestamp = |msg: &proto::Message| msg.data.as_ref().map(|data| data.timestamp);
                timestamp(a).cmp(&timestamp(b))
            })
        });

        for msg in &sorted_user_messages {
            // Errors are validated based on the shard root
            match self.validate_user_message(msg, timestamp, version, txn_batch) {
                Ok(()) => {
                    let result = self.merge_message(
                        msg,
                        txn_batch,
                        version.is_enabled(ProtocolFeature::ChannelMessages),
                    );
                    match result {
                        Ok(mut merge_events) => {
                            let changes = crate::post_quantum::registry::record_use(
                                &self.db, txn_batch, msg,
                            )?;
                            if !changes.is_empty() {
                                if let Some(event) = merge_events.first_mut() {
                                    if let Some(proto::hub_event::Body::MergeMessageBody(body)) =
                                        &mut event.body
                                    {
                                        body.post_quantum_changes.extend(changes);
                                    }
                                    use crate::storage::store::account::HubEventStorageExt;
                                    HubEvent::put_event_transaction(txn_batch, event)?;
                                }
                            }
                            // Dual-write to hyper shadow stores (same txn, different key space)
                            self.merge_message_hyper(msg, txn_batch);

                            for event in &merge_events {
                                merged_messages_count += 1;
                                self.update_trie(trie_ctx, &event, txn_batch)?;
                                user_messages_count += 1;
                            }
                            events.extend(merge_events.clone());
                            message_types_to_prune.insert(msg.msg_type());
                        }
                        Err(err) => {
                            if source != ProposalSource::Simulate {
                                warn!(
                                    fid = msg.fid(),
                                    hash = msg.hex_hash(),
                                    "Error merging message: {:?}",
                                    err
                                );
                            }
                            validation_errors.push(err.clone());
                            let mut merge_failure = HubEvent::from_validation_error(err, msg);
                            let _ = self
                                .stores
                                .event_handler
                                .commit_transaction(txn_batch, &mut merge_failure);
                            events.push(merge_failure);
                        }
                    }
                }
                Err(err) => {
                    if source != ProposalSource::Simulate {
                        warn!(
                            fid = msg.fid(),
                            hash = msg.hex_hash(),
                            "Error validating user message: {:?}",
                            err
                        );
                    }
                    validation_errors.push(err.clone());
                    let mut merge_failure = HubEvent::from_validation_error(err, msg);
                    let _ = self
                        .stores
                        .event_handler
                        .commit_transaction(txn_batch, &mut merge_failure);
                    events.push(merge_failure);
                }
            }
        }

        for msg_type in message_types_to_prune {
            let fid = snapchain_txn.fid;
            let result = self.prune_messages(fid, msg_type, txn_batch, &version);
            match result {
                Ok(pruned_events) => {
                    for event in pruned_events {
                        pruned_messages_count += 1;
                        self.update_trie(trie_ctx, &event, txn_batch)?;
                        events.push(event.clone());
                    }
                }
                Err(err) => {
                    if source != ProposalSource::Simulate {
                        warn!(
                            fid = fid,
                            msg_type = msg_type.into_u8(),
                            "Error pruning messages: {:?}",
                            err
                        );
                    }
                }
            }
        }

        let result = self.handle_delete_side_effects(&version, &events, txn_batch);
        match result {
            Ok(revoke_events) => {
                for event in revoke_events {
                    revoked_messages_count += 1;
                    self.update_trie(trie_ctx, &event, txn_batch)?;
                    events.push(event);
                }
            }
            Err(err) => {
                if source != ProposalSource::Simulate {
                    warn!("Error handling delete side effects: {:?}", err);
                }
            }
        }

        let account_root =
            self.stores
                .trie
                .get_hash(&self.db, txn_batch, &TrieKey::for_fid(snapchain_txn.fid))?;

        debug!(
            shard_id = self.shard_id,
            fid = snapchain_txn.fid,
            num_user_messages = total_user_messages,
            num_system_messages = total_system_messages,
            user_messages_merged = user_messages_count,
            system_messages_merged = system_messages_count,
            onchain_events_merged = onchain_events_count,
            fnames_merged = merged_fnames_count,
            messages_merged = merged_messages_count,
            messages_pruned = pruned_messages_count,
            messages_revoked = revoked_messages_count,
            validation_errors = validation_errors.len(),
            new_account_root = hex::encode(&account_root),
            tx_account_root = hex::encode(&snapchain_txn.account_root),
            source = source.to_string(),
            last_block_event_seqnum,
            "Replayed transaction"
        );
        let elapsed = now.elapsed();
        self.metrics
            .time_with_shard("replay_txn_time_us", elapsed.as_micros() as u64);

        // Return the new account root hash
        Ok((
            account_root,
            events,
            validation_errors,
            last_block_event_seqnum,
        ))
    }

    /// Checks if a removed verification was set as the user's primary address and revokes it if necessary.
    ///
    /// When a verification is removed from a user's account, this function ensures that if the
    /// removed address was also set as their primary address (for either Ethereum or Solana),
    /// the primary address setting is also revoked to maintain consistency.
    ///
    fn check_and_revoke_primary_address(
        &mut self,
        fid: u64,
        deleted_verification: &proto::VerificationAddAddressBody,
        txn_batch: &mut RocksDbTransactionBatch,
    ) -> Result<Vec<HubEvent>, MessageValidationError> {
        // Determine protocol, parse address, and get user data type in one match
        let (parsed_address, user_data_type) = match deleted_verification.protocol {
            x if x == proto::Protocol::Ethereum as i32 => (
                Address::from_slice(&deleted_verification.address).to_checksum(None),
                UserDataType::UserDataPrimaryAddressEthereum,
            ),
            x if x == proto::Protocol::Solana as i32 => (
                bs58::encode(&deleted_verification.address).into_string(),
                UserDataType::UserDataPrimaryAddressSolana,
            ),
            _ => return Err(MessageValidationError::AddressNotPartOfVerification),
        };

        // Check if this address is set as the primary address
        let user_data_result = UserDataStore::get_user_data_by_fid_and_type(
            &self.stores.user_data_store,
            fid,
            user_data_type,
        );

        if let Ok(user_data) = user_data_result {
            if let Some(data_ref) = &user_data.data {
                if let Some(Body::UserDataBody(body)) = &data_ref.body {
                    if body.value == parsed_address {
                        let revoke_hub_event =
                            self.stores.user_data_store.revoke(&user_data, txn_batch)?;
                        return Ok(vec![revoke_hub_event]);
                    }
                }
            }
        }
        Ok(vec![])
    }

    /// Takes a list of merge events of type VerificationAddAddress and revokes the user's primary address
    /// if it was deleted as part of a verification remove message.
    fn handle_delete_side_effects(
        &mut self,
        version: &EngineVersion,
        events: &[HubEvent],
        txn_batch: &mut RocksDbTransactionBatch,
    ) -> Result<Vec<HubEvent>, EngineError> {
        if !version.is_enabled(ProtocolFeature::PrimaryAddresses) {
            return Ok(vec![]);
        }

        // Process verification removal hooks
        // Look for any events with deleted verification messages. We use this as a trigger to revoke
        // the user's primary address if it was deleted as part of a verification remove message.
        let mut revoke_events = Vec::new();
        for event in events {
            if let Some(hub_event::Body::MergeMessageBody(merge_body)) = &event.body {
                for deleted_message in &merge_body.deleted_messages {
                    let data = deleted_message
                        .data
                        .as_ref()
                        .ok_or(MessageValidationError::NoMessageData)?;
                    match &data.body {
                        Some(Body::VerificationAddAddressBody(body)) => {
                            let new_revoke_events = self.check_and_revoke_primary_address(
                                deleted_message.fid(),
                                body,
                                txn_batch,
                            )?;
                            revoke_events.extend(new_revoke_events);
                        }
                        _ => continue,
                    }
                }
            }
        }
        Ok(revoke_events)
    }

    fn merge_message(
        &self,
        msg: &proto::Message,
        txn_batch: &mut RocksDbTransactionBatch,
        channel_messages_enabled: bool,
    ) -> Result<Vec<proto::HubEvent>, MessageValidationError> {
        let now = std::time::Instant::now();
        let data = msg
            .data
            .as_ref()
            .ok_or(MessageValidationError::NoMessageData)?;
        let mt = MessageType::try_from(data.r#type)
            .or(Err(MessageValidationError::InvalidMessageType(data.r#type)))?;

        let version =
            EngineVersion::version_for(&FarcasterTime::new(data.timestamp as u64), self.network);
        let gasless_enabled = version.is_enabled(ProtocolFeature::GaslessSigners);
        // Version-gated merge decisions (e.g. type-scoped link compaction under
        // ProtocolFeature::BlockLinks) are made inside each store's StoreDef from this context.
        let ctx = MergeContext { version };

        let event = match mt {
            MessageType::CastAdd | MessageType::CastRemove => vec![self
                .stores
                .cast_store
                .merge(msg, txn_batch, &ctx)
                .map_err(|e| MessageValidationError::StoreError(e))?],
            MessageType::LinkAdd | MessageType::LinkRemove | MessageType::LinkCompactState => {
                vec![self
                    .stores
                    .link_store
                    .merge(msg, txn_batch, &ctx)
                    .map_err(|e| MessageValidationError::StoreError(e))?]
            }
            MessageType::ReactionAdd | MessageType::ReactionRemove => vec![self
                .stores
                .reaction_store
                .merge(msg, txn_batch, &ctx)
                .map_err(|e| MessageValidationError::StoreError(e))?],
            MessageType::UserDataAdd => vec![self
                .stores
                .user_data_store
                .merge(msg, txn_batch, &ctx)
                .map_err(|e| MessageValidationError::StoreError(e))?],
            MessageType::VerificationAddEthAddress | MessageType::VerificationRemove => vec![self
                .stores
                .verification_store
                .merge(msg, txn_batch, &ctx)
                .map_err(|e| MessageValidationError::StoreError(e))?],
            MessageType::UsernameProof => {
                let store = &self.stores.username_proof_store;
                vec![store
                    .merge(msg, txn_batch, &ctx)
                    .map_err(|e| MessageValidationError::StoreError(e))?]
            }
            MessageType::LendStorage => {
                let store = &self.stores.storage_lend_store;
                StorageLendStore::merge(store, msg, txn_batch, &ctx)
                    .map_err(|e| MessageValidationError::StoreError(e))?
            }
            MessageType::KeyAdd if gasless_enabled => {
                // ShardEngine reaches `merge_message` for KEY_ADD only via
                // `handle_block_event` (BlockEvent replay) — KEY_ADD always routes to
                // shard 0, so a non-shard-0 ShardEngine never admits one as a user
                // message. Pass `is_replay = true` so `merge_key_add` skips the
                // request_fid IdRegister lookup that's redundant here (shard 0 already
                // validated it) and impossible to honour when request_fid lives on a
                // different user shard than this one.
                vec![crate::storage::store::account::merge_key_add(
                    &self.db,
                    &self.stores.onchain_event_store,
                    msg,
                    txn_batch,
                    true,
                )?]
            }
            MessageType::KeyRemove if gasless_enabled => {
                vec![crate::storage::store::account::merge_key_remove(
                    &self.db,
                    &self.stores.onchain_event_store,
                    msg,
                    txn_batch,
                )?]
            }
            MessageType::ChannelUpdate if channel_messages_enabled => {
                vec![ChannelUpdateStore::merge(
                    &self.stores.channel_update_store,
                    msg,
                    txn_batch,
                    DerivedIndexGate::when_channel_messages_enabled(channel_messages_enabled),
                )?]
            }
            MessageType::ChannelMember if channel_messages_enabled => {
                vec![ChannelMemberStore::merge(
                    &self.stores.channel_member_store,
                    msg,
                    txn_batch,
                    DerivedIndexGate::when_channel_messages_enabled(channel_messages_enabled),
                )?]
            }
            MessageType::ChannelPin if channel_messages_enabled => vec![ChannelPinStore::merge(
                &self.stores.channel_pin_store,
                msg,
                txn_batch,
                DerivedIndexGate::when_channel_messages_enabled(channel_messages_enabled),
            )?],
            MessageType::ChannelModerate if channel_messages_enabled => {
                vec![ChannelModerateStore::merge(
                    &self.stores.channel_moderate_store,
                    msg,
                    txn_batch,
                    DerivedIndexGate::when_channel_messages_enabled(channel_messages_enabled),
                )?]
            }
            unhandled_type => {
                return Err(MessageValidationError::InvalidMessageType(
                    unhandled_type as i32,
                ));
            }
        };
        let elapsed = now.elapsed();
        self.metrics
            .time_with_shard("merge_message_time_us", elapsed.as_micros() as u64);
        Ok(event)
    }

    /// Dual-write a message to the hyper shadow stores.
    ///
    /// Writes to the same RocksDB transaction batch but using Hyper-prefixed
    /// keys. Errors are logged but do not fail the block — hyper is best-effort.
    fn merge_message_hyper(&self, msg: &proto::Message, txn_batch: &mut RocksDbTransactionBatch) {
        if let Some(ref hyper) = self.hyper_stores {
            let data = match msg.data.as_ref() {
                Some(d) => d,
                None => return,
            };
            let mt = match MessageType::try_from(data.r#type) {
                Ok(mt) => mt,
                Err(_) => return,
            };
            // Same version derivation as merge_message so the hyper shadow stores make the
            // same version-gated merge decisions as the canonical stores.
            let version = EngineVersion::version_for(
                &FarcasterTime::new(data.timestamp as u64),
                self.network,
            );
            let ctx = MergeContext { version };
            let result = match mt {
                MessageType::CastAdd | MessageType::CastRemove => {
                    hyper.cast_store.merge(msg, txn_batch, &ctx).map(|_| ())
                }
                MessageType::LinkAdd | MessageType::LinkRemove | MessageType::LinkCompactState => {
                    hyper.link_store.merge(msg, txn_batch, &ctx).map(|_| ())
                }
                MessageType::ReactionAdd | MessageType::ReactionRemove => {
                    hyper.reaction_store.merge(msg, txn_batch, &ctx).map(|_| ())
                }
                MessageType::UserDataAdd => hyper
                    .user_data_store
                    .merge(msg, txn_batch, &ctx)
                    .map(|_| ()),
                MessageType::VerificationAddEthAddress | MessageType::VerificationRemove => hyper
                    .verification_store
                    .merge(msg, txn_batch, &ctx)
                    .map(|_| ()),
                MessageType::UsernameProof => hyper
                    .username_proof_store
                    .merge(msg, txn_batch, &ctx)
                    .map(|_| ()),
                MessageType::LendStorage => {
                    StorageLendStore::merge(&hyper.storage_lend_store, msg, txn_batch, &ctx)
                        .map(|_| ())
                }
                _ => Ok(()),
            };
            if let Err(e) = result {
                self.metrics.count("hyper.merge_failed", 1, vec![]);
                warn!(shard_id = self.shard_id, error = %e, "hyper merge failed");
            }
        }
    }

    fn merge_replayed_verification(
        &self,
        message: &proto::Message,
        txn_batch: &mut RocksDbTransactionBatch,
    ) -> Result<Vec<proto::HubEvent>, MessageValidationError> {
        // With the shard-0 admission timestamp floor, force override differs from plain LWW only
        // for post-activation messages whose embedded timestamps disagree with shard-0 consensus
        // order due to bounded backdating. Pre-activation rows always lose to floored shard-0
        // messages under either rule.
        //
        // The context is derived from the message's own embedded timestamp, exactly as
        // `merge_message` does, so a replayed verification resolves the same version here as it
        // would on the shard that admitted it. Verifications carry no follow index today; the
        // context is threaded so that stays true by construction rather than by omission.
        let ctx = MergeContext {
            version: EngineVersion::version_for(
                &FarcasterTime::new(message.data.as_ref().map_or(0, |data| data.timestamp) as u64),
                self.network,
            ),
        };
        Ok(vec![self
            .stores
            .verification_store
            .merge_force_override(message, txn_batch, &ctx)
            .map_err(MessageValidationError::StoreError)?])
    }

    /// Mirror of [`Self::merge_replayed_verification`] into the hyper shadow stores, so a
    /// shard-0 verification replay resolves the same way in both. Best-effort, like
    /// [`Self::merge_message_hyper`].
    fn merge_replayed_verification_hyper(
        &self,
        message: &proto::Message,
        txn_batch: &mut RocksDbTransactionBatch,
    ) {
        if let Some(ref hyper) = self.hyper_stores {
            let ctx = MergeContext {
                version: EngineVersion::version_for(
                    &FarcasterTime::new(
                        message.data.as_ref().map_or(0, |data| data.timestamp) as u64
                    ),
                    self.network,
                ),
            };
            if let Err(e) = hyper
                .verification_store
                .merge_force_override(message, txn_batch, &ctx)
            {
                self.metrics.count("hyper.merge_failed", 1, vec![]);
                warn!(shard_id = self.shard_id, error = %e, "hyper verification replay failed");
            }
        }
    }

    fn prune_messages(
        &mut self,
        fid: u64,
        msg_type: MessageType,
        txn_batch: &mut RocksDbTransactionBatch,
        version: &EngineVersion,
    ) -> Result<Vec<HubEvent>, EngineError> {
        if self.stores.storage_limits_disabled() {
            return Ok(vec![]);
        }
        let (current_count, max_count) = self
            .stores
            .get_usage(fid, msg_type, txn_batch)
            .map_err(|_| EngineError::UsageCountError)?;

        let events = match msg_type {
            MessageType::CastAdd | MessageType::CastRemove => self
                .stores
                .cast_store
                .prune_messages(fid, current_count, max_count, txn_batch)
                .map_err(|e| EngineError::StoreError(e)),
            MessageType::LinkAdd | MessageType::LinkRemove | MessageType::LinkCompactState => self
                .stores
                .link_store
                .prune_messages(fid, current_count, max_count, txn_batch)
                .map_err(|e| EngineError::StoreError(e)),
            MessageType::ReactionAdd | MessageType::ReactionRemove => self
                .stores
                .reaction_store
                .prune_messages(fid, current_count, max_count, txn_batch)
                .map_err(|e| EngineError::StoreError(e)),
            MessageType::UserDataAdd => self
                .stores
                .user_data_store
                .prune_messages(fid, current_count, max_count, txn_batch)
                .map_err(|e| EngineError::StoreError(e)),
            MessageType::VerificationAddEthAddress | MessageType::VerificationRemove => self
                .stores
                .verification_store
                .prune_messages(fid, current_count, max_count, txn_batch)
                .map_err(|e| EngineError::StoreError(e)),
            MessageType::UsernameProof => {
                // Usernameproof pruning was missing before this version
                if version.is_enabled(ProtocolFeature::EnsValidation) {
                    let store = &self.stores.username_proof_store;
                    store
                        .prune_messages(fid, current_count, max_count, txn_batch)
                        .map_err(|e| EngineError::StoreError(e))
                } else {
                    Ok(vec![])
                }
            }
            MessageType::LendStorage => {
                // Pruning not supported for storage lend messages
                Ok(vec![])
            }
            MessageType::KeyAdd | MessageType::KeyRemove => {
                // Gasless keys are never pruned — they live on shard 0 alongside signer events
                // and must remain available for validation across all shards. Post-NEYN-10580
                // they are not routed to shards 1..N as user messages, but `handle_block_event`
                // replays them onto shard-local DBs, so this arm guards against a future prune
                // path ever being pointed at the replicated records.
                Ok(vec![])
            }
            unhandled_type => {
                return Err(EngineError::UnsupportedMessageType(unhandled_type));
            }
        }?;

        if !events.is_empty() {
            info!(
                fid = fid,
                msg_type = msg_type.into_u8(),
                count = events.len(),
                "Pruned messages"
            );
        }
        Ok(events)
    }

    fn update_trie(
        &mut self,
        ctx: &merkle_trie::Context,
        event: &proto::HubEvent,
        txn_batch: &mut RocksDbTransactionBatch,
    ) -> Result<(), EngineError> {
        let now = std::time::Instant::now();

        self.stores
            .trie
            .update_for_event(ctx, &self.db, event, txn_batch)?;

        let elapsed = now.elapsed();
        self.metrics
            .time_with_shard("update_trie_time_us", elapsed.as_micros() as u64);
        Ok(())
    }

    pub(crate) fn validate_user_message(
        &self,
        message: &proto::Message,
        timestamp: &FarcasterTime,
        version: EngineVersion,
        txn_batch: &mut RocksDbTransactionBatch,
    ) -> Result<(), MessageValidationError> {
        let _fid_encoding = crate::native_registration::FidEncodingScope::or_next(
            &self.stores.native_registration,
            self.shard_id,
            || self.get_confirmed_height().block_number.saturating_add(1),
        );
        let now = std::time::Instant::now();

        // Read-view of the transaction batch. When `DependentMessagesInBulkSubmit` is enabled,
        // validation reads see the caller's in-flight writes (needed for bulk submits where
        // later messages depend on earlier ones). When disabled, reads are isolated against an
        // empty throwaway batch. Writes — specifically the gasless-key `last_used_at` bump
        // below — always land on the real `txn_batch` regardless of this flag: write
        // persistence follows txn commit, not read visibility.
        let empty_txn = RocksDbTransactionBatch::new();
        let read_txn: &RocksDbTransactionBatch =
            if version.is_enabled(ProtocolFeature::DependentMessagesInBulkSubmit) {
                &*txn_batch
            } else {
                &empty_txn
            };

        // Ensure message data is present
        let message_data = message
            .data
            .as_ref()
            .ok_or(MessageValidationError::NoMessageData)?;

        let is_pro_user = self
            .stores
            .is_pro_user(message.fid(), timestamp)
            .map_err(|err| HubError::internal_db_error(&err.to_string()))?;
        validations::message::validate_message(
            message,
            self.network,
            is_pro_user,
            timestamp,
            version,
        )?;

        let falcon_authorized = crate::post_quantum::registry::authenticate(
            &self.db,
            read_txn,
            message,
            version,
            timestamp.to_u64(),
            true,
        )?;
        if crate::post_quantum::is_control(message.msg_type()) {
            return Err(MessageValidationError::InvalidMessageType(
                message_data.r#type,
            ));
        }
        // 1. Check that the user has a custody address
        // If not in the temp cache, fall back to the DB
        if !falcon_authorized {
            self.stores
                .onchain_event_store
                .get_custody_address(message_data.fid, Some(read_txn))
                .map_err(|_| MessageValidationError::MissingFid)?
                .ok_or(MessageValidationError::MissingFid)?;
        }

        // 2. Check that the user has a valid signer.
        //
        // KEY_ADD / KEY_REMOVE are special: they authenticate via a custody EIP-712 signature
        // (and, for self-revocation KEY_REMOVE, via the Ed25519 key being revoked signing
        // itself). The outer `message.signer` on these messages is the Ed25519 key being
        // added or removed — by definition either not yet in the signer store (KEY_ADD) or
        // about to leave it (KEY_REMOVE). Their real authentication happens in the merge
        // path (see `merge_key_add` / `merge_key_remove`), so skip the active-signer check
        // here. This bypass also subsumes the self-revocation `KEY_REMOVE` scope carve-out:
        // `KEY_REMOVE` is explicitly rejected as a scope value (see
        // `validations::key::validate_key_add_scopes`), so a gasless key signing a
        // `KEY_REMOVE` would always fail a scope check — the bypass keeps self-revocation
        // viable for a compromised scoped key.
        let msg_type = MessageType::try_from(message_data.r#type).unwrap_or(MessageType::None);
        let mut gasless_ttl_for_bump: Option<u32> = None;
        let is_key_message = msg_type == MessageType::KeyAdd || msg_type == MessageType::KeyRemove;
        if is_key_message && !version.is_enabled(ProtocolFeature::GaslessSigners) {
            return Err(MessageValidationError::InvalidMessageType(
                message_data.r#type,
            ));
        }
        if !is_key_message && !falcon_authorized {
            let active_key = crate::storage::store::account::get_active_key(
                &self.stores.onchain_event_store,
                &self.db,
                read_txn,
                message_data.fid,
                &message.signer,
            )
            .map_err(|_| MessageValidationError::MissingSigner)?
            .ok_or(MessageValidationError::MissingSigner)?;

            // On-chain signers are grandfathered (scope-free). Gasless signers must have
            // `msg_type` in their declared scope bitmask — O(1) bitwise AND.
            if !active_key.admits(msg_type) {
                return Err(MessageValidationError::GaslessKeyOutOfScope {
                    msg_type: message_data.r#type,
                });
            }

            // Capture the gasless ttl for the sliding-expiry bump that runs after all
            // read-side validation has completed (see step 3 below).
            if let crate::storage::store::account::ActiveKey::Gasless { ttl_seconds, .. } =
                active_key
            {
                // KEY_ADD validation rejects `ttl == 0` for gasless keys
                // (`validate_key_add_body`), so any Gasless variant here has ttl > 0. The
                // explicit guard is defense in depth.
                if ttl_seconds > 0 {
                    gasless_ttl_for_bump = Some(ttl_seconds);
                }
            }
        }

        // Don't allow storage lends to be merged directly without going through shard 0
        if message_data.r#type() == MessageType::LendStorage {
            return Err(MessageValidationError::InvalidMessageType(
                message_data.r#type,
            ));
        }

        // Verifications ordered at V24 and later must enter through shard 0 so quota,
        // consensus ordering, and fan-out all observe the same write. Historical blocks keep
        // their block-derived pre-V24 version, and BlockEvent/replicator replay bypasses this
        // admission function entirely.
        if version.is_enabled(ProtocolFeature::VerificationsOnShardZero)
            && matches!(
                message_data.r#type(),
                MessageType::VerificationAddEthAddress | MessageType::VerificationRemove
            )
        {
            return Err(MessageValidationError::InvalidMessageType(
                message_data.r#type,
            ));
        }

        // Channel state is admitted only on shard 0. Data-shard replica stores are writable solely
        // through gated BlockEvent replay or state-root-verified replication; direct admission
        // remains rejected so every replica merge inherits shard-0 authority and cap provenance.
        if matches!(
            message_data.r#type(),
            MessageType::ChannelUpdate
                | MessageType::ChannelMember
                | MessageType::ChannelPin
                | MessageType::ChannelModerate
        ) {
            return Err(MessageValidationError::InvalidMessageType(
                message_data.r#type,
            ));
        }

        // State-dependent verifications:
        match &message_data.body {
            Some(proto::message_data::Body::UserDataBody(user_data)) => {
                if user_data.r#type == proto::UserDataType::Username as i32 {
                    self.validate_username(message_data.fid, &user_data.value, read_txn)?;
                }
                if user_data.r#type == proto::UserDataType::UserDataPrimaryAddressEthereum as i32 {
                    self.validate_ethereum_address_ownership(
                        message_data.fid,
                        &user_data.value,
                        read_txn,
                    )?;
                }
                if user_data.r#type == proto::UserDataType::UserDataPrimaryAddressSolana as i32 {
                    self.validate_solana_address_ownership(
                        message_data.fid,
                        &user_data.value,
                        read_txn,
                    )?;
                }
            }
            _ => {}
        }

        // 3. Sliding-TTL enforcement for gasless keys (NEYN-10576).
        //
        // Read the stored `last_used_at`, reject if `stored + ttl < current_block_timestamp`,
        // else bump `last_used_at = message_data.timestamp`. A missing entry is a contract
        // violation — `merge_key_add` initializes it on every KEY_ADD — and surfaces as an
        // `internal_error` HubError rather than a user-facing rejection.
        //
        // `message_data.timestamp` is a `u32` (farcaster-epoch seconds, the wire format),
        // and the store widens it to `u64` internally for the comparison. The block clock
        // (`timestamp.to_u64()`) is already farcaster-epoch `u64` — matches the store's
        // `current_block_timestamp: u64` parameter with no cast.
        if let Some(ttl) = gasless_ttl_for_bump {
            let current_block_timestamp = timestamp.to_u64();
            crate::storage::store::account::check_and_bump_last_used_at(
                &self.db,
                txn_batch,
                message_data.fid,
                &message.signer,
                ttl,
                message_data.timestamp,
                current_block_timestamp,
            )?;
        }

        let elapsed = now.elapsed();
        self.metrics
            .time_with_shard("validate_user_message_time_us", elapsed.as_micros() as u64);
        Ok(())
    }

    fn get_username_proof(
        &self,
        name: String,
        txn: &RocksDbTransactionBatch,
    ) -> Result<Option<UserNameProof>, MessageValidationError> {
        // TODO(aditi): The fnames proofs should live in the username proof store.
        if name.ends_with(".eth") {
            let version = EngineVersion::current(self.network);
            let batch_txn = if version.is_enabled(ProtocolFeature::DependentMessagesInBulkSubmit) {
                txn
            } else {
                &RocksDbTransactionBatch::new()
            };
            let proof_message = UsernameProofStore::get_username_proof(
                &self.stores.username_proof_store,
                &name.as_bytes().to_vec(),
                batch_txn,
            )
            .map_err(|e| MessageValidationError::StoreError(e))?;
            match proof_message {
                Some(message) => match message.data {
                    None => Ok(None),
                    Some(message_data) => match message_data.body {
                        Some(body) => match body {
                            proto::message_data::Body::UsernameProofBody(user_name_proof) => {
                                Ok(Some(user_name_proof))
                            }
                            _ => Ok(None),
                        },
                        None => Ok(None),
                    },
                },
                None => Ok(None),
            }
        } else {
            UserDataStore::get_username_proof(&self.stores.user_data_store, txn, name.as_bytes())
                .map_err(|e| MessageValidationError::StoreError(e))
        }
    }

    fn validate_ethereum_address_ownership(
        &self,
        fid: u64,
        address: &str,
        txn_batch: &RocksDbTransactionBatch,
    ) -> Result<(), MessageValidationError> {
        if address.is_empty() {
            return Ok(());
        }
        // Decode Ethereum address into bytes
        let address_instance: Address = Address::from_hex(address)
            .map_err(|_| MessageValidationError::InvalidEthereumAddress)?;
        self.verify_fid_owns_address(
            fid,
            Protocol::Ethereum,
            address_instance.as_ref(),
            txn_batch,
        )?;
        Ok(())
    }

    fn validate_solana_address_ownership(
        &self,
        fid: u64,
        address: &str,
        txn_batch: &RocksDbTransactionBatch,
    ) -> Result<(), MessageValidationError> {
        if address.is_empty() {
            return Ok(());
        }
        // Decode Solana address from base58 to bytes
        let address_bytes = bs58::decode(address)
            .into_vec()
            .map_err(|_| MessageValidationError::InvalidSolanaAddress)?;
        if address_bytes.len() != 32 {
            return Err(MessageValidationError::InvalidSolanaAddress);
        }
        self.verify_fid_owns_address(fid, Protocol::Solana, &address_bytes, txn_batch)?;
        Ok(())
    }

    fn validate_username(
        &self,
        fid: u64,
        name: &str,
        txn: &RocksDbTransactionBatch,
    ) -> Result<(), MessageValidationError> {
        if name.is_empty() {
            // Setting an empty username is allowed, no need to validate the proof
            return Ok(());
        }
        let name = name.to_string();
        // TODO: validate fname string

        let proof = self.get_username_proof(name.clone(), txn)?;
        match proof {
            Some(proof) => {
                if proof.fid != fid {
                    return Err(MessageValidationError::MissingFname);
                }

                if name.ends_with(".eth") {
                    // TODO: Validate ens names
                } else {
                }
            }
            None => {
                return Err(MessageValidationError::MissingFname);
            }
        }
        Ok(())
    }

    /// Replays `shard_chunk`'s transactions against the current state and checks they produce
    /// the header's `shard_root`, without committing. On success the replay is cached, so a
    /// following `commit_shard_chunk` of the same chunk applies it without replaying again.
    /// Whether the chunk's header carries the `transactions_root` its transactions require.
    pub fn transactions_root_matches(&self, shard_chunk: &ShardChunk) -> bool {
        let Some(header) = shard_chunk.header.as_ref() else {
            return false;
        };
        let version = self.version_for(&FarcasterTime::new(header.timestamp));
        header.transactions_root
            == expected_transactions_root(
                &crate::native_registration::transactions_for_root(
                    &shard_chunk.transactions,
                    header.height.is_some_and(|h| {
                        self.stores
                            .native_registration
                            .active(self.shard_id, h.block_number)
                    }),
                ),
                version,
            )
    }

    /// Validate a proposal before voting for it.
    pub fn validate_shard_chunk(&mut self, shard_chunk: &ShardChunk) -> bool {
        if let Some(ahead) = &self.ahead_of_certified_tip {
            warn!(
                shard_id = self.shard_id,
                certified_height = ahead.certified_height,
                "Not endorsing a proposal while committed state runs past the certified tip"
            );
            return false;
        }
        matches!(self.validate_shard_chunk_result(shard_chunk), Ok(()))
    }

    /// Validate a chunk that arrives with a commit certificate (sync). A chunk whose only problem
    /// is a shard-zero block this node has not committed yet is accepted here: the commit path
    /// retains it and applies it once shard zero catches up, and still treats mismatched event
    /// contents and state roots as hard failures.
    pub fn validate_certified_shard_chunk(&mut self, shard_chunk: &ShardChunk) -> bool {
        if self.ahead_of_certified_tip.is_some() {
            return match self.verify_adoptable(shard_chunk) {
                Ok(()) => true,
                Err(err) => {
                    error!(
                        shard_id = self.shard_id,
                        "Certified chunk does not prove the state past the tip: {}", err
                    );
                    false
                }
            };
        }
        match self.validate_shard_chunk_result(shard_chunk) {
            Ok(()) => true,
            Err(EngineError::MissingForkBlockEvent {
                seqnum,
                block_number,
            }) if self.shard_zero_height().is_ok_and(|h| h < block_number) => {
                info!(
                    shard_id = self.shard_id,
                    seqnum,
                    shard_zero_height_needed = block_number,
                    "Deferring a certified chunk to commit until shard zero has its events"
                );
                true
            }
            Err(_) => false,
        }
    }

    fn validate_shard_chunk_result(&mut self, shard_chunk: &ShardChunk) -> Result<(), EngineError> {
        let malformed = |reason: &str| Err(EngineError::MalformedCertifiedChunk(reason.into()));
        let Some(header) = shard_chunk.header.as_ref() else {
            return malformed("missing header");
        };
        let Some(height) = header.height else {
            return malformed("missing height");
        };
        if !self.transactions_root_matches(shard_chunk) {
            error!(
                shard = height.shard_index,
                height = height.block_number,
                "Shard chunk transactions do not match its header"
            );
            return malformed("transactions do not match the header");
        }
        let timestamp = FarcasterTime::new(header.timestamp);
        // TODO(aditi): Something seems wrong here. The proposer shouldn't need to provide [events] and [max_block_event_seqnum] becuase those are derived from [transactions]. We probably need a different type for this. We're providing empty values here because the engine needs to compute them.
        let state = ShardStateChange {
            shard_id: height.shard_index,
            version: self.version_for(&timestamp),
            timestamp,
            new_state_root: header.shard_root.clone(),
            transactions: shard_chunk.transactions.clone(),
            events: vec![],
            max_block_event_seqnum: 0,
        };
        self.validate_state_change_result(&state, height)
    }

    pub fn validate_state_change(
        &mut self,
        shard_state_change: &ShardStateChange,
        height: Height,
    ) -> bool {
        self.validate_state_change_result(shard_state_change, height)
            .is_ok()
    }

    fn validate_state_change_result(
        &mut self,
        shard_state_change: &ShardStateChange,
        height: Height,
    ) -> Result<(), EngineError> {
        let mut txn = RocksDbTransactionBatch::new();

        let now = std::time::Instant::now();
        let transactions = &shard_state_change.transactions;
        let shard_root = &shard_state_change.new_state_root;
        // We ignore the events here, we don't know what they are yet. If state roots match, the events should match

        let mut result = Ok(());

        let count_fn = self.metrics.make_count_fn();
        let count_callback = move |read_count: (u64, u64)| {
            count_fn("trie.db_get_count.total", read_count.0, vec![]);
            count_fn("trie.db_get_count.for_validate", read_count.0, vec![]);
            count_fn("trie.mem_get_count.total", read_count.1, vec![]);
            count_fn("trie.mem_get_count.for_validate", read_count.1, vec![]);
        };

        self.stores
            .event_handler
            .set_current_height(height.block_number);

        let proposal_result = self.replay_proposal(
            &merkle_trie::Context::with_callback(count_callback),
            &mut txn,
            transactions,
            shard_root,
            ProposalSource::Validate,
            shard_state_change.version,
            &shard_state_change.timestamp,
            height,
        );

        match proposal_result {
            Err(err) => {
                error!(
                    shard = height.shard_index,
                    height = height.block_number,
                    "State change validation failed: {}",
                    err
                );
                result = Err(err);
            }
            Ok((events, max_block_event_seqnum)) => {
                let block_events_hash =
                    Self::compute_block_events_hash(&shard_state_change.transactions);
                let transactions_hash = shard_transactions_hash(&shard_state_change.transactions);

                self.pending_txn = Some(CachedTransaction {
                    shard_root: shard_root.clone(),
                    txn,
                    events,
                    max_block_event_seqnum,
                    block_events_hash,
                    transactions_hash,
                });
            }
        }

        self.stores.trie.reload(&self.db).unwrap();
        let elapsed = now.elapsed();
        self.metrics
            .time_with_shard("validate_time", elapsed.as_millis() as u64);

        if result.is_ok() {
            self.metrics.count("validate.true", 1, vec![]);
            self.metrics.count("validate.false", 0, vec![]);
        } else {
            self.metrics.count("validate.false", 1, vec![]);
            self.metrics.count("validate.true", 0, vec![]);
        }

        result
    }

    fn compute_event_counts_by_type(events: &Vec<HubEvent>) -> HashMap<i32, u64> {
        let mut counts_by_type = HashMap::new();
        for event in events {
            let count = counts_by_type.get(&event.r#type).unwrap_or(&0);
            counts_by_type.insert(event.r#type, count + 1);
        }
        counts_by_type
    }
    /// Commit one height: the chunk, its timestamp index, the state it produced, its hub events
    /// and the applied-event cursor go into a single RocksDB transaction. Nothing is published
    /// (hub events, post-commit hooks) unless that transaction commits.
    pub async fn commit_and_emit_events(
        &mut self,
        shard_chunk: &ShardChunk,
        mut events: Vec<HubEvent>,
        max_block_event_seqnum: u64,
        mut txn: RocksDbTransactionBatch,
    ) -> Result<(), EngineError> {
        let header = shard_chunk.header.as_ref().unwrap();
        let height = header.height.as_ref().unwrap();
        let mut event_counts_by_type = Self::compute_event_counts_by_type(&events);
        event_counts_by_type.insert(HubEventType::BlockConfirmed as i32, 1);
        let mut block_confirmed = HubEvent::new_event(
            proto::HubEventType::BlockConfirmed,
            proto::hub_event::Body::BlockConfirmedBody(proto::BlockConfirmedBody {
                block_number: height.block_number,
                shard_index: height.shard_index,
                timestamp: header.timestamp,
                block_hash: shard_chunk.hash.clone(),
                total_events: (events.len() + 1) as u64, // +1 for BLOCK_CONFIRMED itself
                event_counts_by_type,
                max_block_event_seqnum,
            }),
        );
        let _block_confirmed_id = self
            .stores
            .event_handler
            .commit_transaction(&mut txn, &mut block_confirmed)
            .unwrap();
        events.insert(0, block_confirmed);

        self.stores
            .shard_store
            .put_shard_chunk_in_txn(shard_chunk, &mut txn)
            .map_err(|err| EngineError::CommitPersistError(err.to_string()))?;
        node_local_state::LocalStateStore::put_commit_cursor(
            &mut txn,
            self.shard_id,
            node_local_state::CommitCursor {
                height: height.block_number,
                block_event_seqnum: max_block_event_seqnum,
            },
        );
        node_local_state::LocalStateStore::delete_pending_certified_chunk(&mut txn, self.shard_id);

        self.metrics
            .gauge("block_event_seqnum", max_block_event_seqnum);
        // Per-block HubEvent total (BlockConfirmed already inserted above, so this is
        // the full count). The block-scoped id sequence caps at 2^SEQUENCE_BITS
        // (16384); watching this gauge's headroom against that ceiling is the early
        // warning for aggregate hint fan-out before it trips the id generator.
        self.metrics
            .gauge("block_hub_event_total", events.len() as u64);

        _ = self.emit_commit_metrics(&shard_chunk, &events);

        let now = std::time::Instant::now();
        if let Err(err) = self.db.commit(txn) {
            // Nothing landed. Drop the staged trie changes so the engine stays at the old tip.
            self.stores.trie.reload(&self.db)?;
            return Err(EngineError::CommitPersistError(err.to_string()));
        }
        self.stores.trie.reload(&self.db)?;
        for mut event in events {
            event.timestamp = header.timestamp;
            let _ = self.senders.events_tx.send(event);
        }
        let elapsed = now.elapsed();
        self.metrics
            .time_with_shard("commit_time", elapsed.as_millis() as u64);
        self.post_commit(shard_chunk.header.as_ref().unwrap().clone())
            .await;
        Ok(())
    }

    fn emit_commit_metrics(
        &mut self,
        shard_chunk: &&ShardChunk,
        events: &Vec<HubEvent>,
    ) -> Result<(), EngineError> {
        self.metrics.count("commit.invoked", 1, vec![]);

        let block_number = &shard_chunk
            .header
            .as_ref()
            .unwrap()
            .height
            .unwrap()
            .block_number;

        self.metrics.gauge("block_height", *block_number);
        let block_timestamp = shard_chunk.header.as_ref().unwrap().timestamp;
        self.metrics.gauge(
            "block_delay_seconds",
            FarcasterTime::current().to_u64() - block_timestamp,
        );

        let trie_size = self.stores.trie.items()?;
        self.metrics.gauge("trie.num_items", trie_size as u64);

        self.metrics
            .publish_transaction_counts(&shard_chunk.transactions, ProposalSource::Commit);

        for event in events {
            self.metrics.count(
                "commit.emitted_event",
                1,
                vec![("event_type", &event.r#type.to_string())],
            );
            if event.r#type() == HubEventType::MergeMessage {
                match &event.body {
                    Some(hub_event::Body::MergeMessageBody(body)) => {
                        if let Some(message) = &body.message {
                            let mut tags =
                                vec![("message_type", (message.msg_type() as i32).to_string())];

                            // Try to get the request_fid from the signer metadata
                            if let Ok(Some(signer_event)) = self
                                .stores
                                .onchain_event_store
                                .get_active_signer(message.fid(), message.signer.clone(), None)
                            {
                                if let Some(proto::on_chain_event::Body::SignerEventBody(
                                    signer_body,
                                )) = &signer_event.body
                                {
                                    if let Some(request_fid) =
                                        onchain_events::get_request_fid_from_signer_event(
                                            &signer_body,
                                        )
                                    {
                                        let signer_name =
                                            onchain_events::map_signer_fid_to_name(request_fid);
                                        tags.push(("signer_app", signer_name.to_string()));
                                    }
                                }
                            }

                            self.metrics.count(
                                "commit.merged_message",
                                1,
                                tags.iter().map(|(k, v)| (*k, v.as_str())).collect(),
                            )
                        }
                    }
                    _ => {}
                }
            }
        }

        Ok(())
    }

    async fn post_commit(&mut self, header: proto::ShardHeader) {
        match &mut self.post_commit_tx {
            None => return,
            Some(tx) => {
                let now = std::time::Instant::now();

                // Attempt to send the post commit message and wait for a response,
                // but don't block indefinitely in case the receiver is not ready, unavailable,
                // or too slow.

                let (oneshot_tx, oneshot_rx) = oneshot::channel();
                let send_future = tx.send(PostCommitMessage {
                    shard_id: self.shard_id,
                    header: header,
                    channel: oneshot_tx,
                });

                if let Err(err) =
                    tokio::time::timeout(Duration::from_millis(200), send_future).await
                {
                    error!("Post commit hook send failed: {}", err);
                    return;
                }

                // Attempt to wait for the receiver to process the message, but don't block
                // indefinitely in case the receiver is not ready or available.
                match tokio::time::timeout(Duration::from_millis(200), oneshot_rx).await {
                    Ok(Ok(_)) => {} // success
                    Ok(Err(err)) => error!("Post commit hook failed: {}", err),
                    Err(err) => error!("Post commit hook receive failed: {}", err),
                }

                let elapsed = now.elapsed();
                self.metrics
                    .time_with_shard("post_commit_time", elapsed.as_millis() as u64);
            }
        }
    }

    fn compute_block_events_hash(transactions: &[Transaction]) -> Vec<u8> {
        let block_events: Vec<_> = transactions
            .iter()
            .flat_map(|txn| &txn.system_messages)
            .filter_map(|msg| msg.block_event.as_ref())
            .collect();

        if block_events.is_empty() {
            vec![]
        } else {
            let mut events_hasher = blake3::Hasher::new();
            for event in block_events.iter() {
                events_hasher.update(&event.hash);
            }
            events_hasher.finalize().as_bytes().to_vec()
        }
    }

    fn is_cached_txn_valid(
        &self,
        cached_txn: &CachedTransaction,
        shard_root: &[u8],
        transactions: &[Transaction],
    ) -> bool {
        // Check if shard roots match
        if &cached_txn.shard_root != shard_root {
            error!(
                shard_id = self.shard_id,
                cached_shard_root = hex::encode(&cached_txn.shard_root),
                commit_shard_root = hex::encode(shard_root),
                "Cached shard root mismatch"
            );
            self.metrics.count(
                "commit.cache_miss",
                1,
                vec![("reason", "shard_root_mismatch")],
            );
            return false;
        }

        // TODO(aditi): Ideally we would handle this by putting max block event seqnum in the block header but this requires a protocol upgrade.
        // Compute block events hash from transactions and compare with cached hash
        let computed_hash = Self::compute_block_events_hash(transactions);
        if computed_hash != cached_txn.block_events_hash {
            error!(
                shard_id = self.shard_id,
                cached_block_events_hash = hex::encode(&cached_txn.block_events_hash),
                computed_block_events_hash = hex::encode(&computed_hash),
                "Cached block events hash mismatch"
            );
            self.metrics.count(
                "commit.cache_miss",
                1,
                vec![("reason", "block_events_hash_mismatch")],
            );
            return false;
        }

        // Reuse the cached txn only for the exact transactions it was built from.
        let computed_hash = shard_transactions_hash(transactions);
        if computed_hash != cached_txn.transactions_hash {
            error!(
                shard_id = self.shard_id,
                cached_transactions_hash = hex::encode(&cached_txn.transactions_hash),
                computed_transactions_hash = hex::encode(&computed_hash),
                "Cached transactions hash mismatch"
            );
            self.metrics.count(
                "commit.cache_miss",
                1,
                vec![("reason", "transactions_hash_mismatch")],
            );
            return false;
        }

        true
    }

    /// Highest shard-zero block whose post-fork events `shard_chunk` consumes, if any.
    fn shard_zero_height_needed(shard_chunk: &ShardChunk) -> Option<u64> {
        Self::fork_events_in(&shard_chunk.transactions)
            .map(|event| event.block_number())
            .max()
    }

    /// Post-fork shard-zero events carried by `transactions`, in seqnum order.
    fn fork_events_in(transactions: &[Transaction]) -> impl Iterator<Item = &BlockEvent> {
        transactions
            .iter()
            .flat_map(|txn| &txn.system_messages)
            .filter_map(|msg| msg.block_event.as_ref())
            .filter(|event| event.seqnum() > crate::native_registration::FORK_EVENT_BASE)
            .sorted_by_key(|event| event.seqnum())
    }

    /// Highest block shard zero has committed on this node. Shard zero commits a block's events
    /// in the same transaction as the block, so every event of every block at or below this
    /// height is readable from its log.
    fn shard_zero_height(&self) -> Result<u64, EngineError> {
        let authority =
            self.stores.native_authority.as_ref().ok_or_else(|| {
                HubError::invalid_internal_state("fork event authority unavailable")
            })?;
        crate::storage::store::block::BlockStore::new(authority.clone())
            .max_block_number()
            .map_err(|err| HubError::internal_db_error(&err.to_string()).into())
    }

    /// Wait, without a deadline, until shard zero has committed `needed`. Shard zero syncs on its
    /// own actor; this only polls its committed height. Elapsed time is reported for alerting.
    async fn wait_for_shard_zero_height(
        &self,
        height: u64,
        needed: u64,
        waiting_since_unix_seconds: u64,
    ) -> Result<(), EngineError> {
        let mut next_alert = tokio::time::Instant::now() + SHARD_ZERO_DEPENDENCY_ALERT_INTERVAL;
        loop {
            let shard_zero_height = self.shard_zero_height()?;
            if shard_zero_height >= needed {
                self.metrics.gauge("commit.shard_zero_wait_seconds", 0);
                return Ok(());
            }
            if tokio::time::Instant::now() >= next_alert {
                let waited = unix_seconds_now().saturating_sub(waiting_since_unix_seconds);
                self.metrics.gauge("commit.shard_zero_wait_seconds", waited);
                warn!(
                    shard_id = self.shard_id,
                    height,
                    shard_zero_height,
                    shard_zero_height_needed = needed,
                    waited_seconds = waited,
                    "Certified chunk is still waiting for shard zero"
                );
                next_alert += SHARD_ZERO_DEPENDENCY_ALERT_INTERVAL;
            }
            tokio::time::sleep(SHARD_ZERO_DEPENDENCY_POLL_INTERVAL).await;
        }
    }

    /// Apply a decided chunk on the consensus path. Hard failures (an event whose contents differ
    /// from shard zero's, a state root the transactions do not reproduce, a database that
    /// disagrees with certified history) stop the shard. A missing shard-zero dependency does not:
    /// the chunk is retained and applied once shard zero has the events it names.
    pub async fn commit_shard_chunk(&mut self, shard_chunk: &ShardChunk) {
        if let Err(err) = self.commit_certified_shard_chunk(shard_chunk).await {
            let block_number = shard_chunk
                .header
                .as_ref()
                .and_then(|header| header.height)
                .map_or(0, |height| height.block_number);
            // Persist before panicking. The panic below is caught by
            // ractor, which stops the ReadHost actor but leaves the
            // process up and unsupervised — so this `error!` is the only
            // statement of the cause, and it scrolls out of the log while
            // the shard stays dead and `read_sync` emits SendErr forever.
            // The record is what an operator can still read afterwards.
            node_local_state::LocalStateStore::record_shard_halt(
                &self.db,
                self.shard_id,
                block_number,
                &err.to_string(),
            );
            error!("State change commit failed: {}", err);
            panic!("State change commit failed: {}", err);
        }
    }

    /// Apply a certified chunk: one whose header carries a valid commit certificate. Returns an
    /// error only for hard failures; it waits out missing shard-zero dependencies instead.
    pub async fn commit_certified_shard_chunk(
        &mut self,
        shard_chunk: &ShardChunk,
    ) -> Result<(), EngineError> {
        let header = shard_chunk
            .header
            .as_ref()
            .ok_or_else(|| EngineError::MalformedCertifiedChunk("missing header".into()))?;
        let height = header
            .height
            .ok_or_else(|| EngineError::MalformedCertifiedChunk("missing height".into()))?;
        // The certificate signs only the header; the transactions are bound to it through the
        // transactions root. Check that before keeping the body around or waiting on it.
        if !self.transactions_root_matches(shard_chunk) {
            return Err(EngineError::MalformedCertifiedChunk(
                "transactions do not match the header".into(),
            ));
        }
        let confirmed = self.get_confirmed_height().block_number;
        if self.get_last_shard_chunk().is_some() && height.block_number != confirmed + 1 {
            return Err(EngineError::MalformedCertifiedChunk(format!(
                "height {} does not follow the committed tip {}",
                height.block_number, confirmed
            )));
        }

        if self.ahead_of_certified_tip.is_some() {
            self.adopt_certified_chunk(shard_chunk).await?;
            self.clear_stale_halt_record();
            return Ok(());
        }

        let shard_root = &header.shard_root;
        let transactions = &shard_chunk.transactions;

        let mut applied_cached_txn = false;
        if let Some(cached_txn) = self.pending_txn.clone() {
            if self.is_cached_txn_valid(&cached_txn, shard_root, transactions) {
                applied_cached_txn = true;
                self.metrics.count("commit.cache_hit", 1, vec![]);
                self.commit_and_emit_events(
                    shard_chunk,
                    cached_txn.events,
                    cached_txn.max_block_event_seqnum,
                    cached_txn.txn,
                )
                .await?;
            }
        } else {
            // is_cached_txn_valid emits its own miss metric when pending_txn
            // exists but doesn't match. This branch covers the other case:
            // there was never a prevalidated proposal for this value on this
            // node (e.g. this node wasn't the proposer and didn't see the
            // propose round that decided).
            self.metrics
                .count("commit.cache_miss", 1, vec![("reason", "no_pending_txn")]);
        }

        if !applied_cached_txn {
            if !self.is_read_only() {
                warn!(
                    shard_id = self.shard_id,
                    shard_root = hex::encode(shard_root),
                    "No valid cached transaction to apply. Replaying proposal"
                );
            }
            let block_number = height.block_number;
            let version = self.version_for(&FarcasterTime::new(header.timestamp));

            loop {
                self.stores.event_handler.set_current_height(block_number);
                let mut txn = RocksDbTransactionBatch::new();
                let count_fn = self.metrics.make_count_fn();
                let count_callback = move |read_count: (u64, u64)| {
                    count_fn("trie.db_get_count.total", read_count.0, vec![]);
                    count_fn("trie.mem_get_count.total", read_count.1, vec![]);
                    count_fn("trie.db_get_count.for_commit", read_count.0, vec![]);
                    count_fn("trie.mem_get_count.for_commit", read_count.1, vec![]);
                };
                let result = self.replay_proposal(
                    &merkle_trie::Context::with_callback(count_callback),
                    &mut txn,
                    transactions,
                    shard_root,
                    ProposalSource::Commit,
                    version,
                    &FarcasterTime::new(header.timestamp),
                    height,
                );
                let (seqnum, dependency_height) = match result {
                    Ok((events, max_block_event_seqnum)) => {
                        self.commit_and_emit_events(
                            shard_chunk,
                            events,
                            max_block_event_seqnum,
                            txn,
                        )
                        .await?;
                        break;
                    }
                    Err(EngineError::MissingForkBlockEvent {
                        seqnum,
                        block_number,
                    }) => (seqnum, block_number),
                    Err(err) => {
                        // A failed replay may have staged writes in the in-memory trie.
                        self.stores.trie.reload(&self.db)?;
                        return Err(err);
                    }
                };
                // A failed replay may have staged writes in the in-memory trie.
                self.stores.trie.reload(&self.db)?;
                if self.shard_zero_height()? >= dependency_height {
                    // Shard zero has committed the block the chunk names, and the event is not
                    // in it. Waiting cannot change that.
                    return Err(EngineError::ForkBlockEventAbsent {
                        seqnum,
                        block_number: dependency_height,
                    });
                }
                let needed = Self::shard_zero_height_needed(shard_chunk)
                    .unwrap_or(dependency_height)
                    .max(dependency_height);
                let pending = self.retain_pending_certified_chunk(shard_chunk, needed)?;
                warn!(
                    shard_id = self.shard_id,
                    height = block_number,
                    seqnum,
                    shard_zero_height_needed = needed,
                    "Certified chunk needs a shard-zero block this node has not committed; retained it and waiting"
                );
                self.wait_for_shard_zero_height(
                    block_number,
                    needed,
                    pending.waiting_since_unix_seconds,
                )
                .await?;
            }
        }

        self.clear_stale_halt_record();
        Ok(())
    }

    /// Durably keep a certified chunk this node cannot apply yet, so the same chunk is retried
    /// after a restart. Keeps the original wait start when the chunk is already retained.
    fn retain_pending_certified_chunk(
        &self,
        shard_chunk: &ShardChunk,
        shard_zero_height: u64,
    ) -> Result<node_local_state::PendingCertifiedChunk, EngineError> {
        let existing = node_local_state::LocalStateStore::read_pending_certified_chunk(
            &self.db,
            self.shard_id,
        )
        .map_err(|err| EngineError::CommitPersistError(err.to_string()))?;
        let waiting_since_unix_seconds = match existing {
            Some(existing) if existing.chunk == *shard_chunk => existing.waiting_since_unix_seconds,
            _ => unix_seconds_now(),
        };
        let pending = node_local_state::PendingCertifiedChunk {
            chunk: shard_chunk.clone(),
            shard_zero_height,
            waiting_since_unix_seconds,
        };
        node_local_state::LocalStateStore::put_pending_certified_chunk(
            &self.db,
            self.shard_id,
            &pending,
        )
        .map_err(|err| EngineError::CommitPersistError(err.to_string()))?;
        Ok(pending)
    }

    /// The certified chunk retained by an earlier run, if it is the next height to apply.
    pub fn pending_certified_chunk(&self) -> Option<ShardChunk> {
        let pending = node_local_state::LocalStateStore::read_pending_certified_chunk(
            &self.db,
            self.shard_id,
        )
        .ok()??;
        let height = pending.chunk.header.as_ref()?.height?.block_number;
        (height == self.get_confirmed_height().block_number + 1).then_some(pending.chunk)
    }

    /// Apply the certified chunk an earlier run retained, waiting for its shard-zero dependency
    /// as long as needed. Returns whether a chunk was applied.
    pub async fn resume_pending_certified_chunk(&mut self) -> Result<bool, EngineError> {
        let Some(chunk) = self.pending_certified_chunk() else {
            return Ok(false);
        };
        info!(
            shard_id = self.shard_id,
            height = chunk
                .header
                .as_ref()
                .and_then(|h| h.height)
                .map_or(0, |h| h.block_number),
            "Resuming a certified chunk retained before restart"
        );
        self.commit_certified_shard_chunk(&chunk).await?;
        Ok(true)
    }

    /// A commit got through, so any halt on record belongs to a previous run and has been
    /// resolved. Clearing it keeps the status endpoint from reporting a shard as dead after it
    /// recovered. Once per process.
    fn clear_stale_halt_record(&mut self) {
        if !self.halt_record_checked {
            self.halt_record_checked = true;
            if node_local_state::LocalStateStore::read_shard_halt(&self.db, self.shard_id).is_some()
            {
                warn!(
                    shard_id = self.shard_id,
                    "Clearing a halt recorded by a previous run; this shard is committing again"
                );
                node_local_state::LocalStateStore::clear_shard_halt(&self.db, self.shard_id);
            }
        }
    }

    /// Whether the engine may endorse new values (propose, or vote for a proposal). False while
    /// the database holds state the certified history has not accounted for.
    pub fn can_sign_new_values(&self) -> bool {
        self.ahead_of_certified_tip.is_none()
    }

    pub fn ahead_of_certified_tip(&self) -> Option<&AheadOfCertifiedTip> {
        self.ahead_of_certified_tip.as_ref()
    }

    /// Last post-fork event consumed by certified history up to and including `tip_height`, read
    /// from the stored chunks. `Ok(None)` means retained history ends before it says.
    fn certified_fork_seqnum(&self, tip_height: u64) -> Result<Option<u64>, EngineError> {
        let base = crate::native_registration::FORK_EVENT_BASE;
        let Some(activation) = self
            .stores
            .native_registration
            .activation_heights
            .get(&self.shard_id.to_string())
            .copied()
        else {
            return Ok(Some(base));
        };
        let mut height = tip_height;
        loop {
            if height < activation {
                return Ok(Some(base));
            }
            let chunk = self
                .stores
                .shard_store
                .get_chunk_by_height(height)
                .map_err(|err| HubError::internal_db_error(&err.to_string()))?;
            let Some(chunk) = chunk else {
                return Ok(None);
            };
            if let Some(last) = Self::fork_events_in(&chunk.transactions)
                .map(|event| event.seqnum())
                .max()
            {
                return Ok(Some(last));
            }
            if height == 0 {
                return Ok(Some(base));
            }
            height -= 1;
        }
    }

    /// Check the committed state against certified history. Run on startup (which includes right
    /// after a snapshot restore) before this shard signs anything.
    ///
    /// The cursor is the last block-event seqnum the shard has applied. Certified history fixes
    /// what it must be: each certified chunk consumes post-fork events consecutively, so the tip's
    /// value is the last post-fork event in the newest chunk that carries one. A database whose
    /// cursor or state root runs past that holds a commit whose chunk never landed. Its effects
    /// (for example a storage lend) are already applied, so rewriting the cursor back would apply
    /// them twice; instead the engine refuses to sign until the next certified chunk proves the
    /// state (see `adopt_certified_chunk`). A cursor behind certified history cannot be repaired
    /// here.
    pub fn check_committed_state(&mut self) -> Result<CommittedStateCheck, EngineError> {
        self.ahead_of_certified_tip = None;
        let Some(tip) = self.get_last_shard_chunk() else {
            return Ok(CommittedStateCheck::Consistent);
        };
        let tip_header = tip.header.as_ref().ok_or_else(|| {
            EngineError::MalformedCertifiedChunk("stored tip has no header".into())
        })?;
        let tip_height = tip_header
            .height
            .ok_or_else(|| EngineError::MalformedCertifiedChunk("stored tip has no height".into()))?
            .block_number;
        let base = crate::native_registration::FORK_EVENT_BASE;
        let local_seqnum = self.stores.block_event_store.max_seqnum()?;
        let local_fork_seqnum = local_seqnum.max(base);
        let state_matches_tip = self.stores.trie.root_hash()? == tip_header.shard_root;

        let cursor = node_local_state::LocalStateStore::read_commit_cursor(&self.db, self.shard_id)
            .map_err(|err| EngineError::CommitPersistError(err.to_string()))?;
        let certified_fork_seqnum = match cursor {
            Some(cursor) if cursor.height == tip_height => {
                Some(cursor.block_event_seqnum.max(base))
            }
            Some(cursor) => {
                return Err(EngineError::CommittedStateDiverged(format!(
                    "commit cursor is at height {} but the stored tip is {}",
                    cursor.height, tip_height
                )))
            }
            None => self.certified_fork_seqnum(tip_height)?,
        };

        let Some(certified_fork_seqnum) = certified_fork_seqnum else {
            let reason = format!(
                "retained history below tip {tip_height} has no post-fork event to check cursor {local_seqnum} against; if this shard was bootstrapped by replication, restore it from a snapshot (docs/snapshots.md)"
            );
            warn!(shard_id = self.shard_id, "{reason}");
            return Ok(CommittedStateCheck::Unverifiable { reason });
        };

        if local_fork_seqnum < certified_fork_seqnum {
            if !state_matches_tip {
                return Err(EngineError::CommittedStateDiverged(format!(
                    "applied event cursor {local_fork_seqnum} is behind certified history ({certified_fork_seqnum} at height {tip_height}); restore this shard from a snapshot"
                )));
            }
            // The state is the certified tip's (replication bootstrap writes state and the tip
            // chunk but not this shard's event rows), so those events' effects are already in
            // it. Record them from the certified shard-zero log without applying them again.
            self.record_events_proven_by_state(&tip, local_fork_seqnum, certified_fork_seqnum)?;
            return Ok(CommittedStateCheck::Consistent);
        }
        if local_fork_seqnum == certified_fork_seqnum && state_matches_tip {
            if cursor.is_none() {
                // First start on a database from before the cursor existed: record the value
                // certified history just confirmed.
                let mut txn = RocksDbTransactionBatch::new();
                node_local_state::LocalStateStore::put_commit_cursor(
                    &mut txn,
                    self.shard_id,
                    node_local_state::CommitCursor {
                        height: tip_height,
                        block_event_seqnum: local_seqnum,
                    },
                );
                self.db
                    .commit(txn)
                    .map_err(|err| EngineError::CommitPersistError(err.to_string()))?;
            }
            return Ok(CommittedStateCheck::Consistent);
        }

        let ahead = AheadOfCertifiedTip {
            certified_height: tip_height,
            certified_fork_seqnum,
            local_fork_seqnum,
        };
        error!(
            shard_id = self.shard_id,
            certified_height = tip_height,
            certified_fork_seqnum,
            local_fork_seqnum,
            state_matches_tip,
            "Committed state runs past the certified tip; not signing until the next certified chunk proves it"
        );
        self.ahead_of_certified_tip = Some(ahead.clone());
        Ok(CommittedStateCheck::AheadOfCertifiedTip(ahead))
    }

    /// Write the event rows `(from, through]` and the cursor for a database whose state root
    /// already equals the certified tip's. Each row comes from the certified shard-zero log and
    /// must match the copy the tip chunk carries, if it carries one. Nothing is applied.
    fn record_events_proven_by_state(
        &mut self,
        tip: &ShardChunk,
        from: u64,
        through: u64,
    ) -> Result<(), EngineError> {
        let tip_height = tip.header.as_ref().unwrap().height.unwrap().block_number;
        let authority =
            self.stores.native_authority.as_ref().ok_or_else(|| {
                HubError::invalid_internal_state("fork event authority unavailable")
            })?;
        let log = crate::storage::store::account::BlockEventStore::new(authority.clone());
        let in_tip: HashMap<u64, &BlockEvent> = Self::fork_events_in(&tip.transactions)
            .map(|event| (event.seqnum(), event))
            .collect();
        let mut txn = RocksDbTransactionBatch::new();
        for seqnum in from + 1..=through {
            let event = log.get_block_event_by_seqnum(seqnum)?.ok_or_else(|| {
                EngineError::CommittedStateDiverged(format!(
                    "certified history consumed event {seqnum}, which shard zero has not committed on this node; let shard zero sync, then restart"
                ))
            })?;
            if in_tip
                .get(&seqnum)
                .is_some_and(|carried| **carried != event)
            {
                return Err(EngineError::CommittedStateDiverged(format!(
                    "event {seqnum} in the certified tip differs from shard zero's log"
                )));
            }
            self.stores
                .block_event_store
                .put_block_event(&event, &mut txn)?;
        }
        node_local_state::LocalStateStore::put_commit_cursor(
            &mut txn,
            self.shard_id,
            node_local_state::CommitCursor {
                height: tip_height,
                block_event_seqnum: through,
            },
        );
        self.db
            .commit(txn)
            .map_err(|err| EngineError::CommitPersistError(err.to_string()))?;
        warn!(
            shard_id = self.shard_id,
            tip_height, from, through, "Recorded event rows the certified state already reflects"
        );
        Ok(())
    }

    /// Whether `shard_chunk`, the next certified height, accounts for exactly the state this
    /// database holds past its tip: the state root must equal the chunk's, and the chunk's
    /// post-fork events must be exactly the ones applied past the certified cursor, byte for byte.
    fn verify_adoptable(&self, shard_chunk: &ShardChunk) -> Result<(), EngineError> {
        let ahead = self
            .ahead_of_certified_tip
            .as_ref()
            .ok_or_else(|| HubError::invalid_internal_state("no state to adopt"))?;
        let header = shard_chunk
            .header
            .as_ref()
            .ok_or_else(|| EngineError::MalformedCertifiedChunk("missing header".into()))?;
        let height = header
            .height
            .ok_or_else(|| EngineError::MalformedCertifiedChunk("missing height".into()))?
            .block_number;
        if height != ahead.certified_height + 1 {
            return Err(EngineError::CommittedStateDiverged(format!(
                "expected certified height {} to account for the state past the tip, got {}",
                ahead.certified_height + 1,
                height
            )));
        }
        if self.stores.trie.root_hash()? != header.shard_root {
            return Err(EngineError::CommittedStateDiverged(format!(
                "state past tip {} is not the state certified at height {}; restore this shard from a snapshot",
                ahead.certified_height, height
            )));
        }
        let mut expected = ahead.certified_fork_seqnum;
        for event in Self::fork_events_in(&shard_chunk.transactions) {
            expected += 1;
            let applied = self
                .stores
                .block_event_store
                .get_block_event_by_seqnum(event.seqnum())?;
            if event.seqnum() != expected || applied.as_ref() != Some(event) {
                return Err(EngineError::CommittedStateDiverged(format!(
                    "certified height {height} consumes event {} but this database applied {}",
                    event.seqnum(),
                    applied.map_or("nothing there".to_string(), |e| format!(
                        "event {}",
                        e.seqnum()
                    ))
                )));
            }
        }
        if expected != ahead.local_fork_seqnum {
            return Err(EngineError::CommittedStateDiverged(format!(
                "certified height {height} consumes events through {expected} but this database applied through {}; restore this shard from a snapshot",
                ahead.local_fork_seqnum
            )));
        }
        Ok(())
    }

    /// Record the next certified chunk over state that already reflects it, without applying its
    /// transactions again. The chunk, its index and the cursor commit together.
    async fn adopt_certified_chunk(&mut self, shard_chunk: &ShardChunk) -> Result<(), EngineError> {
        self.verify_adoptable(shard_chunk)?;
        let header = shard_chunk.header.as_ref().unwrap();
        let height = header.height.unwrap().block_number;
        let mut txn = RocksDbTransactionBatch::new();
        self.stores
            .shard_store
            .put_shard_chunk_in_txn(shard_chunk, &mut txn)
            .map_err(|err| EngineError::CommitPersistError(err.to_string()))?;
        node_local_state::LocalStateStore::put_commit_cursor(
            &mut txn,
            self.shard_id,
            node_local_state::CommitCursor {
                height,
                block_event_seqnum: self.stores.block_event_store.max_seqnum()?,
            },
        );
        node_local_state::LocalStateStore::delete_pending_certified_chunk(&mut txn, self.shard_id);
        self.db
            .commit(txn)
            .map_err(|err| EngineError::CommitPersistError(err.to_string()))?;
        self.ahead_of_certified_tip = None;
        warn!(
            shard_id = self.shard_id,
            height, "Certified chunk proves the state past the old tip; recorded it without replay"
        );
        self.post_commit(header.clone()).await;
        Ok(())
    }

    pub fn simulate_message(
        &mut self,
        message: &proto::Message,
    ) -> Result<(), MessageValidationError> {
        let mut txn = RocksDbTransactionBatch::new();
        let snapchain_txn = Transaction {
            fid: message.fid() as u64,
            account_root: vec![],
            system_messages: vec![],
            user_messages: vec![message.clone()],
        };
        let version = self.version_for(&FarcasterTime::current());
        let max_block_event_seqnum = self.stores.block_event_store.max_seqnum().unwrap_or(0);
        let result = self.replay_snapchain_txn(
            &merkle_trie::Context::new(),
            &snapchain_txn,
            &mut txn,
            ProposalSource::Simulate,
            version,
            &FarcasterTime::current(),
            max_block_event_seqnum,
        );

        match result {
            Ok((_, _, errors, _)) => {
                self.stores.trie.reload(&self.db).map_err(|e| {
                    MessageValidationError::StoreError(HubError::invalid_internal_state(
                        &*e.to_string(),
                    ))
                })?;
                if !errors.is_empty() {
                    return Err(errors[0].clone());
                } else {
                    Ok(())
                }
            }
            Err(err) => {
                error!("Error simulating message: {:?}", err);
                Err(MessageValidationError::StoreError(
                    HubError::invalid_internal_state(&*err.to_string()),
                ))
            }
        }
    }

    pub fn simulate_bulk_messages(
        &mut self,
        messages: &[proto::Message],
    ) -> Vec<Result<(), MessageValidationError>> {
        use std::collections::HashMap;

        let mut txn_batch = RocksDbTransactionBatch::new();
        let trie_ctx = merkle_trie::Context::new();
        let version = self.version_for(&FarcasterTime::current());
        let timestamp = FarcasterTime::current();

        // Group messages by FID and track their original positions
        let mut messages_by_fid: HashMap<u64, Vec<(usize, &proto::Message)>> = HashMap::new();
        for (index, message) in messages.iter().enumerate() {
            let fid = message.fid() as u64;
            messages_by_fid
                .entry(fid)
                .or_insert_with(Vec::new)
                .push((index, message));
        }

        // Initialize results vector with placeholder values
        let mut results: Vec<Result<(), MessageValidationError>> = vec![Ok(()); messages.len()];
        let mut max_block_event_seqnum = self.stores.block_event_store.max_seqnum().unwrap_or(0);

        // Process each FID group
        for (fid, fid_messages) in messages_by_fid {
            // Create a single transaction for all messages from this FID
            let user_messages: Vec<proto::Message> =
                fid_messages.iter().map(|(_, msg)| (*msg).clone()).collect();
            let snapchain_txn = Transaction {
                fid,
                account_root: vec![], // Not used for simulation
                system_messages: vec![],
                user_messages,
            };

            // Process the transaction for this FID
            match self.replay_snapchain_txn(
                &trie_ctx,
                &snapchain_txn,
                &mut txn_batch,
                ProposalSource::Simulate,
                version,
                &timestamp,
                max_block_event_seqnum,
            ) {
                Ok((_, _, validation_errors, latest_block_event_seqnum)) => {
                    // If there are any validation errors, assign them to the results
                    if !validation_errors.is_empty() {
                        let error = validation_errors[0].clone();
                        for (original_index, _) in fid_messages {
                            results[original_index] = Err(error.clone());
                        }
                    }
                    max_block_event_seqnum = latest_block_event_seqnum;
                }
                Err(err) => {
                    // If replay_snapchain_txn fails, all messages for this FID fail
                    let error = MessageValidationError::StoreError(
                        HubError::invalid_internal_state(&*err.to_string()),
                    );
                    for (original_index, _) in fid_messages {
                        results[original_index] = Err(error.clone());
                    }
                }
            }
        }

        // The simulation was successful. We must now discard all in-memory changes
        // to the trie and the transaction batch, as we are not committing state here.
        match self.stores.trie.reload(&self.db) {
            Ok(()) => results,
            Err(e) => {
                let trie_error = MessageValidationError::StoreError(
                    HubError::invalid_internal_state(&*e.to_string()),
                );
                // If trie reload fails, return the trie error for all messages
                vec![Err(trie_error); messages.len()]
            }
        }
    }

    pub fn trie_key_exists(&mut self, ctx: &merkle_trie::Context, sync_id: &Vec<u8>) -> bool {
        self.stores
            .trie
            .exists(ctx, &self.db, sync_id.as_ref())
            .unwrap_or_else(|err| {
                error!("Error checking if sync id exists: {:?}", err);
                false
            })
    }

    pub fn get_block_event(
        &self,
        seqnum: u64,
    ) -> Result<Option<BlockEvent>, BlockEventStorageError> {
        self.stores
            .block_event_store
            .get_block_event_by_seqnum(seqnum)
    }

    pub fn get_min_height(&self) -> Height {
        match self.stores.shard_store.min_block_number() {
            Ok(block_num) => Height::new(self.shard_id, block_num),
            // In case of no blocks, return height 1
            Err(_) => Height::new(self.shard_id, 1),
        }
    }

    pub fn get_confirmed_height(&self) -> Height {
        match self.stores.shard_store.max_block_number() {
            Ok(block_num) => Height::new(self.shard_id, block_num),
            Err(_) => Height::new(self.shard_id, 0),
        }
    }

    pub fn get_last_shard_chunk(&self) -> Option<ShardChunk> {
        match self.stores.shard_store.get_last_shard_chunk() {
            Ok(shard_chunk) => shard_chunk,
            Err(err) => {
                error!("Unable to obtain last shard chunk {:#?}", err);
                None
            }
        }
    }

    pub fn get_shard_chunk_by_height(&self, height: Height) -> Option<ShardChunk> {
        if self.shard_id != height.shard_index {
            error!(
                shard_id = self.shard_id,
                requested_shard_id = height.shard_index,
                "Requested shard chunk from incorrect shard"
            );
            return None;
        }
        self.stores
            .shard_store
            .get_chunk_by_height(height.block_number)
            .unwrap_or_else(|err| {
                error!("No shard chunk at height {:#?}", err);
                None
            })
    }

    pub fn get_casts_by_fid(&self, fid: u64) -> Result<MessagesPage, HubError> {
        CastStore::get_cast_adds_by_fid(&self.stores.cast_store, fid, &PageOptions::default())
    }

    pub fn get_links_by_fid(&self, fid: u64) -> Result<MessagesPage, HubError> {
        self.stores
            .link_store
            .get_adds_by_fid::<fn(&proto::Message) -> bool>(fid, &PageOptions::default(), None)
    }

    pub fn get_link_compact_state_messages_by_fid(
        &self,
        fid: u64,
    ) -> Result<MessagesPage, HubError> {
        self.stores
            .link_store
            .get_compact_state_messages_by_fid(fid, &PageOptions::default())
    }

    pub fn get_reactions_by_fid(&self, fid: u64) -> Result<MessagesPage, HubError> {
        self.stores
            .reaction_store
            .get_adds_by_fid::<fn(&proto::Message) -> bool>(fid, &PageOptions::default(), None)
    }

    pub fn get_user_data_by_fid(&self, fid: u64) -> Result<MessagesPage, HubError> {
        self.stores
            .user_data_store
            .get_adds_by_fid::<fn(&proto::Message) -> bool>(fid, &PageOptions::default(), None)
    }

    pub fn get_user_data_by_fid_and_type(
        &self,
        fid: u64,
        user_data_type: proto::UserDataType,
    ) -> Result<proto::Message, HubError> {
        UserDataStore::get_user_data_by_fid_and_type(
            &self.stores.user_data_store,
            fid,
            user_data_type,
        )
    }

    /// Verifies that a FID has an active verification for a specific address and protocol.
    ///
    /// This function checks if a user has previously verified ownership of an address by looking for
    /// existing VerificationAddAddress messages in their verification store. It's used to ensure that
    /// users can only set addresses as primary addresses if they have already proven ownership through
    /// the verification process.
    ///
    /// # Note
    /// Only checks for add messages since CRDT rules ensure that verification remove messages
    /// automatically drop the corresponding add messages from the active state.
    pub fn verify_fid_owns_address(
        &self,
        fid: u64,
        protocol: Protocol,
        address: &[u8],
        txn_batch: &RocksDbTransactionBatch,
    ) -> Result<(), MessageValidationError> {
        let page_result = VerificationStore::get_verification_add(
            &self.stores.verification_store,
            fid,
            address,
            Some(txn_batch),
        )
        .map_err(|_| {
            MessageValidationError::StoreError(HubError::invalid_internal_state(
                "Unable to get verifications by fid",
            ))
        })?;
        match page_result {
            Some(message) => {
                let verification = match &message.data.as_ref().unwrap().body.as_ref().unwrap() {
                    Body::VerificationAddAddressBody(body) => body,
                    _ => unreachable!(),
                };

                if verification.protocol == protocol as i32 {
                    Ok(())
                } else {
                    Err(MessageValidationError::AddressNotPartOfVerification)
                }
            }
            None => {
                return Err(MessageValidationError::AddressNotPartOfVerification);
            }
        }
    }

    pub fn get_verifications_by_fid(&self, fid: u64) -> Result<MessagesPage, HubError> {
        self.stores
            .verification_store
            .get_adds_by_fid::<fn(&proto::Message) -> bool>(fid, &PageOptions::default(), None)
    }

    pub fn get_username_proofs_by_fid(&self, fid: u64) -> Result<MessagesPage, HubError> {
        self.stores
            .username_proof_store
            .get_adds_by_fid::<fn(&proto::Message) -> bool>(fid, &PageOptions::default(), None)
    }

    pub fn get_fname_proof(&self, name: &String) -> Result<Option<UserNameProof>, HubError> {
        UserDataStore::get_username_proof(
            &self.stores.user_data_store,
            &mut RocksDbTransactionBatch::new(),
            name.as_bytes(),
        )
    }

    pub fn get_onchain_events(
        &self,
        event_type: OnChainEventType,
        fid: u64,
    ) -> Result<Vec<OnChainEvent>, OnchainEventStorageError> {
        self.stores
            .onchain_event_store
            .get_onchain_events(event_type, Some(fid))
    }

    pub fn trie_num_items(&mut self) -> usize {
        self.stores.trie.items().unwrap()
    }

    fn should_revoke_signer(signer_event: &proto::SignerEventBody, version: EngineVersion) -> bool {
        // When this bug was active, we did not revoke any signers, then we decided to intentionally stop revoking existing messages associated with revoked signers.
        if version.is_enabled(ProtocolFeature::SignerRevokeBug)
            || version.is_enabled(ProtocolFeature::StopRevokingExistingMessages)
        {
            return false;
        }
        signer_event.event_type == proto::SignerEventType::Remove as i32
    }
}

#[cfg(test)]
mod verification_replay_gate_tests {
    use super::{EngineError, MessageValidationError};
    use crate::proto::{FarcasterNetwork, MessageType};
    use crate::storage::db::RocksDbTransactionBatch;
    use crate::storage::store::account::ChannelUpdateStore;
    use crate::storage::store::test_helper::{self, trie_ctx, EngineOptions, FID3_FOR_TEST};
    use crate::utils::factory::{events_factory, messages_factory};
    use crate::{core::util::FarcasterTime, version::version::EngineVersion};

    #[tokio::test]
    async fn pre_feature_verification_block_event_returns_invalid_message_type() {
        let (mut engine, _tmpdir) = test_helper::new_engine_with_options(EngineOptions {
            network: Some(FarcasterNetwork::Mainnet),
            ..Default::default()
        })
        .await;
        let remove = messages_factory::verifications::create_verification_remove(
            FID3_FOR_TEST,
            vec![0x11; 20],
            Some(1),
            None,
        );
        // The factory's block timestamp is zero, which resolves before the feature on mainnet.
        let block_event = events_factory::create_merge_message_event(remove, 1);

        let result = engine.handle_block_event(
            trie_ctx(),
            &block_event,
            &mut RocksDbTransactionBatch::new(),
            crate::version::version::EngineVersion::V19,
        );

        assert!(matches!(
            result,
            Err(EngineError::EngineMessageValidationError(
                MessageValidationError::InvalidMessageType(value)
            )) if value == MessageType::VerificationRemove as i32
        ));
    }

    #[tokio::test]
    async fn channel_replica_merge_requires_gated_replay_provenance() {
        let (mut engine, _tmpdir) = test_helper::new_engine().await;
        test_helper::register_user(
            FID3_FOR_TEST,
            test_helper::default_signer(),
            test_helper::default_custody_address(),
            &mut engine,
        )
        .await;
        let (message_type, body) = messages_factory::channels::all_message_bodies()
            .into_iter()
            .next()
            .unwrap();
        let message = messages_factory::create_message_with_data(
            FID3_FOR_TEST,
            message_type,
            body,
            None,
            None,
        );
        let block_event = events_factory::create_merge_message_event(message.clone(), 1);

        let direct_error = engine
            .validate_user_message(
                &message,
                &FarcasterTime::new(message.data.as_ref().unwrap().timestamp as u64),
                EngineVersion::V24,
                &mut RocksDbTransactionBatch::new(),
            )
            .unwrap_err();
        assert!(matches!(
            direct_error,
            MessageValidationError::InvalidMessageType(value)
                if value == MessageType::ChannelUpdate as i32
        ));

        // The identical message is writable only when wrapped in the shard-0 BlockEvent provenance
        // envelope. Keep the transaction uncommitted and read through it to pin the exact hop.
        let mut replay_txn = RocksDbTransactionBatch::new();
        let result = engine.handle_block_event(
            trie_ctx(),
            &block_event,
            &mut replay_txn,
            EngineVersion::V24,
        );
        assert_eq!(result.unwrap().len(), 1);
        let channel_id = match message.data.unwrap().body.unwrap() {
            crate::proto::message_data::Body::ChannelUpdateBody(body) => body.channel_id,
            _ => unreachable!(),
        };
        assert!(ChannelUpdateStore::get_channel_update(
            &engine.get_stores().channel_update_store,
            &channel_id,
            Some(&replay_txn),
        )
        .unwrap()
        .is_some());
    }

    #[tokio::test]
    async fn s4_pre_v24_channel_block_event_cannot_reach_replica_store() {
        let (mut engine, _tmpdir) = test_helper::new_engine_with_options(EngineOptions {
            network: Some(FarcasterNetwork::Mainnet),
            ..Default::default()
        })
        .await;
        let root_before = engine.trie_root_hash();
        for (message_type, body) in messages_factory::channels::all_message_bodies() {
            let channel_id = match &body {
                crate::proto::message_data::Body::ChannelUpdateBody(body) => {
                    Some(body.channel_id.clone())
                }
                _ => None,
            };
            let message = messages_factory::create_message_with_data(
                FID3_FOR_TEST,
                message_type,
                body,
                None,
                None,
            );
            // Factory BlockEvents carry timestamp zero. The replay gate must use that passed-in
            // consensus timestamp, not the data-shard block version supplied below.
            let block_event = events_factory::create_merge_message_event(message, 1);
            let mut txn = RocksDbTransactionBatch::new();
            let result =
                engine.handle_block_event(trie_ctx(), &block_event, &mut txn, EngineVersion::V24);
            assert!(matches!(
                result,
                Err(EngineError::EngineMessageValidationError(
                    MessageValidationError::InvalidMessageType(value)
                )) if value == message_type as i32
            ));
            if let Some(channel_id) = channel_id {
                assert!(ChannelUpdateStore::get_channel_update(
                    &engine.get_stores().channel_update_store,
                    &channel_id,
                    Some(&txn),
                )
                .unwrap()
                .is_none());
            }
            assert!(txn.batch.is_empty());
        }
        assert_eq!(engine.trie_root_hash(), root_before);
    }
}

#[cfg(test)]
mod prune_arm_tests {
    //! Locks down the `KeyAdd | KeyRemove => Ok(vec![])` arm in `prune_messages` added by
    //! NEYN-10580. These messages live on shard 0 post-routing-change, so direct pruning on
    //! shards 1..N should never happen — but if a future code path ever points pruning at a
    //! replicated gasless-key record, we want it to return empty rather than hit the
    //! `unhandled_type` panic path. This test is the regression rail for that.
    //!
    //! Placed inline (rather than in engine_tests.rs) because `prune_messages` is a private
    //! method on `ShardEngine` and testing it directly avoids inventing a public hook.
    use crate::proto::MessageType;
    use crate::storage::db::RocksDbTransactionBatch;
    use crate::storage::store::test_helper;
    use crate::version::version::EngineVersion;

    #[tokio::test]
    async fn prune_key_add_returns_empty_events() {
        let (mut engine, _tmpdir) = test_helper::new_engine().await;
        let mut txn_batch = RocksDbTransactionBatch::new();
        let version = EngineVersion::latest();

        let result = engine.prune_messages(
            /* fid = */ 1234,
            MessageType::KeyAdd,
            &mut txn_batch,
            &version,
        );

        let events = result.expect("KeyAdd prune arm must return Ok");
        assert!(
            events.is_empty(),
            "gasless keys are never pruned — expected empty event list, got {} events",
            events.len()
        );
    }

    #[tokio::test]
    async fn prune_key_remove_returns_empty_events() {
        let (mut engine, _tmpdir) = test_helper::new_engine().await;
        let mut txn_batch = RocksDbTransactionBatch::new();
        let version = EngineVersion::latest();

        let result = engine.prune_messages(
            /* fid = */ 1234,
            MessageType::KeyRemove,
            &mut txn_batch,
            &version,
        );

        let events = result.expect("KeyRemove prune arm must return Ok");
        assert!(
            events.is_empty(),
            "gasless-key revocations are never pruned — expected empty event list, got {} events",
            events.len()
        );
    }
}

#[cfg(test)]
mod channel_message_shard_engine_boundary_tests {
    use super::MessageValidationError;
    use crate::core::util::FarcasterTime;
    use crate::core::validations::error::ValidationError;
    use crate::mempool::routing::{route_message, MessageRouter, ShardRouter};
    use crate::proto::HubEvent;
    use crate::storage::db::RocksDbTransactionBatch;
    use crate::storage::store::account::HubEventStorageExt;
    use crate::storage::store::test_helper;
    use crate::utils::factory::messages_factory;
    use crate::version::version::{EngineVersion, ProtocolFeature};

    /// Routing sends channel messages to shard 0, and ShardEngine rejects all four types if they
    /// are injected directly. Data-shard replay landing does not widen this: `merge_message` now
    /// has channel arms, but they are reachable only from gated BlockEvent replay and
    /// replication, never from a mempool user message.
    #[tokio::test]
    async fn s4_channel_messages_are_rejected_by_shard_engine_validation() {
        let (mut engine, _tmpdir) = test_helper::new_engine().await;
        let fid = 1234;
        test_helper::register_user(
            fid,
            test_helper::default_signer(),
            test_helper::default_custody_address(),
            &mut engine,
        )
        .await;
        let root_before = engine.trie_root_hash();
        let events_before = HubEvent::get_events(engine.get_stores().db.clone(), 0, None, None)
            .unwrap()
            .events;

        for (message_type, body) in messages_factory::channels::all_message_bodies() {
            let message =
                messages_factory::create_message_with_data(fid, message_type, body, None, None);
            let timestamp = FarcasterTime::new(message.data.as_ref().unwrap().timestamp as u64);
            let mut v24_txn = RocksDbTransactionBatch::new();
            let result = engine.validate_user_message(
                &message,
                &timestamp,
                EngineVersion::V24,
                &mut v24_txn,
            );
            assert!(
                matches!(
                    result,
                    Err(MessageValidationError::InvalidMessageType(value))
                        if value == message_type as i32
                ),
                "{:?} must be rejected by ShardEngine admission, got {:?}",
                message_type,
                result
            );
            assert!(v24_txn.batch.is_empty());

            let mut pre_feature_txn = RocksDbTransactionBatch::new();
            let pre_feature = engine.validate_user_message(
                &message,
                &timestamp,
                EngineVersion::V19,
                &mut pre_feature_txn,
            );
            assert!(matches!(
                pre_feature,
                Err(MessageValidationError::MessageValidationError(
                    ValidationError::InvalidMessageType
                ))
            ));
            assert!(pre_feature_txn.batch.is_empty());
        }
        assert_eq!(engine.trie_root_hash(), root_before);
        assert_eq!(
            HubEvent::get_events(engine.get_stores().db.clone(), 0, None, None)
                .unwrap()
                .events,
            events_before
        );
    }

    /// The four channel arms in `merge_message` carry an `if channel_messages_enabled` guard, so
    /// with the gate off they fall through to the catch-all and reject. That guard — not the
    /// absence of dispatch — is what keeps replay from running before its feature is active.
    #[tokio::test]
    async fn channel_merge_dispatch_falls_through_when_the_feature_gate_is_off() {
        let (engine, _tmpdir) = test_helper::new_engine().await;

        for (message_type, body) in messages_factory::channels::all_message_bodies() {
            let message =
                messages_factory::create_message_with_data(1234, message_type, body, None, None);
            let mut txn = RocksDbTransactionBatch::new();
            let result = engine.merge_message(&message, &mut txn, false);
            assert!(matches!(
                result,
                Err(MessageValidationError::InvalidMessageType(value))
                    if value == message_type as i32
            ));
            assert!(
                txn.batch.is_empty(),
                "{:?} must not stage any write when the gate is off",
                message_type
            );
        }
    }

    #[test]
    fn channel_messages_route_to_shard_zero_before_and_after_feature() {
        let router: Box<dyn MessageRouter> = Box::new(ShardRouter {});
        let fid = 1234;
        let num_shards = 2;

        // Straddle the gate: one version with ChannelMessages closed, one with it open. Asserted
        // rather than assumed because a version renumber can silently collapse this pair into a
        // single case, leaving the test green while covering only one side.
        let versions = [EngineVersion::V22, EngineVersion::V24];
        assert!(!versions[0].is_enabled(ProtocolFeature::ChannelMessages));
        assert!(versions[1].is_enabled(ProtocolFeature::ChannelMessages));

        for version in versions {
            for (message_type, body) in messages_factory::channels::all_message_bodies() {
                let message =
                    messages_factory::create_message_with_data(fid, message_type, body, None, None);
                assert_eq!(route_message(&router, &message, num_shards, version), 0);
            }
        }
    }
}
