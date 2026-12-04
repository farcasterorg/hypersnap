use super::{discovery, vote_recovery::RecentVotes};
use crate::cfg::{DEFAULT_GOSSIP_PORT, DEFAULT_RPC_PORT};
use crate::consensus::consensus::{MalachiteEventShard, SystemMessage};
use crate::consensus::malachite::network_connector::MalachiteNetworkEvent;
use crate::consensus::malachite::snapchain_codec::SnapchainCodec;
use crate::core::types::{proto, SnapchainContext, SnapchainValidatorContext, WellFormedProposal};
use crate::hyper::CAPABILITY_HYPER;
use crate::mempool::mempool::{MempoolRequest, MempoolSource};
use crate::network::mesh::diagnostics;
use crate::network::mesh::metrics::GossipMetrics;
use crate::proto::{
    gossip_message, read_node_message, ContactInfo, ContactInfoBody, FarcasterNetwork,
    GossipMessage, HyperEnvelope,
};
use crate::storage::store::account::message_bytes_decode;
use crate::storage::store::mempool_poller::MempoolMessage;
use crate::utils::statsd_wrapper::StatsdClientWrapper;
use crate::version::version::EngineVersion;
use bytes::Bytes;
use futures::StreamExt;
use informalsystems_malachitebft_codec::Codec;
use informalsystems_malachitebft_core_types::{SignedProposal, SignedVote};
use informalsystems_malachitebft_network::PeerId as MalachitePeerId;
use informalsystems_malachitebft_network::{Channel, PeerIdExt};
use informalsystems_malachitebft_sync::{self as sync};
#[cfg(test)]
use libp2p::identity::ed25519::Keypair;
use libp2p::request_response::{self, InboundRequestId, OutboundRequestId};
use libp2p::swarm::behaviour::toggle::Toggle;
use libp2p::swarm::dial_opts::DialOpts;
use libp2p::{
    gossipsub, identify, kad, swarm::NetworkBehaviour, swarm::SwarmEvent, tcp, yamux, Multiaddr,
    PeerId, Swarm,
};
use libp2p_connection_limits::ConnectionLimits;
use parking_lot::Mutex;
use prost::Message;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io;
use tokio::sync::mpsc::Sender;
use tokio::sync::{mpsc, oneshot, Semaphore};
use tracing::{debug, info, warn};

const DEFAULT_GOSSIP_HOST: &str = "127.0.0.1";
/// How long a shutdown waits for peer connections to close.
pub const SHUTDOWN_CLOSE_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_GOSSIP_MESSAGE_SIZE: usize = 1024 * 1024 * 10; // 10 mb

pub(crate) const CONSENSUS_TOPIC: &str = snapchain_proto::topics::CONSENSUS;
pub(crate) const MEMPOOL_TOPIC: &str = snapchain_proto::topics::MEMPOOL;
const DECIDED_VALUES: &str = snapchain_proto::topics::DECIDED_VALUES;
const READ_NODE_PEER_STATUSES: &str = snapchain_proto::topics::READ_NODE_PEERS;
const CONTACT_INFO: &str = snapchain_proto::topics::CONTACT_INFO;
const HYPER_TOPIC: &str = snapchain_proto::topics::HYPER;
pub(crate) const ALL_TOPICS: [&str; 12] = snapchain_proto::topics::TRANSITION_TOPICS;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    /// Explicit transport cutover; defaults off until the rollout is scheduled.
    #[serde(default)]
    pub post_quantum: bool,
    /// QUIC TLS signature negotiation; independent of the peer identity cutover.
    #[serde(default)]
    pub tls_handshake: libp2p_tls::HandshakePolicy,
    // The address to listen on. (eg address="/ip4/0.0.0.0/udp/3382/quic-v1")
    pub address: String,
    // What address to announce to peers. Useful if behind NAT or public IP is different.
    // eg announce_address="/ip4/56.23.122.23/udp/3382/quic-v1"
    // If empty, will try to detect public IP and fall back to `address` if detection fails.
    pub announce_address: String,
    // What RPC address to announce to peers. Useful if behind NAT or public IP is different.
    // eg announce_rpc_address="http://56.23.122.23:3381"
    // or announce_rpc_address="https://mydomain.com:3381" if using a domain with SSL termination
    pub announce_rpc_address: String,
    // List of bootstrap peers to connect to on startup, comma-separated.
    // eg bootstrap_peers = "/ip4/54.236.164.51/udp/3382/quic-v1, /ip4/54.87.204.167/udp/3382/quic-v1, ..."
    pub bootstrap_peers: String,
    // Interval at which to publish our contact info to the network.
    pub contact_info_interval: Duration,
    // Interval at which to attempt to reconnect to bootstrap peers if disconnected.
    pub bootstrap_reconnect_interval: Duration,
    // Whether to enable auto-discovery of peers via contact info messages.
    pub enable_autodiscovery: bool,
    // Comma-separated list of peer IDs to always connect to directly.
    pub direct_peers: String,
    /// First Hypersnap consensus height for each shard. Configured in validators.toml.
    #[serde(default)]
    pub topic_cutovers: BTreeMap<String, u64>,
    #[serde(default)]
    pub discovery: discovery::Config,
}

impl Default for Config {
    fn default() -> Self {
        let address = format!(
            "/ip4/{}/udp/{}/quic-v1",
            DEFAULT_GOSSIP_HOST, DEFAULT_GOSSIP_PORT
        );
        Config {
            post_quantum: false,
            tls_handshake: libp2p_tls::HandshakePolicy::Legacy,
            address: address.clone(),
            announce_address: "".to_string(),
            announce_rpc_address: "".to_string(),
            bootstrap_peers: "".to_string(),
            contact_info_interval: Duration::from_secs(300),
            bootstrap_reconnect_interval: Duration::from_secs(30),
            enable_autodiscovery: false,
            direct_peers: "".to_string(),
            topic_cutovers: BTreeMap::new(),
            discovery: discovery::Config::default(),
        }
    }
}

impl Config {
    pub fn new(address: String, bootstrap_peers: String) -> Self {
        Config::default()
            .with_address(address)
            .with_bootstrap_peers(bootstrap_peers)
    }

    fn with_address(self, address: String) -> Self {
        Config { address, ..self }
    }

    fn with_bootstrap_peers(self, bootstrap_peers: String) -> Self {
        Config {
            bootstrap_peers,
            ..self
        }
    }

    pub fn with_contact_info_interval(self, contact_info_interval: Duration) -> Self {
        Config {
            contact_info_interval,
            ..self
        }
    }

    pub fn with_bootstrap_reconnect_interval(self, bootstrap_reconnect_interval: Duration) -> Self {
        Config {
            bootstrap_reconnect_interval,
            ..self
        }
    }

    pub fn with_announce_address(self, announce_address: String) -> Self {
        Config {
            announce_address,
            ..self
        }
    }

    pub fn with_announce_rpc_address(self, announce_rpc_address: String) -> Self {
        Config {
            announce_rpc_address,
            ..self
        }
    }

    pub fn with_direct_peers(self, direct_peers: String) -> Self {
        Config {
            direct_peers,
            ..self
        }
    }

    pub fn bootstrap_addrs(&self) -> Vec<String> {
        self.bootstrap_peers
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    }

    pub fn direct_peers(&self) -> Vec<PeerId> {
        self.direct_peers
            .split(",")
            .filter_map(|s| PeerId::from_str(s.trim()).ok())
            .collect()
    }
}

pub enum GossipEvent<Ctx: SnapchainContext> {
    BroadcastSignedVote(SignedVote<Ctx>),
    /// Look up and dial a sync validator without admitting an unreachable status.
    DiscoverPeer(MalachitePeerId),
    BroadcastSignedProposal(SignedProposal<Ctx>),
    BroadcastFullProposal(proto::FullProposal),
    BroadcastMempoolMessage(MempoolMessage),
    BroadcastHyperEnvelope(HyperEnvelope),
    BroadcastStatus(sync::Status<SnapchainValidatorContext>),
    SyncRequest(
        MalachitePeerId,
        sync::Request<SnapchainValidatorContext>,
        oneshot::Sender<OutboundRequestId>,
    ),
    SyncReply(InboundRequestId, sync::Response<SnapchainValidatorContext>),
    BroadcastDecidedValue(proto::DecidedValue),
    SubscribeToDecidedValuesTopic(),
    /// Source-tagged connected peers: COLLECTED (peer-attested `ContactInfoBody`)
    /// and DERIVED (PeerId + observed address) entries, the latter so connected
    /// peers we have no contact info for (e.g. validators) are still surfaced.
    GetConnectedPeers(oneshot::Sender<Vec<proto::ConnectedPeer>>),
    /// This node's local mesh view (peer facts only — validator classification
    /// is applied by the RPC layer, which holds the validator set + height).
    GetMeshView(oneshot::Sender<proto::MeshView>),
    /// Send a mesh-view request to a specific peer over the diagnostics
    /// request-response behaviour (the crawl) and resolve the oneshot with that
    /// peer's raw `MeshView` (or an error string on failure/timeout).
    SendMeshViewRequest(
        PeerId,
        proto::GetMeshViewRequest,
        oneshot::Sender<Result<proto::MeshView, String>>,
    ),
    /// Close every peer connection cleanly, then stop the gossip loop. Resolves
    /// the sender once the connections are gone or the close timed out.
    Shutdown(oneshot::Sender<()>),
}

pub enum GossipTopic {
    Consensus,
    DecidedValues,
    ReadNodePeerStatuses,
    Mempool,
    Hyper,
    SyncRequest(MalachitePeerId, oneshot::Sender<OutboundRequestId>),
    SyncReply(InboundRequestId),
}

#[derive(NetworkBehaviour)]
pub struct SnapchainBehavior {
    pub gossipsub: gossipsub::Behaviour,
    pub rpc: sync::Behaviour,
    pub identify: Toggle<identify::Behaviour>,
    pub kad: Toggle<kad::Behaviour<kad::store::MemoryStore>>,
    /// Mesh diagnostics request-response (the crawl). Sibling to `rpc` so it can
    /// evolve independently of Malachite's consensus sync protocol.
    pub diagnostics: diagnostics::Behaviour,
    pub connection_limits: libp2p_connection_limits::Behaviour,
}

/// Per-peer clocks the mesh self-heal sweep consults before bouncing a peer.
pub(crate) struct BounceTimers<'a> {
    pub connected_at: &'a HashMap<PeerId, Instant>,
    pub last_bounce: &'a HashMap<PeerId, Instant>,
    pub streak: &'a HashMap<PeerId, u32>,
    /// SUBSCRIBE round-trip settle window after the first connection.
    pub settle: Duration,
    /// Wait after a first bounce; it doubles with each consecutive bounce.
    pub cooldown: Duration,
}

/// The `targets` the self-heal sweep should disconnect now: connected (present in
/// `peer_topics`), still missing the `contact_info` subscription, past the settle
/// window, and past their cooldown. A peer that keeps coming back without its
/// subscriptions waits 1x, 2x, 4x ... the cooldown between bounces, capped at 32x.
pub(crate) fn peers_to_bounce(
    targets: impl IntoIterator<Item = PeerId>,
    peer_topics: &HashMap<PeerId, Vec<gossipsub::TopicHash>>,
    contact_info: &gossipsub::TopicHash,
    timers: &BounceTimers<'_>,
    now: Instant,
) -> Vec<PeerId> {
    targets
        .into_iter()
        .filter(|peer_id| {
            let Some(topics) = peer_topics.get(peer_id) else {
                return false; // not connected
            };
            if topics.contains(contact_info) {
                return false; // healthy
            }
            // Settle-time gate: skip peers we haven't seen connected long enough for a
            // SUBSCRIBE round-trip to complete. If the entry is missing for some reason,
            // fall through to bouncing — the cooldown below caps the damage.
            if let Some(connected_at) = timers.connected_at.get(peer_id) {
                if now.duration_since(*connected_at) < timers.settle {
                    return false;
                }
            }
            if let Some(last) = timers.last_bounce.get(peer_id) {
                let streak = timers.streak.get(peer_id).copied().unwrap_or(0);
                let cooldown = timers.cooldown * (1u32 << streak.saturating_sub(1).min(5));
                if now.duration_since(*last) <= cooldown {
                    return false;
                }
            }
            true
        })
        .collect()
}

const MEMPOOL_VERDICT_TIMEOUT: Duration = Duration::from_secs(2);
const MEMPOOL_VERDICT_CAPACITY: usize = 1024;
type MempoolVerdict = (gossipsub::MessageId, PeerId, bool);

pub struct SnapchainGossip {
    mempool_verdicts_tx: mpsc::Sender<MempoolVerdict>,
    mempool_verdicts_rx: mpsc::Receiver<MempoolVerdict>,
    mempool_verdict_slots: Arc<Semaphore>,
    topic_schedule: super::topic_schedule::Schedule,
    pub swarm: Swarm<SnapchainBehavior>,
    pub tx: mpsc::Sender<GossipEvent<SnapchainValidatorContext>>,
    rx: mpsc::Receiver<GossipEvent<SnapchainValidatorContext>>,
    system_tx: Option<Sender<SystemMessage>>,
    sync_channels: HashMap<InboundRequestId, sync::ResponseChannel>,
    read_node: bool,
    discovery_config: discovery::Config,
    discovery: discovery::Book,
    recent_votes: RecentVotes,
    proposal_recovery: super::proposal_recovery::ProposalRecovery,
    enable_autodiscovery: bool,
    bootstrap_addrs: HashSet<String>,
    connected_bootstrap_addrs: HashSet<String>,
    announce_gossip_address: String,
    announce_rpc_address: String,
    fc_network: FarcasterNetwork,
    contact_info_interval: Duration,
    bootstrap_reconnect_interval: Duration,
    statsd_client: StatsdClientWrapper,
    peers: BTreeMap<PeerId, ContactInfoBody>,
    capabilities: Vec<String>,
    hyper_enabled: bool,
    /// Optional set of peers whose inbound gossip messages will be silently
    /// dropped. Empty in production. Tests inject peer ids here to simulate a
    /// network partition without tearing down libp2p connections.
    peer_blocklist: Arc<Mutex<HashSet<PeerId>>>,
    /// Parsed `config.direct_peers` cached as a HashSet for fast membership
    /// checks during the per-tick mesh self-heal sweep.
    direct_peers: HashSet<PeerId>,
    /// Peers reached by dialing a bootstrap address, keyed to that address. The
    /// self-heal sweep covers them as well as `direct_peers`: on a read node they
    /// are the validators, and a validator whose SUBSCRIBE never reached us
    /// leaves every mempool publish with no recipient (`InsufficientPeers`).
    bootstrap_peer_addrs: HashMap<PeerId, String>,
    /// Bootstrap addresses whose peer the sweep bounced. The next reconnect tick
    /// redials them even when a read node already has enough other peers, which
    /// would otherwise leave a bounced validator disconnected for good.
    bounced_bootstrap_addrs: HashSet<String>,
    /// Consecutive bounces of a peer that came back still missing its
    /// subscriptions. Each one doubles the cooldown, so a peer that never
    /// announces them is retried rarely rather than every minute.
    force_bounce_streak: HashMap<PeerId, u32>,
    /// Topics this node has subscribed to during `create()`, in the order they
    /// were subscribed. Used by the boot one-shot to issue a paired
    /// unsubscribe+subscribe cycle for each topic, forcing fresh control
    /// messages to peers that may have raced with our connection establish.
    local_topics: Vec<gossipsub::IdentTopic>,
    /// Set to true after the boot one-shot fires for the first direct-peer
    /// `ConnectionEstablished` event. Once true, the cycle never fires again
    /// for the lifetime of this process. Wrapped in an `Arc<AtomicBool>` so
    /// tests can clone a handle (`boot_resub_done_handle`) and observe the
    /// flip from outside the spawned `start()` task. Production cost is one
    /// atomic load per ConnectionEstablished event — negligible.
    boot_resub_done: Arc<AtomicBool>,
    /// Per-peer last-bounce timestamp. Used to rate-limit targeted
    /// disconnects from the periodic mesh self-heal sweep so a misbehaving
    /// peer can't be put into a tight bounce loop.
    last_force_bounce_at: HashMap<PeerId, Instant>,
    /// Per-peer "first observed connected" timestamp. Used by the periodic
    /// sweep to skip peers that have been connected for less than the
    /// SUBSCRIBE round-trip settle time — `gossipsub.all_peers()` reports a
    /// peer the moment libp2p sees `ConnectionEstablished`, before any
    /// control RPCs have been exchanged, so a sweep that fires inside that
    /// window would mistake healthy mid-handshake peers for the bug
    /// condition. Cleared on the final `ConnectionClosed` for the peer.
    peer_connected_at: HashMap<PeerId, Instant>,
    /// Lifetime accumulator of `direct_peer_force_bounce` events. Mirrors
    /// the statsd counter so tests can observe bounces without needing a
    /// custom statsd recorder. Wrapped in `Arc<AtomicU64>` for the same
    /// reason as `boot_resub_done`.
    direct_peer_force_bounce_count: Arc<AtomicU64>,
    /// Prometheus-style per-peer/per-topic gossip counters + rate sampler.
    /// Cumulative counters are the store of record; rates are derived. Cloned
    /// into `main` for registration into the shared registry. See
    /// [`GossipMetrics`].
    metrics: GossipMetrics,
    /// Authoritative, conflict-free per-peer address: the remote address of the
    /// live libp2p connection (`ConnectionEstablished` endpoint), independent of
    /// any self-announced/self-detected IP. Kept SEPARATE from `peers` (which
    /// holds only peer-attested `ContactInfoBody`) so derived data is never
    /// conflated with collected contact info. Cleared on full disconnect.
    observed_addrs: HashMap<PeerId, Multiaddr>,
    /// In-flight outbound mesh-diagnostics requests (the crawl): maps the
    /// `OutboundRequestId` returned by `send_request` to the oneshot the crawler
    /// is awaiting. Resolved on the matching inbound `Response` or on
    /// `OutboundFailure`. Mirrors `sync_channels` but for the diagnostics
    /// behaviour.
    diagnostics_requests:
        HashMap<OutboundRequestId, oneshot::Sender<Result<proto::MeshView, String>>>,
    /// Validator `PeerId`s permitted to query the mesh-diagnostics behaviour.
    /// The responder answers a diagnostics request only if the requesting peer is
    /// in this set — for now we only serve other validators. Set once at startup
    /// from the configured validator set (see [`Self::set_validator_peers`]).
    /// **Fail-closed:** an empty set answers no one.
    validator_peers: HashSet<PeerId>,
}

impl SnapchainGossip {
    pub(crate) fn encode_hyper_envelope(&self, envelope: HyperEnvelope) -> Option<Vec<u8>> {
        if !self.hyper_enabled {
            warn!("Hyper envelope dropped; node is not hyper-enabled");
            None
        } else {
            let gossip_message = proto::GossipMessage {
                gossip_message: Some(proto::gossip_message::GossipMessage::HyperEnvelope(
                    envelope.into(),
                )),
            };
            Some(gossip_message.encode_to_vec())
        }
    }

    pub async fn create(
        keypair: impl Into<libp2p::identity::Keypair>,
        config: &Config,
        system_tx: Option<Sender<SystemMessage>>,
        read_node: bool,
        fc_network: FarcasterNetwork,
        statsd_client: StatsdClientWrapper,
        capabilities: Vec<String>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let topic_schedule =
            super::topic_schedule::Schedule::new(&config.topic_cutovers, fc_network)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let keypair = keypair.into();
        if config.post_quantum != (keypair.key_type() == libp2p::identity::KeyType::Falcon) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "gossip.post_quantum must match the configured identity key type",
            )
            .into());
        }
        let quic_config =
            libp2p::quic::Config::new(&keypair).with_tls_policy(config.tls_handshake)?;
        let mut swarm = libp2p::SwarmBuilder::with_existing_identity(keypair)
            .with_tokio()
            .with_tcp(
                tcp::Config::default(),
                hypersnap_p2p::SecurityConfig::new,
                yamux::Config::default,
            )?
            .with_quic_config(|_| quic_config)
            .with_dns()?
            .with_behaviour(|key| {
                let message_id_fn = |message: &gossipsub::Message| match message.topic.as_str() {
                    MEMPOOL_TOPIC | CONTACT_INFO | "mempool" | "contact-info" => {
                        gossipsub::MessageId::from(snapchain_proto::topics::message_id(
                            message.topic.as_str(),
                            &message.data,
                        ))
                    }
                    _ => {
                        let source = message.source.map(|p| p.to_base58()).unwrap_or_default();
                        gossipsub::MessageId::from(format!(
                            "{}{}",
                            source,
                            message.sequence_number.unwrap_or_default()
                        ))
                    }
                };

                // Set a custom gossipsub configuration
                let gossipsub_config = gossipsub::ConfigBuilder::default()
                    .history_length(10) // Keep messages cached beyond the admission verdict deadline.
                    .heartbeat_interval(Duration::from_millis(500)) // This might need to be lowered to 1/3 of the block time
                    .validate_messages()
                    .validation_mode(gossipsub::ValidationMode::Strict) // This sets the kind of message validation. The default is Strict (enforce message signing)
                    .message_id_fn(message_id_fn) // content-address mempool messages
                    .max_transmit_size(MAX_GOSSIP_MESSAGE_SIZE) // maximum message size that can be transmitted
                    .mesh_n(10) // Try setting D to a higher value to see if it helps with slow sync (nodes will consume more bandwidth)
                    .mesh_n_high(20) // 2x D, which is the recommended value
                    // Redial dropped explicit peers more aggressively (default 300 ≈ 150s
                    // at 500ms heartbeat). 60 ticks ≈ 30s — defense in depth alongside
                    // the per-tick targeted-disconnect machinery in `start()`.
                    .check_explicit_peers_ticks(60)
                    .build()
                    .map_err(|msg| io::Error::new(io::ErrorKind::Other, msg))?; // Temporary hack because `build` does not return a proper `std::error::Error`.

                // build a gossipsub network behaviour
                let mut gossipsub = gossipsub::Behaviour::new(
                    gossipsub::MessageAuthenticity::Signed(key.clone()),
                    gossipsub_config,
                )?;

                for peer_id in config.direct_peers() {
                    info!(peer_id = peer_id.to_string(), "Adding direct peer");
                    gossipsub.add_explicit_peer(&peer_id);
                }

                let rpc = sync::Behaviour::new(
                    sync::Config::default().with_request_timeout(Duration::from_secs(5)),
                );

                let diagnostics = diagnostics::Behaviour::new(
                    [(
                        diagnostics::MESH_DIAGNOSTICS_PROTOCOL,
                        request_response::ProtocolSupport::Full,
                    )],
                    request_response::Config::default()
                        .with_request_timeout(Duration::from_secs(5)),
                );

                // TODO(aditi): Connection limits are set high so that we don't keep kicking off read nodes for now
                let connection_limits = libp2p_connection_limits::Behaviour::new(
                    ConnectionLimits::default()
                        .with_max_pending_incoming(Some(32))
                        .with_max_pending_outgoing(Some(16))
                        .with_max_established_incoming(Some(100))
                        .with_max_established_outgoing(Some(100)),
                );

                let peer = key.public().to_peer_id();
                let identify = config.discovery.enabled.then(|| {
                    identify::Behaviour::new(
                        identify::Config::new(
                            discovery::identify_protocol(fc_network as i32),
                            key.public(),
                        )
                        .with_agent_version(format!("hypersnap/{}", env!("CARGO_PKG_VERSION")))
                        .with_interval(Duration::from_secs(60))
                        .with_push_listen_addr_updates(true)
                        .with_cache_size(discovery::MAX_PEERS),
                    )
                });
                let kad = config.discovery.enabled.then(|| {
                    let mut kad_config = kad::Config::new(
                        libp2p::StreamProtocol::try_from_owned(discovery::protocol(
                            fc_network as i32,
                        ))
                        .expect("static protocol"),
                    );
                    kad_config.set_query_timeout(Duration::from_secs(10));
                    kad_config.set_record_filtering(kad::StoreInserts::FilterBoth);
                    // Discovery only: applications do not publish DHT records.
                    let store_config = kad::store::MemoryStoreConfig {
                        max_records: 0,
                        max_provided_keys: 0,
                        ..Default::default()
                    };
                    let mut kad = kad::Behaviour::with_config(
                        peer,
                        kad::store::MemoryStore::with_config(peer, store_config),
                        kad_config,
                    );
                    kad.set_mode(Some(kad::Mode::Server));
                    kad
                });
                Ok(SnapchainBehavior {
                    gossipsub,
                    rpc,
                    diagnostics,
                    identify: identify.into(),
                    kad: kad.into(),
                    connection_limits,
                })
            })?
            .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(60)))
            .build();

        for addr in config.bootstrap_addrs() {
            let _ = Self::dial(&mut swarm, &addr);
        }

        let mut local_topics: Vec<gossipsub::IdentTopic> = Vec::new();

        if read_node {
            let topic = gossipsub::IdentTopic::new(READ_NODE_PEER_STATUSES);
            let result = swarm.behaviour_mut().gossipsub.subscribe(&topic);
            if let Err(e) = result {
                warn!("Failed to subscribe to topic: {:?}", e);
                return Err(Box::new(e));
            }
            local_topics.push(topic);

            let topic = gossipsub::IdentTopic::new(MEMPOOL_TOPIC);
            let result = swarm.behaviour_mut().gossipsub.subscribe(&topic);
            if let Err(e) = result {
                warn!("Failed to subscribe to topic: {:?}", e);
                return Err(Box::new(e));
            }
            local_topics.push(topic);
        } else {
            let topic = gossipsub::IdentTopic::new(CONSENSUS_TOPIC);
            let result = swarm.behaviour_mut().gossipsub.subscribe(&topic);
            if let Err(e) = result {
                warn!("Failed to subscribe to topic: {:?}", e);
                return Err(Box::new(e));
            }
            local_topics.push(topic);

            let topic = gossipsub::IdentTopic::new(MEMPOOL_TOPIC);
            let result = swarm.behaviour_mut().gossipsub.subscribe(&topic);
            if let Err(e) = result {
                warn!("Failed to subscribe to topic: {:?}", e);
                return Err(Box::new(e));
            }
            local_topics.push(topic);
        }

        let topic = gossipsub::IdentTopic::new(CONTACT_INFO);
        let result = swarm.behaviour_mut().gossipsub.subscribe(&topic);
        if let Err(e) = result {
            warn!("Failed to subscribe to topic: {:?}", e);
            return Err(Box::new(e));
        }
        local_topics.push(topic);

        // Listen on all assigned port for this id
        swarm.listen_on(config.address.parse()?)?;

        let announce_gossip_address = Self::get_announce_gossip_address(fc_network, config).await;
        let announce_rpc_address = match Self::get_announce_rpc_address(fc_network, config).await {
            Ok(addr) => addr,
            Err(e) => {
                warn!("Failed to get announce RPC address: {}", e);
                "".to_string()
            }
        };

        info!(
            announce_gossip_address,
            announce_rpc_address, "Configured announce addresses",
        );

        // ~5 seconds of buffer (assuming 1K msgs/pec)
        let (tx, rx) = mpsc::channel(5000);
        let hyper_enabled = capabilities.iter().any(|cap| cap == CAPABILITY_HYPER);
        if hyper_enabled {
            let topic = gossipsub::IdentTopic::new(HYPER_TOPIC);
            if let Err(e) = swarm.behaviour_mut().gossipsub.subscribe(&topic) {
                warn!("Failed to subscribe to topic: {:?}", e);
            }
            local_topics.push(topic);
        }

        let templates = local_topics;
        let mut local_topics = Vec::new();
        for topic in templates {
            let _ = swarm.behaviour_mut().gossipsub.unsubscribe(&topic);
            for name in topic_schedule.subscriptions(topic.hash().as_str()) {
                let topic = gossipsub::IdentTopic::new(name);
                swarm.behaviour_mut().gossipsub.subscribe(&topic)?;
                local_topics.push(topic);
            }
        }
        let direct_peers: HashSet<PeerId> = config.direct_peers().into_iter().collect();
        let mut discovery = discovery::Book::new(
            *swarm.local_peer_id(),
            fc_network == FarcasterNetwork::Devnet,
        );
        if config.discovery.enabled {
            discovery.load(&config.discovery.cache_path, Instant::now());
            for seed in &config.discovery.bootstrap_peers {
                let mut addr: Multiaddr = seed.parse()?;
                let Some(libp2p::multiaddr::Protocol::P2p(peer)) = addr.pop() else {
                    return Err(
                        format!("discovery bootstrap must end in /p2p/<peer-id>: {seed}").into(),
                    );
                };
                if let Some(addr) = discovery.learn(peer, addr, false, true, Instant::now()) {
                    swarm
                        .behaviour_mut()
                        .kad
                        .as_mut()
                        .unwrap()
                        .add_address(&peer, addr);
                }
            }
            if let Ok(addr) = announce_gossip_address.parse() {
                if let Some(addr) = discovery::address(
                    *swarm.local_peer_id(),
                    addr,
                    fc_network == FarcasterNetwork::Devnet,
                ) {
                    swarm.add_external_address(addr);
                }
            }
        }

        let (mempool_verdicts_tx, mempool_verdicts_rx) = mpsc::channel(MEMPOOL_VERDICT_CAPACITY);
        Ok(SnapchainGossip {
            mempool_verdicts_tx,
            mempool_verdicts_rx,
            mempool_verdict_slots: Arc::new(Semaphore::new(MEMPOOL_VERDICT_CAPACITY)),
            topic_schedule,
            swarm,
            tx,
            rx,
            system_tx,
            sync_channels: HashMap::new(),
            read_node,
            discovery_config: config.discovery.clone(),
            discovery,
            recent_votes: RecentVotes::default(),
            proposal_recovery: Default::default(),
            bootstrap_addrs: config.bootstrap_addrs().into_iter().collect(),
            announce_gossip_address,
            announce_rpc_address,
            fc_network,
            contact_info_interval: config.contact_info_interval,
            bootstrap_reconnect_interval: config.bootstrap_reconnect_interval,
            statsd_client,
            connected_bootstrap_addrs: HashSet::new(),
            enable_autodiscovery: config.enable_autodiscovery,
            peers: BTreeMap::new(),
            peer_blocklist: Arc::new(Mutex::new(HashSet::new())),
            capabilities,
            hyper_enabled,
            direct_peers,
            bootstrap_peer_addrs: HashMap::new(),
            bounced_bootstrap_addrs: HashSet::new(),
            force_bounce_streak: HashMap::new(),
            local_topics,
            boot_resub_done: Arc::new(AtomicBool::new(false)),
            last_force_bounce_at: HashMap::new(),
            peer_connected_at: HashMap::new(),
            direct_peer_force_bounce_count: Arc::new(AtomicU64::new(0)),
            metrics: GossipMetrics::new(),
            observed_addrs: HashMap::new(),
            diagnostics_requests: HashMap::new(),
            validator_peers: HashSet::new(),
        })
    }

    /// Handle to the per-peer gossip metrics. Cloned by `main` so the
    /// cumulative counters can be registered into the shared Prometheus
    /// registry after the gossip event loop has been spawned (the `Family`
    /// values are `Arc`-backed, so the clone shares storage).
    pub fn metrics(&self) -> GossipMetrics {
        self.metrics.clone()
    }

    /// Set the validator `PeerId`s allowed to query the mesh-diagnostics
    /// behaviour. Call once at startup (from the configured validator set);
    /// until set, the responder is fail-closed and answers no one.
    pub fn set_consensus_validator_sets(&mut self, config: &crate::consensus::consensus::Config) {
        self.proposal_recovery.configure(config);
    }

    pub fn set_validator_peers(&mut self, peers: HashSet<PeerId>) {
        self.validator_peers = peers;
    }

    /// Shared handle to the peer blocklist. Tests use this to simulate network
    /// partitions: any peer whose `PeerId` is in the set has its inbound gossip
    /// messages dropped. The lock is held only briefly (HashSet read), and the
    /// production code path leaves the set empty.
    pub fn peer_blocklist_handle(&self) -> Arc<Mutex<HashSet<PeerId>>> {
        self.peer_blocklist.clone()
    }

    /// Handle to observe the boot one-shot resub flag from outside the
    /// spawned `start()` task. Tests poll this to assert that the cycle
    /// fired after the first direct-peer `ConnectionEstablished`.
    pub fn boot_resub_done_handle(&self) -> Arc<AtomicBool> {
        self.boot_resub_done.clone()
    }

    /// Handle to observe the lifetime count of `direct_peer_force_bounce`
    /// events. Tests use this to assert that the periodic self-heal sweep
    /// disconnected a peer when the bug condition was synthesized.
    pub fn direct_peer_force_bounce_count_handle(&self) -> Arc<AtomicU64> {
        self.direct_peer_force_bounce_count.clone()
    }

    async fn get_announce_rpc_address(
        fc_network: FarcasterNetwork,
        config: &Config,
    ) -> Result<String, reqwest::Error> {
        if !config.announce_rpc_address.is_empty() {
            return Ok(config.announce_rpc_address.clone());
        }

        if fc_network == FarcasterNetwork::Devnet {
            // Don't try to fetch public IP for devnet/during tests
            return Ok("".to_string());
        }

        // If no config-defined announce RPC IP exists, detect the public IP.
        Self::get_public_ip()
            .await
            // Use http if using IP address (assumeno SSL)
            .map(|ip| format!("http://{}:{}", ip, DEFAULT_RPC_PORT))
    }

    async fn get_announce_gossip_address(fc_network: FarcasterNetwork, config: &Config) -> String {
        if !config.announce_address.is_empty() {
            return config.announce_address.clone();
        }

        if fc_network == FarcasterNetwork::Devnet {
            // Don't try to fetch public IP for devnet/during tests
            // Fallback to address.
            return config.address.clone();
        }

        // If no config-defined announce IP exists, detect the public IP.
        // Falling back to the address also defined in the config
        let public_ip = Self::get_public_ip().await;

        match public_ip {
            Ok(address) => format!("/ip4/{}/udp/{}/quic-v1", address, DEFAULT_GOSSIP_PORT),
            Err(error) => {
                warn!("Detecting public IP failed with error: {}", error);

                // Fallback to address.
                config.address.clone()
            }
        }
    }

    async fn get_public_ip() -> Result<String, reqwest::Error> {
        let client = Client::builder().timeout(Duration::from_secs(3)).build()?;
        client
            .get("https://api.ipify.org")
            .send()
            .await?
            .text()
            .await
    }

    fn dial(
        swarm: &mut Swarm<SnapchainBehavior>,
        addr: &String,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let parsed_addr: libp2p::Multiaddr = addr.parse()?;
        let opts = DialOpts::unknown_peer_id()
            .address(parsed_addr.clone())
            .build();
        info!("Dialing peer: {:?} ({:?})", parsed_addr, addr);
        let res = swarm.dial(opts);
        if let Err(e) = res {
            warn!("Failed to dial peer {:?}: {:?}", parsed_addr.clone(), e);
            return Err(Box::new(e));
        }
        Ok(())
    }

    pub async fn check_and_reconnect_to_bootstrap_peers(&mut self) {
        let connected_peers_count = self.swarm.connected_peers().count();
        // Validators should stay connected to all bootstrap peers. Read nodes should only try to
        // connect if they're connected to too few peers, or to bring back a bootstrap peer the
        // self-heal sweep bounced. The sweep runs after this on the same tick, so a bounced peer
        // is redialed one full interval later, after it has seen the old connection close.
        let redial_all = !self.read_node || connected_peers_count < self.bootstrap_addrs.len();
        for addr in &self.bootstrap_addrs {
            if self.connected_bootstrap_addrs.contains(addr) {
                continue;
            }
            if redial_all || self.bounced_bootstrap_addrs.contains(addr) {
                warn!("Attempting to reconnect to bootstrap peer: {}", addr);
                let _ = Self::dial(&mut self.swarm, &addr);
            }
        }
    }

    pub fn publish_contact_info(&mut self) {
        let current_version = EngineVersion::current(self.fc_network).protocol_version();
        let contact_info = ContactInfo {
            body: Some(ContactInfoBody {
                peer_id: self.swarm.local_peer_id().to_bytes(),
                gossip_address: self.announce_gossip_address.clone(),
                announce_rpc_address: self.announce_rpc_address.clone(),
                network: self.fc_network as i32,
                snapchain_version: current_version.to_string(),
                timestamp: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_millis() as u64,
                capabilities: self.capabilities.clone(),
            }),
        };

        let gossip_message = GossipMessage {
            gossip_message: Some(gossip_message::GossipMessage::ContactInfoMessage(
                contact_info,
            )),
        };
        self.publish(gossip_message.encode_to_vec(), CONTACT_INFO);
    }

    /// Do not relay a mempool message until its actual admission result arrives.
    /// Both the number of waiters and their lifetime are bounded; never block
    /// the swarm loop behind a full node channel or slow L1 validation.
    fn defer_mempool_verdict(
        &mut self,
        id: gossipsub::MessageId,
        peer: PeerId,
        sender: Option<&Sender<SystemMessage>>,
        request: MempoolRequest,
    ) {
        let ignored = |this: &mut Self| {
            this.swarm
                .behaviour_mut()
                .gossipsub
                .report_message_validation_result(&id, &peer, gossipsub::MessageAcceptance::Ignore);
        };
        let Some(sender) = sender else {
            ignored(self);
            return;
        };
        let Ok(permit) = self.mempool_verdict_slots.clone().try_acquire_owned() else {
            ignored(self);
            return;
        };
        let MempoolRequest::AddMessage(message, source, _) = request else {
            ignored(self);
            return;
        };
        let (reply, answer) = oneshot::channel();
        if sender
            .try_send(SystemMessage::Mempool(MempoolRequest::AddMessage(
                message,
                source,
                Some(reply),
            )))
            .is_err()
        {
            ignored(self);
            return;
        }
        let verdicts = self.mempool_verdicts_tx.clone();
        tokio::spawn(async move {
            let accepted = matches!(
                tokio::time::timeout(MEMPOOL_VERDICT_TIMEOUT, answer).await,
                Ok(Ok(Ok(())))
            );
            let _ = verdicts.try_send((id, peer, accepted));
            drop(permit);
        });
    }

    pub async fn start(self: &mut Self) {
        let mut reconnect_timer = tokio::time::interval(self.bootstrap_reconnect_interval);

        let mut publish_contact_info_timer = tokio::time::interval(self.contact_info_interval);

        let mut discovery_timer = tokio::time::interval(Duration::from_secs(1));
        let mut lookup_timer = tokio::time::interval(Duration::from_secs(30));
        let mut save_timer = tokio::time::interval(Duration::from_secs(60));
        let mut cache_write: Option<tokio::task::JoinHandle<()>> = None;
        // Different nodes resend at different times; no signature is recreated.
        let mut vote_timer =
            tokio::time::interval(Duration::from_millis(2000 + rand::random::<u64>() % 500));
        loop {
            tokio::select! {
                Some((id, peer, accepted)) = self.mempool_verdicts_rx.recv() => {
                    let verdict = if accepted { gossipsub::MessageAcceptance::Accept } else { gossipsub::MessageAcceptance::Ignore };
                    self.swarm.behaviour_mut().gossipsub.report_message_validation_result(&id, &peer, verdict);
                    self.statsd_client.count("gossip.mempool_verdict", 1, vec![("verdict", if accepted { "accept" } else { "ignore" })]);
                }
                _ = vote_timer.tick(), if !self.read_node => {
                    for vote in self.recent_votes.pending() {
                        if let Some((_, bytes)) = self.process_gossip_event(Some(GossipEvent::BroadcastSignedVote(vote))) {
                            self.publish(bytes, CONSENSUS_TOPIC);
                            self.statsd_client.count("gossip.vote_rebroadcast", 1, vec![]);
                        }
                    }
                },
                _ = discovery_timer.tick(), if self.discovery_config.enabled || self.enable_autodiscovery => {
                    let connected = self.swarm.connected_peers().copied().collect();
                    self.statsd_client.gauge("gossip.discovery.known_peers", self.discovery.peer_ids().count() as u64, vec![]);
                    self.statsd_client.gauge("gossip.discovery.pending_dials", self.discovery.pending_count() as u64, vec![]);
                    for (peer, addresses) in self.discovery.candidates(&connected, self.discovery_config.target_peers.min(32), Instant::now()) {
                        let opts = DialOpts::peer_id(peer).addresses(addresses).condition(libp2p::swarm::dial_opts::PeerCondition::DisconnectedAndNotDialing).build();
                        if let Err(error) = self.swarm.dial(opts) { self.discovery.failed(peer, Instant::now()); debug!(%peer, %error, "Discovery dial deferred"); }
                    }
                },
                _ = lookup_timer.tick(), if self.discovery_config.enabled => {
                    if let Some(kad) = self.swarm.behaviour_mut().kad.as_mut() {
                        kad.get_closest_peers(PeerId::random());
                    }
                },
                _ = save_timer.tick(), if self.discovery_config.enabled && !self.discovery_config.cache_path.as_os_str().is_empty() => {
                    if cache_write.as_ref().is_none_or(|t| t.is_finished()) {
                        let path = self.discovery_config.cache_path.clone();
                        let snapshot = self.discovery.snapshot();
                        cache_write = Some(tokio::spawn(async move { if let Err(error) = discovery::save(path, snapshot).await { warn!(%error, "Cannot persist discovered peers"); } }));
                    }
                },
                _ = reconnect_timer.tick() => {
                    self.check_and_reconnect_to_bootstrap_peers().await;
                    self.statsd_client.gauge("gossip.connected_peers", self.swarm.connected_peers().count() as u64, vec![]);
                    self.statsd_client.gauge("gossip.sync_channels", self.sync_channels.len() as u64, vec![]);

                    // Refresh derived per-peer gossip rates from the cumulative
                    // counters. Collect first so we don't hold a borrow of the
                    // swarm across the metrics call.
                    let connected: Vec<PeerId> = self.swarm.connected_peers().cloned().collect();
                    self.metrics.refresh_rates(connected.iter(), &ALL_TOPICS);

                    // Mesh self-heal sweep. Snapshot per-peer topic subscriptions
                    // once per tick; iterate `direct_peers` (small intentional set)
                    // looking for peers that are libp2p-connected but missing the
                    // CONTACT_INFO subscription. CONTACT_INFO is the universal
                    // marker — subscribed to unconditionally by both validators
                    // and read nodes — so its absence is unambiguous evidence
                    // the SUBSCRIBE round-trip didn't complete after connect.
                    // Fix: targeted disconnect to force a fresh handshake.
                    let contact_info_hash = gossipsub::IdentTopic::new(CONTACT_INFO).hash();
                    let now = Instant::now();
                    let bounce_cooldown = Duration::from_secs(60);
                    // SUBSCRIBE round-trip settle window. `gossipsub.all_peers()` reports
                    // a peer the moment libp2p establishes the connection — before any
                    // SUBSCRIBE control RPCs have been exchanged. Bouncing inside this
                    // window would mistake healthy mid-handshake peers for the bug
                    // condition. 30s is ~20× the default 500ms heartbeat that paces
                    // SUBSCRIBE delivery, comfortably above any reasonable settle.
                    let connection_settle_threshold = Duration::from_secs(30);

                    let mut peer_topics_snapshot: HashMap<PeerId, Vec<gossipsub::TopicHash>> = self
                        .swarm
                        .behaviour()
                        .gossipsub
                        .all_peers()
                        .map(|(p, ts)| (*p, ts.into_iter().cloned().collect()))
                        .collect();

                    let legacy_contact = gossipsub::IdentTopic::new("contact-info").hash();
                    for topics in peer_topics_snapshot.values_mut() {
                        if topics.contains(&legacy_contact) && !topics.contains(&contact_info_hash) {
                            topics.push(contact_info_hash.clone());
                        }
                    }

                    // Reconcile `peer_connected_at` against the current snapshot. Two
                    // directions of cleanup, both defensive against missed events:
                    //
                    // 1. Drop entries for peers no longer in gossipsub's connected
                    //    set. Catches cases where ConnectionClosed wasn't observed
                    //    (transport-level errors that bypass the normal close path).
                    //    Without this, a missed close would leave the entry stale
                    //    forever and the settle-time gate would short-circuit on a
                    //    re-used PeerId.
                    //
                    // 2. Insert entries for direct peers that ARE gossipsub-connected
                    //    but missing from the map. Catches the inverse case where we
                    //    missed ConnectionEstablished (or pruned wrongly above).
                    //    Conservative recovery: setting the timestamp to `now`
                    //    restarts the settle clock, so we'd rather skip a bounce
                    //    once than bounce a healthy peer.
                    self.peer_connected_at
                        .retain(|peer_id, _| peer_topics_snapshot.contains_key(peer_id));
                    for peer_id in peer_topics_snapshot.keys() {
                        if self.is_self_heal_target(peer_id) {
                            self.peer_connected_at.entry(*peer_id).or_insert(now);
                        }
                    }

                    // A target that has completed the round-trip ends its bounce streak.
                    self.force_bounce_streak.retain(|peer_id, _| {
                        !peer_topics_snapshot
                            .get(peer_id)
                            .is_some_and(|topics| topics.contains(&contact_info_hash))
                    });

                    let heal_targets: Vec<PeerId> = self.direct_peers.iter()
                        .chain(self.bootstrap_peer_addrs.keys())
                        .chain(self.discovery.peer_ids())
                        .copied()
                        .collect::<HashSet<_>>()
                        .into_iter()
                        .collect();
                    let bouncable = peers_to_bounce(
                        heal_targets,
                        &peer_topics_snapshot,
                        &contact_info_hash,
                        &BounceTimers {
                            connected_at: &self.peer_connected_at,
                            last_bounce: &self.last_force_bounce_at,
                            streak: &self.force_bounce_streak,
                            settle: connection_settle_threshold,
                            cooldown: bounce_cooldown,
                        },
                        now,
                    );

                    for peer_id in bouncable {
                        let is_direct = self.direct_peers.contains(&peer_id);
                        warn!(peer = %peer_id, direct = is_direct, "Peer connected but missing CONTACT_INFO subscription — bouncing");
                        let _ = self.swarm.disconnect_peer_id(peer_id);
                        self.last_force_bounce_at.insert(peer_id, now);
                        *self.force_bounce_streak.entry(peer_id).or_insert(0) += 1;
                        if is_direct {
                            self.statsd_client.count("gossip.direct_peer_force_bounce", 1, vec![]);
                            self.direct_peer_force_bounce_count.fetch_add(1, Ordering::Relaxed);
                        } else {
                            self.statsd_client.count("gossip.bootstrap_peer_force_bounce", 1, vec![]);
                        }
                        if let Some(addr) = self.bootstrap_peer_addrs.get(&peer_id) {
                            self.bounced_bootstrap_addrs.insert(addr.clone());
                        }
                    }

                    // Smoking-gun gauge: direct peers that are connected but
                    // haven't completed a SUBSCRIBE round-trip with us.
                    // Steady state = 0. Reuses peer_topics_snapshot above.
                    let direct_missing_contact_info: u64 = self.direct_peers.iter()
                        .filter(|peer_id| {
                            peer_topics_snapshot
                                .get(*peer_id)
                                .is_some_and(|topics| !topics.contains(&contact_info_hash))
                        })
                        .count() as u64;
                    self.statsd_client.gauge("gossip.direct_peer_missing_contact_info_topic", direct_missing_contact_info, vec![]);
                    // Same signal for bootstrap peers. On a read node a non-zero value means
                    // mempool publishes to those validators are being dropped.
                    let bootstrap_missing_contact_info: u64 = self.bootstrap_peer_addrs.keys()
                        .filter(|peer_id| !self.direct_peers.contains(*peer_id))
                        .filter(|peer_id| {
                            peer_topics_snapshot
                                .get(*peer_id)
                                .is_some_and(|topics| !topics.contains(&contact_info_hash))
                        })
                        .count() as u64;
                    self.statsd_client.gauge("gossip.bootstrap_peer_missing_contact_info_topic", bootstrap_missing_contact_info, vec![]);

                    // Validators only: surface consensus mesh size so we can
                    // alert if grafts to N-1 peers don't establish.
                    if !self.read_node {
                        let mesh_size = ["consensus", CONSENSUS_TOPIC].into_iter()
                            .flat_map(|name| self.swarm.behaviour().gossipsub.mesh_peers(&gossipsub::IdentTopic::new(name).hash()).copied().collect::<Vec<_>>())
                            .collect::<HashSet<_>>().len() as u64;
                        self.statsd_client.gauge("gossip.consensus_mesh_size", mesh_size, vec![]);
                    }

                    // Steady-state-cost canary for the system_tx capacity bump
                    // (Change A). If `used / capacity > 0.8` for >1 tick, the
                    // consensus actor isn't draining fast enough and we need a
                    // bigger buffer or a faster consumer.
                    if let Some(tx) = &self.system_tx {
                        let cap = tx.max_capacity() as u64;
                        let used = (tx.max_capacity() - tx.capacity()) as u64;
                        self.statsd_client.gauge("gossip.system_tx_queue_used", used, vec![]);
                        self.statsd_client.gauge("gossip.system_tx_queue_capacity", cap, vec![]);
                    }
                },
                _ = publish_contact_info_timer.tick() => {
                    if self.read_node || self.discovery_config.enabled {
                        info!("Publishing contact info");
                        self.publish_contact_info()
                    }
                }
                gossip_event = self.swarm.select_next_some() => {
                    match gossip_event {
                        SwarmEvent::ConnectionEstablished {peer_id, endpoint, ..} => {
                            self.discovery.connected(peer_id);
                            if let libp2p::core::ConnectedPoint::Dialer { address, .. } = &endpoint {
                                let address = address.to_string();
                                if self.bootstrap_addrs.contains(&address) {
                                    self.bounced_bootstrap_addrs.remove(&address);
                                    self.bootstrap_peer_addrs.insert(peer_id, address);
                                }
                            }
                            let is_direct = self.direct_peers.contains(&peer_id);
                            // Track first-connect time for the sweep settle-time check.
                            // Bounded to direct peers only — the sweep doesn't bounce
                            // non-direct peers, so tracking them would just be a slow
                            // memory leak on read nodes that accept many connections.
                            // `or_insert_with` keeps the original timestamp if multiple
                            // connections to the same direct peer fire
                            // ConnectionEstablished in succession.
                            if self.is_self_heal_target(&peer_id) {
                                self.peer_connected_at.entry(peer_id).or_insert_with(Instant::now);
                            }
                            // Authoritative, conflict-free observed address of the live
                            // connection (independent of any self-announced IP). Last
                            // connection wins; used for DERIVED peer entries in the mesh view.
                            self.observed_addrs.insert(peer_id, endpoint.get_remote_address().clone());
                            info!(total_peers = self.swarm.connected_peers().count(), direct = is_direct, "Connection established with peer: {peer_id}");
                            if let Some(system_tx) = &self.system_tx {
                                let event = MalachiteNetworkEvent::PeerConnected(MalachitePeerId::from_libp2p(&peer_id));
                                if let Err(e) = system_tx.send(SystemMessage::MalachiteNetwork(MalachiteEventShard::None, event)).await {
                                    warn!("Failed to send connection established message: {}", e);
                                }
                            }
                            match endpoint {
                                libp2p::core::ConnectedPoint::Dialer { address, ..} => {
                                    if self.bootstrap_addrs.contains(&address.to_string()) {
                                        self.connected_bootstrap_addrs.insert(address.to_string());
                                    }

                                },
                                libp2p::core::ConnectedPoint::Listener { .. } => {},
                            };

                            // Boot one-shot: when the first direct peer's connection is
                            // established, cycle unsubscribe/subscribe on every topic this
                            // node has joined. This forces fresh UNSUBSCRIBE+SUBSCRIBE
                            // control RPCs out to every connected peer regardless of mesh
                            // state — defends against the libp2p-gossipsub
                            // `other_established > 0` early-return that suppresses the
                            // normal subscribe-on-connect path during reconnect races.
                            // Fires once per process lifetime.
                            if is_direct
                                && !self.boot_resub_done.swap(true, Ordering::Relaxed)
                            {
                                // `swap(true)` claims the slot atomically and tells us
                                // whether we won the race (returned `false` = was unset =
                                // we are the first). Any future edit that introduces an
                                // .await mid-block cannot regress to multi-fire because
                                // the slot is already taken before any work begins.
                                info!(peer = %peer_id, "Performing one-shot unsub/sub cycle for direct peer mesh refresh");
                                let topics_to_cycle: Vec<gossipsub::IdentTopic> = self.local_topics.to_vec();
                                {
                                    let gs = &mut self.swarm.behaviour_mut().gossipsub;
                                    for topic in &topics_to_cycle {
                                        let _ = gs.unsubscribe(topic);
                                        if let Err(e) = gs.subscribe(topic) {
                                            warn!("Boot resub: failed to re-subscribe to {}: {:?}", topic, e);
                                        }
                                    }
                                }
                                self.statsd_client.count("gossip.boot_resub_fired", 1, vec![]);
                            }
                        },
                        SwarmEvent::ConnectionClosed {peer_id, cause, endpoint, ..} => {
                            let is_direct = self.direct_peers.contains(&peer_id);
                            // Only forget the first-connect time when ALL connections
                            // to this peer have closed. Until then, the peer is still
                            // logically connected and the settle-time clock should
                            // keep running from the first ConnectionEstablished. The
                            // periodic sweep also runs a defensive prune in case this
                            // event is somehow missed (transport-level errors that
                            // bypass the close path), so leaks here are self-healing.
                            if self.is_self_heal_target(&peer_id) && !self.swarm.is_connected(&peer_id) {
                                self.peer_connected_at.remove(&peer_id);
                            }
                            // Evict the peer's gossip-metric series and observed
                            // address once fully disconnected, bounding cardinality
                            // to connected peers.
                            if !self.swarm.is_connected(&peer_id) {
                                self.metrics.remove_peer(&peer_id, &ALL_TOPICS);
                                self.observed_addrs.remove(&peer_id);
                                self.discovery.failed(peer_id, Instant::now());
                            }
                            info!(direct = is_direct, "Connection closed with peer: {:?} due to: {:?}", peer_id, cause);
                            // Sync can keep using this peer while another connection
                            // remains open (for example during a QUIC reconnect).
                            if !self.swarm.is_connected(&peer_id) {
                                if let Some(system_tx) = &self.system_tx {
                                    let event = MalachiteNetworkEvent::PeerDisconnected(MalachitePeerId::from_libp2p(&peer_id));
                                    if let Err(e) = system_tx.send(SystemMessage::MalachiteNetwork(MalachiteEventShard::None, event)).await {
                                        warn!("Failed to send connection closed message: {}", e);
                                    }
                                }
                            }
                            match endpoint {
                                libp2p::core::ConnectedPoint::Dialer { address, ..} => {
                                    self.connected_bootstrap_addrs.remove(&address.to_string());
                                },
                                libp2p::core::ConnectedPoint::Listener { .. } => {},
                            };
                        },
                        SwarmEvent::Behaviour(SnapchainBehaviorEvent::Gossipsub(gossipsub::Event::Subscribed { peer_id, topic })) => {
                            let is_direct = self.direct_peers.contains(&peer_id);
                            info!(direct = is_direct, "Peer: {peer_id} subscribed to topic: {topic}");
                        },
                        SwarmEvent::Behaviour(SnapchainBehaviorEvent::Gossipsub(gossipsub::Event::Unsubscribed { peer_id, topic })) => {
                            let is_direct = self.direct_peers.contains(&peer_id);
                            info!(direct = is_direct, "Peer: {peer_id} unsubscribed to topic: {topic}");
                        },
                        SwarmEvent::NewListenAddr { address, .. } => {
                            info!(address = address.to_string(), "Local node is listening");
                            if let Some(system_tx) = &self.system_tx {
                                if let Err(e) = system_tx.send(SystemMessage::MalachiteNetwork(MalachiteEventShard::None, MalachiteNetworkEvent::Listening(address))).await {
                                    warn!("Failed to send Listening message: {}", e);
                                }
                            }
                        },
                        SwarmEvent::OutgoingConnectionError {connection_id: _, peer_id, error} => {
                            if let Some(peer) = peer_id { self.discovery.failed(peer, Instant::now()); }
                            warn!("Failed to dial peer: {:?} due to: {:?}", peer_id, error);
                        },
                        SwarmEvent::Behaviour(SnapchainBehaviorEvent::Gossipsub(gossipsub::Event::Message {
                            propagation_source: peer_id,
                            message_id: _id,
                            message,
                        })) => {
                            // Test-only partition simulation: drop messages whose
                            // immediate sender is on the local blocklist. Production
                            // leaves the set empty so this is a HashSet contains check
                            // under an uncontended `parking_lot::Mutex` (no poisoning,
                            // no thread parking, won't block the tokio executor).
                            let blocked = self.peer_blocklist.lock().contains(&peer_id);
                            let data = if blocked { None } else {
                                self.topic_schedule.inbound(message.topic.as_str(), &message.data)
                            };
                            let Some(data) = data else {
                                self.swarm.behaviour_mut().gossipsub.report_message_validation_result(&_id, &peer_id, gossipsub::MessageAcceptance::Ignore);
                                continue;
                            };
                            let is_mempool = snapchain_proto::topics::canonical(message.topic.as_str()) == Some(MEMPOOL_TOPIC);
                            let decoded = match proto::GossipMessage::decode(data.as_slice()) {
                                Ok(decoded) => decoded,
                                Err(err) => {
                                    warn!(%err, "Failed to decode gossip message");
                                    self.swarm.behaviour_mut().gossipsub.report_message_validation_result(&_id, &peer_id, gossipsub::MessageAcceptance::Ignore);
                                    continue;
                                }
                            };
                            // The envelope must agree with the topic before any relay.
                            // Otherwise a mempool payload on a consensus topic could
                            // bypass admission and quota checks.
                            let mempool_payload = matches!(&decoded.gossip_message, Some(gossip_message::GossipMessage::MempoolMessage(_)));
                            if is_mempool != mempool_payload {
                                self.swarm.behaviour_mut().gossipsub.report_message_validation_result(&_id, &peer_id, gossipsub::MessageAcceptance::Ignore);
                                continue;
                            }
                            if !is_mempool {
                                self.swarm.behaviour_mut().gossipsub.report_message_validation_result(&_id, &peer_id, gossipsub::MessageAcceptance::Accept);
                            }
                            // Per-peer/per-topic gossip volume. `IdentTopic` uses
                            // identity hashing, so `topic.as_str()` is the human
                            // topic name (e.g. "consensus"). Cumulative — rates are
                            // derived by the sampler on the periodic tick.
                            self.metrics.record_message(
                                &peer_id,
                                message.topic.as_str(),
                                message.data.len() as u64,
                            );
                            // Take an owned sender if present to avoid holding an immutable borrow during mutable self call
                            let maybe_sender = self.system_tx.as_ref().cloned();
                            let message_source = message.source;
                            let messages = self.proposal_recovery.process(message_source, decoded);
                            for message in messages {
                                // Mapping also updates peer discovery when no system
                                // consumer is attached (for example in a gossip-only node).
                                let system_message = self.map_decoded_gossip(peer_id, message_source, message);
                                if is_mempool {
                                    if let Some(SystemMessage::Mempool(request)) = system_message {
                                        self.defer_mempool_verdict(_id.clone(), peer_id, maybe_sender.as_ref(), request);
                                    } else {
                                        self.swarm.behaviour_mut().gossipsub.report_message_validation_result(&_id, &peer_id, gossipsub::MessageAcceptance::Ignore);
                                    }
                                } else if let (Some(system_tx), Some(system_message)) = (&maybe_sender, system_message) {
                                    if let Err(e) = system_tx.send(system_message).await {
                                        warn!("Failed to send system block message: {}", e);
                                    }
                                }
                            }
                        },
                        SwarmEvent::Behaviour(SnapchainBehaviorEvent::Identify(identify::Event::Received { peer_id, info, .. })) => {
                            if info.public_key.to_peer_id() == peer_id && info.protocol_version == discovery::identify_protocol(self.fc_network as i32) {
                                self.learn_verified_addresses(peer_id, info.listen_addrs);
                            }
                        },
                        SwarmEvent::Behaviour(SnapchainBehaviorEvent::Kad(kad::Event::OutboundQueryProgressed { result: kad::QueryResult::GetClosestPeers(result), .. })) => {
                            let peers = match result { Ok(ok) => ok.peers, Err(kad::GetClosestPeersError::Timeout { peers, .. }) => peers };
                            for p in peers {
                                for addr in p.addrs.into_iter().take(4) { self.discovery.learn(p.peer_id, addr, false, false, Instant::now()); }
                            }
                        },
                        SwarmEvent::Behaviour(SnapchainBehaviorEvent::Kad(kad::Event::RoutingUpdated { peer, addresses, .. })) => {
                            for addr in addresses.iter().take(4) { self.discovery.learn(peer, addr.clone(), false, false, Instant::now()); }
                        },
                        SwarmEvent::Behaviour(SnapchainBehaviorEvent::Rpc(sync_event)) => {
                            match sync_event {
                                sync::Event::Message {peer, message, connection_id: _} => {
                                    match message {
                                        libp2p::request_response::Message::Request {
                                            request_id,
                                            request,
                                            channel,
                                        } => {
                                            self.sync_channels.insert(request_id, channel);
                                            let request = sync::RawMessage::Request {
                                                request_id,
                                                peer: MalachitePeerId::from_libp2p(&peer),
                                                body: request.0,
                                            };
                                            if let Some(system_tx) = &self.system_tx {
                                                let event = Self::map_sync_message_to_system_message(request);
                                                if let Some(event) = event {
                                                    if let Err(e) = system_tx.send(event).await {
                                                        warn!("Failed to send RPC request message: {}", e);
                                                    }
                                                }
                                            }
                                        },
                                       libp2p::request_response::Message::Response {
                                            request_id,
                                            response,
                                        } => {
                                            let event = sync::RawMessage::Response {
                                                request_id,
                                                peer: MalachitePeerId::from_libp2p(&peer),
                                                body: response.0,
                                            };
                                            if let Some(system_tx) = &self.system_tx {
                                                let event = Self::map_sync_message_to_system_message(event);
                                                if let Some(event) = event {
                                                    if let Err(e) = system_tx.send(event).await {
                                                        warn!("Failed to send RPC request message: {}", e);
                                                    }
                                                }
                                            }
                                        },
                                    }
                                },
                                sync::Event::OutboundFailure {peer, connection_id: _, error, request_id: _} => {
                                    warn!("Failed to send RPC request to peer: {:?} due to: {:?}", peer, error);
                                }
                                sync::Event::InboundFailure {peer, connection_id: _, error, request_id} => {
                                    self.sync_channels.remove(&request_id);
                                    warn!("Failed to send RPC response to peer: {:?} due to: {:?}", peer, error);
                                }
                                _ => {}
                            }
                        }
                        SwarmEvent::Behaviour(SnapchainBehaviorEvent::Diagnostics(diag_event)) => {
                            match diag_event {
                                request_response::Event::Message { peer, message, .. } => match message {
                                    libp2p::request_response::Message::Request { channel, .. } => {
                                        // Only serve other validators (for now). A non-validator
                                        // requester is refused by dropping the response channel,
                                        // which surfaces as an OutboundFailure on their side.
                                        if !self.validator_peers.contains(&peer) {
                                            debug!(
                                                peer = %peer,
                                                "Ignoring mesh diagnostics request from non-validator"
                                            );
                                        } else {
                                            // Respond with RAW peer facts; the requesting aggregator
                                            // classifies against its own validator set + height.
                                            let view = self.get_mesh_view();
                                            if self
                                                .swarm
                                                .behaviour_mut()
                                                .diagnostics
                                                .send_response(channel, view)
                                                .is_err()
                                            {
                                                warn!("Failed to send mesh diagnostics response");
                                            }
                                        }
                                    }
                                    libp2p::request_response::Message::Response {
                                        request_id,
                                        response,
                                    } => {
                                        if let Some(tx) = self.diagnostics_requests.remove(&request_id) {
                                            let _ = tx.send(Ok(response));
                                        }
                                    }
                                },
                                request_response::Event::OutboundFailure { request_id, error, .. } => {
                                    if let Some(tx) = self.diagnostics_requests.remove(&request_id) {
                                        let _ = tx.send(Err(format!("{error:?}")));
                                    }
                                }
                                _ => {}
                            }
                        }
                        _ => {}
                    }
                }
                event = self.rx.recv() => {
                    let event = match event {
                        Some(GossipEvent::Shutdown(done)) => {
                            self.close_all_connections(SHUTDOWN_CLOSE_TIMEOUT).await;
                            let _ = done.send(());
                            return;
                        }
                        event => event,
                    };
                    if let Some((gossip_topics, encoded_message)) = self.process_gossip_event(event) {
                        for gossip_topic in gossip_topics {
                            match gossip_topic {
                                GossipTopic::Consensus => self.publish(encoded_message.clone(), CONSENSUS_TOPIC),
                                GossipTopic::DecidedValues=> self.publish(encoded_message.clone(), DECIDED_VALUES),
                                GossipTopic::ReadNodePeerStatuses => self.publish(encoded_message.clone(), READ_NODE_PEER_STATUSES),
                                GossipTopic::Mempool => self.publish(encoded_message.clone(), MEMPOOL_TOPIC),
                                GossipTopic::Hyper => self.publish(encoded_message.clone(), HYPER_TOPIC),
                                GossipTopic::SyncRequest(peer_id, reply_tx) => {
                                    let peer = peer_id.to_libp2p();
                                    let request_id = self.swarm.behaviour_mut().rpc.send_request(peer, Bytes::from(encoded_message.clone()));
                                    if let Err(e) = reply_tx.send(request_id) {
                                        warn!("Failed to send RPC request: {}", e);
                                    }
                                },
                                GossipTopic::SyncReply(request_id) => {
                                    let Some(channel) = self.sync_channels.remove(&request_id) else {
                                        warn!(%request_id, "Received Sync reply for unknown request ID");
                                        continue;
                                    };

                                    let result = self.swarm.behaviour_mut().rpc.send_response(channel, Bytes::from(encoded_message.clone()));
                                    if let Err(e) = result {
                                        warn!("Failed to send RPC response: {}", e);
                                    }
                                },
                            }
                        }
                    }
                }
            }
        }
    }

    /// Close every peer connection and keep driving the swarm until they are gone
    /// (or `timeout` passes), so peers see the close now. A process that just
    /// exits leaves each peer holding a dead connection until its QUIC idle
    /// timeout; if this node restarts inside that window, the peer counts the
    /// new connection as a second one and libp2p-gossipsub never re-announces
    /// its subscriptions to us.
    async fn close_all_connections(&mut self, timeout: Duration) {
        let peers: Vec<PeerId> = self.swarm.connected_peers().cloned().collect();
        info!(peers = peers.len(), "Closing peer connections for shutdown");
        for peer in peers {
            let _ = self.swarm.disconnect_peer_id(peer);
        }
        let deadline = tokio::time::sleep(timeout);
        tokio::pin!(deadline);
        while self.swarm.connected_peers().next().is_some() {
            tokio::select! {
                _ = &mut deadline => {
                    warn!(
                        remaining = self.swarm.connected_peers().count(),
                        "Timed out closing peer connections"
                    );
                    break;
                }
                _ = self.swarm.select_next_some() => {}
            }
        }
    }

    /// Peers the mesh self-heal sweep may bounce: configured direct peers and
    /// peers this node reached through a bootstrap address.
    fn is_self_heal_target(&self, peer_id: &PeerId) -> bool {
        self.direct_peers.contains(peer_id)
            || self.bootstrap_peer_addrs.contains_key(peer_id)
            || ((self.discovery_config.enabled || self.enable_autodiscovery)
                && self.discovery.contains(peer_id))
    }

    pub fn set_topic_routing_shards(&mut self, num_shards: u32) -> Result<(), String> {
        self.topic_schedule.set_num_shards(num_shards)
    }

    fn refresh_topic_subscriptions(&mut self) {
        let templates: std::collections::BTreeSet<_> = self
            .local_topics
            .iter()
            .filter_map(|t| snapchain_proto::topics::canonical(t.hash().as_str()))
            .collect();
        let desired: std::collections::BTreeSet<_> = templates
            .iter()
            .flat_map(|topic| self.topic_schedule.subscriptions(topic))
            .collect();
        for topic in &self.local_topics {
            if !desired.contains(topic.hash().as_str()) {
                let _ = self.swarm.behaviour_mut().gossipsub.unsubscribe(topic);
            }
        }
        self.local_topics = desired
            .into_iter()
            .map(|name| {
                let topic = gossipsub::IdentTopic::new(name);
                if let Err(error) = self.swarm.behaviour_mut().gossipsub.subscribe(&topic) {
                    warn!(%error, name, "Topic subscription failed");
                }
                topic
            })
            .collect();
    }

    fn publish(&mut self, message: Vec<u8>, topic: &str) {
        let previous = self.topic_schedule.phases();
        self.topic_schedule.observe_outbound(&message);
        if previous != self.topic_schedule.phases() {
            info!(phases = ?self.topic_schedule.phases(), "Gossip topic fork phase advanced");
            self.refresh_topic_subscriptions();
        }
        for topic in self.topic_schedule.publications(topic, &message) {
            let publish_topic = gossipsub::IdentTopic::new(topic);
            if let Err(e) = self
                .swarm
                .behaviour_mut()
                .gossipsub
                .publish(publish_topic, message.clone())
            {
                warn!("Failed to publish gossip message: {} ({:?})", e, topic);
                self.statsd_client
                    .count("gossip.publish_failed", 1, vec![("topic", topic)]);
            }
        }
    }

    fn learn_verified_addresses(&mut self, peer: PeerId, addresses: Vec<Multiaddr>) {
        let (addresses, removed) =
            self.discovery
                .verified_addresses(peer, addresses, Instant::now());
        if let Some(kad) = self.swarm.behaviour_mut().kad.as_mut() {
            for addr in removed {
                kad.remove_address(&peer, &addr);
            }
            for addr in addresses {
                kad.add_address(&peer, addr);
            }
        }
    }

    /// The caller supplies the signature-checked gossip author, not the relay.
    pub fn handle_contact_info(&mut self, contact_info: ContactInfo, author: PeerId) {
        let Some(body) = contact_info.body else {
            return;
        };
        let Ok(peer) = PeerId::from_bytes(&body.peer_id) else {
            return;
        };
        let now_ms = discovery::unix_seconds().saturating_mul(1000);
        if peer != author
            || body.network() != self.fc_network
            || body.snapchain_version
                != EngineVersion::current(self.fc_network)
                    .protocol_version()
                    .to_string()
            || body.timestamp > now_ms.saturating_add(300_000)
            || now_ms.saturating_sub(body.timestamp) > 1_800_000
        {
            debug!(%peer, %author, "Ignoring unauthenticated, stale or incompatible contact info");
            return;
        }
        let Ok(addr) = body.gossip_address.parse() else {
            return;
        };
        let Some(addr) =
            discovery::address(peer, addr, self.fc_network == FarcasterNetwork::Devnet)
        else {
            return;
        };
        // Bound the API's collected-contact view as well as the discovery book.
        self.peers
            .retain(|_, p| now_ms.saturating_sub(p.timestamp) <= 1_800_000);
        if self.peers.len() < discovery::MAX_PEERS || self.peers.contains_key(&peer) {
            self.peers.insert(peer, body);
        }
        if self.discovery_config.enabled || self.enable_autodiscovery {
            self.learn_verified_addresses(peer, vec![addr]);
        }
    }

    /// `peer_id` is the peer that relayed the message and `source` is its signed author.
    pub fn map_gossip_bytes_to_system_message(
        &mut self,
        peer_id: PeerId,
        source: Option<PeerId>,
        gossip_message: Vec<u8>,
    ) -> Option<SystemMessage> {
        match proto::GossipMessage::decode(gossip_message.as_slice()) {
            Ok(message) => self.map_decoded_gossip(peer_id, source, message),
            Err(e) => {
                warn!("Failed to decode gossip message: {}", e);
                None
            }
        }
    }

    fn map_decoded_gossip(
        &mut self,
        peer_id: PeerId,
        source: Option<PeerId>,
        gossip_message: proto::GossipMessage,
    ) -> Option<SystemMessage> {
        match gossip_message.gossip_message {
            Some(gossip_message::GossipMessage::ContactInfoMessage(contact_info)) => {
                if let Some(author) = source {
                    self.handle_contact_info(contact_info, author);
                }
                None
            }

            Some(proto::gossip_message::GossipMessage::ReadNodeMessage(read_node_message)) => {
                let read_node_message = read_node_message.read_node_message;
                match read_node_message {
                    None => None,
                    Some(read_node_message) => match read_node_message {
                        read_node_message::ReadNodeMessage::DecidedValue(decided_value) => {
                            Some(SystemMessage::DecidedValueForReadNode(decided_value))
                        }
                    },
                }
            }

            Some(proto::gossip_message::GossipMessage::FullProposal(full_proposal)) => {
                let full_proposal = match WellFormedProposal::try_from(full_proposal) {
                    Ok(full_proposal) => full_proposal,
                    Err(err) => {
                        warn!(
                            peer_id = peer_id.to_string(),
                            "Dropping malformed full proposal: {}", err
                        );
                        return None;
                    }
                };
                let height = full_proposal.height();
                debug!(
                    "Received block with height {} from peer: {}",
                    height, peer_id
                );
                // Gossipsub runs in strict mode, so `source` is the signature-checked author.
                // Resolve the stable proposer address through the height's key binding.
                let proposer = self.proposal_recovery.proposer_peer(&full_proposal);
                let Some(author) = source.filter(|author| proposer == Some(*author)) else {
                    warn!(
                        peer_id = peer_id.to_string(),
                        height = height.to_string(),
                        "Dropping full proposal not published by its proposer"
                    );
                    return None;
                };
                let malachite_peer_id = MalachitePeerId::from_libp2p(&author);
                let bytes = Bytes::from(full_proposal.proposal().encode_to_vec());
                let event = MalachiteNetworkEvent::Message(
                    Channel::ProposalParts,
                    malachite_peer_id,
                    bytes,
                );
                let shard = MalachiteEventShard::Shard(height.shard_index);
                Some(SystemMessage::MalachiteNetwork(shard, event))
            }
            Some(proto::gossip_message::GossipMessage::Consensus(signed_consensus_msg)) => {
                let malachite_peer_id = MalachitePeerId::from_libp2p(&peer_id);
                let bytes = Bytes::from(signed_consensus_msg.encode_to_vec());
                let event =
                    MalachiteNetworkEvent::Message(Channel::Consensus, malachite_peer_id, bytes);
                let shard_result = signed_consensus_msg.shard_id();
                if shard_result.is_err() {
                    warn!("Failed to get shard id from consensus message");
                    return None;
                }
                let shard = MalachiteEventShard::Shard(shard_result.unwrap());
                Some(SystemMessage::MalachiteNetwork(shard, event))
            }
            Some(proto::gossip_message::GossipMessage::Status(status)) => {
                if source.is_none_or(|author| author.to_bytes() != status.peer_id) {
                    return None;
                }
                let encoded = status.encode_to_vec();
                let Some(height) = status.height else {
                    warn!(
                        "Received status message without height from peer: {}",
                        peer_id
                    );
                    return None;
                };
                let shard = MalachiteEventShard::Shard(height.shard_index);
                let malachite_peer_id = MalachitePeerId::from_libp2p(&peer_id);
                let event = MalachiteNetworkEvent::Message(
                    Channel::Sync,
                    malachite_peer_id,
                    Bytes::from(encoded),
                );
                Some(SystemMessage::MalachiteNetwork(shard, event))
            }
            Some(proto::gossip_message::GossipMessage::HyperEnvelope(_)) => {
                warn!(
                    "Received hyper envelope from peer {}, ignoring (not yet supported)",
                    peer_id
                );
                None
            }
            Some(proto::gossip_message::GossipMessage::MempoolMessage(message)) => {
                if let Some(mempool_message_proto) = message.mempool_message {
                    let mempool_message = match mempool_message_proto {
                        proto::mempool_message::MempoolMessage::UserMessage(message) => {
                            let mut message_with_data = message.clone();
                            message_bytes_decode(&mut message_with_data);
                            MempoolMessage::UserMessage(message_with_data)
                        }
                    };
                    Some(SystemMessage::Mempool(MempoolRequest::AddMessage(
                        mempool_message,
                        MempoolSource::Gossip,
                        None,
                    )))
                } else {
                    warn!("Unknown mempool message from peer: {}", peer_id);
                    None
                }
            }
            None => {
                warn!("Empty message from peer: {}", peer_id);
                None
            }
        }
    }

    pub fn map_sync_message_to_system_message(message: sync::RawMessage) -> Option<SystemMessage> {
        let snapchain_codec = SnapchainCodec {};
        match &message {
            sync::RawMessage::Request {
                request_id: _,
                peer: _,
                body,
            } => {
                let event = MalachiteNetworkEvent::Sync(message.clone());
                let request: sync::Request<SnapchainValidatorContext> =
                    match snapchain_codec.decode(body.clone()) {
                        Ok(request) => request,
                        Err(e) => {
                            warn!("Failed to decode sync request: {}", e);
                            return None;
                        }
                    };
                let shard_index = match request {
                    sync::Request::ValueRequest(request) => request.height.shard_index,
                    sync::Request::VoteSetRequest(request) => request.height.shard_index,
                };
                let shard = MalachiteEventShard::Shard(shard_index);
                Some(SystemMessage::MalachiteNetwork(shard, event))
            }
            sync::RawMessage::Response {
                request_id: _,
                peer: _,
                body,
            } => {
                let event = MalachiteNetworkEvent::Sync(message.clone());
                let response: sync::Response<SnapchainValidatorContext> =
                    match snapchain_codec.decode(body.clone()) {
                        Ok(response) => response,
                        Err(e) => {
                            warn!("Failed to decode sync response: {}", e);
                            return None;
                        }
                    };
                let shard_index = match response {
                    sync::Response::ValueResponse(response) => response.height.shard_index,
                    sync::Response::VoteSetResponse(response) => response.height.shard_index,
                };
                let shard = MalachiteEventShard::Shard(shard_index);
                Some(SystemMessage::MalachiteNetwork(shard, event))
            }
        }
    }

    // Return the bytes for the associated network message if there's one
    pub fn process_gossip_event(
        &mut self,
        event: Option<GossipEvent<SnapchainValidatorContext>>,
    ) -> Option<(Vec<GossipTopic>, Vec<u8>)> {
        let snapchain_codec = SnapchainCodec {};
        match event {
            Some(GossipEvent::SubscribeToDecidedValuesTopic()) => {
                self.local_topics
                    .push(gossipsub::IdentTopic::new(DECIDED_VALUES));
                self.refresh_topic_subscriptions();
                None
            }
            Some(GossipEvent::BroadcastDecidedValue(decided_value)) => {
                let gossip_message = proto::GossipMessage {
                    gossip_message: Some(proto::gossip_message::GossipMessage::ReadNodeMessage(
                        proto::ReadNodeMessage {
                            read_node_message: Some(
                                proto::read_node_message::ReadNodeMessage::DecidedValue(
                                    decided_value,
                                ),
                            ),
                        },
                    )),
                };
                Some((
                    vec![GossipTopic::DecidedValues],
                    gossip_message.encode_to_vec(),
                ))
            }
            Some(GossipEvent::BroadcastSignedVote(vote)) => {
                self.recent_votes.remember(&vote);
                let vote_proto = vote.to_proto();
                let gossip_message = proto::GossipMessage {
                    gossip_message: Some(proto::gossip_message::GossipMessage::Consensus(
                        proto::ConsensusMessage {
                            signature: vote.signature.0,
                            consensus_message: Some(
                                proto::consensus_message::ConsensusMessage::Vote(vote_proto),
                            ),
                        },
                    )),
                };
                Some((vec![GossipTopic::Consensus], gossip_message.encode_to_vec()))
            }
            Some(GossipEvent::BroadcastSignedProposal(proposal)) => {
                let proposal_proto = proposal.to_proto();
                let gossip_message = proto::GossipMessage {
                    gossip_message: Some(proto::gossip_message::GossipMessage::Consensus(
                        proto::ConsensusMessage {
                            signature: proposal.signature.0,
                            consensus_message: Some(
                                proto::consensus_message::ConsensusMessage::Proposal(
                                    proposal_proto,
                                ),
                            ),
                        },
                    )),
                };
                Some((vec![GossipTopic::Consensus], gossip_message.encode_to_vec()))
            }
            Some(GossipEvent::BroadcastFullProposal(full_proposal)) => {
                let gossip_message = proto::GossipMessage {
                    gossip_message: Some(proto::gossip_message::GossipMessage::FullProposal(
                        full_proposal,
                    )),
                };
                Some((vec![GossipTopic::Consensus], gossip_message.encode_to_vec()))
            }
            Some(GossipEvent::BroadcastMempoolMessage(message)) => {
                let proto_message = message.to_proto();
                let gossip_message = proto::GossipMessage {
                    gossip_message: Some(proto::gossip_message::GossipMessage::MempoolMessage(
                        proto_message,
                    )),
                };
                Some((vec![GossipTopic::Mempool], gossip_message.encode_to_vec()))
            }
            Some(GossipEvent::BroadcastHyperEnvelope(envelope)) => self
                .encode_hyper_envelope(envelope)
                .map(|bytes| (vec![GossipTopic::Hyper], bytes)),
            Some(GossipEvent::SyncRequest(peer_id, request, reply_tx)) => {
                let encoded = snapchain_codec.encode(&request);
                match encoded {
                    Ok(encoded) => {
                        let topic = GossipTopic::SyncRequest(peer_id, reply_tx);
                        Some((vec![topic], encoded.to_vec()))
                    }
                    Err(e) => {
                        warn!("Failed to encode sync request: {}", e);
                        None
                    }
                }
            }
            Some(GossipEvent::SyncReply(request_id, response)) => {
                let encoded = snapchain_codec.encode(&response);
                match encoded {
                    Ok(encoded) => {
                        let topic = GossipTopic::SyncReply(request_id);
                        Some((vec![topic], encoded.to_vec()))
                    }
                    Err(e) => {
                        warn!("Failed to encode sync reply: {}", e);
                        None
                    }
                }
            }
            Some(GossipEvent::BroadcastStatus(status)) => {
                self.recent_votes.committed(status.height);
                let encoded = snapchain_codec.encode(&status);
                match encoded {
                    Ok(encoded) => {
                        let gossip_message = proto::GossipMessage {
                            gossip_message: Some(proto::gossip_message::GossipMessage::Status(
                                proto::StatusMessage::decode(encoded).unwrap(),
                            )),
                        };

                        let topics = if self.read_node {
                            vec![GossipTopic::ReadNodePeerStatuses]
                        } else {
                            vec![GossipTopic::Consensus, GossipTopic::ReadNodePeerStatuses]
                        };

                        // Should probably use a separate topic for status messages, but these are infrequent
                        Some((topics, gossip_message.encode_to_vec()))
                    }
                    Err(e) => {
                        warn!("Failed to encode status message: {}", e);
                        None
                    }
                }
            }
            Some(GossipEvent::GetConnectedPeers(channel)) => {
                let connected_peers = self.get_connected_peers();
                let _ = channel.send(connected_peers);

                None
            }
            Some(GossipEvent::GetMeshView(channel)) => {
                let view = self.get_mesh_view();
                let _ = channel.send(view);

                None
            }
            Some(GossipEvent::SendMeshViewRequest(peer, request, channel)) => {
                let request_id = self
                    .swarm
                    .behaviour_mut()
                    .diagnostics
                    .send_request(&peer, request);
                self.diagnostics_requests.insert(request_id, channel);
                None
            }
            Some(GossipEvent::DiscoverPeer(peer)) => {
                let peer = peer.to_libp2p();
                if self.discovery_config.enabled
                    && !self.swarm.is_connected(&peer)
                    && self.discovery.request(peer, Instant::now())
                {
                    if let Some(kad) = self.swarm.behaviour_mut().kad.as_mut() {
                        kad.get_closest_peers(peer);
                    }
                }
                None
            }
            // Handled by the event loop before it gets here.
            Some(GossipEvent::Shutdown(_)) => None,
            None => None,
        }
    }

    /// Source-tagged view of every connected peer. Peers with peer-attested
    /// `ContactInfoBody` are `COLLECTED`; peers we have none for (e.g.
    /// validators, which never publish contact info) are `DERIVED` from the live
    /// connection's observed address. `self.peers` is never mutated here — the
    /// derived data is assembled at the response boundary only.
    fn get_connected_peers(&self) -> Vec<proto::ConnectedPeer> {
        self.swarm
            .connected_peers()
            .map(|peer| {
                let observed_address = self
                    .observed_addrs
                    .get(peer)
                    .map(|a| a.to_string())
                    .unwrap_or_default();
                match self.peers.get(peer) {
                    Some(contact) => proto::ConnectedPeer {
                        source: proto::ContactSource::Collected as i32,
                        contact_info: Some(contact.clone()),
                        peer_id: peer.to_bytes(),
                        observed_address,
                    },
                    None => proto::ConnectedPeer {
                        source: proto::ContactSource::Derived as i32,
                        contact_info: None,
                        peer_id: peer.to_bytes(),
                        observed_address,
                    },
                }
            })
            .collect()
    }

    /// Build this node's local mesh view: connected peers with per-topic
    /// gossipsub mesh membership, gossip rates, and source-tagged contact info.
    /// Validator classification (`node_type`, `consensus_public_key`,
    /// `is_validator`, `current_height`) is left unset here and filled by the
    /// RPC layer, which holds the validator set and block height.
    fn get_mesh_view(&self) -> proto::MeshView {
        let gossipsub = &self.swarm.behaviour().gossipsub;

        // Snapshot per-peer topic subscriptions once.
        let peer_topics: HashMap<PeerId, HashSet<gossipsub::TopicHash>> = gossipsub
            .all_peers()
            .map(|(p, ts)| (*p, ts.into_iter().cloned().collect()))
            .collect();
        // Mesh membership per known topic (the set of peers we mesh with).
        let topic_mesh: HashMap<&str, HashSet<PeerId>> = ALL_TOPICS
            .iter()
            .map(|topic| {
                let hash = gossipsub::IdentTopic::new(*topic).hash();
                let mesh = gossipsub.mesh_peers(&hash).cloned().collect();
                (*topic, mesh)
            })
            .collect();

        let peers = self
            .swarm
            .connected_peers()
            .cloned()
            .collect::<Vec<_>>()
            .into_iter()
            .map(|peer| {
                let subscribed = peer_topics.get(&peer);
                let topics = ALL_TOPICS
                    .iter()
                    .filter_map(|topic| {
                        let hash = gossipsub::IdentTopic::new(*topic).hash();
                        let is_subscribed = subscribed.map(|s| s.contains(&hash)).unwrap_or(false);
                        let in_mesh = topic_mesh
                            .get(*topic)
                            .map(|m| m.contains(&peer))
                            .unwrap_or(false);
                        // Only surface topics the peer is subscribed to (or that
                        // we mesh with) to keep the view focused.
                        if is_subscribed || in_mesh {
                            Some(proto::TopicMembership {
                                topic: topic.to_string(),
                                subscribed: is_subscribed,
                                in_mesh,
                            })
                        } else {
                            None
                        }
                    })
                    .collect();
                let gossip_rates = self
                    .metrics
                    .rates_for(&peer, &ALL_TOPICS)
                    .into_iter()
                    .map(|(topic, rate)| proto::GossipRate {
                        topic,
                        msgs_per_sec: rate.msgs_per_sec,
                        bytes_per_sec: rate.bytes_per_sec,
                        total_msgs: rate.total_msgs,
                        total_bytes: rate.total_bytes,
                    })
                    .collect();
                let collected = self.peers.get(&peer);
                proto::MeshPeer {
                    peer_id: peer.to_bytes(),
                    node_type: proto::MeshNodeType::Unknown as i32, // filled by RPC layer
                    consensus_public_key: None,                     // filled by RPC layer
                    connected: true,
                    direct_peer: self.direct_peers.contains(&peer),
                    contact_source: if collected.is_some() {
                        proto::ContactSource::Collected as i32
                    } else {
                        proto::ContactSource::Derived as i32
                    },
                    contact_info: collected.cloned(),
                    observed_address: self
                        .observed_addrs
                        .get(&peer)
                        .map(|a| a.to_string())
                        .unwrap_or_default(),
                    topics,
                    gossip_rates,
                }
            })
            .collect();

        let consensus_mesh_size = ["consensus", CONSENSUS_TOPIC]
            .into_iter()
            .filter_map(|name| topic_mesh.get(name))
            .flatten()
            .copied()
            .collect::<HashSet<_>>()
            .len() as u32;
        let current_version = EngineVersion::current(self.fc_network).protocol_version();
        let local = proto::MeshSelf {
            peer_id: self.swarm.local_peer_id().to_bytes(),
            consensus_public_key: vec![], // filled by RPC layer
            is_validator: false,          // filled by RPC layer
            gossip_address: self.announce_gossip_address.clone(),
            rpc_address: self.announce_rpc_address.clone(),
            snapchain_version: current_version.to_string(),
            network: self.fc_network as i32,
            subscribed_topics: self
                .local_topics
                .iter()
                .map(|t| t.hash().to_string())
                .collect(),
            consensus_mesh_size,
            current_height: 0, // filled by RPC layer
        };

        let generated_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);

        proto::MeshView {
            local: Some(local),
            peers,
            generated_at,
        }
    }
}

#[cfg(test)]
mod discovery_tests {
    use super::*;
    use crate::storage::store::test_helper::statsd_client;

    #[tokio::test]
    async fn falcon_gossip_resolves_the_proposer_through_the_validator_binding() {
        use crate::consensus::consensus::{Config as ConsensusConfig, ValidatorSetConfig};
        let config = Config {
            post_quantum: true,
            tls_handshake: libp2p_tls::HandshakePolicy::Falcon,
            address: "/ip4/127.0.0.1/tcp/0".into(),
            ..Default::default()
        };
        let network = libp2p::identity::Keypair::generate_falcon();
        let peer = network.public().to_peer_id();
        let legacy = Keypair::generate();
        let legacy_peer = libp2p::identity::PublicKey::from(legacy.public()).to_peer_id();
        let binding = format!(
            "{}:{}",
            hex::encode(legacy.public().to_bytes()),
            hex::encode(network.public().try_into_falcon().unwrap().to_bytes())
        );
        let mut gossip = SnapchainGossip::create(
            network,
            &config,
            None,
            false,
            FarcasterNetwork::Devnet,
            statsd_client(),
            vec![],
        )
        .await
        .unwrap();
        let validators = ConsensusConfig::default().with(
            vec![1],
            vec![ValidatorSetConfig {
                effective_at: 0,
                shard_ids: vec![0, 1],
                validator_public_keys: vec![binding],
            }],
        );
        gossip.set_consensus_validator_sets(&validators);
        let height = crate::core::types::Height::new(1, 100);
        let message = proto::GossipMessage {
            gossip_message: Some(gossip_message::GossipMessage::FullProposal(
                proto::FullProposal {
                    height: Some(height),
                    round: 0,
                    proposer: legacy.public().to_bytes().to_vec(),
                    proposed_value: Some(proto::full_proposal::ProposedValue::Shard(
                        proto::ShardChunk {
                            hash: vec![1; 32],
                            header: Some(proto::ShardHeader {
                                height: Some(height),
                                ..Default::default()
                            }),
                            ..Default::default()
                        },
                    )),
                },
            )),
        }
        .encode_to_vec();
        assert!(gossip
            .map_gossip_bytes_to_system_message(peer, Some(legacy_peer), message.clone())
            .is_none());
        assert!(gossip
            .map_gossip_bytes_to_system_message(peer, Some(PeerId::random()), message.clone())
            .is_none());
        assert!(matches!(
            gossip.map_gossip_bytes_to_system_message(peer, Some(peer), message),
            Some(SystemMessage::MalachiteNetwork(_, _))
        ));
        assert!(SnapchainGossip::create(
            Keypair::generate(),
            &config,
            None,
            false,
            FarcasterNetwork::Devnet,
            statsd_client(),
            vec![]
        )
        .await
        .is_err());
    }
    #[tokio::test]
    async fn discovery_contact_authentication_and_network_checks() {
        let mut cfg = Config::default()
            .with_announce_address("/ip4/127.0.0.1/udp/1234/quic-v1".into())
            .with_announce_rpc_address("http://127.0.0.1:1235".into());
        cfg.address = "/ip4/127.0.0.1/udp/0/quic-v1".into();
        cfg.discovery.enabled = true;
        let mut gossip = SnapchainGossip::create(
            Keypair::generate(),
            &cfg,
            None,
            false,
            FarcasterNetwork::Devnet,
            statsd_client(),
            vec![],
        )
        .await
        .unwrap();
        let author = PeerId::random();
        let relay = PeerId::random();
        let body = ContactInfoBody {
            peer_id: author.to_bytes(),
            gossip_address: "/ip4/127.0.0.1/udp/1236/quic-v1".into(),
            network: FarcasterNetwork::Devnet as i32,
            snapchain_version: EngineVersion::current(FarcasterNetwork::Devnet)
                .protocol_version()
                .to_string(),
            timestamp: discovery::unix_seconds() * 1000,
            ..Default::default()
        };
        let encode = |body| {
            proto::GossipMessage {
                gossip_message: Some(gossip_message::GossipMessage::ContactInfoMessage(
                    ContactInfo { body: Some(body) },
                )),
            }
            .encode_to_vec()
        };
        gossip.map_gossip_bytes_to_system_message(relay, Some(relay), encode(body.clone()));
        assert!(
            gossip.peers.is_empty(),
            "relay cannot advertise another identity"
        );
        gossip.map_gossip_bytes_to_system_message(relay, None, encode(body.clone()));
        assert!(gossip.peers.is_empty(), "unsigned advertisement rejected");
        let mut bad = body.clone();
        bad.network = FarcasterNetwork::Mainnet as i32;
        gossip.map_gossip_bytes_to_system_message(relay, Some(author), encode(bad));
        let mut bad = body.clone();
        bad.timestamp = 0;
        gossip.map_gossip_bytes_to_system_message(relay, Some(author), encode(bad));
        let mut bad = body.clone();
        bad.gossip_address = "/ip4/0.0.0.0/udp/1234/quic-v1".into();
        gossip.map_gossip_bytes_to_system_message(relay, Some(author), encode(bad));
        assert!(gossip.peers.is_empty());
        gossip.map_gossip_bytes_to_system_message(relay, Some(author), encode(body));
        assert!(
            gossip.peers.contains_key(&author),
            "validators learn authenticated relayed contacts"
        );
    }

    #[test]
    fn discovery_default_seeds_exclude_offline_peers_without_removing_validators() {
        let config: toml::Value = toml::from_str(include_str!("../../validators.toml")).unwrap();
        let discovery: discovery::Config =
            config["gossip"]["discovery"].clone().try_into().unwrap();
        assert!(discovery.enabled);
        assert_eq!(discovery.bootstrap_peers.len(), 6);
        for seed in discovery.bootstrap_peers {
            let mut addr: Multiaddr = seed.parse().unwrap();
            let Some(libp2p::multiaddr::Protocol::P2p(peer)) = addr.pop() else {
                panic!("seed must pin identity");
            };
            assert!(discovery::address(peer, addr, false).is_some());
            assert!(!seed.contains("46.110.19.50"));
            assert!(!seed.contains("procat.ivyastrix.com"));
        }
        let latest = config["consensus"]["validator_sets"]
            .as_array()
            .unwrap()
            .last()
            .unwrap();
        // Pruning seeds must not drop validators; rotations may still add them.
        assert!(latest["validator_public_keys"].as_array().unwrap().len() >= 8);
    }
}
