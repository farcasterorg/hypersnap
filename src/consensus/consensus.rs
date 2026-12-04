use crate::consensus::malachite::network_connector::MalachiteNetworkEvent;
use crate::consensus::validator::StoredValidatorSet;
use crate::consensus::validator::StoredValidatorSets;
use crate::core::types::ShardId;
use crate::mempool::mempool::MempoolRequest;
use crate::proto;
use crate::proto::Block;
pub use informalsystems_malachitebft_core_consensus::Params as ConsensusParams;
pub use informalsystems_malachitebft_core_consensus::State as ConsensusState;
use libp2p::identity::ed25519::{Keypair, SecretKey};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tokio::sync::oneshot;

#[derive(Clone, Debug)]
pub enum MalachiteEventShard {
    None,
    Shard(u32),
}

#[derive(Debug)]
pub enum SystemMessage {
    MalachiteNetwork(MalachiteEventShard, MalachiteNetworkEvent), // Shard Id and the malachite network event
    Mempool(MempoolRequest),

    DecidedValueForReadNode(proto::DecidedValue),

    BlockRequest {
        block_event_seqnum: u64,
        block_tx: oneshot::Sender<Option<Block>>,
    },

    ReadNodeFinishedInitialSync {
        shard_id: u32,
    },
    ExitWithError(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidatorSetConfig {
    pub effective_at: u64,
    pub validator_public_keys: Vec<String>,
    pub shard_ids: Vec<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    pub private_key: String,
    /// Encoded Falcon-512 key for consensus and, when enabled, libp2p.
    /// Validator-set entries bind `address_hex:falcon_public_hex`.
    #[serde(default)]
    pub falcon_private_key: Option<String>,
    pub num_shards: u32,
    #[serde(default)]
    pub native_registration: crate::native_registration::Config,
    pub shard_ids: Vec<u32>,

    #[serde(with = "humantime_serde")]
    pub step_delta: Duration, // Timeout delta between steps
    #[serde(with = "humantime_serde")]
    pub propose_time: Duration, // Timeout for each propose/prevote/precommit step
    #[serde(with = "humantime_serde")]
    pub prevote_time: Duration, // Timeout for each propose/prevote/precommit step
    #[serde(with = "humantime_serde")]
    pub precommit_time: Duration, // Timeout for each propose/prevote/precommit step
    #[serde(with = "humantime_serde")]
    pub block_time: Duration,

    pub max_messages_per_block: u32,
    validator_sets: Option<Vec<ValidatorSetConfig>>,
    validator_addresses: Option<Vec<String>>, // Deprecated

    // Number of seconds to wait before kicking off start height
    pub consensus_start_delay: u32,
    pub sync_request_timeout: Duration,
    pub sync_status_update_interval: Duration,
    pub reconcile_heartbeat_event: u64,
}

impl Config {
    pub fn network_keypair(&self, post_quantum: bool) -> Result<libp2p::identity::Keypair, String> {
        if !post_quantum {
            return Ok(self.keypair().into());
        }
        let encoded = self
            .falcon_private_key
            .as_ref()
            .ok_or("gossip.post_quantum requires consensus.falcon_private_key")?;
        libp2p::identity::Keypair::falcon_from_bytes(
            &hex::decode(encoded).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())
    }

    pub fn keypair(&self) -> Keypair {
        let bytes = hex::decode(&self.private_key).unwrap();
        let secret_key = SecretKey::try_from_bytes(bytes);
        Keypair::from(secret_key.unwrap())
    }

    pub fn signing_context(
        &self,
        keypair: Keypair,
        shard: u32,
    ) -> Result<crate::core::types::SnapchainValidatorContext, String> {
        let secret = self
            .falcon_private_key
            .as_ref()
            .map(|encoded| {
                hypersnap_falcon::FalconSecretKey::from_bytes(
                    &hex::decode(encoded).map_err(|e| e.to_string())?,
                )
                .map_err(|e| e.to_string())
            })
            .transpose()?;
        crate::core::types::SnapchainValidatorContext::new(keypair)
            .with_falcon_schedule(secret, self.to_stored_validator_sets(shard))
    }

    pub fn with(&self, shard_ids: Vec<u32>, validator_sets: Vec<ValidatorSetConfig>) -> Self {
        Self {
            private_key: self.private_key.clone(),
            falcon_private_key: self.falcon_private_key.clone(),
            num_shards: shard_ids.len() as u32,
            native_registration: self.native_registration.clone(),
            shard_ids,
            block_time: self.block_time,
            propose_time: self.propose_time,
            prevote_time: self.prevote_time,
            precommit_time: self.precommit_time,
            step_delta: self.step_delta,
            max_messages_per_block: self.max_messages_per_block,
            validator_addresses: None,
            validator_sets: Some(validator_sets.clone()),
            consensus_start_delay: self.consensus_start_delay,
            sync_request_timeout: self.sync_request_timeout,
            sync_status_update_interval: self.sync_status_update_interval,
            reconcile_heartbeat_event: self.reconcile_heartbeat_event,
        }
    }

    pub fn get_validator_set_config(&self, shard_id: u32) -> Vec<ValidatorSetConfig> {
        if let Some(sets) = &self.validator_sets {
            assert!(sets.len() > 0);
            return sets.to_vec();
        }

        if let Some(addresses) = &self.validator_addresses {
            assert!(addresses.len() > 0);
            return vec![ValidatorSetConfig {
                effective_at: 0,
                validator_public_keys: addresses.clone(),
                shard_ids: vec![shard_id],
            }];
        }

        panic!("No validator configuration provided")
    }

    /// Start consensus actors for keys with any scheduled membership on a shard
    /// this node serves. Shard 0 is always served. Include future sets so the
    /// actors are ready at activation, and history so replay works across a
    /// validator's removal. Consensus still gates votes by membership at each height.
    pub fn is_scheduled_validator(&self) -> bool {
        let public_key = self.keypair().public().to_bytes();
        let matches_key = |encoded: &String| {
            hex::decode(encoded.split(':').next().unwrap())
                .is_ok_and(|key| key.as_slice() == public_key)
        };
        if let Some(sets) = &self.validator_sets {
            sets.iter().any(|set| {
                set.shard_ids
                    .iter()
                    .any(|shard| *shard == 0 || self.shard_ids.contains(shard))
                    && set.validator_public_keys.iter().any(matches_key)
            })
        } else {
            self.validator_addresses
                .as_ref()
                .is_some_and(|keys| keys.iter().any(matches_key))
        }
    }

    /// Public keys (hex) of the most recent validator set for every shard the
    /// config governs, unioned. This is the "current + about-to-be" validator
    /// set across all shards — used to classify validator peers in the mesh view
    /// and to gate the mesh-diagnostics responder. It needs no block height: the
    /// last entry for a shard is its highest-`effective_at` (latest) set, and we
    /// union across shards so a per-shard rotation can't drop a shard's
    /// validators. Entries are config-ordered ascending by `effective_at`.
    pub fn latest_validator_public_keys(&self) -> Vec<String> {
        let entries = self.get_validator_set_config(self.shard_ids.first().copied().unwrap_or(0));
        let shards: std::collections::BTreeSet<u32> = entries
            .iter()
            .flat_map(|s| s.shard_ids.iter().copied())
            .collect();
        shards
            .into_iter()
            .filter_map(|shard| {
                entries
                    .iter()
                    .filter(|s| s.shard_ids.contains(&shard))
                    .last()
                    .map(|s| s.validator_public_keys.clone())
            })
            .flatten()
            .collect()
    }

    pub fn to_stored_validator_sets(&self, shard_id: u32) -> StoredValidatorSets {
        let validator_set_config = self.get_validator_set_config(shard_id);
        let validator_sets = validator_set_config
            .iter()
            .map(|config| StoredValidatorSet::new(ShardId::new(shard_id), &config))
            .collect();

        StoredValidatorSets::new(shard_id, validator_sets)
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            private_key: hex::encode(SecretKey::generate()),
            falcon_private_key: None,
            shard_ids: vec![1],
            num_shards: 1,
            native_registration: Default::default(),
            propose_time: Duration::from_millis(1000),
            prevote_time: Duration::from_millis(500),
            precommit_time: Duration::from_millis(500),
            step_delta: Duration::from_millis(500),
            block_time: Duration::from_millis(1000),
            max_messages_per_block: 1000,
            validator_addresses: None,
            validator_sets: None,
            consensus_start_delay: 2,
            sync_request_timeout: Duration::from_secs(2),
            sync_status_update_interval: Duration::from_secs(10),
            reconcile_heartbeat_event: 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn vset(effective_at: u64, shard_ids: Vec<u32>, keys: &[&str]) -> ValidatorSetConfig {
        ValidatorSetConfig {
            effective_at,
            validator_public_keys: keys.iter().map(|k| k.to_string()).collect(),
            shard_ids,
        }
    }

    #[test]
    fn network_identity_requires_an_explicit_falcon_cutover() {
        let mut config = Config::default();
        assert_eq!(
            config.network_keypair(false).unwrap().key_type(),
            libp2p::identity::KeyType::Ed25519
        );
        assert!(config.network_keypair(true).is_err());
        let falcon = hypersnap_falcon::keygen(&mut rand::rngs::OsRng);
        config.falcon_private_key = Some(hex::encode(falcon.as_bytes()));
        let network = config.network_keypair(true).unwrap();
        assert_eq!(network.key_type(), libp2p::identity::KeyType::Falcon);
        assert_eq!(
            config.network_keypair(false).unwrap().public(),
            libp2p::identity::PublicKey::from(config.keypair().public())
        );
        let binding = format!(
            "{}:{}",
            hex::encode(config.keypair().public().to_bytes()),
            hex::encode(falcon.public_key().as_bytes())
        );
        let config = config.with(vec![1], vec![vset(0, vec![0, 1], &[&binding])]);
        assert!(config.is_scheduled_validator());
        assert_eq!(
            config.latest_validator_public_keys(),
            vec![binding.clone(), binding]
        );
        let peers = crate::network::mesh::view::build_validator_peer_ids(
            config.latest_validator_public_keys().iter(),
        );
        assert!(peers.contains_key(&network.public().to_peer_id()));
    }

    #[test]
    fn scheduled_validator_role_includes_current_future_and_historical_membership() {
        let config = Config::default();
        let local_key = hex::encode(config.keypair().public().to_bytes());
        let other_key = hex::encode(Config::default().keypair().public().to_bytes());
        for height in [0, 100, 50_000_000] {
            let config = config.with(
                vec![1, 2],
                vec![
                    vset(0, vec![0, 1, 2], &[&other_key]),
                    vset(height, vec![2], &[&local_key]),
                    vset(height + 100, vec![2], &[&other_key]),
                ],
            );
            assert!(config.is_scheduled_validator());
        }
    }

    #[test]
    fn scheduled_validator_role_requires_local_key_on_a_served_shard() {
        let config = Config::default();
        let local_key = hex::encode(config.keypair().public().to_bytes());
        let other_key = hex::encode(Config::default().keypair().public().to_bytes());
        assert!(!config
            .with(vec![1], vec![vset(0, vec![0, 1], &[&other_key])])
            .is_scheduled_validator());
        assert!(!config
            .with(vec![1], vec![vset(100, vec![2], &[&local_key])])
            .is_scheduled_validator());
        // Both node types create shard 0 even though it is absent from shard_ids.
        assert!(config
            .with(vec![1], vec![vset(100, vec![0], &[&local_key])])
            .is_scheduled_validator());
        assert!(config
            .with(
                vec![1],
                vec![vset(100, vec![1], &[&local_key.to_uppercase()])]
            )
            .is_scheduled_validator());
    }

    #[test]
    fn scheduled_validator_role_supports_legacy_addresses() {
        let mut config = Config::default();
        assert!(!config.is_scheduled_validator());
        let local_key = hex::encode(config.keypair().public().to_bytes());
        config.validator_addresses = Some(vec![local_key]);
        assert!(config.is_scheduled_validator());
        // As with get_validator_set_config, explicit sets take precedence.
        config.validator_sets = Some(vec![vset(0, vec![0, 1], &[])]);
        assert!(!config.is_scheduled_validator());
    }

    #[test]
    fn latest_validator_keys_unions_last_entry_per_shard() {
        // shard 0 rotates at 100 (C -> D), shard 2 rotates at 200 (adds E, drops
        // A/B/D), shard 1 keeps the genesis set.
        let config = Config::default().with(
            vec![0, 1, 2],
            vec![
                vset(0, vec![0, 1, 2], &["A", "B", "C"]),
                vset(100, vec![0], &["A", "B", "D"]),
                vset(200, vec![2], &["C", "E"]),
            ],
        );
        let keys: HashSet<String> = config.latest_validator_public_keys().into_iter().collect();
        // shard0 latest [A,B,D] ∪ shard1 [A,B,C] ∪ shard2 [C,E].
        let expected: HashSet<String> = ["A", "B", "C", "D", "E"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(keys, expected);
    }

    #[test]
    fn latest_validator_keys_excludes_removed_validator() {
        // Single shard so there is no cross-shard survival: C is dropped in the
        // latest set and must not appear in the result.
        let config = Config::default().with(
            vec![0],
            vec![
                vset(0, vec![0], &["A", "B", "C"]),
                vset(100, vec![0], &["A", "B"]),
            ],
        );
        let keys: HashSet<String> = config.latest_validator_public_keys().into_iter().collect();
        let expected: HashSet<String> = ["A", "B"].iter().map(|s| s.to_string()).collect();
        assert_eq!(keys, expected);
        assert!(
            !keys.contains("C"),
            "a validator removed in the latest set must be excluded"
        );
    }
}
