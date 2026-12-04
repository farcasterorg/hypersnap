use super::{envelope, registry};
use crate::core::util::FarcasterTime;
use crate::core::validations::message::validate_message;
use crate::proto::{self, message_data::Body, FarcasterNetwork, MessageType};
use crate::storage::db::{RocksDB, RocksDbTransactionBatch};
use crate::storage::store::account::{OnchainEventStore, StoreEventHandler};
use crate::storage::trie::merkle_trie::TrieKey;
use crate::utils::factory::{events_factory, messages_factory};
use crate::version::version::{EngineVersion, ProtocolFeature};
use alloy_signer::SignerSync;
use alloy_signer_local::PrivateKeySigner;
use ed25519_dalek::{Signer, SigningKey};
use hypersnap_falcon::{domains, keygen_from_seed, FalconSecretKey};
use prost::Message as _;
use std::sync::Arc;

const FID: u64 = 7;
const NOW: u32 = 1000;

struct World {
    db: Arc<RocksDB>,
    onchain: OnchainEventStore,
    _dir: tempfile::TempDir,
}
impl World {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(RocksDB::new(dir.path().join("state").to_str().unwrap()));
        db.open().unwrap();
        Self {
            onchain: OnchainEventStore::new(db.clone(), StoreEventHandler::new()),
            db,
            _dir: dir,
        }
    }
    fn register(&self, fid: u64, owner: &PrivateKeySigner) {
        let event = events_factory::create_id_register_event(
            fid,
            proto::IdRegisterEventType::Register,
            owner.address().to_vec(),
            None,
        );
        let mut txn = RocksDbTransactionBatch::new();
        self.onchain.merge_onchain_event(event, &mut txn).unwrap();
        self.db.commit(txn).unwrap();
    }
    fn merge(
        &self,
        message: &proto::Message,
    ) -> Result<proto::HubEvent, crate::core::error::HubError> {
        let mut txn = RocksDbTransactionBatch::new();
        let event = registry::merge(
            &self.db,
            &self.onchain,
            message,
            &mut txn,
            NOW as u64,
            false,
        )?;
        self.db.commit(txn)?;
        Ok(event)
    }
    fn authenticate(&self, message: &proto::Message, now: u64) -> bool {
        envelope::validate(message, &envelope::data_bytes(message).unwrap()).unwrap();
        registry::authenticate(
            &self.db,
            &RocksDbTransactionBatch::new(),
            message,
            EngineVersion::V25,
            now,
            true,
        )
        .is_ok_and(|authorized| authorized)
    }
}

fn data(kind: MessageType) -> proto::MessageData {
    proto::MessageData {
        fid: FID,
        r#type: kind as i32,
        timestamp: NOW,
        network: FarcasterNetwork::Mainnet as i32,
        ..Default::default()
    }
}
fn falcon_signature(
    key: &FalconSecretKey,
    domain: hypersnap_falcon::Domain,
    payload: &[u8],
) -> Vec<u8> {
    hypersnap_falcon::sign(key, domain, payload, &mut rand::rngs::OsRng)
        .unwrap()
        .as_bytes()
        .to_vec()
}
fn migration(
    owner: &PrivateKeySigner,
    custody: &FalconSecretKey,
    recovery: Option<&FalconSecretKey>,
) -> proto::Message {
    let mut d = data(MessageType::CustodyMigration);
    let mut b = proto::CustodyMigrationBody {
        version: 1,
        falcon_custody_key: custody.public_key().as_bytes().to_vec(),
        falcon_recovery_key: recovery.map_or(vec![], |key| key.public_key().as_bytes().to_vec()),
        eip712_signature: vec![],
        deadline: NOW + 3600,
        nonce: 1,
    };
    d.custody_migration_body = Some(b.encode_to_vec());
    b.eip712_signature = owner
        .sign_hash_sync(
            &registry::migration_typed_data(&d)
                .unwrap()
                .eip712_signing_hash()
                .unwrap(),
        )
        .unwrap()
        .as_bytes()
        .to_vec();
    d.custody_migration_body = Some(b.encode_to_vec());
    envelope::sign(d, custody)
}
fn key_add(custody: &FalconSecretKey, app: &FalconSecretKey, nonce: u32) -> proto::Message {
    let mut d = data(MessageType::KeyAdd);
    d.body = Some(Body::KeyAddBody(proto::KeyAddBody {
        key_type: 2,
        key: app.public_key().as_bytes().to_vec(),
        scopes: vec![MessageType::CastAdd as i32],
        ttl: 3600,
        nonce,
        deadline: NOW + 3600,
        ..Default::default()
    }));
    let signature = falcon_signature(custody, domains::KEY_ADD_FALCON, &d.encode_to_vec());
    if let Some(Body::KeyAddBody(body)) = &mut d.body {
        body.custody_signature = signature;
    }
    envelope::sign(d, app)
}
fn cast(ed: &SigningKey) -> proto::Message {
    messages_factory::create_message_with_data(
        FID,
        MessageType::CastAdd,
        Body::CastAddBody(proto::CastAddBody {
            text: "Falcon upgrade".into(),
            ..Default::default()
        }),
        Some(NOW),
        Some(ed),
    )
}
fn setup() -> (World, PrivateKeySigner, FalconSecretKey, FalconSecretKey) {
    let w = World::new();
    let owner = PrivateKeySigner::random();
    let custody = keygen_from_seed([1; 32]);
    let app = keygen_from_seed([2; 32]);
    w.register(FID, &owner);
    w.merge(&migration(&owner, &custody, None)).unwrap();
    (w, owner, custody, app)
}

fn self_remove(app: &FalconSecretKey, nonce: u32) -> proto::Message {
    let mut remove = data(MessageType::KeyRemove);
    remove.body = Some(Body::KeyRemoveBody(proto::KeyRemoveBody {
        key: app.public_key().key_id().to_vec(),
        nonce,
        deadline: NOW + 3600,
        signature_type: 2,
        signature: vec![],
    }));
    envelope::sign(remove, app)
}

#[test]
fn parallel_precheck_preserves_in_block_registration_and_revocation() {
    use crate::core::validations::signature_verification::VerificationScope;
    let (w, _, custody, old) = setup();
    w.merge(&key_add(&custody, &old, 2)).unwrap();
    let new = keygen_from_seed([3; 32]);
    let d = cast(&SigningKey::from_bytes(&[42; 32])).data.unwrap();
    let old_message = envelope::sign(d.clone(), &old);
    let new_message = envelope::sign(d, &new);
    let transactions = [proto::Transaction {
        user_messages: [old_message.clone(), new_message.clone()]
            .iter()
            .cycle()
            .take(64)
            .cloned()
            .collect(),
        ..Default::default()
    }];
    let mut txn = RocksDbTransactionBatch::new();
    let _scope = VerificationScope::prepare(&w.db, &txn, &transactions, EngineVersion::V25);
    let authorized = |message: &proto::Message, txn: &RocksDbTransactionBatch| {
        registry::authenticate(&w.db, txn, message, EngineVersion::V25, NOW as u64, true)
            .is_ok_and(|value| value)
    };
    assert!(authorized(&old_message, &txn));
    assert!(!authorized(&new_message, &txn));
    registry::merge(
        &w.db,
        &w.onchain,
        &key_add(&custody, &new, 3),
        &mut txn,
        NOW as u64,
        false,
    )
    .unwrap();
    assert!(
        authorized(&new_message, &txn),
        "a key introduced after the precheck must use the normal verifier"
    );
    registry::merge(
        &w.db,
        &w.onchain,
        &self_remove(&old, 4),
        &mut txn,
        NOW as u64,
        false,
    )
    .unwrap();
    assert!(
        !authorized(&old_message, &txn),
        "a valid prechecked signature must not bypass a later revocation"
    );
    assert!(authorized(&new_message, &txn));
    let mut corrupt = new_message;
    corrupt.signature[50] ^= 1;
    assert!(!authorized(&corrupt, &txn));
}

#[tokio::test]
async fn serial_and_parallel_shard_replay_have_identical_state_events_and_errors() {
    use crate::core::validations::signature_verification::{
        with_serial_verification, VerificationScope,
    };
    use crate::storage::store::test_helper::{new_engine_with_options, EngineOptions};
    use crate::storage::trie::merkle_trie::Context;
    use informalsystems_malachitebft_core_types::Round;
    let ed = SigningKey::from_bytes(&[42; 32]);
    let owner = PrivateKeySigner::random();
    let custody = keygen_from_seed([1; 32]);
    let app = keygen_from_seed([2; 32]);
    let events = [
        events_factory::create_id_register_event(
            FID,
            proto::IdRegisterEventType::Register,
            owner.address().to_vec(),
            None,
        ),
        events_factory::create_signer_event(
            FID,
            ed.clone(),
            proto::SignerEventType::Add,
            None,
            None,
        ),
        events_factory::create_rent_event_with_timestamp(
            FID,
            1,
            FarcasterTime::new(NOW as u64).to_unix_seconds() as u32,
        ),
    ];
    let controls = [
        migration(&owner, &custody, None),
        key_add(&custody, &app, 2),
    ];
    for version in [EngineVersion::V24, EngineVersion::V25] {
        let mut messages: Vec<_> = (0..64)
            .map(|index| {
                let classical = messages_factory::casts::create_cast_add(
                    FID,
                    &format!("replay {index}"),
                    Some(NOW + 301),
                    Some(&ed),
                );
                if version == EngineVersion::V25 {
                    envelope::sign(classical.data.unwrap(), &app)
                } else {
                    classical
                }
            })
            .collect();
        let mut corrupt = messages[0].clone();
        corrupt.signature[50] ^= 1;
        messages.insert(0, corrupt);
        let transaction = proto::Transaction {
            fid: FID,
            user_messages: messages,
            ..Default::default()
        };
        let mut results = Vec::new();
        for serial in [true, false] {
            let w = World::new();
            let mut setup = RocksDbTransactionBatch::new();
            for event in &events {
                w.onchain
                    .merge_onchain_event(event.clone(), &mut setup)
                    .unwrap();
            }
            for message in &controls {
                registry::merge(&w.db, &w.onchain, message, &mut setup, NOW as u64, false).unwrap();
            }
            w.db.commit(setup).unwrap();
            let (mut engine, _dir) = new_engine_with_options(EngineOptions {
                db: Some(w.db.clone()),
                ..Default::default()
            })
            .await;
            engine.start_round(crate::core::types::Height::new(1, 1), Round::new(0));
            let mut txn = RocksDbTransactionBatch::new();
            let mut run = || {
                let _scope = VerificationScope::prepare(
                    &w.db,
                    &txn,
                    std::slice::from_ref(&transaction),
                    version,
                );
                engine
                    .replay_snapchain_txn(
                        &Context::new(),
                        &transaction,
                        &mut txn,
                        crate::consensus::proposer::ProposalSource::Propose,
                        version,
                        &FarcasterTime::new((NOW + 301) as u64),
                        0,
                    )
                    .unwrap()
            };
            let (root, events, errors, seqnum) = if serial {
                with_serial_verification(run)
            } else {
                run()
            };
            assert_eq!(errors.len(), 1, "{errors:?}");
            let merged = events
                .iter()
                .filter(|event| {
                    matches!(
                        &event.body,
                        Some(proto::hub_event::Body::MergeMessageBody(_))
                    )
                })
                .count();
            assert_eq!(merged, 64);
            results.push((
                root,
                events,
                errors.iter().map(ToString::to_string).collect::<Vec<_>>(),
                seqnum,
                txn.batch,
            ));
        }
        assert_eq!(results[0].0, results[1].0, "state roots at {version:?}");
        assert!(results[0].1 == results[1].1, "events at {version:?}");
        assert_eq!(
            results[0].2, results[1].2,
            "validation errors at {version:?}"
        );
        assert_eq!(results[0].3, results[1].3, "event cursor at {version:?}");
        assert_replay_batches_match(&results[0].4, &results[1].4);
    }
}

#[test]
fn serial_and_parallel_shard_zero_replay_preserve_control_order() {
    use crate::core::validations::signature_verification::{
        with_serial_verification, VerificationScope,
    };
    let owner = PrivateKeySigner::random();
    let custody = keygen_from_seed([1; 32]);
    let apps: Vec<_> = (2..34).map(|seed| keygen_from_seed([seed; 32])).collect();
    let mut messages = vec![migration(&owner, &custody, None)];
    messages.extend(
        apps.iter()
            .enumerate()
            .map(|(index, app)| key_add(&custody, app, index as u32 + 2)),
    );
    messages.push(self_remove(&apps[0], 34));
    messages.push(messages[1].clone()); // Old nonce must still fail after every later control.
    let transaction = proto::Transaction {
        fid: FID,
        user_messages: messages,
        ..Default::default()
    };
    let registration = events_factory::create_id_register_event(
        FID,
        proto::IdRegisterEventType::Register,
        owner.address().to_vec(),
        None,
    );
    let mut results = Vec::new();
    for serial in [true, false] {
        let (mut engine, _dir) = crate::storage::store::block_engine_test_helpers::setup();
        let stores = engine.stores();
        let mut setup = RocksDbTransactionBatch::new();
        stores
            .onchain_event_store
            .merge_onchain_event(registration.clone(), &mut setup)
            .unwrap();
        stores.db.commit(setup).unwrap();
        let mut txn = RocksDbTransactionBatch::new();
        let mut run = || {
            let _scope = VerificationScope::prepare(
                &stores.db,
                &txn,
                std::slice::from_ref(&transaction),
                EngineVersion::V25,
            );
            engine
                .replay_snapchain_txn(
                    &crate::storage::trie::merkle_trie::Context::new(),
                    &transaction,
                    &mut txn,
                    &FarcasterTime::new(NOW as u64),
                    EngineVersion::V25,
                )
                .unwrap()
        };
        let (root, events, errors) = if serial {
            with_serial_verification(run)
        } else {
            run()
        };
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert_eq!(events.len(), 34);
        assert!(
            registry::signer(&stores.db, &txn, FID, &apps[0].public_key().key_id())
                .unwrap()
                .unwrap()
                .revoked
        );
        results.push((
            root,
            events,
            errors.iter().map(ToString::to_string).collect::<Vec<_>>(),
            txn.batch,
        ));
    }
    assert_eq!(results[0].0, results[1].0, "shard-zero state roots");
    assert!(results[0].1 == results[1].1, "shard-zero events");
    assert_eq!(results[0].2, results[1].2, "shard-zero errors");
    assert_replay_batches_match(&results[0].3, &results[1].3);
}

fn assert_replay_batches_match(
    left: &std::collections::HashMap<Vec<u8>, Option<Vec<u8>>>,
    right: &std::collections::HashMap<Vec<u8>, Option<Vec<u8>>>,
) {
    assert_eq!(left.len(), right.len(), "transaction write count");
    for (key, value) in left {
        let other = right.get(key).expect("matching transaction keys");
        if value == other {
            continue;
        }
        // TrieNode::serialize emits child_chars and child_hashes from HashMaps.
        // Compare their decoded contents; all application/event rows stay byte-exact.
        if key.first() == Some(&(crate::storage::constants::RootPrefix::MerkleTrieNode as u8)) {
            if let (Some(value), Some(other)) = (value, other) {
                let mut value = proto::DbTrieNode::decode(value.as_slice()).unwrap();
                let mut other = proto::DbTrieNode::decode(other.as_slice()).unwrap();
                value.child_chars.sort_unstable();
                other.child_chars.sort_unstable();
                assert!(value == other, "trie node differs at {}", hex::encode(key));
                continue;
            }
        }
        panic!("transaction value differs at {}", hex::encode(key));
    }
}

#[test]
fn dual_signature_projects_to_identical_snapchain_bytes_including_unknown_fields() {
    let ed = SigningKey::from_bytes(&[42; 32]);
    let app = keygen_from_seed([2; 32]);
    let mut original = cast(&ed);
    let mut bytes = original.data.as_ref().unwrap().encode_to_vec();
    // Unknown protobuf tag 500, varint 1. It must survive relay unchanged.
    bytes.extend_from_slice(&[0xa0, 0x1f, 0x01]);
    original.hash = crate::storage::util::blake3_20(&bytes);
    original.signature = ed.sign(&original.hash).to_bytes().to_vec();
    original.data_bytes = Some(bytes);
    let dual = envelope::dual_sign(&original, &app, None).unwrap();
    envelope::verify_falcon(&dual, app.public_key().as_bytes()).unwrap();
    assert_eq!(
        envelope::for_snapchain(&dual)
            .unwrap()
            .unwrap()
            .encode_to_vec(),
        original.encode_to_vec()
    );
    assert_ne!(envelope::commitment(&dual), envelope::commitment(&original));
    let mut wrong_ed = dual.clone();
    wrong_ed.signature[0] ^= 1;
    assert!(envelope::validate(&wrong_ed, &envelope::data_bytes(&wrong_ed).unwrap()).is_err());
    let mut wrong_falcon = dual.clone();
    let mut ext = envelope::extension(&dual).unwrap();
    ext.falcon_signature = falcon_signature(
        &app,
        domains::CONSENSUS_VOTE,
        &envelope::data_bytes(&dual).unwrap(),
    );
    wrong_falcon.signature.truncate(64);
    wrong_falcon.signature.extend(ext.encode_to_vec());
    assert!(envelope::verify_falcon(&wrong_falcon, app.public_key().as_bytes()).is_err());
    let mut noncanonical = dual.clone();
    noncanonical.signature.extend_from_slice(&[0x08, 0x01]);
    assert!(envelope::extension(&noncanonical).is_err());
    let pure = envelope::sign(original.data.unwrap(), &app);
    assert!(envelope::for_snapchain(&pure).unwrap().is_none());
}

#[test]
fn upgrade_is_unscheduled_and_legacy_validation_stays_available() {
    for network in [
        FarcasterNetwork::Mainnet,
        FarcasterNetwork::Testnet,
        FarcasterNetwork::Devnet,
    ] {
        assert!(
            !EngineVersion::version_for(&FarcasterTime::new(u32::MAX as u64), network)
                .is_enabled(ProtocolFeature::PostQuantumSignatures)
        );
    }
    let ed = SigningKey::from_bytes(&[42; 32]);
    let classical = cast(&ed);
    let falcon = envelope::sign(classical.data.clone().unwrap(), &keygen_from_seed([2; 32]));
    for version in [EngineVersion::V24, EngineVersion::V25] {
        validate_message(
            &classical,
            FarcasterNetwork::Mainnet,
            false,
            &FarcasterTime::new(NOW as u64),
            version,
        )
        .unwrap();
    }
    assert!(validate_message(
        &falcon,
        FarcasterNetwork::Mainnet,
        false,
        &FarcasterTime::new(NOW as u64),
        EngineVersion::V24
    )
    .is_err());
    validate_message(
        &falcon,
        FarcasterNetwork::Mainnet,
        false,
        &FarcasterTime::new(NOW as u64),
        EngineVersion::V25,
    )
    .unwrap();
}

#[test]
fn migration_requires_old_owner_and_new_key_and_is_atomic() {
    let w = World::new();
    let owner = PrivateKeySigner::random();
    let custody = keygen_from_seed([1; 32]);
    w.register(FID, &owner);
    let wrong_owner = migration(&PrivateKeySigner::random(), &custody, None);
    let mut txn = RocksDbTransactionBatch::new();
    assert!(registry::merge(&w.db, &w.onchain, &wrong_owner, &mut txn, NOW as u64, false).is_err());
    assert!(txn.batch.is_empty());
    let message = migration(&owner, &custody, None);
    let mut legacy = RocksDbTransactionBatch::new();
    crate::storage::store::account::check_and_set_user_nonce(&w.db, &mut legacy, FID, 500).unwrap();
    w.db.commit(legacy).unwrap();
    let mut wrong_pop = message.clone();
    wrong_pop.signature[12] ^= 1;
    assert!(w.merge(&wrong_pop).is_err());
    let event = w.merge(&message).unwrap();
    let proto::hub_event::Body::MergeMessageBody(body) = event.body.unwrap() else {
        panic!()
    };
    assert_eq!(body.post_quantum_changes.len(), 1);
    assert!(w.merge(&message).is_err());
    let stripped = cast(&SigningKey::from_bytes(&[42; 32]));
    assert!(
        registry::authenticate(&w.db, &txn, &stripped, EngineVersion::V25, NOW as u64, true)
            .is_err()
    );
}

#[test]
fn falcon_app_authorization_scope_expiry_revocation_and_snapshot_authentication() {
    let (w, _, custody, app) = setup();
    let add = key_add(&custody, &app, 2);
    w.merge(&add).unwrap();
    assert!(w.merge(&add).is_err());
    let mut d = cast(&SigningKey::from_bytes(&[42; 32])).data.unwrap();
    let message = envelope::sign(d.clone(), &app);
    let transactions = [proto::Transaction {
        user_messages: vec![message.clone(); 32],
        ..Default::default()
    }];
    let _signatures = crate::core::validations::signature_verification::VerificationScope::prepare(
        &w.db,
        &RocksDbTransactionBatch::new(),
        &transactions,
        EngineVersion::V25,
    );
    assert!(w.authenticate(&message, NOW as u64));
    assert!(!w.authenticate(&message, (NOW + 3601) as u64));
    d.r#type = MessageType::CastRemove as i32;
    assert!(!w.authenticate(&envelope::sign(d, &app), NOW as u64));
    let id = app.public_key().key_id();
    let mut remove = data(MessageType::KeyRemove);
    remove.body = Some(Body::KeyRemoveBody(proto::KeyRemoveBody {
        key: id.to_vec(),
        nonce: 3,
        deadline: NOW + 3600,
        signature_type: 2,
        signature: vec![],
    }));
    let remove = envelope::sign(remove, &app);
    w.merge(&remove).unwrap();
    assert!(!w.authenticate(&message, NOW as u64));
    assert_eq!(
        registry::archived_public_key(&w.db, &message).unwrap(),
        app.public_key().as_bytes()
    );
    let txn = RocksDbTransactionBatch::new();
    // Self-revocation must never consume a custody authorization nonce.
    assert_eq!(
        registry::custody(&w.db, &txn, FID).unwrap().unwrap().nonce,
        2
    );
    let row = registry::read_row(&w.db, &txn, FID, registry::SIGNER, &id)
        .unwrap()
        .unwrap();
    let key = registry::trie_key(&row);
    assert_eq!(registry::row_for_trie_key(&w.db, &key).unwrap(), row);
    let restored = World::new();
    let mut batch = RocksDbTransactionBatch::new();
    registry::import_row(&mut batch, &row, &key).unwrap();
    let mut tampered = row.clone();
    tampered.value.push(0);
    assert!(registry::import_row(&mut batch, &tampered, &key).is_err());
    restored.db.commit(batch).unwrap();
    envelope::verify_falcon(
        &message,
        &registry::archived_public_key(&restored.db, &message).unwrap(),
    )
    .unwrap();
    w.merge(&key_add(&custody, &app, 3)).unwrap();
    assert!(
        w.merge(&remove).is_err(),
        "a re-registered key must not revive an old self-revocation"
    );
    assert!(w.authenticate(&message, NOW as u64));
}

#[test]
fn registered_pair_rejects_stripping_and_substitution() {
    let (w, owner, custody, app) = setup();
    let requester = PrivateKeySigner::random();
    w.register(99, &requester);
    let ed = SigningKey::from_bytes(&[42; 32]);
    let classical = messages_factory::keys::create_key_add(
        FID,
        &owner,
        99,
        &requester,
        &ed,
        vec![MessageType::CastAdd],
        3600,
        2,
        NOW + 3600,
        Some(NOW),
    );
    let payload = [
        envelope::data_bytes(&classical).unwrap(),
        app.public_key().as_bytes().to_vec(),
    ]
    .concat();
    let add = envelope::dual_sign(
        &classical,
        &app,
        Some(falcon_signature(&custody, domains::KEY_ADD, &payload)),
    )
    .unwrap();
    w.merge(&add).unwrap();
    let classical = cast(&ed);
    let dual = envelope::dual_sign(&classical, &app, None).unwrap();
    let transactions = [proto::Transaction {
        user_messages: vec![dual.clone(); 32],
        ..Default::default()
    }];
    let _signatures = crate::core::validations::signature_verification::VerificationScope::prepare(
        &w.db,
        &RocksDbTransactionBatch::new(),
        &transactions,
        EngineVersion::V25,
    );
    assert!(w.authenticate(&dual, NOW as u64));
    assert!(!w.authenticate(&classical, NOW as u64));
    assert!(!w.authenticate(
        &envelope::sign(classical.data.clone().unwrap(), &app),
        NOW as u64
    ));
    let attacker = keygen_from_seed([3; 32]);
    let substituted = envelope::dual_sign(&classical, &attacker, None).unwrap();
    assert!(!w.authenticate(&substituted, NOW as u64));
    assert_ne!(
        TrieKey::for_message(&dual),
        TrieKey::for_message(&substituted)
    );
    assert_eq!(envelope::for_snapchain(&dual).unwrap(), Some(classical));
    let restored = World::new();
    let mut batch = RocksDbTransactionBatch::new();
    for (kind, id) in [
        (registry::CUSTODY, vec![0; 32]),
        (registry::SIGNER, app.public_key().key_id().to_vec()),
        (registry::PAIR, ed.verifying_key().to_bytes().to_vec()),
    ] {
        let row = registry::read_row(&w.db, &RocksDbTransactionBatch::new(), FID, kind, &id)
            .unwrap()
            .unwrap();
        registry::import_row(&mut batch, &row, &registry::trie_key(&row)).unwrap();
    }
    restored.db.commit(batch).unwrap();
    assert!(restored.authenticate(&dual, NOW as u64));
    let removal = messages_factory::create_message_with_data(
        FID,
        MessageType::KeyRemove,
        Body::KeyRemoveBody(proto::KeyRemoveBody {
            key: ed.verifying_key().to_bytes().to_vec(),
            nonce: 3,
            deadline: NOW + 3600,
            signature_type: 2,
            signature: vec![],
        }),
        Some(NOW),
        Some(&ed),
    );
    let removal = envelope::dual_sign(&removal, &app, None).unwrap();
    assert_eq!(
        w.merge(&removal).unwrap(),
        restored.merge(&removal).unwrap()
    );
    assert!(!restored.authenticate(&dual, NOW as u64));
}

#[test]
fn recovery_rotation_requires_new_key_possession_and_disables_old_custody() {
    let w = World::new();
    let owner = PrivateKeySigner::random();
    let custody = keygen_from_seed([1; 32]);
    let recovery = keygen_from_seed([2; 32]);
    let new_custody = keygen_from_seed([3; 32]);
    let app = keygen_from_seed([4; 32]);
    w.register(FID, &owner);
    w.merge(&migration(&owner, &custody, Some(&recovery)))
        .unwrap();
    let mut d = data(MessageType::CustodyRotation);
    let mut body = proto::CustodyRotationBody {
        version: 1,
        new_falcon_custody_key: new_custody.public_key().as_bytes().to_vec(),
        new_falcon_recovery_key: vec![],
        nonce: 2,
        deadline: NOW + 3600,
        new_key_signature: vec![],
    };
    d.custody_rotation_body = Some(body.encode_to_vec());
    assert!(w.merge(&envelope::sign(d.clone(), &recovery)).is_err());
    body.new_key_signature = falcon_signature(
        &new_custody,
        domains::CUSTODY_ROTATION_POP,
        &d.encode_to_vec(),
    );
    d.custody_rotation_body = Some(body.encode_to_vec());
    w.merge(&envelope::sign(d, &recovery)).unwrap();
    assert!(w.merge(&key_add(&custody, &app, 3)).is_err());
    w.merge(&key_add(&new_custody, &app, 3)).unwrap();
}

#[test]
fn validator_schedule_selects_falcon_at_boundary_and_prevents_domain_replay() {
    use crate::consensus::{
        consensus::ValidatorSetConfig,
        validator::{StoredValidatorSet, StoredValidatorSets},
    };
    use crate::core::{
        consensus_keys::{ConsensusDomain, ConsensusPublicKey},
        types::{Address, Height, ShardId, SnapchainShard, SnapchainValidatorContext, Vote},
    };
    use informalsystems_malachitebft_core_types::{NilOrVal, Round, SigningProvider};
    let transport = libp2p::identity::ed25519::Keypair::generate();
    let secret = keygen_from_seed([1; 32]);
    let identity = hex::encode(transport.public().to_bytes());
    let binding = format!(
        "{}:{}",
        identity,
        hex::encode(secret.public_key().as_bytes())
    );
    let legacy = ConsensusPublicKey::from_config(&identity).unwrap();
    let falcon = ConsensusPublicKey::from_config(&binding).unwrap();
    let network_identity = libp2p::identity::Keypair::falcon_from_bytes(secret.as_bytes()).unwrap();
    assert_eq!(falcon.peer_id(), network_identity.public().to_peer_id());
    assert_ne!(falcon.peer_id(), legacy.peer_id());
    let peers = crate::network::mesh::view::build_validator_peer_ids([&binding]);
    assert_eq!(
        peers.get(&falcon.peer_id()),
        Some(&transport.public().to_bytes().to_vec())
    );
    assert!(!peers.contains_key(&legacy.peer_id()));
    assert_eq!(
        ConsensusPublicKey::try_from_bytes(&falcon.encode()).unwrap(),
        falcon
    );
    let sets = || {
        StoredValidatorSets::new(
            1,
            vec![
                StoredValidatorSet::new(
                    SnapchainShard::new(1),
                    &ValidatorSetConfig {
                        effective_at: 0,
                        shard_ids: vec![1],
                        validator_public_keys: vec![identity.clone()],
                    },
                ),
                StoredValidatorSet::new(
                    SnapchainShard::new(1),
                    &ValidatorSetConfig {
                        effective_at: 10,
                        shard_ids: vec![1],
                        validator_public_keys: vec![binding.clone()],
                    },
                ),
            ],
        )
    };
    assert!(SnapchainValidatorContext::new(transport.clone())
        .with_falcon_schedule(None, sets())
        .is_err());
    let context = SnapchainValidatorContext::new(transport.clone())
        .with_falcon_schedule(Some(secret), sets())
        .unwrap();
    let provider = context.signing_provider();
    for (height, public, len) in [(9, legacy, 64), (10, falcon, 666)] {
        let vote = Vote::new_precommit(
            Height {
                shard_index: 1,
                block_number: height,
            },
            Round::new(0),
            NilOrVal::Nil,
            Address(transport.public().to_bytes()),
        );
        let signed = provider.sign_vote(vote.clone());
        assert_eq!(signed.signature.0.len(), len);
        assert!(public.verify(
            ConsensusDomain::Vote,
            &vote.to_sign_bytes(),
            &signed.signature.0
        ));
        if height == 10 {
            let value = proto::ShardHash {
                shard_index: 1,
                hash: vec![9; 32],
            };
            let proposal = crate::core::types::Proposal {
                height: vote.height,
                round: Round::new(1),
                pol_round: Round::new(0),
                shard_hash: value.clone(),
                proposer: vote.voter.clone(),
            };
            let signed_proposal = provider.sign_proposal(proposal.clone());
            assert_eq!(signed_proposal.signature.0.len(), 666);
            assert!(provider.verify_signed_proposal(
                &proposal,
                &signed_proposal.signature,
                &public
            ));
            assert_eq!(
                crate::network::proposal_recovery::proposal_signer_in_set(
                    &proposal,
                    &signed_proposal.signature,
                    Some(&sets())
                ),
                Some(network_identity.public().to_peer_id())
            );
            let forged = crate::core::types::Signature(transport.sign(&proposal.to_sign_bytes()));
            assert!(crate::network::proposal_recovery::proposal_signer_in_set(
                &proposal,
                &forged,
                Some(&sets())
            )
            .is_none());
            let part = proto::FullProposal {
                height: Some(vote.height),
                proposer: vote.voter.to_vec(),
                round: 1,
                proposed_value: Some(proto::full_proposal::ProposedValue::Shard(
                    proto::ShardChunk {
                        header: Some(proto::ShardHeader {
                            height: Some(vote.height),
                            ..Default::default()
                        }),
                        hash: vec![9; 32],
                        ..Default::default()
                    },
                )),
            };
            let signed_part = provider.sign_proposal_part(part.clone());
            assert_eq!(signed_part.signature.0.len(), 666);
            assert!(provider.verify_signed_proposal_part(&part, &signed_part.signature, &public));
            assert!(!provider.verify_signed_proposal_part(
                &part,
                &signed_proposal.signature,
                &public
            ));
            let commit_vote = Vote::new_precommit(
                vote.height,
                Round::new(0),
                NilOrVal::Val(value.clone()),
                vote.voter.clone(),
            );
            let commit_signature = provider.sign_vote(commit_vote).signature.0;
            let mut commits = proto::Commits {
                height: Some(vote.height),
                round: 0,
                value: Some(value),
                signatures: vec![proto::CommitSignature {
                    signer: vote.voter.to_vec(),
                    signature: commit_signature,
                }],
            };
            assert!(crate::core::util::verify_signatures(&commits, &sets()));
            commits.signatures.push(commits.signatures[0].clone());
            assert!(!crate::core::util::verify_signatures(&commits, &sets()));
            assert!(!public.verify(
                ConsensusDomain::Vote,
                &vote.to_sign_bytes(),
                &transport.sign(&vote.to_sign_bytes())
            ));
            assert!(!public.verify(
                ConsensusDomain::Proposal,
                &vote.to_sign_bytes(),
                &signed.signature.0
            ));
            assert!(!public.verify(
                ConsensusDomain::Vote,
                b"different vote",
                &signed.signature.0
            ));
        }
    }
}

#[test]
fn shard_zero_commits_migration_and_key_registration_in_one_transaction() {
    use crate::storage::store::account::HubEventStorageExt;
    let (mut engine, dir) = crate::storage::store::block_engine_test_helpers::setup();
    let stores = engine.stores();
    let w = World {
        db: stores.db.clone(),
        onchain: stores.onchain_event_store.clone(),
        _dir: dir,
    };
    let owner = PrivateKeySigner::random();
    let custody = keygen_from_seed([1; 32]);
    let app = keygen_from_seed([2; 32]);
    w.register(FID, &owner);
    let messages = vec![
        migration(&owner, &custody, None),
        key_add(&custody, &app, 2),
    ];
    let transaction = proto::Transaction {
        fid: FID,
        user_messages: messages,
        ..Default::default()
    };
    let mut txn = RocksDbTransactionBatch::new();
    let (root, events, errors) = engine
        .replay_snapchain_txn(
            &crate::storage::trie::merkle_trie::Context::new(),
            &transaction,
            &mut txn,
            &FarcasterTime::new(NOW as u64),
            EngineVersion::V25,
        )
        .unwrap();
    assert!(errors.is_empty(), "{errors:?}");
    assert_eq!(events.len(), 2);
    assert!(!root.is_empty());
    assert!(events.iter().all(|e| e.id != 0));
    w.db.commit(txn).unwrap();
    let row = registry::read_row(
        &w.db,
        &RocksDbTransactionBatch::new(),
        FID,
        registry::CUSTODY,
        &[0; 32],
    )
    .unwrap()
    .unwrap();
    assert!(engine.trie_key_exists(
        &crate::storage::trie::merkle_trie::Context::new(),
        &registry::trie_key(&row)
    ));
    for event in &events {
        assert_eq!(
            proto::HubEvent::get_event(w.db.clone(), event.id).unwrap(),
            *event
        );
    }
    let mut second = RocksDbTransactionBatch::new();
    let (_, events, errors) = engine
        .replay_snapchain_txn(
            &crate::storage::trie::merkle_trie::Context::new(),
            &transaction,
            &mut second,
            &FarcasterTime::new(NOW as u64),
            EngineVersion::V25,
        )
        .unwrap();
    assert_eq!(errors.len(), 2);
    assert!(events.is_empty());
}

#[tokio::test]
async fn data_shard_merges_falcon_cast_and_restores_identical_snapshot_root() {
    use crate::storage::store::account::HubEventStorageExt;
    use crate::storage::store::test_helper::{new_engine_with_options, EngineOptions};
    use crate::storage::trie::merkle_trie::{Context, MerkleTrie};
    let (w, _, custody, app) = setup();
    w.merge(&key_add(&custody, &app, 2)).unwrap();
    let (mut engine, _dir) = new_engine_with_options(EngineOptions {
        db: Some(w.db.clone()),
        ..Default::default()
    })
    .await;
    let mut d = cast(&SigningKey::from_bytes(&[42; 32])).data.unwrap();
    d.timestamp = NOW + 301;
    let message = envelope::sign(d, &app);
    // Rent is checked against the candidate block time, using real store limits.
    let rent = events_factory::create_rent_event_with_timestamp(
        FID,
        1,
        FarcasterTime::new(NOW as u64).to_unix_seconds() as u32,
    );
    let transaction = proto::Transaction {
        fid: FID,
        user_messages: vec![message.clone()],
        system_messages: vec![proto::ValidatorMessage {
            on_chain_event: Some(rent),
            ..Default::default()
        }],
        ..Default::default()
    };
    let mut txn = RocksDbTransactionBatch::new();
    let (_, events, errors, _) = engine
        .replay_snapchain_txn(
            &Context::new(),
            &transaction,
            &mut txn,
            crate::consensus::proposer::ProposalSource::Propose,
            EngineVersion::V25,
            &FarcasterTime::new((NOW + 301) as u64),
            0,
        )
        .unwrap();
    assert!(errors.is_empty(), "{errors:?}");
    w.db.commit(txn).unwrap();
    let event = events.iter().find(|e|matches!(&e.body,Some(proto::hub_event::Body::MergeMessageBody(b)) if b.message.as_ref()==Some(&message))).unwrap();
    assert_eq!(
        proto::HubEvent::get_event(w.db.clone(), event.id).unwrap(),
        *event
    );
    assert_eq!(
        registry::signer(
            &w.db,
            &RocksDbTransactionBatch::new(),
            FID,
            &app.public_key().key_id()
        )
        .unwrap()
        .unwrap()
        .last_used_at,
        NOW + 301
    );
    let (restored, _dir) = new_engine_with_options(EngineOptions::default()).await;
    let dest = restored.get_stores();
    let mut original_trie = MerkleTrie::new().unwrap();
    let mut restored_trie = MerkleTrie::new().unwrap();
    // Compare the content and authenticated registry subset, excluding rent fixtures.
    let original_db = World::new();
    original_trie.initialize(&original_db.db).unwrap();
    restored_trie.initialize(&dest.db).unwrap();
    let mut original_txn = RocksDbTransactionBatch::new();
    let mut restored_txn = RocksDbTransactionBatch::new();
    let mut entries = vec![proto::ShardTrieEntryWithMessage {
        trie_key: TrieKey::for_message(&message)[0].clone(),
        trie_message: Some(
            proto::shard_trie_entry_with_message::TrieMessage::UserMessage(message.clone()),
        ),
        falcon_public_key: app.public_key().as_bytes().to_vec(),
        ..Default::default()
    }];
    for (kind, id) in [
        (registry::CUSTODY, [0; 32]),
        (registry::SIGNER, app.public_key().key_id()),
    ] {
        let row = registry::read_row(&w.db, &RocksDbTransactionBatch::new(), FID, kind, &id)
            .unwrap()
            .unwrap();
        entries.push(proto::ShardTrieEntryWithMessage {
            trie_key: registry::trie_key(&row),
            trie_message: Some(
                proto::shard_trie_entry_with_message::TrieMessage::PostQuantumState(row),
            ),
            ..Default::default()
        });
    }
    for entry in entries {
        let merged = restored
            .replay_replicator_message(&mut restored_txn, &entry, true)
            .unwrap();
        assert_eq!(merged.trie_keys, vec![entry.trie_key.clone()]);
        original_trie
            .insert(
                &Context::new(),
                &original_db.db,
                &mut original_txn,
                vec![&entry.trie_key],
            )
            .unwrap();
        restored_trie
            .insert(
                &Context::new(),
                &dest.db,
                &mut restored_txn,
                merged.trie_keys.iter().map(Vec::as_slice).collect(),
            )
            .unwrap();
    }
    assert_eq!(
        original_trie.root_hash().unwrap(),
        restored_trie.root_hash().unwrap()
    );
    dest.db.commit(restored_txn).unwrap();
    assert!(registry::authenticate(
        &dest.db,
        &RocksDbTransactionBatch::new(),
        &message,
        EngineVersion::V25,
        (NOW + 301) as u64,
        true
    )
    .unwrap());
}

#[test]
fn falcon_native_registration_needs_no_ethereum_key_and_is_version_gated() {
    let key = keygen_from_seed([1; 32]);
    let recovery = keygen_from_seed([2; 32]);
    let address: [u8; 20] = key.public_key().key_id()[12..].try_into().unwrap();
    let anchor = [9; 32];
    let nonce = (0u64..)
        .map(|n| n.to_be_bytes().to_vec())
        .find(|n| {
            crate::native_registration::pow_target_met(
                &crate::native_registration::pow_hash(&address, &anchor, n),
                1,
            )
        })
        .unwrap();
    let mut d = data(MessageType::NativeOnboard);
    d.fid = 0;
    d.native_onboard_body = Some(
        proto::HyperNativeOnboardBody {
            custody_address: address.to_vec(),
            custody_signature: vec![],
            falcon_custody_key: key.public_key().as_bytes().to_vec(),
            falcon_recovery_key: recovery.public_key().as_bytes().to_vec(),
            anchor_block_height: 1,
            anchor_block_hash: anchor.to_vec(),
            gate_proof: Some(proto::hyper_native_onboard_body::GateProof::Pow(
                proto::PowSolution {
                    nonce,
                    difficulty_bits: 1,
                },
            )),
        }
        .encode_to_vec(),
    );
    let message = envelope::sign(d, &key);
    crate::native_registration::precheck(&message).unwrap();
    validate_message(
        &message,
        FarcasterNetwork::Mainnet,
        false,
        &FarcasterTime::new(NOW as u64),
        EngineVersion::V25,
    )
    .unwrap();
    assert!(validate_message(
        &message,
        FarcasterNetwork::Mainnet,
        false,
        &FarcasterTime::new(NOW as u64),
        EngineVersion::V24
    )
    .is_err());
    let mut stripped = message.clone();
    stripped.signature_scheme = 0;
    stripped.signature.clear();
    stripped.signer.clear();
    assert!(crate::native_registration::precheck(&stripped).is_err());
}

#[test]
fn historical_transaction_root_ignores_new_fields_but_upgrade_commits_them() {
    assert_eq!(EngineVersion::V24.protocol_version(), 13);
    assert_eq!(EngineVersion::V25.protocol_version(), 14);
    let message = cast(&SigningKey::from_bytes(&[42; 32]));
    let original = vec![proto::Transaction {
        fid: FID,
        user_messages: vec![message],
        ..Default::default()
    }];
    let mut extended = original.clone();
    extended[0].user_messages[0]
        .data
        .as_mut()
        .unwrap()
        .custody_migration_body = Some(vec![1, 2, 3]);
    for version in [EngineVersion::V23, EngineVersion::V24] {
        assert_eq!(
            crate::core::util::expected_transactions_root(&original, version),
            crate::core::util::expected_transactions_root(&extended, version)
        );
    }
    assert_ne!(
        crate::core::util::expected_transactions_root(&original, EngineVersion::V25),
        crate::core::util::expected_transactions_root(&extended, EngineVersion::V25)
    );
}

#[test]
fn falcon_channel_scopes_and_registry_pagination_are_explicit() {
    use crate::storage::db::PageOptions;
    let (w, _, custody, app) = setup();
    let mut d = key_add(&custody, &app, 2).data.unwrap();
    if let Some(Body::KeyAddBody(b)) = &mut d.body {
        b.scopes = vec![MessageType::ChannelUpdate as i32];
        b.custody_signature.clear();
    }
    let approval = falcon_signature(&custody, domains::KEY_ADD_FALCON, &d.encode_to_vec());
    if let Some(Body::KeyAddBody(b)) = &mut d.body {
        b.custody_signature = approval;
    }
    w.merge(&envelope::sign(d.clone(), &app)).unwrap();
    if let Some(Body::KeyAddBody(b)) = &mut d.body {
        b.scopes = vec![MessageType::CustodyRotation as i32];
        assert!(registry::validate_falcon_key_add(b).is_err());
    }
    let (records, token) = registry::list_signers(
        &w.db,
        FID,
        &PageOptions {
            page_size: Some(1),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].scopes, vec![MessageType::ChannelUpdate as i32]);
    let second = PageOptions {
        page_token: token,
        ..Default::default()
    };
    assert!(registry::list_signers(&w.db, FID, &second)
        .unwrap()
        .0
        .is_empty());
    assert!(registry::list_signers(&w.db, FID + 1, &second).is_err());
    assert_eq!(
        registry::resolve_signer(&w.db, FID, &app.public_key().key_id()).unwrap(),
        Some(records[0].clone())
    );
}
