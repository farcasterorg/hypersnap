use super::*;
use crate::core::util::FarcasterTime;
use crate::core::validations::message::validate_message;
use crate::proto::{self, FarcasterNetwork};
use crate::utils::factory::messages_factory;
use ed25519_dalek::{Signer, SigningKey};

fn database() -> (RocksDB, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let db = RocksDB::new(dir.path().join("state").to_str().unwrap());
    db.open().unwrap();
    (db, dir)
}

fn cast(key: &SigningKey) -> Message {
    messages_factory::casts::create_cast_add(7, "parallel verification", Some(1000), Some(key))
}

fn pool() -> rayon::ThreadPool {
    rayon::ThreadPoolBuilder::new()
        .num_threads(2)
        .build()
        .unwrap()
}

fn prepare(db: &RocksDB, messages: &[Message], version: EngineVersion) -> VerificationScope {
    // Historical versions omit Falcon jobs; still provide enough classical
    // work to exercise a populated cache in mixed-version tests.
    let refs: Vec<_> = messages.iter().cycle().take(MIN_MESSAGES * 2).collect();
    VerificationScope::prepare_with_pool(
        db,
        &RocksDbTransactionBatch::new(),
        &refs,
        version,
        &pool(),
    )
    .unwrap()
}

fn add_signer(db: &RocksDB, key: &hypersnap_falcon::FalconSecretKey) {
    let row = proto::PostQuantumState {
        fid: 7,
        kind: registry::SIGNER,
        key: key.public_key().key_id().to_vec(),
        value: proto::FalconSignerRecord {
            public_key: key.public_key().as_bytes().to_vec(),
            scopes: vec![MessageType::CastAdd as i32],
            ttl: 3600,
            last_used_at: 1000,
            ..Default::default()
        }
        .encode_to_vec(),
    };
    let mut txn = RocksDbTransactionBatch::new();
    registry::import_row(&mut txn, &row, &registry::trie_key(&row)).unwrap();
    db.commit(txn).unwrap();
}

#[test]
fn cached_success_is_bound_to_algorithm_key_payload_and_signature() {
    let (db, _dir) = database();
    let ed = SigningKey::from_bytes(&[42; 32]);
    let falcon = hypersnap_falcon::keygen_from_seed([2; 32]);
    let other_falcon = hypersnap_falcon::keygen_from_seed([3; 32]);
    add_signer(&db, &falcon);
    let classical = cast(&ed);
    let pure = envelope::sign(classical.data.clone().unwrap(), &falcon);
    let dual = envelope::dual_sign(&classical, &falcon, None).unwrap();
    let _scope = prepare(
        &db,
        &[classical.clone(), pure.clone(), dual.clone()],
        EngineVersion::V25,
    );
    assert!(cached(
        Algorithm::Ed25519,
        &classical.signer,
        &classical.hash,
        &classical.signature
    ));
    let bytes = envelope::data_bytes(&pure).unwrap();
    assert!(cached(
        Algorithm::FalconMessage,
        falcon.public_key().as_bytes(),
        &bytes,
        &pure.signature
    ));
    assert!(!cached(
        Algorithm::Ed25519,
        falcon.public_key().as_bytes(),
        &bytes,
        &pure.signature
    ));
    assert!(verify_falcon_message(
        other_falcon.public_key().as_bytes(),
        &bytes,
        &pure.signature
    )
    .is_err());
    let mut changed = bytes.clone();
    changed[0] ^= 1;
    assert!(
        verify_falcon_message(falcon.public_key().as_bytes(), &changed, &pure.signature).is_err()
    );
    let mut signature = pure.signature.clone();
    signature[50] ^= 1;
    assert!(verify_falcon_message(falcon.public_key().as_bytes(), &bytes, &signature).is_err());
    let wrong_domain = hypersnap_falcon::sign(
        &falcon,
        domains::KEY_ADD_FALCON,
        &bytes,
        &mut rand::rngs::OsRng,
    )
    .unwrap();
    assert!(verify_falcon_message(
        falcon.public_key().as_bytes(),
        &bytes,
        wrong_domain.as_bytes()
    )
    .is_err());
    let wrong_ed = SigningKey::from_bytes(&[43; 32]);
    assert!(verify_ed25519(
        &wrong_ed.verifying_key().to_bytes(),
        &classical.hash,
        &classical.signature
    )
    .is_err());
    assert!(verify_ed25519(&classical.signer, &[0; 20], &classical.signature).is_err());
    assert!(verify_ed25519(
        &classical.signer,
        &classical.hash,
        &wrong_ed.sign(&classical.hash).to_bytes()
    )
    .is_err());
    for message in [&classical, &pure, &dual] {
        envelope::validate(message, &envelope::data_bytes(message).unwrap()).unwrap();
    }
    envelope::verify_falcon(&pure, falcon.public_key().as_bytes()).unwrap();
    envelope::verify_falcon(&dual, falcon.public_key().as_bytes()).unwrap();
}

#[test]
fn errors_and_historical_rules_match_the_serial_verifier() {
    let (db, _dir) = database();
    let key = SigningKey::from_bytes(&[42; 32]);
    let good = cast(&key);
    let mut bad_signature = good.clone();
    bad_signature.signature[0] ^= 1;
    let mut bad_hash = good.clone();
    bad_hash.hash[0] ^= 1;
    let mut missing_signature = good.clone();
    missing_signature.signature.clear();
    let mut missing_signer = good.clone();
    missing_signer.signer.clear();
    let mut mismatched_data = good.clone();
    mismatched_data.data_bytes = Some(good.data.as_ref().unwrap().encode_to_vec());
    mismatched_data.data.as_mut().unwrap().fid += 1;
    let falcon = hypersnap_falcon::keygen_from_seed([2; 32]);
    add_signer(&db, &falcon);
    let pure = envelope::sign(good.data.clone().unwrap(), &falcon);
    let dual = envelope::dual_sign(&good, &falcon, None).unwrap();
    let messages = vec![
        good,
        bad_signature,
        bad_hash,
        missing_signature,
        missing_signer,
        mismatched_data,
        pure,
        dual,
    ];
    for version in [EngineVersion::V24, EngineVersion::V25] {
        let _scope = prepare(&db, &messages, version);
        for message in &messages {
            let check = || {
                validate_message(
                    message,
                    FarcasterNetwork::Devnet,
                    false,
                    &FarcasterTime::new(1000),
                    version,
                )
            };
            assert_eq!(check(), with_serial_verification(check));
        }
        assert!(with_serial_verification(
            || VERIFIED.with_borrow(|v| v.is_some())
        ));
    }
    assert!(VERIFIED.with_borrow(|v| v.is_none()));
}

#[test]
fn scopes_restore_on_unwind_and_do_not_leak_to_other_threads() {
    let (db, _dir) = database();
    let first = cast(&SigningKey::from_bytes(&[42; 32]));
    let second = cast(&SigningKey::from_bytes(&[43; 32]));
    let hit = |m: &Message| cached(Algorithm::Ed25519, &m.signer, &m.hash, &m.signature);
    {
        let _outer = prepare(&db, &[first.clone()], EngineVersion::V25);
        assert!(hit(&first));
        std::thread::scope(|threads| {
            threads.spawn(|| assert!(!hit(&first))).join().unwrap();
        });
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _inner = prepare(&db, &[second.clone()], EngineVersion::V25);
            assert!(!hit(&first));
            assert!(hit(&second));
            panic!("abort replay");
        }));
        assert!(result.is_err());
        assert!(hit(&first));
        assert!(!hit(&second));
        with_serial_verification(|| {
            assert!(!hit(&first));
            assert!(verify_ed25519(&first.signer, &first.hash, &first.signature).is_ok());
        });
        assert!(hit(&first));
    }
    assert!(!hit(&first));
    assert!(!hit(&second));
}

#[test]
fn small_or_oversized_batches_use_normal_verification() {
    let (db, _dir) = database();
    let message = cast(&SigningKey::from_bytes(&[42; 32]));
    let transaction = Transaction {
        user_messages: vec![message.clone()],
        ..Default::default()
    };
    assert!(VerificationScope::prepare(
        &db,
        &RocksDbTransactionBatch::new(),
        &[transaction],
        EngineVersion::V25
    )
    .is_none());
    let mut oversized = message.clone();
    oversized.data_bytes = Some(vec![0; MAX_DATA_BYTES + 1]);
    assert!(jobs(
        &oversized,
        &db,
        &RocksDbTransactionBatch::new(),
        EngineVersion::V25
    )
    .is_empty());
    let mut bad = message;
    bad.signature[0] ^= 1;
    let _scope = prepare(&db, &[bad.clone()], EngineVersion::V25);
    assert!(VERIFIED.with_borrow(|v| v.as_ref().unwrap().is_empty()));
    assert!(verify_ed25519(&bad.signer, &bad.hash, &bad.signature).is_err());
}

#[test]
fn precheck_byte_budget_leaves_remaining_signatures_to_the_normal_verifier() {
    let (db, _dir) = database();
    let falcon = hypersnap_falcon::keygen_from_seed([2; 32]);
    add_signer(&db, &falcon);
    let mut data = cast(&SigningKey::from_bytes(&[42; 32])).data.unwrap();
    if let Some(Body::CastAddBody(body)) = &mut data.body {
        body.text = "x".repeat(60_000);
    }
    // Exercise the cryptographic work budget independently of body-size rules.
    let first = envelope::sign(data.clone(), &falcon);
    data.timestamp += 1;
    let last = envelope::sign(data, &falcon);
    let mut messages = vec![&first; 256];
    messages.push(&last);
    let _scope = VerificationScope::prepare_with_pool(
        &db,
        &RocksDbTransactionBatch::new(),
        &messages,
        EngineVersion::V25,
        &pool(),
    )
    .unwrap();
    let first_bytes = envelope::data_bytes(&first).unwrap();
    let last_bytes = envelope::data_bytes(&last).unwrap();
    assert!(cached(
        Algorithm::FalconMessage,
        falcon.public_key().as_bytes(),
        &first_bytes,
        &first.signature
    ));
    assert!(!cached(
        Algorithm::FalconMessage,
        falcon.public_key().as_bytes(),
        &last_bytes,
        &last.signature
    ));
    verify_falcon_message(falcon.public_key().as_bytes(), &last_bytes, &last.signature).unwrap();
}
