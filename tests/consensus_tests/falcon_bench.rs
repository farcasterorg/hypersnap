use super::*;
use informalsystems_malachitebft_core_types::{NilOrVal, Round, SigningProvider};
use snapchain::core::types::{Address, Vote};
use snapchain::core::validations::signature_verification;
use snapchain::storage::store::account::StoreEventHandler;
use snapchain::storage::store::test_helper::{
    new_engine_with_options, state_change_to_shard_chunk, EngineOptions,
};
use std::time::Instant;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Scheme {
    Ed25519,
    Falcon,
    Dual,
}

struct Account {
    fid: u64,
    ed: SigningKey,
    falcon: FalconSecretKey,
}

fn dual_key_add(
    account: &Account,
    owner: &PrivateKeySigner,
    custody: &FalconSecretKey,
) -> proto::Message {
    let now = FarcasterTime::current().to_u64() as u32;
    let classical = messages_factory::keys::create_key_add(
        account.fid,
        owner,
        account.fid,
        owner,
        &account.ed,
        vec![
            MessageType::CastAdd,
            MessageType::ReactionAdd,
            MessageType::LinkAdd,
        ],
        3600,
        2,
        now + 3600,
        Some(now),
    );
    let payload = [
        envelope::data_bytes(&classical).unwrap(),
        account.falcon.public_key().as_bytes().to_vec(),
    ]
    .concat();
    let approval =
        hypersnap_falcon::sign(custody, domains::KEY_ADD, &payload, &mut rand::rngs::OsRng)
            .unwrap();
    envelope::dual_sign(
        &classical,
        &account.falcon,
        Some(approval.as_bytes().to_vec()),
    )
    .unwrap()
}

fn application_message(account: &Account, scheme: Scheme, sequence: usize) -> proto::Message {
    // Approximate the observed cast/reaction/link mix, with distinct content
    // and targets so neither deduplication nor overwrites erase the workload.
    let classical = match sequence % 20 {
        0..=9 => messages_factory::casts::create_cast_add(
            account.fid,
            &format!(
                "Falcon block processing benchmark {sequence}: {}",
                "x".repeat(160)
            ),
            None,
            Some(&account.ed),
        ),
        10..=18 => messages_factory::reactions::create_reaction_add(
            account.fid,
            proto::ReactionType::Like,
            proto::reaction_body::Target::TargetCastId(proto::CastId {
                fid: 999,
                hash: snapchain::storage::util::blake3_20(&sequence.to_be_bytes()),
            }),
            None,
            Some(&account.ed),
        ),
        _ => messages_factory::links::create_link_add(
            account.fid,
            "follow",
            sequence as u64 + 100_000,
            None,
            Some(&account.ed),
        ),
    };
    match scheme {
        Scheme::Ed25519 => classical,
        Scheme::Falcon => envelope::sign(classical.data.unwrap(), &account.falcon),
        Scheme::Dual => envelope::dual_sign(&classical, &account.falcon, None).unwrap(),
    }
}

fn percentile(samples: &[f64], percent: usize) -> f64 {
    let mut samples = samples.to_vec();
    samples.sort_by(f64::total_cmp);
    samples[(samples.len() * percent).div_ceil(100).saturating_sub(1)]
}

/// Release-only performance gate. Account setup and client-side message signing
/// are outside the timer. Each sample uses independent proposer/validator DBs,
/// fresh proposal validation (no shared cache), encoding, quorum certificate
/// signing/verification and both database commits. This is a local processing
/// budget, not a simulation of WAN latency or production-sized databases.
#[tokio::test]
#[serial]
#[ignore = "performance gate: cargo test --release --test consensus_test benchmark_falcon_block_processing -- --ignored --nocapture"]
async fn benchmark_falcon_block_processing() {
    assert!(!cfg!(debug_assertions), "run this benchmark with --release");
    let serial = std::env::var("HYPERSNAP_FALCON_BENCH_SERIAL").is_ok_and(|value| value == "1");
    EngineVersion::set_devnet_schedule(Some(vec![VersionSchedule {
        active_at: 0,
        version: EngineVersion::V25,
    }]));
    let _schedule = DevnetSchedule;
    const SAMPLES: usize = 20;
    const WARMUP: usize = 2;
    const ACCOUNTS: usize = 1024;
    // Dec 4 2026 sample: p95=1 and max=3 messages per shard chunk.
    // Also measure 100 and the configured 1,000-message block cap.
    let consensus = snapchain::consensus::consensus::Config::default();
    let budget_ms = std::env::var("HYPERSNAP_FALCON_BENCH_BUDGET_MS")
        .map(|s| s.parse::<f64>().expect("budget must be milliseconds"))
        .unwrap_or(consensus.block_time.as_secs_f64() * 1000.0 / 2.0);
    assert!(budget_ms.is_finite() && budget_ms > 0.0);
    println!(
        "{}",
        serde_json::json!({"benchmark":"falcon_block_processing", "samples":SAMPLES,
        "processing_budget_ms":budget_ms, "configured_block_time_ms":consensus.block_time.as_millis(),
        "accounts":ACCOUNTS, "profile":"release", "architecture":std::env::consts::ARCH,
        "signature_verification":if serial { "serial" } else { "parallel" },
        "signature_workers":if serial { 0 } else { signature_verification::worker_count() },
        "sample":serde_json::from_str::<serde_json::Value>(include_str!("../fixtures/falcon_load_sample.json")).unwrap()})
    );
    let mut failures = Vec::new();
    for scheme in [Scheme::Ed25519, Scheme::Falcon, Scheme::Dual] {
        let (mut proposer, _proposer_dir) = new_engine_with_options(EngineOptions::default()).await;
        let (mut validator, _validator_dir) =
            new_engine_with_options(EngineOptions::default()).await;
        let owner = PrivateKeySigner::random();
        let custody = hypersnap_falcon::keygen(&mut rand::rngs::OsRng);
        let mut accounts = Vec::new();
        for index in 0..ACCOUNTS {
            let account = Account {
                fid: 10_000 + index as u64,
                ed: factory::signers::generate_signer(),
                falcon: hypersnap_falcon::keygen(&mut rand::rngs::OsRng),
            };
            let events = [
                factory::events_factory::create_rent_event_with_timestamp(
                    account.fid,
                    1000,
                    factory::time::current_timestamp(),
                ),
                factory::events_factory::create_id_register_event(
                    account.fid,
                    IdRegisterEventType::Register,
                    owner.address().to_vec(),
                    None,
                ),
                factory::events_factory::create_signer_event(
                    account.fid,
                    account.ed.clone(),
                    SignerEventType::Add,
                    None,
                    None,
                ),
            ];
            let controls = if scheme == Scheme::Ed25519 {
                vec![]
            } else {
                vec![
                    migration(account.fid, &owner, &custody),
                    if scheme == Scheme::Dual {
                        dual_key_add(&account, &owner, &custody)
                    } else {
                        key_add(account.fid, &custody, &account.falcon)
                    },
                ]
            };
            // Pre-populate identical, authorized account state. End-to-end
            // admission and registry replication are tested by the network test.
            for engine in [&mut proposer, &mut validator] {
                let stores = engine.get_stores();
                let onchain = OnchainEventStore::new(stores.db.clone(), StoreEventHandler::new());
                let mut txn = RocksDbTransactionBatch::new();
                for event in &events {
                    onchain
                        .merge_onchain_event(event.clone(), &mut txn)
                        .unwrap();
                }
                for message in &controls {
                    registry::merge(
                        &stores.db,
                        &onchain,
                        message,
                        &mut txn,
                        FarcasterTime::current().to_u64(),
                        false,
                    )
                    .unwrap();
                }
                stores.db.commit(txn).unwrap();
            }
            accounts.push(account);
        }

        let validators: Vec<_> = (0..4).map(|_| Keypair::generate()).collect();
        let falcon_validators: Vec<_> = (0..4)
            .map(|_| hypersnap_falcon::keygen(&mut rand::rngs::OsRng))
            .collect();
        let config = consensus.with(
            vec![1],
            vec![ValidatorSetConfig {
                effective_at: 0,
                shard_ids: vec![1],
                validator_public_keys: validators
                    .iter()
                    .zip(&falcon_validators)
                    .map(|(ed, falcon)| {
                        let identity = hex::encode(ed.public().to_bytes());
                        if scheme == Scheme::Ed25519 {
                            identity
                        } else {
                            format!("{identity}:{}", hex::encode(falcon.public_key().as_bytes()))
                        }
                    })
                    .collect(),
            }],
        );
        let contexts: Vec<_> = validators
            .iter()
            .zip(&falcon_validators)
            .map(|(ed, falcon)| {
                let mut config = config.clone();
                if scheme != Scheme::Ed25519 {
                    config.falcon_private_key = Some(hex::encode(falcon.as_bytes()));
                }
                config.signing_context(ed.clone(), 1).unwrap()
            })
            .collect();
        let sets = config.to_stored_validator_sets(1);
        let mut sequence = 0;
        for count in [1, 3, 100, consensus.max_messages_per_block as usize] {
            let mut total = Vec::new();
            let mut proposals = Vec::new();
            let mut validations = Vec::new();
            let mut certificates = Vec::new();
            let mut commits = Vec::new();
            let mut wire_bytes = 0;
            for iteration in 0..WARMUP + SAMPLES {
                let messages: Vec<_> = (0..count)
                    .map(|_| {
                        sequence += 1;
                        MempoolMessage::UserMessage(application_message(
                            &accounts[sequence % accounts.len()],
                            scheme,
                            sequence,
                        ))
                    })
                    .collect();
                let height = proposer.get_confirmed_height().increment();
                proposer.start_round(height, Round::new(0));
                validator.start_round(height, Round::new(0));
                let started = Instant::now();
                let change = if serial {
                    signature_verification::with_serial_verification(|| {
                        proposer.propose_state_change(1, messages, None)
                    })
                } else {
                    proposer.propose_state_change(1, messages, None)
                };
                let proposal_ms = started.elapsed().as_secs_f64() * 1000.0;
                assert_eq!(
                    change
                        .transactions
                        .iter()
                        .map(|t| t.user_messages.len())
                        .sum::<usize>(),
                    count,
                    "benchmark must not silently drop messages"
                );
                let chunk = state_change_to_shard_chunk(1, height.block_number, &change);
                let wire = chunk.encode_to_vec();
                wire_bytes = wire.len();
                let mut chunk = proto::ShardChunk::decode(wire.as_slice()).unwrap();
                let validating = Instant::now();
                let valid = if serial {
                    signature_verification::with_serial_verification(|| {
                        validator.validate_shard_chunk(&chunk)
                    })
                } else {
                    validator.validate_shard_chunk(&chunk)
                };
                assert!(valid, "independent validator rejected proposal");
                let validation_ms = validating.elapsed().as_secs_f64() * 1000.0;
                let certifying = Instant::now();
                let value = proto::ShardHash {
                    shard_index: 1,
                    hash: chunk.hash.clone(),
                };
                let cert = proto::Commits {
                    height: Some(height),
                    round: 0,
                    value: Some(value.clone()),
                    signatures: contexts
                        .iter()
                        .zip(&validators)
                        .take(3)
                        .map(|(context, identity)| {
                            let vote = Vote::new_precommit(
                                height,
                                Round::new(0),
                                NilOrVal::Val(value.clone()),
                                Address(identity.public().to_bytes()),
                            );
                            proto::CommitSignature {
                                signer: identity.public().to_bytes().to_vec(),
                                signature: context.signing_provider().sign_vote(vote).signature.0,
                            }
                        })
                        .collect(),
                };
                assert!(snapchain::core::util::verify_signatures(&cert, &sets));
                chunk.commits = Some(cert);
                let certificate_ms = certifying.elapsed().as_secs_f64() * 1000.0;
                let committing = Instant::now();
                proposer.commit_shard_chunk(&chunk).await;
                validator.commit_shard_chunk(&chunk).await;
                let commit_ms = committing.elapsed().as_secs_f64() * 1000.0;
                let total_ms = started.elapsed().as_secs_f64() * 1000.0;
                assert_eq!(proposer.get_confirmed_height(), height);
                assert_eq!(validator.get_confirmed_height(), height);
                assert_eq!(
                    proposer.get_stores().trie.root_hash().unwrap(),
                    change.new_state_root
                );
                assert_eq!(
                    validator.get_stores().trie.root_hash().unwrap(),
                    change.new_state_root
                );
                if iteration >= WARMUP {
                    total.push(total_ms);
                    proposals.push(proposal_ms);
                    validations.push(validation_ms);
                    certificates.push(certificate_ms);
                    commits.push(commit_ms);
                }
            }
            let p95 = percentile(&total, 95);
            println!(
                "{}",
                serde_json::json!({"scheme":format!("{scheme:?}"), "messages":count, "proposal_wire_bytes":wire_bytes,
                "p50_ms":percentile(&total,50), "p95_ms":p95, "max_ms":percentile(&total,100),
                "proposal_p95_ms":percentile(&proposals,95), "validation_p95_ms":percentile(&validations,95),
                "certificate_p95_ms":percentile(&certificates,95), "commit_p95_ms":percentile(&commits,95),
                "budget_ms":budget_ms, "within_budget":p95 <= budget_ms})
            );
            if p95 > budget_ms {
                failures.push(format!("{scheme:?}, {count} messages: p95 {p95:.1}ms"));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "processing budget {budget_ms}ms exceeded: {}",
        failures.join("; ")
    );
}
