use super::*;
use alloy_signer::SignerSync;
use alloy_signer_local::PrivateKeySigner;
use hypersnap_falcon::{domains, FalconSecretKey};
use prost::Message as _;
use snapchain::post_quantum::{envelope, registry};

#[path = "falcon_bench.rs"]
mod benchmarks;

fn message_data(fid: u64, kind: MessageType) -> proto::MessageData {
    proto::MessageData {
        fid,
        r#type: kind as i32,
        timestamp: FarcasterTime::current().to_u64() as u32,
        network: FarcasterNetwork::Devnet as i32,
        ..Default::default()
    }
}

fn migration(fid: u64, owner: &PrivateKeySigner, custody: &FalconSecretKey) -> proto::Message {
    let mut data = message_data(fid, MessageType::CustodyMigration);
    let mut body = proto::CustodyMigrationBody {
        version: 1,
        falcon_custody_key: custody.public_key().as_bytes().to_vec(),
        deadline: data.timestamp + 3600,
        nonce: 1,
        ..Default::default()
    };
    data.custody_migration_body = Some(body.encode_to_vec());
    body.eip712_signature = owner
        .sign_hash_sync(
            &registry::migration_typed_data(&data)
                .unwrap()
                .eip712_signing_hash()
                .unwrap(),
        )
        .unwrap()
        .as_bytes()
        .to_vec();
    data.custody_migration_body = Some(body.encode_to_vec());
    envelope::sign(data, custody)
}

fn key_add(fid: u64, custody: &FalconSecretKey, app: &FalconSecretKey) -> proto::Message {
    let mut data = message_data(fid, MessageType::KeyAdd);
    data.body = Some(proto::message_data::Body::KeyAddBody(proto::KeyAddBody {
        key_type: 2,
        key: app.public_key().as_bytes().to_vec(),
        scopes: vec![
            MessageType::CastAdd as i32,
            MessageType::ReactionAdd as i32,
            MessageType::LinkAdd as i32,
        ],
        nonce: 2,
        deadline: data.timestamp + 3600,
        ttl: 3600,
        ..Default::default()
    }));
    let signature = hypersnap_falcon::sign(
        custody,
        domains::KEY_ADD_FALCON,
        &data.encode_to_vec(),
        &mut rand::rngs::OsRng,
    )
    .unwrap();
    if let Some(proto::message_data::Body::KeyAddBody(body)) = &mut data.body {
        body.custody_signature = signature.as_bytes().to_vec();
    }
    envelope::sign(data, app)
}

fn cast(fid: u64, app: &FalconSecretKey, text: &str) -> proto::Message {
    let mut data = message_data(fid, MessageType::CastAdd);
    data.body = Some(proto::message_data::Body::CastAddBody(proto::CastAddBody {
        text: text.into(),
        ..Default::default()
    }));
    envelope::sign(data, app)
}

fn configure_falcon(network: &mut TestNetwork, boundary: u64) {
    let legacy: Vec<_> = network
        .keypairs
        .iter()
        .map(|k| hex::encode(k.public().to_bytes()))
        .collect();
    let mut upgraded = Vec::new();
    for (index, identity) in legacy.iter().enumerate() {
        let key = hypersnap_falcon::keygen(&mut rand::rngs::OsRng);
        upgraded.push(format!(
            "{identity}:{}",
            hex::encode(key.public_key().as_bytes())
        ));
        network.crypto[index].falcon_secret = Some(hex::encode(key.as_bytes()));
        network.crypto[index].stop_before_height = Some(boundary);
    }
    network.validator_sets = vec![
        ValidatorSetConfig {
            effective_at: 0,
            shard_ids: (0..=network.num_shards).collect(),
            validator_public_keys: legacy,
        },
        ValidatorSetConfig {
            effective_at: boundary,
            shard_ids: (0..=network.num_shards).collect(),
            validator_public_keys: upgraded,
        },
    ];
}

async fn wait_for_registry(network: &TestNetwork, fid: u64, app: Option<&FalconSecretKey>) {
    wait_for(
        || {
            network
                .live_nodes()
                .all(|node| {
                    // Legacy FIDs keep custody on their owning data shard.
                    // The other data shards consume the event without merging
                    // a registry record for an identity they do not store.
                    let shard = ShardRouter {}.route_fid(fid, network.num_shards);
                    let databases = [&node.block_stores().db, &node.shard_stores()[&shard].db];
                    databases.into_iter().all(|db| match app {
                        None => registry::custody(db, &RocksDbTransactionBatch::new(), fid)
                            .unwrap()
                            .is_some(),
                        Some(app) => registry::signer(
                            db,
                            &RocksDbTransactionBatch::new(),
                            fid,
                            &app.public_key().key_id(),
                        )
                        .unwrap()
                        .is_some(),
                    })
                })
                .then_some(())
        },
        time::Duration::from_secs(30),
        time::Duration::from_millis(50),
    )
    .await
    .expect("Falcon registry change did not reach shard zero and the owning data shard on every validator");
}

async fn submit_cast(network: &TestNetwork, message: &proto::Message) {
    network
        .first_live_node()
        .submit_message_via_grpc(message.clone())
        .await
        .unwrap();
    network
        .wait_for_cast(message.data.as_ref().unwrap().fid, message.hash.clone())
        .await
        .expect("Falcon cast did not commit on all live validators");
}

fn assert_history(network: &TestNetwork, boundary: u64, messages: &[proto::Message]) {
    assert_eq!(network.live_nodes().count(), 4);
    assert_blocks_match_across_validators(network);
    let config = snapchain::consensus::consensus::Config::default().with(
        (1..=network.num_shards).collect(),
        network.validator_sets.clone(),
    );
    for node in network.live_nodes() {
        for message in messages {
            assert_eq!(
                node.cast_added(message.data.as_ref().unwrap().fid, message.hash.clone())
                    .as_ref(),
                Some(message)
            );
        }
        for shard in 0..=network.num_shards {
            let max = if shard == 0 {
                node.num_blocks()
            } else {
                node.num_shard_chunks(shard)
            };
            assert!(max as u64 > boundary);
            for height in 1..=max as u64 {
                let commits = if shard == 0 {
                    node.block_stores()
                        .block_store
                        .get_block_by_height(height)
                        .unwrap()
                        .unwrap()
                        .commits
                        .unwrap()
                } else {
                    node.shard_stores()[&shard]
                        .shard_store
                        .get_chunk_by_height(height)
                        .unwrap()
                        .unwrap()
                        .commits
                        .unwrap()
                };
                assert_eq!(commits.height, Some(Height::new(shard, height)));
                assert!(
                    commits.signatures.len() >= 3,
                    "four validators require at least three votes"
                );
                assert!(commits.signatures.iter().all(|s| s.signature.len()
                    == if height < boundary {
                        64
                    } else {
                        hypersnap_falcon::SIGNATURE_LEN
                    }));
                assert!(
                    snapchain::core::util::verify_signatures(
                        &commits,
                        &config.to_stored_validator_sets(shard)
                    ),
                    "invalid certificate for shard {shard} at {height}"
                );
            }
        }
    }
}

/// Real QUIC, RPC, consensus actors, RocksDB, registry replication and certified
/// sync. Only L1 events and the coordinated pause are supplied by the harness.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[serial]
async fn falcon_network_upgrade_and_recovery() {
    const BOUNDARY: u64 = 32; // Test fixture, never a deployment activation.
    EngineVersion::set_devnet_schedule(Some(vec![VersionSchedule {
        active_at: 0,
        version: EngineVersion::V24,
    }]));
    let _schedule = DevnetSchedule;
    let mut network = TestNetwork::create(4, 2).await;
    configure_falcon(&mut network, BOUNDARY);
    network.start_validators().await;

    let owner = PrivateKeySigner::random();
    let custody = hypersnap_falcon::keygen(&mut rand::rngs::OsRng);
    let app = hypersnap_falcon::keygen(&mut rand::rngs::OsRng);
    let fids = [1, 2].map(|shard| {
        (100..1000)
            .find(|fid| ShardRouter {}.route_fid(*fid, 2) == shard)
            .unwrap()
    });
    assert_eq!(fids.map(|fid| ShardRouter {}.route_fid(fid, 2)), [1, 2]);
    let mut committed = Vec::new();
    for fid in fids {
        network.register_fid_with_eth_custody(fid, &owner).await;
        network
            .wait_for_fid(fid)
            .await
            .expect("legacy registration");
        network
            .wait_for_fid_on_block_engine(fid)
            .await
            .expect("shard-zero custody registration");
        committed.push(
            network
                .send_and_wait_for_cast(fid, "before Falcon upgrade")
                .await
                .unwrap(),
        );
    }

    eprintln!("Falcon scenario: legacy messages committed; waiting for boundary");
    network
        .wait_for_block_with_timeout((BOUNDARY - 1) as usize, time::Duration::from_secs(90))
        .await
        .unwrap();
    for shard in 1..=2 {
        network
            .wait_for_shard_chunk(shard, (BOUNDARY - 1) as usize)
            .await
            .unwrap();
    }
    for node in network.live_nodes() {
        assert_eq!(node.num_blocks(), (BOUNDARY - 1) as usize);
        for shard in 1..=2 {
            assert_eq!(node.num_shard_chunks(shard), (BOUNDARY - 1) as usize);
        }
    }
    let mut disks = Vec::new();
    eprintln!("Falcon scenario: coordinated restart at {BOUNDARY}");
    for index in 0..4 {
        disks.push(network.pause_validator_node(index).await);
    }
    let activation = factory::time::current_timestamp() as u64 + 2;
    EngineVersion::set_devnet_schedule(Some(vec![
        VersionSchedule {
            active_at: 0,
            version: EngineVersion::V24,
        },
        VersionSchedule {
            active_at: activation,
            version: EngineVersion::V25,
        },
    ]));
    for crypto in &mut network.crypto {
        crypto.post_quantum = true;
        crypto.tls_handshake = libp2p_tls::HandshakePolicy::Falcon;
        crypto.stop_before_height = None;
    }
    while (factory::time::current_timestamp() as u64) < activation {
        time::sleep(time::Duration::from_millis(50)).await;
    }
    for (index, (global, shards)) in disks.into_iter().enumerate() {
        network.resume_validator_node(index, global, shards).await;
        let node = network.nodes[index].as_ref().unwrap();
        assert_eq!(node.peer_id, network.peer_id(index));
        assert_ne!(node.peer_id, peer_id_from_keypair(&network.keypairs[index]));
    }
    network
        .wait_for_block_with_timeout((BOUNDARY + 2) as usize, time::Duration::from_secs(90))
        .await
        .expect("Falcon consensus did not resume at the boundary");
    eprintln!("Falcon scenario: upgraded validators are producing blocks");

    for fid in fids {
        network
            .first_live_node()
            .submit_message_via_grpc(migration(fid, &owner, &custody))
            .await
            .unwrap();
        wait_for_registry(&network, fid, None).await;
        network
            .first_live_node()
            .submit_message_via_grpc(key_add(fid, &custody, &app))
            .await
            .unwrap();
        wait_for_registry(&network, fid, Some(&app)).await;
        let message = cast(fid, &app, "after Falcon upgrade");
        let mut corrupted = message.clone();
        corrupted.signature[0] ^= 1;
        assert!(network
            .first_live_node()
            .submit_message_via_grpc(corrupted)
            .await
            .is_err());
        submit_cast(&network, &message).await;
        committed.push(message);
    }

    // Fill one validator's mempool without a quorum, then restore the network.
    // This ensures consensus exercises blocks above the parallel-verification
    // threshold, even on hosts where submitting the RPC batch is slow.
    eprintln!("Falcon scenario: batched parallel verification through consensus");
    let burst_start = network.first_live_node().num_shard_chunks(1) as u64;
    let mut paused = Vec::new();
    for index in 1..4 {
        paused.push((index, network.pause_validator_node(index).await));
    }
    let burst: Vec<_> = (0..128)
        .map(|index| {
            cast(
                fids[0],
                &app,
                &format!("parallel verification burst {index}"),
            )
        })
        .collect();
    let response = network
        .first_live_node()
        .client()
        .await
        .submit_bulk_messages(proto::SubmitBulkMessagesRequest {
            messages: burst.clone(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(response.messages.len(), burst.len());
    assert!(
        response.messages.iter().all(|result| matches!(
            result.response,
            Some(proto::bulk_message_response::Response::Message(_))
        )),
        "Falcon burst admission failed"
    );
    for (index, (global, shards)) in paused {
        network.resume_validator_node(index, global, shards).await;
    }
    for message in &burst {
        network
            .wait_for_cast(fids[0], message.hash.clone())
            .await
            .expect("Falcon burst did not commit on every validator");
    }
    let stores = &network.first_live_node().shard_stores()[&1];
    let burst_end = network.first_live_node().num_shard_chunks(1) as u64;
    assert!(
        (burst_start + 1..=burst_end).any(|height| {
            stores
                .shard_store
                .get_chunk_by_height(height)
                .unwrap()
                .unwrap()
                .transactions
                .iter()
                .map(|transaction| transaction.user_messages.len())
                .sum::<usize>()
                >= 32
        }),
        "network test must commit a block large enough for parallel verification"
    );
    committed.extend(burst);

    // Warm restart: retain pre-upgrade history and recover a missed Falcon block.
    let (global, shards) = network.pause_validator_node(1).await;
    eprintln!("Falcon scenario: warm restart");
    let during_pause = cast(fids[0], &app, "while validator is paused");
    submit_cast(&network, &during_pause).await;
    committed.push(during_pause);
    network.resume_validator_node(1, global, shards).await;
    network
        .wait_for_block_with_timeout(network.max_block_height(), time::Duration::from_secs(90))
        .await
        .unwrap();
    for message in &committed {
        network
            .wait_for_cast(message.data.as_ref().unwrap().fid, message.hash.clone())
            .await
            .unwrap();
    }

    // Cold restart must verify Ed25519 history and Falcon history using the
    // sets at their signed heights while connecting only through Falcon QUIC.
    network.stop_validator_node(0).await;
    eprintln!("Falcon scenario: cold restart and historical sync");
    let during_outage = cast(fids[1], &app, "while validator is offline");
    submit_cast(&network, &during_outage).await;
    committed.push(during_outage);
    network.restart_validator_node(0).await;
    network
        .wait_for_block_with_timeout(network.max_block_height(), time::Duration::from_secs(90))
        .await
        .expect("cold validator did not sync across the upgrade");
    for message in &committed {
        network
            .wait_for_cast(message.data.as_ref().unwrap().fid, message.hash.clone())
            .await
            .unwrap();
    }
    let after_recovery = cast(fids[0], &app, "consensus after recovery");
    submit_cast(&network, &after_recovery).await;
    committed.push(after_recovery);
    network.wait_for_next_block_on_all_shards().await;
    assert_history(&network, BOUNDARY, &committed);
}
