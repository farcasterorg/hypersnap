//! Shard-0 authority, replayed on data shards. Every registry row is committed
//! to the trie, including key bindings, revocations, nonces and sliding TTLs.
use super::envelope;
use crate::core::validations::{error::ValidationError, key as key_rules};
use crate::core::{error::HubError, message::HubEventExt};
use crate::proto::{self, message_data::Body, MessageType, SignatureScheme};
use crate::storage::constants::RootPrefix;
use crate::storage::db::{RocksDB, RocksDbTransactionBatch};
use crate::storage::store::account::{self, get_from_db_or_txn, OnchainEventStore};
use crate::storage::trie::merkle_trie::TrieKey;
use crate::version::version::{EngineVersion, ProtocolFeature};
use hypersnap_falcon::{domains, FalconPublicKey};
use prost::Message as _;
use std::sync::Arc;

pub const STATE_TRIE_TYPE: u8 = 255;
pub const CUSTODY: u32 = 1;
pub const SIGNER: u32 = 2;
pub const PAIR: u32 = 3;
const ZERO: [u8; 32] = [0; 32];

pub fn native_custody_row(
    record: &proto::NativeRegistrationRecord,
) -> Result<Option<proto::PostQuantumState>, HubError> {
    let message = record
        .registration
        .as_ref()
        .ok_or_else(|| bad("missing native registration"))?;
    if message.signature_scheme != SignatureScheme::Falcon512 as i32 {
        return Ok(None);
    }
    let b = crate::native_registration::body(message)?;
    validate_keys(&b.falcon_custody_key, &b.falcon_recovery_key).map_err(bad)?;
    let custody = proto::FalconCustodyRecord {
        custody_key: b.falcon_custody_key,
        recovery_key: b.falcon_recovery_key,
        classical_custody: b.custody_address,
        nonce: 0,
        signer_count: 0,
    };
    Ok(Some(proto::PostQuantumState {
        fid: record.fid,
        kind: CUSTODY,
        key: ZERO.to_vec(),
        value: custody.encode_to_vec(),
    }))
}

fn bad(e: impl std::fmt::Display) -> HubError {
    HubError::validation_failure(&e.to_string())
}
fn vbad() -> ValidationError {
    ValidationError::InvalidData
}

fn storage_key(fid: u64, kind: u32, id: &[u8]) -> Result<Vec<u8>, HubError> {
    if fid == 0 || !(CUSTODY..=PAIR).contains(&kind) || id.len() != 32 {
        return Err(bad("invalid Falcon state key"));
    }
    Ok([
        &[RootPrefix::PostQuantum as u8][..],
        &fid.to_be_bytes(),
        &[kind as u8],
        id,
    ]
    .concat())
}
pub fn read_row(
    db: &RocksDB,
    txn: &RocksDbTransactionBatch,
    fid: u64,
    kind: u32,
    id: &[u8],
) -> Result<Option<proto::PostQuantumState>, HubError> {
    Ok(
        get_from_db_or_txn(db, txn, &storage_key(fid, kind, id)?)?.map(|value| {
            proto::PostQuantumState {
                fid,
                kind,
                key: id.to_vec(),
                value,
            }
        }),
    )
}
fn read<M: prost::Message + Default>(
    db: &RocksDB,
    txn: &RocksDbTransactionBatch,
    fid: u64,
    kind: u32,
    id: &[u8],
) -> Result<Option<M>, HubError> {
    read_row(db, txn, fid, kind, id)?
        .map(|r| {
            M::decode(r.value.as_slice()).map_err(|e| HubError::internal_db_error(&e.to_string()))
        })
        .transpose()
}
fn put<M: prost::Message>(
    txn: &mut RocksDbTransactionBatch,
    fid: u64,
    kind: u32,
    id: &[u8],
    value: &M,
) -> Result<(), HubError> {
    txn.put(storage_key(fid, kind, id)?, value.encode_to_vec());
    Ok(())
}
pub fn custody(
    db: &RocksDB,
    txn: &RocksDbTransactionBatch,
    fid: u64,
) -> Result<Option<proto::FalconCustodyRecord>, HubError> {
    read(db, txn, fid, CUSTODY, &ZERO)
}
pub fn signer(
    db: &RocksDB,
    txn: &RocksDbTransactionBatch,
    fid: u64,
    id: &[u8],
) -> Result<Option<proto::FalconSignerRecord>, HubError> {
    read(db, txn, fid, SIGNER, id)
}

/// Resolve a Falcon key ID or its registered Ed25519 partner for client reads.
pub fn resolve_signer(
    db: &RocksDB,
    fid: u64,
    key: &[u8],
) -> Result<Option<proto::FalconSignerRecord>, HubError> {
    let txn = RocksDbTransactionBatch::new();
    let id = read_row(db, &txn, fid, PAIR, key)?
        .map(|r| r.value)
        .unwrap_or_else(|| key.to_vec());
    Ok(signer(db, &txn, fid, &id)?.filter(|s| !s.revoked))
}

pub fn list_signers(
    db: &RocksDB,
    fid: u64,
    options: &crate::storage::db::PageOptions,
) -> Result<(Vec<proto::FalconSignerRecord>, Option<Vec<u8>>), HubError> {
    let mut prefix = storage_key(fid, SIGNER, &ZERO)?;
    prefix.truncate(10);
    account::require_page_token_in_prefix(&prefix, options)?;
    let limit = options
        .page_size
        .unwrap_or(crate::storage::constants::PAGE_SIZE_MAX)
        .max(1);
    let mut records = Vec::new();
    let mut token = None;
    db.for_each_iterator_by_prefix_paged(
        Some(prefix.clone()),
        Some(crate::storage::util::increment_vec_u8(&prefix)),
        options,
        |key, value| {
            let record = proto::FalconSignerRecord::decode(value).map_err(bad)?;
            if !record.revoked {
                records.push(record);
            }
            if records.len() >= limit {
                token = Some(key.to_vec());
                return Ok(true);
            }
            Ok(false)
        },
    )?;
    Ok((records, token))
}
pub fn trie_key(row: &proto::PostQuantumState) -> Vec<u8> {
    let mut key = TrieKey::for_message_type(row.fid, STATE_TRIE_TYPE);
    key.push(row.kind as u8);
    key.extend_from_slice(&row.key);
    key.extend_from_slice(blake3::hash(&row.value).as_bytes());
    key
}
pub fn row_for_trie_key(db: &RocksDB, key: &[u8]) -> Result<proto::PostQuantumState, HubError> {
    let decoded = TrieKey::decode(key).map_err(bad)?;
    if decoded.message_type != Some(STATE_TRIE_TYPE) || decoded.rest.len() != 65 {
        return Err(bad("invalid Falcon state trie key"));
    }
    let row = read_row(
        db,
        &RocksDbTransactionBatch::new(),
        decoded.fid,
        decoded.rest[0] as u32,
        &decoded.rest[1..33],
    )?
    .ok_or_else(|| bad("missing Falcon state row"))?;
    if trie_key(&row) != key {
        return Err(bad("Falcon state hash mismatch"));
    }
    Ok(row)
}
/// Only bootstrap calls this, before checking the account and shard roots.
pub fn import_row(
    txn: &mut RocksDbTransactionBatch,
    row: &proto::PostQuantumState,
    expected: &[u8],
) -> Result<(), HubError> {
    if trie_key(row) != expected || row.value.len() > 16384 {
        return Err(bad("Falcon snapshot row does not match trie leaf"));
    }
    match row.kind {
        CUSTODY => {
            let c = proto::FalconCustodyRecord::decode(row.value.as_slice()).map_err(bad)?;
            validate_keys(&c.custody_key, &c.recovery_key).map_err(bad)?;
            if row.key != ZERO || c.classical_custody.len() != 20 {
                return Err(bad("invalid custody snapshot row"));
            }
        }
        SIGNER => {
            let s = proto::FalconSignerRecord::decode(row.value.as_slice()).map_err(bad)?;
            let pk = FalconPublicKey::from_bytes(&s.public_key).map_err(bad)?;
            if pk.key_id().as_slice() != row.key {
                return Err(bad("invalid signer snapshot row"));
            }
        }
        PAIR => {
            if row.value.len() != 32 {
                return Err(bad("invalid signer pair snapshot row"));
            }
        }
        _ => return Err(bad("unknown Falcon state kind")),
    }
    txn.put(storage_key(row.fid, row.kind, &row.key)?, row.value.clone());
    Ok(())
}

fn changes(
    db: &RocksDB,
    before: &RocksDbTransactionBatch,
    after: &RocksDbTransactionBatch,
) -> Result<Vec<proto::PostQuantumStateChange>, HubError> {
    let mut keys: Vec<_> = after
        .batch
        .keys()
        .filter(|k| k.first() == Some(&(RootPrefix::PostQuantum as u8)))
        .collect();
    keys.sort();
    let mut out = vec![];
    for key in keys {
        if key.len() != 42 {
            return Err(bad("invalid Falcon state storage key"));
        }
        let fid = u64::from_be_bytes(key[1..9].try_into().unwrap());
        let old = read_row(db, before, fid, key[9] as u32, &key[10..])?;
        let new = read_row(db, after, fid, key[9] as u32, &key[10..])?;
        if old != new {
            out.push(proto::PostQuantumStateChange {
                before: old,
                after: new,
            });
        }
    }
    Ok(out)
}

fn validate_keys(custody: &[u8], recovery: &[u8]) -> Result<(), ValidationError> {
    FalconPublicKey::from_bytes(custody).map_err(|_| vbad())?;
    if !recovery.is_empty() {
        FalconPublicKey::from_bytes(recovery).map_err(|_| vbad())?;
        if recovery == custody {
            return Err(vbad());
        }
    }
    Ok(())
}
pub fn validate_falcon_key_add(body: &proto::KeyAddBody) -> Result<(), ValidationError> {
    FalconPublicKey::from_bytes(&body.key).map_err(|_| ValidationError::InvalidKeyLength)?;
    if body.key_type != 2
        || body.metadata_type != 0
        || !body.metadata.is_empty()
        || !body.registration_tx_hash.is_empty()
    {
        return Err(vbad());
    }
    if body.deadline == 0 || body.nonce == 0 {
        return Err(vbad());
    }
    if body.ttl == 0 || body.ttl > key_rules::MAX_KEY_TTL_SECONDS {
        return Err(ValidationError::InvalidTtl(key_rules::MAX_KEY_TTL_SECONDS));
    }
    hypersnap_falcon::FalconSignature::from_bytes(&body.custody_signature)
        .map_err(|_| ValidationError::InvalidSignature)?;
    if body.scopes.is_empty() {
        return Err(ValidationError::EmptyScopes);
    }
    if body.scopes.len() > key_rules::MAX_KEY_ADD_SCOPES {
        return Err(ValidationError::TooManyScopes(
            key_rules::MAX_KEY_ADD_SCOPES,
        ));
    }
    for scope in &body.scopes {
        // Migrated accounts no longer have unrestricted on-chain app keys.
        // Falcon-only keys can authorize channel actions; the channel's FID
        // role checks still run in the block engine. Paired keys keep the
        // legacy scope set so their KEY_ADD can be relayed unchanged.
        match MessageType::try_from(*scope) {
            Ok(
                MessageType::ChannelUpdate
                | MessageType::ChannelMember
                | MessageType::ChannelPin
                | MessageType::ChannelModerate,
            ) => {}
            _ => key_rules::validate_key_add_scopes(&[*scope])?,
        }
    }
    Ok(())
}
pub fn validate_body(message: &proto::Message) -> Result<(), ValidationError> {
    let bytes = envelope::data_bytes(message)?;
    let data = proto::MessageData::decode(bytes.as_slice()).map_err(|_| vbad())?;
    if !super::is_control(data.r#type()) {
        if data.custody_migration_body.is_some() || data.custody_rotation_body.is_some() {
            return Err(vbad());
        }
        return Ok(());
    }
    envelope::canonical_data(message)?;
    if data.body.is_some()
        || data.native_onboard_body.is_some()
        || message.signature_scheme != SignatureScheme::Falcon512 as i32
    {
        return Err(vbad());
    }
    match data.r#type() {
        MessageType::CustodyMigration => {
            if data.custody_rotation_body.is_some() {
                return Err(vbad());
            }
            let bytes = data.custody_migration_body.as_ref().ok_or_else(vbad)?;
            let b = proto::CustodyMigrationBody::decode(bytes.as_slice()).map_err(|_| vbad())?;
            if b.version != 1 || b.encode_to_vec() != *bytes || b.nonce == 0 {
                return Err(vbad());
            }
            validate_keys(&b.falcon_custody_key, &b.falcon_recovery_key)?;
            envelope::verify_falcon(message, &b.falcon_custody_key)?;
        }
        MessageType::CustodyRotation => {
            if data.custody_migration_body.is_some() {
                return Err(vbad());
            }
            let bytes = data.custody_rotation_body.as_ref().ok_or_else(vbad)?;
            let mut b = proto::CustodyRotationBody::decode(bytes.as_slice()).map_err(|_| vbad())?;
            if b.version != 1 || b.encode_to_vec() != *bytes || b.nonce == 0 {
                return Err(vbad());
            }
            validate_keys(&b.new_falcon_custody_key, &b.new_falcon_recovery_key)?;
            let pop = std::mem::take(&mut b.new_key_signature);
            let mut unsigned = data.clone();
            unsigned.custody_rotation_body = Some(b.encode_to_vec());
            hypersnap_falcon::verify_bytes(
                &b.new_falcon_custody_key,
                domains::CUSTODY_ROTATION_POP,
                &unsigned.encode_to_vec(),
                &pop,
            )
            .map_err(|_| ValidationError::InvalidSignature)?;
        }
        _ => return Err(vbad()),
    }
    Ok(())
}

/// EIP-712 approval transfers existing classical custody exactly once. The
/// payload includes the network, FID, keys, nonce and deadline.
pub fn migration_typed_data(
    data: &proto::MessageData,
) -> Result<alloy_dyn_abi::TypedData, HubError> {
    let mut data = data.clone();
    let mut body = proto::CustodyMigrationBody::decode(
        data.custody_migration_body
            .as_deref()
            .ok_or_else(|| bad("missing migration body"))?,
    )
    .map_err(bad)?;
    body.eip712_signature.clear();
    data.custody_migration_body = Some(body.encode_to_vec());
    let digest = alloy_primitives::keccak256(
        [
            b"hypersnap-custody-migration-v1".as_slice(),
            &data.encode_to_vec(),
        ]
        .concat(),
    );
    serde_json::from_value(serde_json::json!({
        "types":{"EIP712Domain":[{"name":"name","type":"string"},{"name":"version","type":"string"}],
        "HypersnapSignature":[{"name":"digest","type":"bytes32"}]},
        "primaryType":"HypersnapSignature","domain":{"name":"Hypersnap","version":"1"},
        "message":{"digest":format!("0x{}",hex::encode(digest))}
    })).map_err(bad)
}

fn deadline(deadline: u64, data: &proto::MessageData, now: u64) -> Result<(), HubError> {
    if deadline <= now || deadline < u64::from(data.timestamp) {
        Err(bad("Falcon authorization expired"))
    } else {
        Ok(())
    }
}
fn advance_nonce(c: &mut proto::FalconCustodyRecord, nonce: u64) -> Result<(), HubError> {
    if nonce <= c.nonce {
        return Err(bad("Falcon authorization nonce is not increasing"));
    }
    c.nonce = nonce;
    Ok(())
}
fn key_id(message: &proto::Message) -> Result<Vec<u8>, HubError> {
    if message.signature_scheme == SignatureScheme::Ed25519Falcon512 as i32 {
        Ok(envelope::extension(message)
            .map_err(bad)?
            .falcon_signer_key_hash)
    } else if message.signature_scheme == SignatureScheme::Falcon512 as i32
        && message.signer.len() == 32
    {
        Ok(message.signer.clone())
    } else {
        Err(bad("Falcon signature required"))
    }
}

/// Returns true when Falcon state authorizes a message. False means the caller
/// must run the existing classical authorization. Never accepts stripped signatures.
pub fn authenticate(
    db: &RocksDB,
    txn: &RocksDbTransactionBatch,
    message: &proto::Message,
    version: EngineVersion,
    now: u64,
    check_expiry: bool,
) -> Result<bool, HubError> {
    let pq = message.signature_scheme == SignatureScheme::Falcon512 as i32
        || message.signature_scheme == SignatureScheme::Ed25519Falcon512 as i32;
    if !version.is_enabled(ProtocolFeature::PostQuantumSignatures) {
        return if pq || super::is_control(message.msg_type()) {
            Err(bad("Falcon upgrade not active"))
        } else {
            Ok(false)
        };
    }
    let c = custody(db, txn, message.fid())?;
    if message.msg_type() == MessageType::CustodyMigration {
        return Ok(true);
    }
    if c.is_none() {
        return if pq {
            Err(bad("FID has not migrated to Falcon custody"))
        } else {
            Ok(false)
        };
    }
    if !pq {
        return Err(bad("migrated FID requires a Falcon signature"));
    }
    if super::is_control(message.msg_type())
        || matches!(
            message.msg_type(),
            MessageType::KeyAdd | MessageType::KeyRemove
        )
    {
        return Ok(true);
    }
    let id = key_id(message)?;
    let record =
        signer(db, txn, message.fid(), &id)?.ok_or_else(|| bad("unregistered Falcon signer"))?;
    if record.revoked {
        return Err(bad("Falcon signer revoked"));
    }
    if message.signature_scheme == SignatureScheme::Ed25519Falcon512 as i32 {
        let pair = read_row(db, txn, message.fid(), PAIR, &message.signer)?
            .ok_or_else(|| bad("unregistered signer pair"))?;
        if pair.value != id || record.paired_ed25519_key != message.signer {
            return Err(bad("signer pair mismatch"));
        }
    } else if !record.paired_ed25519_key.is_empty() {
        return Err(bad("signer pair requires both signatures"));
    }
    if !record.scopes.contains(&(message.msg_type() as i32)) {
        return Err(bad("Falcon signer out of scope"));
    }
    if check_expiry && now > u64::from(record.last_used_at) + u64::from(record.ttl) {
        return Err(bad("Falcon signer expired"));
    }
    envelope::verify_falcon(message, &record.public_key).map_err(bad)?;
    Ok(true)
}

/// Admission never persists state, including custody nonces and key-use clocks.
pub fn validate_authorization(
    db: &Arc<RocksDB>,
    onchain: &OnchainEventStore,
    message: &proto::Message,
    version: EngineVersion,
    now: u64,
    check_expiry: bool,
) -> Result<bool, HubError> {
    let mut scratch = RocksDbTransactionBatch::new();
    let authorized = authenticate(db, &scratch, message, version, now, check_expiry)?;
    if authorized
        && (super::is_control(message.msg_type())
            || matches!(
                message.msg_type(),
                MessageType::KeyAdd | MessageType::KeyRemove
            ))
    {
        merge(db, onchain, message, &mut scratch, now, false)?;
    }
    Ok(authorized)
}

/// The archived public key also verifies messages signed before revocation.
pub fn archived_public_key(db: &RocksDB, message: &proto::Message) -> Result<Vec<u8>, HubError> {
    let id = key_id(message)?;
    Ok(
        signer(db, &RocksDbTransactionBatch::new(), message.fid(), &id)?
            .ok_or_else(|| bad("missing archived Falcon key"))?
            .public_key,
    )
}

pub fn merge(
    db: &Arc<RocksDB>,
    onchain: &OnchainEventStore,
    message: &proto::Message,
    txn: &mut RocksDbTransactionBatch,
    now: u64,
    is_replay: bool,
) -> Result<proto::HubEvent, HubError> {
    // A failed control message must not advance a nonce or leave a partial pair.
    let mut scratch = txn.clone();
    merge_inner(db, onchain, message, &mut scratch, now, is_replay)?;
    let changes = changes(db, txn, &scratch)?;
    *txn = scratch;
    Ok(proto::HubEvent::new_event(
        proto::HubEventType::MergeMessage,
        proto::hub_event::Body::MergeMessageBody(proto::MergeMessageBody {
            message: Some(message.clone()),
            deleted_messages: vec![],
            native_registration: None,
            post_quantum_changes: changes,
        }),
    ))
}

fn merge_inner(
    db: &Arc<RocksDB>,
    onchain: &OnchainEventStore,
    message: &proto::Message,
    txn: &mut RocksDbTransactionBatch,
    now: u64,
    is_replay: bool,
) -> Result<(), HubError> {
    let data = envelope::canonical_data(message).map_err(bad)?;
    envelope::validate(message, &data.encode_to_vec()).map_err(bad)?;
    validate_body(message).map_err(bad)?;
    let fid = data.fid;
    if message.msg_type() == MessageType::CustodyMigration {
        if custody(db, txn, fid)?.is_some() {
            return Err(bad("FID already migrated"));
        }
        let b =
            proto::CustodyMigrationBody::decode(data.custody_migration_body.as_deref().unwrap())
                .map_err(bad)?;
        deadline(b.deadline as u64, &data, now)?;
        // This is a new, domain-separated nonce namespace. The one-way
        // custody row prevents replay; uncommitted legacy helper counters
        // must not change migration validity after a snapshot restore.
        let owner = onchain
            .get_custody_address(fid, Some(txn))
            .map_err(bad)?
            .ok_or_else(|| bad("FID has no custody"))?;
        if b.eip712_signature.len() != 65 || !matches!(b.eip712_signature[64], 0 | 1 | 27 | 28) {
            return Err(bad("invalid migration approval"));
        }
        let sig = alloy_primitives::Signature::from_bytes_and_parity(
            &b.eip712_signature[..64],
            matches!(b.eip712_signature[64], 1 | 28),
        );
        if sig.normalize_s().is_some()
            || sig
                .recover_address_from_prehash(
                    &migration_typed_data(&data)?
                        .eip712_signing_hash()
                        .map_err(bad)?,
                )
                .map_err(bad)?
                .as_slice()
                != owner
        {
            return Err(bad("migration custody approval mismatch"));
        }
        return put(
            txn,
            fid,
            CUSTODY,
            &ZERO,
            &proto::FalconCustodyRecord {
                custody_key: b.falcon_custody_key,
                recovery_key: b.falcon_recovery_key,
                classical_custody: owner,
                nonce: b.nonce,
                signer_count: 0,
            },
        );
    }
    let mut c = custody(db, txn, fid)?.ok_or_else(|| bad("FID has not migrated"))?;
    match message.msg_type() {
        MessageType::CustodyRotation => {
            let b =
                proto::CustodyRotationBody::decode(data.custody_rotation_body.as_deref().unwrap())
                    .map_err(bad)?;
            deadline(b.deadline as u64, &data, now)?;
            if envelope::verify_falcon(message, &c.custody_key).is_err() {
                envelope::verify_falcon(message, &c.recovery_key).map_err(bad)?;
            }
            advance_nonce(&mut c, b.nonce)?;
            c.custody_key = b.new_falcon_custody_key;
            c.recovery_key = b.new_falcon_recovery_key;
        }
        MessageType::KeyAdd => {
            let Some(Body::KeyAddBody(b)) = &data.body else {
                return Err(bad("missing key add body"));
            };
            deadline(b.deadline as u64, &data, now)?;
            let (public, paired, request_fid) = if b.key_type == 2 {
                validate_falcon_key_add(b).map_err(bad)?;
                if message.signature_scheme != SignatureScheme::Falcon512 as i32 {
                    return Err(bad("Falcon-only key add must use Falcon-only envelope"));
                }
                let mut unsigned = data.clone();
                if let Some(Body::KeyAddBody(b)) = &mut unsigned.body {
                    b.custody_signature.clear();
                }
                hypersnap_falcon::verify_bytes(
                    &c.custody_key,
                    domains::KEY_ADD_FALCON,
                    &unsigned.encode_to_vec(),
                    &b.custody_signature,
                )
                .map_err(bad)?;
                (b.key.clone(), vec![], 0)
            } else if b.key_type == 1 {
                if crate::native_registration::is_native_fid(fid) {
                    return Err(bad("native FIDs use Falcon-only signers"));
                }
                key_rules::validate_key_add_body(b).map_err(bad)?;
                let ext = envelope::extension(message).map_err(bad)?;
                let payload = [
                    envelope::data_bytes(message).map_err(bad)?,
                    ext.falcon_signer_key.clone(),
                ]
                .concat();
                hypersnap_falcon::verify_bytes(
                    &c.custody_key,
                    domains::KEY_ADD,
                    &payload,
                    &ext.falcon_custody_signature,
                )
                .map_err(bad)?;
                // Check the classical authorizations for the relay projection,
                // but keep Hypersnap authority entirely in authenticated Falcon
                // rows. Legacy indexes/nonces are not part of this registry's
                // snapshot and must not influence post-migration consensus.
                let request = key_rules::verify_signed_key_request_metadata(
                    b.metadata_type,
                    &b.metadata,
                    &b.key,
                    data.timestamp as u64,
                    1,
                )
                .map_err(bad)?;
                if !is_replay {
                    let owner = onchain
                        .get_custody_address(request.request_fid, Some(txn))
                        .map_err(bad)?
                        .ok_or_else(|| bad("request FID has no custody"))?;
                    if owner != request.request_signer.as_slice() {
                        return Err(bad("request FID custody mismatch"));
                    }
                }
                let payload = key_rules::KeyAddPayload {
                    fid,
                    key: &b.key,
                    key_type: b.key_type,
                    scopes: &b.scopes,
                    ttl: b.ttl,
                    nonce: b.nonce,
                    deadline: b.deadline,
                };
                let approval =
                    key_rules::recover_key_add_custody_address(&payload, &b.custody_signature, 1)
                        .map_err(bad)?;
                let owner = onchain
                    .get_custody_address(fid, Some(txn))
                    .map_err(bad)?
                    .ok_or_else(|| bad("FID has no classical custody"))?;
                if owner != approval.as_slice() {
                    return Err(bad("classical custody approval mismatch"));
                }
                (ext.falcon_signer_key, b.key.clone(), request.request_fid)
            } else {
                return Err(bad("invalid Falcon key type"));
            };
            envelope::verify_falcon(message, &public).map_err(bad)?;
            advance_nonce(&mut c, b.nonce as u64)?;
            let id = FalconPublicKey::from_bytes(&public).map_err(bad)?.key_id();
            let old = signer(db, txn, fid, &id)?;
            if let Some(old) = &old {
                if old.paired_ed25519_key != paired {
                    return Err(bad("Falcon key pairing is immutable"));
                }
                if !old.revoked && old.request_fid != request_fid {
                    return Err(bad("request FID cannot change on an active pair"));
                }
            }
            if !paired.is_empty() {
                if read_row(db, txn, fid, PAIR, &paired)?.is_some_and(|row| row.value != id) {
                    return Err(bad("Ed25519 key already paired"));
                }
                txn.put(storage_key(fid, PAIR, &paired)?, id.to_vec());
            }
            if old.as_ref().is_none_or(|s| s.revoked) {
                if c.signer_count >= key_rules::MAX_GASLESS_KEYS_PER_FID {
                    return Err(bad("Falcon signer limit reached"));
                }
                c.signer_count += 1;
            }
            put(
                txn,
                fid,
                SIGNER,
                &id,
                &proto::FalconSignerRecord {
                    public_key: public,
                    paired_ed25519_key: paired,
                    scopes: b.scopes.clone(),
                    ttl: b.ttl,
                    last_used_at: data.timestamp,
                    registration: Some(message.clone()),
                    revoked: false,
                    request_fid,
                    last_remove_nonce: old.as_ref().map_or(0, |s| s.last_remove_nonce),
                },
            )?;
        }
        MessageType::KeyRemove => {
            let Some(Body::KeyRemoveBody(b)) = &data.body else {
                return Err(bad("missing key remove body"));
            };
            key_rules::validate_key_remove_body(b).map_err(bad)?;
            deadline(b.deadline as u64, &data, now)?;
            let id = read_row(db, txn, fid, PAIR, &b.key)?
                .map(|r| r.value)
                .unwrap_or_else(|| b.key.clone());
            let mut record =
                signer(db, txn, fid, &id)?.ok_or_else(|| bad("Falcon signer not registered"))?;
            if record.revoked {
                return Err(bad("Falcon signer already revoked"));
            }
            match key_rules::KeyRemoveSignatureType::try_from(b.signature_type).map_err(bad)? {
                key_rules::KeyRemoveSignatureType::Custody => {
                    if message.signature_scheme != SignatureScheme::Falcon512 as i32
                        || !b.signature.is_empty()
                    {
                        return Err(bad("custody removal requires Falcon-only envelope"));
                    }
                    envelope::verify_falcon(message, &c.custody_key).map_err(bad)?;
                    advance_nonce(&mut c, b.nonce as u64)?;
                }
                key_rules::KeyRemoveSignatureType::SelfRevoke => {
                    if !record.paired_ed25519_key.is_empty() {
                        if message.signature_scheme != SignatureScheme::Ed25519Falcon512 as i32
                            || message.signer != record.paired_ed25519_key
                            || b.key != message.signer
                        {
                            return Err(bad("self-revocation requires the registered pair"));
                        }
                        // Persist the removal nonce with the archived signer so
                        // snapshot restore and re-registration cannot revive an old removal.
                    } else {
                        if message.signature_scheme != SignatureScheme::Falcon512 as i32
                            || message.signer != b.key
                        {
                            return Err(bad("self-revocation signer mismatch"));
                        }
                    }
                    // An app can revoke itself, but cannot advance the custody
                    // nonce and invalidate another app's pending registration.
                    if b.nonce <= record.last_remove_nonce {
                        return Err(bad("signer removal nonce already used"));
                    }
                    record.last_remove_nonce = b.nonce;
                    envelope::verify_falcon(message, &record.public_key).map_err(bad)?;
                }
            }
            if !record.paired_ed25519_key.is_empty() {
                txn.delete(storage_key(fid, PAIR, &record.paired_ed25519_key)?);
            }
            record.revoked = true;
            put(txn, fid, SIGNER, &id, &record)?;
            c.signer_count = c
                .signer_count
                .checked_sub(1)
                .ok_or_else(|| bad("Falcon signer count underflow"))?;
        }
        _ => return Err(bad("not a Falcon registry operation")),
    }
    put(txn, fid, CUSTODY, &ZERO, &c)
}

/// Called only after a successful content merge, on the shard that saw the use.
pub fn record_use(
    db: &RocksDB,
    txn: &mut RocksDbTransactionBatch,
    message: &proto::Message,
) -> Result<Vec<proto::PostQuantumStateChange>, HubError> {
    if !matches!(message.signature_scheme, 3 | 4)
        || super::is_control(message.msg_type())
        || matches!(
            message.msg_type(),
            MessageType::KeyAdd | MessageType::KeyRemove | MessageType::NativeOnboard
        )
    {
        return Ok(vec![]);
    }
    let id = key_id(message)?;
    let Some(mut record) = signer(db, txn, message.fid(), &id)? else {
        return Err(bad("Falcon signer missing during merge"));
    };
    let timestamp = message
        .data
        .as_ref()
        .ok_or_else(|| bad("missing data"))?
        .timestamp;
    if timestamp.saturating_sub(record.last_used_at) <= 300 {
        return Ok(vec![]);
    }
    let before = read_row(db, txn, message.fid(), SIGNER, &id)?;
    record.last_used_at = timestamp;
    put(txn, message.fid(), SIGNER, &id, &record)?;
    let after = read_row(db, txn, message.fid(), SIGNER, &id)?;
    Ok(vec![proto::PostQuantumStateChange { before, after }])
}
