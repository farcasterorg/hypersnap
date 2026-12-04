//! Bounded speculative verification of message signatures. Only successful,
//! exact cryptographic inputs are memoized; authorization and error ordering
//! remain in the normal, sequential replay path.

use super::error::ValidationError;
use crate::post_quantum::{envelope, registry};
use crate::proto::{message_data::Body, Message, MessageType, SignatureScheme, Transaction};
use crate::storage::db::{RocksDB, RocksDbTransactionBatch};
use crate::version::version::{EngineVersion, ProtocolFeature};
use ed25519_dalek::{Signature, VerifyingKey};
use hypersnap_falcon::domains;
use prost::Message as _;
use rayon::prelude::*;
use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::marker::PhantomData;
use std::rc::Rc;
use std::sync::LazyLock;

const MAX_WORKERS: usize = 8;
const MIN_MESSAGES: usize = 32;
const MAX_MESSAGES: usize = 4096;
const MAX_DATA_BYTES: usize = 65_536;
const MAX_JOB_BYTES: usize = 8 * 1024 * 1024;

// Shared by all shards, including proposer execution and certified replay.
// Leave a CPU available for consensus/network work. Failure to create a pool
// changes performance only: the ordinary verifier remains the fallback.
static POOL: LazyLock<Option<rayon::ThreadPool>> = LazyLock::new(|| {
    let workers = std::thread::available_parallelism()
        .map_or(1, usize::from)
        .saturating_sub(1)
        .min(MAX_WORKERS);
    if workers < 2 {
        return None;
    }
    match rayon::ThreadPoolBuilder::new()
        .num_threads(workers)
        .thread_name(|index| format!("signature-verify-{index}"))
        .build()
    {
        Ok(pool) => Some(pool),
        Err(error) => {
            tracing::warn!(%error, "Parallel signature pool unavailable; using sequential verification");
            None
        }
    }
});

thread_local! {
    static VERIFIED: RefCell<Option<HashSet<[u8; 32]>>> = const { RefCell::new(None) };
    static SERIAL: Cell<bool> = const { Cell::new(false) };
}

/// Number of workers in the process-wide pool; zero means sequential fallback.
pub fn worker_count() -> usize {
    POOL.as_ref()
        .map_or(0, rayon::ThreadPool::current_num_threads)
}

/// Run synchronous execution with the original sequential verifier. Useful for
/// deterministic replay comparisons and benchmarks. The callback must do its
/// work synchronously, rather than return a future to execute later.
pub fn with_serial_verification<R>(run: impl FnOnce() -> R) -> R {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            SERIAL.set(self.0);
        }
    }
    let _restore = Restore(SERIAL.replace(true));
    run()
}

#[derive(Clone, Copy)]
enum Algorithm {
    Ed25519,
    FalconMessage,
}

// Length-prefix every component and distinguish the algorithm/domain. Neither
// a Farcaster message ID nor a Falcon key ID alone is a sufficient cache key.
fn cache_key(algorithm: Algorithm, public: &[u8], payload: &[u8], signature: &[u8]) -> [u8; 32] {
    let mut hash = blake3::Hasher::new();
    hash.update(b"hypersnap.signature-precheck.v1");
    hash.update(&[algorithm as u8]);
    for bytes in [public, payload, signature] {
        hash.update(&(bytes.len() as u64).to_be_bytes());
        hash.update(bytes);
    }
    *hash.finalize().as_bytes()
}

fn cached(algorithm: Algorithm, public: &[u8], payload: &[u8], signature: &[u8]) -> bool {
    if SERIAL.get() {
        return false;
    }
    VERIFIED.with_borrow(|verified| {
        verified.as_ref().is_some_and(|verified| {
            verified.contains(&cache_key(algorithm, public, payload, signature))
        })
    })
}

fn verify_ed25519_raw(
    public: &[u8],
    payload: &[u8],
    signature: &[u8],
) -> Result<(), ValidationError> {
    if signature.is_empty() {
        return Err(ValidationError::MissingSignature);
    }
    let sig = Signature::from_slice(signature).map_err(|_| ValidationError::InvalidSignature)?;
    let pk = VerifyingKey::try_from(public).map_err(|_| ValidationError::MissingOrInvalidSigner)?;
    pk.verify_strict(payload, &sig)
        .map_err(|_| ValidationError::InvalidSignature)
}

pub(crate) fn verify_ed25519(
    public: &[u8],
    payload: &[u8],
    signature: &[u8],
) -> Result<(), ValidationError> {
    if cached(Algorithm::Ed25519, public, payload, signature) {
        return Ok(());
    }
    verify_ed25519_raw(public, payload, signature)
}

pub(crate) fn verify_falcon_message(
    public: &[u8],
    payload: &[u8],
    signature: &[u8],
) -> Result<(), ValidationError> {
    if cached(Algorithm::FalconMessage, public, payload, signature) {
        return Ok(());
    }
    hypersnap_falcon::verify_bytes(public, domains::MSG, payload, signature)
        .map_err(|_| ValidationError::InvalidSignature)
}

struct Job<'a> {
    algorithm: Algorithm,
    public: Cow<'a, [u8]>,
    payload: Cow<'a, [u8]>,
    signature: Cow<'a, [u8]>,
}

impl Job<'_> {
    fn verified_key(&self) -> Option<[u8; 32]> {
        let result = match self.algorithm {
            Algorithm::Ed25519 => verify_ed25519_raw(&self.public, &self.payload, &self.signature),
            Algorithm::FalconMessage => hypersnap_falcon::verify_bytes(
                &self.public,
                domains::MSG,
                &self.payload,
                &self.signature,
            )
            .map_err(|_| ValidationError::InvalidSignature),
        };
        // Failures deliberately fall through to normal replay, preserving the
        // original validation error precedence and treatment of invalid input.
        result
            .ok()
            .map(|()| cache_key(self.algorithm, &self.public, &self.payload, &self.signature))
    }
}

fn jobs<'a>(
    message: &'a Message,
    db: &RocksDB,
    txn: &RocksDbTransactionBatch,
    version: EngineVersion,
) -> Vec<Job<'a>> {
    let data_len = message.data_bytes.as_ref().map_or_else(
        || message.data.as_ref().map_or(0, prost::Message::encoded_len),
        Vec::len,
    );
    if data_len > MAX_DATA_BYTES
        || message.hash.len() != 20
        || message.signer.len() > 32
        || message.signature.len() > 2500
    {
        return vec![];
    }
    let mut jobs = Vec::with_capacity(2);
    let mut public = None;
    let falcon_signature;
    match SignatureScheme::try_from(message.signature_scheme) {
        Ok(SignatureScheme::Ed25519) => {
            jobs.push(Job {
                algorithm: Algorithm::Ed25519,
                public: Cow::Borrowed(&message.signer),
                payload: Cow::Borrowed(&message.hash),
                signature: Cow::Borrowed(&message.signature),
            });
            return jobs;
        }
        _ if !version.is_enabled(ProtocolFeature::PostQuantumSignatures) => return jobs,
        Ok(SignatureScheme::Ed25519Falcon512) => {
            let Ok(extension) = envelope::extension(message) else {
                return jobs;
            };
            jobs.push(Job {
                algorithm: Algorithm::Ed25519,
                public: Cow::Borrowed(&message.signer),
                payload: Cow::Borrowed(&message.hash),
                signature: Cow::Borrowed(&message.signature[..64]),
            });
            if message.msg_type() == MessageType::KeyAdd {
                public = Some(extension.falcon_signer_key);
            } else if let Ok(Some(record)) =
                registry::signer(db, txn, message.fid(), &extension.falcon_signer_key_hash)
            {
                public = Some(record.public_key);
            }
            falcon_signature = Cow::Owned(extension.falcon_signature);
        }
        Ok(SignatureScheme::Falcon512) => {
            if message.msg_type() == MessageType::KeyAdd {
                if let Some(Body::KeyAddBody(body)) =
                    message.data.as_ref().and_then(|data| data.body.as_ref())
                {
                    if body.key.len() == hypersnap_falcon::PUBLIC_KEY_LEN {
                        public = Some(body.key.clone());
                    }
                }
            } else if let Ok(Some(record)) =
                registry::signer(db, txn, message.fid(), &message.signer)
            {
                public = Some(record.public_key);
            }
            falcon_signature = Cow::Borrowed(message.signature.as_slice());
        }
        _ => return jobs,
    }
    if let Some(public) = public.filter(|key| key.len() == hypersnap_falcon::PUBLIC_KEY_LEN) {
        let payload = match &message.data_bytes {
            Some(bytes) => Cow::Borrowed(bytes.as_slice()),
            None => match &message.data {
                Some(data) => Cow::Owned(data.encode_to_vec()),
                None => return jobs,
            },
        };
        jobs.push(Job {
            algorithm: Algorithm::FalconMessage,
            public: Cow::Owned(public),
            payload,
            signature: falcon_signature,
        });
    }
    jobs
}

/// The scope is synchronous and !Send, like FidEncodingScope. Never retain it
/// across an await. Only prepare() can populate its positive-result cache.
pub(crate) struct VerificationScope {
    previous: Option<HashSet<[u8; 32]>>,
    _thread: PhantomData<Rc<()>>,
}

impl VerificationScope {
    pub(crate) fn prepare(
        db: &RocksDB,
        txn: &RocksDbTransactionBatch,
        transactions: &[Transaction],
        version: EngineVersion,
    ) -> Option<Self> {
        if SERIAL.get() {
            return None;
        }
        let messages: Vec<_> = transactions
            .iter()
            .flat_map(|txn| &txn.user_messages)
            .take(MAX_MESSAGES)
            .collect();
        if messages.len() < MIN_MESSAGES {
            return None;
        }
        Self::prepare_with_pool(db, txn, &messages, version, POOL.as_ref()?)
    }

    fn prepare_with_pool(
        db: &RocksDB,
        txn: &RocksDbTransactionBatch,
        messages: &[&Message],
        version: EngineVersion,
        pool: &rayon::ThreadPool,
    ) -> Option<Self> {
        let mut work = Vec::new();
        let mut bytes = 0;
        // Registry lookups stay on the caller's thread, inside its FID encoding
        // scope. Workers receive immutable inputs and never read/write state.
        'messages: for message in messages {
            for job in jobs(message, db, txn, version) {
                bytes += job.public.len() + job.payload.len() + job.signature.len();
                if bytes > MAX_JOB_BYTES {
                    break 'messages;
                }
                work.push(job);
            }
        }
        if work.len() < MIN_MESSAGES {
            return None;
        }
        let verified = pool.install(|| work.par_iter().filter_map(Job::verified_key).collect());
        Some(Self {
            previous: VERIFIED.replace(Some(verified)),
            _thread: PhantomData,
        })
    }
}

impl Drop for VerificationScope {
    fn drop(&mut self) {
        VERIFIED.set(self.previous.take());
    }
}

#[cfg(test)]
#[path = "signature_verification_test.rs"]
mod tests;
