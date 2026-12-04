//! NTRU KEM adapter ported from Quilibrium's PQNoise transport.
use clatter::bytearray::{ByteArray, HeapArray, SensitiveByteArray};
use clatter::error::{KemError, KemResult};
use clatter::traits::{CryptoComponent, Kem, Rng};
use clatter::KeyPair;
use quil_sntrup761 as sntrup761;

/// Streamlined NTRU Prime (sntrup761) KEM: pk 1158 B / sk 1763 B / ct 1039 B /
/// shared secret 32 B.
#[derive(Clone)]
pub struct Sntrup761;

impl CryptoComponent for Sntrup761 {
    fn name() -> &'static str {
        "sntrup761"
    }
}

impl Kem for Sntrup761 {
    type SecretKey = SensitiveByteArray<HeapArray<{ sntrup761::SECRET_KEY_LEN }>>;
    type PubKey = HeapArray<{ sntrup761::PUBLIC_KEY_LEN }>;
    type Ct = HeapArray<{ sntrup761::CIPHERTEXT_LEN }>;
    type Ss = SensitiveByteArray<[u8; sntrup761::SHARED_SECRET_LEN]>;

    fn genkey_rng<R: Rng>(_rng: &mut R) -> KemResult<KeyPair<Self::PubKey, Self::SecretKey>> {
        // The KEM draws its own randomness.
        let (pk, sk) = sntrup761::keypair();
        Ok(KeyPair {
            public: ByteArray::from_slice(pk.as_bytes()),
            secret: SensitiveByteArray::from_slice(sk.as_bytes()),
        })
    }

    fn encapsulate<R: Rng>(pk: &[u8], _rng: &mut R) -> KemResult<(Self::Ct, Self::Ss)> {
        let pk = sntrup761::PublicKey::from_bytes(pk).map_err(|_| KemError::Input)?;
        // The KEM draws its own randomness.
        let (ss, ct) = sntrup761::encapsulate(&pk);
        Ok((
            Self::Ct::from_slice(ct.as_bytes()),
            Self::Ss::from_slice(ss.as_bytes()),
        ))
    }

    fn decapsulate(ct: &[u8], sk: &[u8]) -> KemResult<Self::Ss> {
        let sk = sntrup761::SecretKey::from_bytes(sk).map_err(|_| KemError::Input)?;
        let ct = sntrup761::Ciphertext::from_bytes(ct).map_err(|_| KemError::Input)?;
        let ss = sntrup761::decapsulate(&ct, &sk);
        Ok(Self::Ss::from_slice(ss.as_bytes()))
    }
}
