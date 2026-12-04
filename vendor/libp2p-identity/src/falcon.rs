//! Quilibrium's Falcon identity approach (KeyType=5), adapted to Hypersnap's
//! pinned FN-DSA 0.4.0 profile. Protocol callers supply their signing domains.

use fn_dsa::{SigningKey, SigningKey512, VerifyingKey, VerifyingKey512, DOMAIN_NONE, HASH_ID_RAW};
use hypersnap_falcon::{FalconPublicKey, FalconSecretKey, FalconSignature};
use std::sync::Arc;
use zeroize::Zeroizing;

use crate::error::{DecodingError, SigningError};

pub const SIGNING_KEY_LEN: usize = hypersnap_falcon::SECRET_KEY_LEN;
pub const PUBLIC_KEY_LEN: usize = hypersnap_falcon::PUBLIC_KEY_LEN;
pub const SIGNATURE_LEN: usize = hypersnap_falcon::SIGNATURE_LEN;

#[derive(Clone)]
pub struct Keypair {
    secret: Arc<Zeroizing<Vec<u8>>>,
    public: PublicKey,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PublicKey(Vec<u8>);

impl Keypair {
    pub fn generate() -> Self {
        let key = hypersnap_falcon::keygen(&mut rand::rngs::OsRng);
        Self {
            secret: Arc::new(Zeroizing::new(key.as_bytes().to_vec())),
            public: PublicKey(key.public_key().as_bytes().to_vec()),
        }
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, DecodingError> {
        let key = FalconSecretKey::from_bytes(bytes)
            .map_err(|e| DecodingError::failed_to_parse("Falcon-512 secret key", e))?;
        Ok(Self {
            secret: Arc::new(Zeroizing::new(key.as_bytes().to_vec())),
            public: PublicKey(key.public_key().as_bytes().to_vec()),
        })
    }

    pub fn public(&self) -> PublicKey {
        self.public.clone()
    }

    pub fn secret_bytes(&self) -> Vec<u8> {
        self.secret.as_ref().to_vec()
    }

    pub fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, SigningError> {
        let mut key = SigningKey512::decode(&self.secret)
            .ok_or_else(|| SigningError::new("invalid Falcon-512 signing key"))?;
        let mut signature = vec![0; SIGNATURE_LEN];
        key.sign(
            &mut rand::rngs::OsRng,
            &DOMAIN_NONE,
            &HASH_ID_RAW,
            msg,
            &mut signature,
        )
        .ok_or_else(|| SigningError::new("Falcon-512 signing failed"))?;
        Ok(signature)
    }
}

impl std::fmt::Debug for Keypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FalconKeypair").finish_non_exhaustive()
    }
}

impl PublicKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, DecodingError> {
        FalconPublicKey::from_bytes(bytes)
            .map_err(|e| DecodingError::failed_to_parse("Falcon-512 public key", e))?;
        Ok(Self(bytes.to_vec()))
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.clone()
    }

    pub fn key_type(&self) -> crate::KeyType {
        crate::KeyType::Falcon
    }

    pub fn verify(&self, msg: &[u8], signature: &[u8]) -> bool {
        FalconSignature::from_bytes(signature).is_ok()
            && VerifyingKey512::decode(&self.0)
                .is_some_and(|key| key.verify(signature, &DOMAIN_NONE, &HASH_ID_RAW, msg))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn identity_roundtrip_and_authentication() {
        let key = crate::Keypair::generate_falcon();
        let bytes = key.to_protobuf_encoding().unwrap();
        let restored = crate::Keypair::from_protobuf_encoding(&bytes).unwrap();
        assert_eq!(restored.public(), key.public());
        let public = key.public().encode_protobuf();
        assert_eq!(&public[..5], &[0x08, 5, 0x12, 0x81, 0x07]);
        let decoded = crate::PublicKey::try_decode_protobuf(&public).unwrap();
        assert_eq!(decoded, key.public());
        let signature = key.sign(b"libp2p test").unwrap();
        assert_eq!(signature.len(), 666);
        assert!(decoded.verify(b"libp2p test", &signature));
        assert!(!decoded.verify(b"tampered", &signature));
        assert!(!crate::Keypair::generate_falcon()
            .public()
            .verify(b"libp2p test", &signature));
        assert!(!decoded.verify(b"libp2p test", &signature[..665]));
        #[cfg(feature = "peerid")]
        {
            use sha2::Digest;
            let mut expected = vec![0x12, 32];
            expected.extend_from_slice(&sha2::Sha256::digest(public));
            assert_eq!(decoded.to_peer_id().to_bytes(), expected);
        }
    }

    #[test]
    fn rejects_other_degrees_and_old_secret_encoding() {
        assert!(Keypair::from_bytes(&[0; 1281]).is_err());
        assert!(PublicKey::from_bytes(&[0; 897]).is_err());
        assert!(PublicKey::from_bytes(&[0; 1793]).is_err());
        assert_eq!(SIGNING_KEY_LEN, 1345);
    }
}
