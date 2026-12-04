use crate::core::validations::error::ValidationError;
use crate::proto::{self, message_data::Body, MessageType, SignatureScheme};
use hypersnap_falcon::{domains, FalconPublicKey, FalconSecretKey, FalconSignature};
use prost::Message as _;

/// Unlike the Snapchain message ID, the state commitment authenticates the
/// entire Falcon envelope. Snapshot peers cannot substitute keys or strip a
/// signature while preserving the account root.
pub fn commitment(message: &proto::Message) -> [u8; 32] {
    let mut canonical = message.clone();
    canonical.data_bytes = Some(data_bytes(message).expect("validated message data"));
    canonical.data = None;
    *blake3::hash(&canonical.encode_to_vec()).as_bytes()
}

pub fn data_bytes(message: &proto::Message) -> Result<Vec<u8>, ValidationError> {
    if let Some(bytes) = &message.data_bytes {
        if bytes.is_empty() {
            return Err(ValidationError::MissingData);
        }
        Ok(bytes.clone())
    } else {
        Ok(message
            .data
            .as_ref()
            .ok_or(ValidationError::MissingData)?
            .encode_to_vec())
    }
}

/// Control messages with signatures inside their bodies use canonical protobuf.
/// This makes clearing a signature unambiguous and binds every accepted field.
pub fn canonical_data(message: &proto::Message) -> Result<proto::MessageData, ValidationError> {
    let bytes = data_bytes(message)?;
    let data =
        proto::MessageData::decode(bytes.as_slice()).map_err(|_| ValidationError::InvalidData)?;
    if data.encode_to_vec() != bytes || message.data.as_ref().is_some_and(|d| *d != data) {
        return Err(ValidationError::InvalidData);
    }
    Ok(data)
}

pub fn extension(
    message: &proto::Message,
) -> Result<proto::HyperSignatureExtension, ValidationError> {
    if message.signature_scheme != SignatureScheme::Ed25519Falcon512 as i32
        || !(65..=2500).contains(&message.signature.len())
    {
        return Err(ValidationError::InvalidSignature);
    }
    let bytes = &message.signature[64..];
    let ext = proto::HyperSignatureExtension::decode(bytes)
        .map_err(|_| ValidationError::InvalidSignature)?;
    if ext.version != 1 || ext.falcon_signer_key_hash.len() != 32 || ext.encode_to_vec() != bytes {
        return Err(ValidationError::InvalidSignature);
    }
    FalconSignature::from_bytes(&ext.falcon_signature)
        .map_err(|_| ValidationError::InvalidSignature)?;
    let data = proto::MessageData::decode(data_bytes(message)?.as_slice())
        .map_err(|_| ValidationError::InvalidData)?;
    if data.r#type == MessageType::KeyAdd as i32 {
        let pk = FalconPublicKey::from_bytes(&ext.falcon_signer_key)
            .map_err(|_| ValidationError::MissingOrInvalidSigner)?;
        if pk.key_id().as_slice() != ext.falcon_signer_key_hash {
            return Err(ValidationError::MissingOrInvalidSigner);
        }
        FalconSignature::from_bytes(&ext.falcon_custody_signature)
            .map_err(|_| ValidationError::InvalidSignature)?;
    } else if !ext.falcon_signer_key.is_empty() || !ext.falcon_custody_signature.is_empty() {
        return Err(ValidationError::InvalidSignature);
    }
    Ok(ext)
}

pub fn verify_ed25519(signer: &[u8], hash: &[u8], signature: &[u8]) -> Result<(), ValidationError> {
    crate::core::validations::signature_verification::verify_ed25519(signer, hash, signature)
}

/// Structural checks plus all signatures whose public keys are carried in the
/// message. Other Falcon keys MUST be resolved and verified against the registry.
pub fn validate(message: &proto::Message, bytes: &[u8]) -> Result<(), ValidationError> {
    crate::core::validations::message::validate_message_hash(
        message.hash_scheme,
        &bytes.to_vec(),
        &message.hash,
    )?;
    let data = proto::MessageData::decode(bytes).map_err(|_| ValidationError::InvalidData)?;
    if message.data.as_ref().is_some_and(|d| *d != data) {
        return Err(ValidationError::InvalidData);
    }
    match SignatureScheme::try_from(message.signature_scheme) {
        Ok(SignatureScheme::Ed25519) => {
            verify_ed25519(&message.signer, &message.hash, &message.signature)?
        }
        Ok(SignatureScheme::Ed25519Falcon512) => {
            let ext = extension(message)?;
            verify_ed25519(&message.signer, &message.hash, &message.signature[..64])?;
            if data.r#type == MessageType::KeyAdd as i32 {
                if !matches!(&data.body, Some(Body::KeyAddBody(b)) if b.key_type == 1 && b.key == message.signer)
                {
                    return Err(ValidationError::InvalidData);
                }
                verify_falcon(message, &ext.falcon_signer_key)?;
            }
        }
        Ok(SignatureScheme::Falcon512) => {
            if message.signer.len() != 32 {
                return Err(ValidationError::MissingOrInvalidSigner);
            }
            FalconSignature::from_bytes(&message.signature)
                .map_err(|_| ValidationError::InvalidSignature)?;
            if let Some(Body::KeyAddBody(b)) = &data.body {
                if b.key_type != 2 {
                    return Err(ValidationError::InvalidKeyType);
                }
                verify_falcon(message, &b.key)?;
            }
        }
        _ => return Err(ValidationError::InvalidSignatureScheme),
    }
    Ok(())
}

pub fn verify_falcon(message: &proto::Message, public: &[u8]) -> Result<(), ValidationError> {
    let pk =
        FalconPublicKey::from_bytes(public).map_err(|_| ValidationError::MissingOrInvalidSigner)?;
    let (id, signature) = if message.signature_scheme == SignatureScheme::Ed25519Falcon512 as i32 {
        let ext = extension(message)?;
        (ext.falcon_signer_key_hash, ext.falcon_signature)
    } else if message.signature_scheme == SignatureScheme::Falcon512 as i32 {
        (message.signer.clone(), message.signature.clone())
    } else {
        return Err(ValidationError::InvalidSignatureScheme);
    };
    if pk.key_id().as_slice() != id {
        return Err(ValidationError::MissingOrInvalidSigner);
    }
    crate::core::validations::signature_verification::verify_falcon_message(
        public,
        &data_bytes(message)?,
        &signature,
    )
}

pub fn sign(data: proto::MessageData, key: &FalconSecretKey) -> proto::Message {
    let bytes = data.encode_to_vec();
    let signature = hypersnap_falcon::sign(key, domains::MSG, &bytes, &mut rand::rngs::OsRng)
        .expect("valid Falcon key")
        .as_bytes()
        .to_vec();
    proto::Message {
        data: Some(data),
        hash: crate::storage::util::blake3_20(&bytes),
        hash_scheme: proto::HashScheme::Blake3 as i32,
        signature,
        signature_scheme: SignatureScheme::Falcon512 as i32,
        signer: key.public_key().key_id().to_vec(),
        data_bytes: Some(bytes),
    }
}

/// Adds Falcon authentication without changing data, hash, or the Ed25519 signature.
pub fn dual_sign(
    message: &proto::Message,
    key: &FalconSecretKey,
    custody_signature: Option<Vec<u8>>,
) -> Result<proto::Message, ValidationError> {
    if message.signature_scheme != SignatureScheme::Ed25519 as i32 {
        return Err(ValidationError::InvalidSignatureScheme);
    }
    verify_ed25519(&message.signer, &message.hash, &message.signature)?;
    let bytes = data_bytes(message)?;
    crate::core::validations::message::validate_message_hash(
        message.hash_scheme,
        &bytes,
        &message.hash,
    )?;
    let mut out = message.clone();
    let ext = proto::HyperSignatureExtension {
        version: 1,
        falcon_signature: hypersnap_falcon::sign(key, domains::MSG, &bytes, &mut rand::rngs::OsRng)
            .map_err(|_| ValidationError::InvalidSignature)?
            .as_bytes()
            .to_vec(),
        falcon_signer_key_hash: key.public_key().key_id().to_vec(),
        falcon_signer_key: if custody_signature.is_some() {
            key.public_key().as_bytes().to_vec()
        } else {
            vec![]
        },
        falcon_custody_signature: custody_signature.unwrap_or_default(),
    };
    out.signature.extend(ext.encode_to_vec());
    out.signature_scheme = SignatureScheme::Ed25519Falcon512 as i32;
    validate(&out, &bytes)?;
    Ok(out)
}

/// Extract the Snapchain-compatible envelope. Falcon-only messages have no projection.
pub fn for_snapchain(message: &proto::Message) -> Result<Option<proto::Message>, ValidationError> {
    match SignatureScheme::try_from(message.signature_scheme) {
        Ok(SignatureScheme::Ed25519) => Ok(Some(message.clone())),
        Ok(SignatureScheme::Falcon512) => Ok(None),
        Ok(SignatureScheme::Ed25519Falcon512) => {
            extension(message)?;
            verify_ed25519(&message.signer, &message.hash, &message.signature[..64])?;
            let mut out = message.clone();
            out.signature.truncate(64);
            out.signature_scheme = SignatureScheme::Ed25519 as i32;
            Ok(Some(out))
        }
        _ => Ok(None),
    }
}
