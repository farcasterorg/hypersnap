//! Consensus authentication is selected by the validator set at the signed height.
//! The historical 32-byte Ed25519 address remains a stable validator identifier;
//! after a set binds a Falcon key to it, only that Falcon key can sign consensus.
use crate::core::types::Address;
use hypersnap_falcon::{domains, Domain, FalconPublicKey};
use libp2p::identity::ed25519::PublicKey as TransportKey;
use std::sync::Arc;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ConsensusPublicKey {
    identity: TransportKey,
    pub falcon: Option<Arc<FalconPublicKey>>,
}

#[derive(Clone, Copy)]
pub enum ConsensusDomain {
    Vote,
    Proposal,
    ProposalPart,
}
impl ConsensusDomain {
    pub fn domain(self) -> Domain {
        match self {
            Self::Vote => domains::CONSENSUS_VOTE,
            Self::Proposal => domains::CONSENSUS_PROPOSAL,
            Self::ProposalPart => domains::CONSENSUS_PROPOSAL_PART,
        }
    }
}
impl From<TransportKey> for ConsensusPublicKey {
    fn from(identity: TransportKey) -> Self {
        Self {
            identity,
            falcon: None,
        }
    }
}
impl ConsensusPublicKey {
    pub fn from_config(encoded: &str) -> Result<Self, String> {
        let (identity, falcon) = encoded
            .split_once(':')
            .map_or((encoded, None), |(a, b)| (a, Some(b)));
        let identity =
            TransportKey::try_from_bytes(&hex::decode(identity).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
        let falcon = falcon
            .map(|s| {
                FalconPublicKey::from_bytes(&hex::decode(s).map_err(|e| e.to_string())?)
                    .map(Arc::new)
                    .map_err(|e| e.to_string())
            })
            .transpose()?;
        Ok(Self { identity, falcon })
    }
    pub fn try_from_bytes(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() != 32 && bytes.len() != 32 + hypersnap_falcon::PUBLIC_KEY_LEN {
            return Err("invalid consensus public key length".into());
        }
        let identity = TransportKey::try_from_bytes(&bytes[..32]).map_err(|e| e.to_string())?;
        let falcon = if bytes.len() > 32 {
            Some(Arc::new(
                FalconPublicKey::from_bytes(&bytes[32..]).map_err(|e| e.to_string())?,
            ))
        } else {
            None
        };
        Ok(Self { identity, falcon })
    }
    /// The stable validator address, NOT the Falcon transport public key.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.identity.to_bytes()
    }
    pub fn address(&self) -> Address {
        Address(self.to_bytes())
    }
    /// The height-selected validator key also authenticates its libp2p identity.
    pub fn peer_id(&self) -> libp2p::PeerId {
        let key: libp2p::identity::PublicKey = match &self.falcon {
            Some(falcon) => libp2p::identity::falcon::PublicKey::from_bytes(falcon.as_bytes())
                .expect("validated Falcon-512 public key")
                .into(),
            None => self.identity.clone().into(),
        };
        key.to_peer_id()
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.to_bytes().to_vec();
        if let Some(key) = &self.falcon {
            out.extend_from_slice(key.as_bytes());
        }
        out
    }
    pub fn verify(&self, domain: ConsensusDomain, bytes: &[u8], signature: &[u8]) -> bool {
        if let Some(key) = &self.falcon {
            hypersnap_falcon::verify_bytes(key.as_bytes(), domain.domain(), bytes, signature)
                .is_ok()
        } else {
            self.identity.verify(bytes, signature)
        }
    }
}
