//! Falcon peers use PQNoise exclusively. Legacy identities keep stock Noise
//! for historical deployments and the Snapchain side of the shuttle.

mod pqnoise;
pub mod pqnoise_transport;

use futures::{future::BoxFuture, future::Either, AsyncRead, AsyncWrite, FutureExt};
use libp2p::{
    core::upgrade::{InboundConnectionUpgrade, OutboundConnectionUpgrade, UpgradeInfo},
    identity::{KeyType, Keypair},
    noise, PeerId,
};
use pqnoise_transport::{PqNoiseConfig, PqNoiseError, PqOutput, PROTOCOL_ID};

#[derive(Clone)]
pub enum SecurityConfig {
    Legacy(noise::Config),
    Falcon(PqNoiseConfig),
}

impl SecurityConfig {
    pub fn new(key: &Keypair) -> Result<Self, PqNoiseError> {
        if key.key_type() == KeyType::Falcon {
            Ok(Self::Falcon(PqNoiseConfig::new(key)?))
        } else {
            noise::Config::new(key)
                .map(Self::Legacy)
                .map_err(|e| PqNoiseError::Identity(e.to_string()))
        }
    }
}

impl UpgradeInfo for SecurityConfig {
    type Info = &'static str;
    type InfoIter = std::iter::Once<Self::Info>;
    fn protocol_info(&self) -> Self::InfoIter {
        std::iter::once(match self {
            Self::Legacy(_) => "/noise",
            Self::Falcon(_) => PROTOCOL_ID,
        })
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> InboundConnectionUpgrade<T>
    for SecurityConfig
{
    type Output = (PeerId, Either<noise::Output<T>, PqOutput<T>>);
    type Error = PqNoiseError;
    type Future = BoxFuture<'static, Result<Self::Output, Self::Error>>;

    fn upgrade_inbound(self, socket: T, info: Self::Info) -> Self::Future {
        async move {
            match self {
                Self::Legacy(config) => config
                    .upgrade_inbound(socket, info)
                    .await
                    .map(|(id, io)| (id, Either::Left(io)))
                    .map_err(|e| PqNoiseError::Handshake(e.to_string())),
                Self::Falcon(config) => config
                    .upgrade_inbound(socket, info)
                    .await
                    .map(|(id, io)| (id, Either::Right(io))),
            }
        }
        .boxed()
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> OutboundConnectionUpgrade<T>
    for SecurityConfig
{
    type Output = (PeerId, Either<noise::Output<T>, PqOutput<T>>);
    type Error = PqNoiseError;
    type Future = BoxFuture<'static, Result<Self::Output, Self::Error>>;

    fn upgrade_outbound(self, socket: T, info: Self::Info) -> Self::Future {
        async move {
            match self {
                Self::Legacy(config) => config
                    .upgrade_outbound(socket, info)
                    .await
                    .map(|(id, io)| (id, Either::Left(io)))
                    .map_err(|e| PqNoiseError::Handshake(e.to_string())),
                Self::Falcon(config) => config
                    .upgrade_outbound(socket, info)
                    .await
                    .map(|(id, io)| (id, Either::Right(io))),
            }
        }
        .boxed()
    }
}
