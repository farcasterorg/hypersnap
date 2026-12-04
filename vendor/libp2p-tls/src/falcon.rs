//! Experimental FN-DSA-512 TLS profile, pinned to the identity crate's 0.4.0
//! encoding. This is a private-use profile, not an assigned TLS/FIPS algorithm.

use std::sync::Arc;

use libp2p_identity::{falcon, Keypair};
use rustls::{
    pki_types::{CertificateDer, SubjectPublicKeyInfoDer},
    sign::{CertifiedKey, Signer, SigningKey},
    SignatureAlgorithm, SignatureScheme,
};
use time::{Duration, OffsetDateTime};

use crate::certificate::{make_libp2p_extension, GenError, P2P_EXT_OID};

/// RFC 8446 private-use SignatureScheme. Both endpoints must implement this
/// exact FN-DSA 0.4.0 profile; no claim of compatibility with later standards.
pub const FALCON512: SignatureScheme = SignatureScheme::Unknown(0xfe31);

/// UUID-derived OID 2.25.102889135356291200573909763079760113079.
/// UUIDv5(URL, "https://hypersnap.network/crypto/fn-dsa-512/0.4.0/tls-v1")
/// = 4d67ba07-45ec-5527-ab6e-16d969b1edb7. Parameters MUST be absent.
pub(crate) const OID_VALUE: &[u8] = &[
    0x69, 0x81, 0x9a, 0xe7, 0xdd, 0x81, 0xe8, 0xde, 0xe2, 0xd4, 0xcf, 0xab, 0xb7, 0x85, 0xdb, 0x96,
    0xcd, 0xc7, 0xdb, 0x37,
];
const ALGORITHM_IDENTIFIER_DER: &[u8] = &[
    0x30, 0x16, 0x06, 0x14, 0x69, 0x81, 0x9a, 0xe7, 0xdd, 0x81, 0xe8, 0xde, 0xe2, 0xd4, 0xcf, 0xab,
    0xb7, 0x85, 0xdb, 0x96, 0xcd, 0xc7, 0xdb, 0x37,
];

#[derive(Clone, Debug)]
struct FalconSigningKey {
    key: falcon::Keypair,
    spki: Vec<u8>,
}

impl SigningKey for FalconSigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&FALCON512)
            .then(|| Box::new(self.clone()) as Box<dyn Signer>)
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(SubjectPublicKeyInfoDer::from(self.spki.as_slice()))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::Unknown(0xff)
    }
}

impl Signer for FalconSigningKey {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        // Rustls supplies the complete TLS 1.3 CertificateVerify input,
        // including its role-specific context and transcript hash. FN-DSA
        // signs those bytes with empty context and HASH_ID_RAW, without an
        // additional prehash or application-level domain.
        let signature = self
            .key
            .sign(message)
            .map_err(|e| rustls::Error::General(e.to_string()))?;
        if !self.key.public().verify(message, &signature) {
            return Err(rustls::Error::General(
                "Falcon TLS signature failed self-verification".into(),
            ));
        }
        Ok(signature)
    }

    fn scheme(&self) -> SignatureScheme {
        FALCON512
    }
}

pub(crate) fn certified_key(identity: &Keypair) -> Result<Arc<CertifiedKey>, GenError> {
    certified_key_at(identity, OffsetDateTime::now_utc())
}

fn write_time(writer: yasna::DERWriter<'_>, date: OffsetDateTime) {
    if (1950..2050).contains(&date.year()) {
        writer.write_utctime(&yasna::models::UTCTime::from_datetime(date));
    } else {
        writer.write_generalized_time(&yasna::models::GeneralizedTime::from_datetime(date));
    }
}

fn certified_key_at(
    identity: &Keypair,
    now: OffsetDateTime,
) -> Result<Arc<CertifiedKey>, GenError> {
    use ring::rand::SecureRandom;
    let key = falcon::Keypair::generate();
    let public = key.public().to_bytes();
    let spki = yasna::construct_der(|writer| {
        writer.write_sequence(|writer| {
            writer.next().write_der(ALGORITHM_IDENTIFIER_DER);
            writer.next().write_bitvec_bytes(&public, public.len() * 8);
        })
    });
    let extension = make_libp2p_extension(identity, &spki)?;
    let mut serial = [0; 8];
    ring::rand::SystemRandom::new()
        .fill(&mut serial)
        .map_err(|_| rcgen::Error::RingUnspecified)?;
    let now = now
        .replace_nanosecond(0)
        .expect("zero nanoseconds is valid");
    // Encode an ordinary X.509 v3 certificate. rcgen's algorithm table cannot
    // represent this private-use algorithm, so only this new profile uses the
    // existing ASN.1 encoder directly. Legacy certificate generation is intact.
    let tbs =
        yasna::construct_der(|writer| {
            writer.write_sequence(|writer| {
                writer
                    .next()
                    .write_tagged(yasna::Tag::context(0), |writer| writer.write_u8(2));
                writer.next().write_u64(u64::from_be_bytes(serial) | 1);
                writer.next().write_der(ALGORITHM_IDENTIFIER_DER);
                writer.next().write_sequence(|_| {}); // issuer: empty distinguished name
                writer.next().write_sequence(|writer| {
                    write_time(writer.next(), now - Duration::minutes(5));
                    write_time(writer.next(), now + Duration::days(1));
                });
                writer.next().write_sequence(|_| {}); // subject = issuer
                writer.next().write_der(&spki);
                writer
                    .next()
                    .write_tagged(yasna::Tag::context(3), |writer| {
                        writer.write_sequence(|writer| {
                            writer.next().write_sequence(|writer| {
                                writer.next().write_oid(
                                    &yasna::models::ObjectIdentifier::from_slice(&P2P_EXT_OID),
                                );
                                writer.next().write_bool(true);
                                writer.next().write_bytes(extension.content());
                            });
                        })
                    });
            })
        });
    let key = FalconSigningKey { key, spki };
    let signature = Signer::sign(&key, &tbs).map_err(|_| rcgen::Error::RingUnspecified)?;
    let cert = yasna::construct_der(|writer| {
        writer.write_sequence(|writer| {
            writer.next().write_der(&tbs);
            writer.next().write_der(ALGORITHM_IDENTIFIER_DER);
            writer
                .next()
                .write_bitvec_bytes(&signature, signature.len() * 8);
        })
    });
    Ok(Arc::new(CertifiedKey::new(
        vec![CertificateDer::from(cert)],
        Arc::new(key),
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::certificate;
    use x509_parser::prelude::{FromDer, X509Certificate};

    #[test]
    fn certificates_bind_fresh_falcon_keys_to_the_same_peer() {
        let identity = Keypair::generate_falcon();
        let first = certified_key(&identity).unwrap();
        let second = certified_key(&identity).unwrap();
        assert_ne!(first.cert, second.cert);
        for key in [first, second] {
            // WebPKI's generic keys_match helper does not recognize the
            // critical libp2p extension; compare the actual SPKI here.
            let (_, x509) = X509Certificate::from_der(&key.cert[0]).unwrap();
            assert_eq!(
                key.key.public_key().unwrap().as_ref(),
                x509.public_key().raw
            );
            let certificate = certificate::parse(&key.cert[0]).unwrap();
            assert!(certificate.uses_falcon());
            assert_eq!(certificate.peer_id(), identity.public().to_peer_id());
            assert!(key
                .key
                .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
                .is_none());
            let signer = key.key.choose_scheme(&[FALCON512]).unwrap();
            let mut message = vec![0x20; 64];
            message.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
            message.extend_from_slice(&[7; 32]);
            let signature = signer.sign(&message).unwrap();
            certificate
                .verify_signature(FALCON512, &message, &signature)
                .unwrap();
            message[0] ^= 1;
            assert!(certificate
                .verify_signature(FALCON512, &message, &signature)
                .is_err());
            assert!(certificate
                .verify_signature(SignatureScheme::ECDSA_NISTP256_SHA256, &message, &signature)
                .is_err());
        }
    }

    #[test]
    fn rejects_corruption_trailing_bytes_and_forged_identity_binding() {
        let key = certified_key(&Keypair::generate_falcon()).unwrap();
        let mut corrupted = key.cert[0].to_vec();
        *corrupted.last_mut().unwrap() ^= 1;
        assert!(certificate::parse(&CertificateDer::from(corrupted)).is_err());
        let mut trailing = key.cert[0].to_vec();
        trailing.push(0);
        assert!(certificate::parse(&CertificateDer::from(trailing)).is_err());

        // Re-sign a certificate containing a forged libp2p identity approval.
        // Its self-signature is valid, but possession of the TLS key alone
        // must never authorize the long-term peer identity.
        let (_, decoded) = X509Certificate::from_der(&key.cert[0]).unwrap();
        let extension = decoded
            .extensions()
            .iter()
            .find(|e| e.oid == x509_parser::der_parser::oid::Oid::from(&P2P_EXT_OID).unwrap())
            .unwrap();
        let mut tbs = decoded.tbs_certificate.as_ref().to_vec();
        let offset = tbs
            .windows(extension.value.len())
            .position(|w| w == extension.value)
            .unwrap();
        tbs[offset + extension.value.len() - 1] ^= 1;
        let signer = key.key.choose_scheme(&[FALCON512]).unwrap();
        let signature = signer.sign(&tbs).unwrap();
        let forged = yasna::construct_der(|writer| {
            writer.write_sequence(|writer| {
                writer.next().write_der(&tbs);
                writer.next().write_der(ALGORITHM_IDENTIFIER_DER);
                writer
                    .next()
                    .write_bitvec_bytes(&signature, signature.len() * 8);
            })
        });
        assert!(certificate::parse(&CertificateDer::from(forged)).is_err());
    }

    #[test]
    fn rejects_expired_and_not_yet_valid_certificates() {
        let identity = Keypair::generate_falcon();
        let now = OffsetDateTime::now_utc();
        for date in [now - Duration::days(2), now + Duration::days(2)] {
            let key = certified_key_at(&identity, date).unwrap();
            assert!(certificate::parse(&key.cert[0]).is_err());
        }
        // X.509 switches to GeneralizedTime beyond UTCTime's year range.
        let future = time::Date::from_calendar_date(2051, time::Month::January, 1)
            .unwrap()
            .midnight()
            .assume_utc();
        let key = certified_key_at(&identity, future).unwrap();
        X509Certificate::from_der(&key.cert[0]).unwrap();
        assert!(certificate::parse(&key.cert[0]).is_err());
    }
}
