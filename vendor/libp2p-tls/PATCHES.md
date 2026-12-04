# Falcon TLS and NTRU QUIC patches

Base: Quilibrium's fork of `libp2p-tls 0.6.2` (upstream MIT), including
sntrup761 key exchange and fresh certificates. Hypersnap selects this key
exchange only for local Falcon identities and requires a remote Falcon
identity in that mode. Classical identities retain the upstream key-exchange
groups for Snapchain interoperability.

Hypersnap adds a private FN-DSA 0.4.0 Falcon-512 certificate and TLS 1.3
signature profile. Both certificate self-signatures and CertificateVerify
signatures use the independently generated ephemeral Falcon key. The existing
libp2p extension binds that key to the long-term peer identity.

`HandshakePolicy` controls client and server negotiation:

- `Legacy` preserves classical TLS authentication and remains the default.
- `Compatible` prefers Falcon when offered and retains ECDSA for older peers.
- `Falcon` requires Falcon identity keys, certificates and TLS signatures.

The resolver generates a fresh certificate of the selected algorithm for each
handshake. Its cached fallback retains that algorithm. Verification enforces
the profile's algorithm identifiers and encodings, certificate validity and
self-signature, libp2p identity signature, expected peer ID and selected policy.
Tests cover all policy pairings, transcript tampering, certificate corruption,
forged identity bindings, time validity and strict-mode rejection of ECDSA.

The optional `serde` feature exposes snake_case policy configuration to the
node and shuttle. The new `make_client_config_with_policy`,
`make_server_config_with_policy` and `Config::with_policy` APIs leave existing
constructors using `Legacy`.

See [the upgrade guide](../../docs/falcon-upgrade.md#libp2p-transport) for the
private SignatureScheme/OID and the separate TLS and identity rollout controls.

See [transport provenance and differences](../../crates/hypersnap-p2p/README.md).
