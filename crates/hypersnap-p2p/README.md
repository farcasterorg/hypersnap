# Hypersnap libp2p transport

This ports Quilibrium's Falcon identity and NTRU transport approach from
`~/src/quilibrium/monorepo`, inspected at commit
`679e4eb8169f38fd1a850d1bd2aa81fe384b25be` (local working tree).

Source components:

- `crates/libp2p-identity/src/falcon.rs` and its key-type integration: ported
  onto upstream `libp2p-identity 0.2.14` in `vendor/libp2p-identity`.
- `crates/quil-p2p/src/pqnoise_transport.rs`: copied and adapted here.
- `Sntrup761` from `crates/quil-p2p/src/pqnoise.rs`: extracted here without
  the unrelated Ed448 and gRPC paths.
- `crates/quil-sntrup761`: vendored with its known-answer tests.
- `crates/libp2p-tls`: vendored at `0.6.2`, including its fresh-certificate
  resolver and sntrup761 TLS key-exchange group.
- Upstream `libp2p-quic 0.13.1`: vendored to expose TLS policy selection
  when building a QUIC transport.

The upstream Quilibrium transport/KEM manifests declare Apache-2.0; its
repository license is retained as `UPSTREAM-REPOSITORY-LICENSE`. Libp2p files
retain their upstream MIT notices. The normalized vendored `Cargo.toml` files
are authoritative; `Cargo.toml.orig` records the original published manifests.

Local changes:

- Use the upgrade's pinned FN-DSA 0.4.0 profile (1345-byte secret keys),
  instead of Quilibrium's 0.3 profile (1281-byte secrets). KeyType remains 5;
  value 4 is reserved for Quilibrium's Ed448 type. Falcon public keys and
  signatures are decoded strictly and restricted to degree 512.
- Shared identity secret bytes are zeroized on last drop, and never shown
  by Debug. Existing classical key types and their wire encodings are retained.
- Use a distinct Hypersnap PQNoise protocol ID and signature prefix. Require
  a Falcon identity at both ends; reject malformed, noncanonical, truncated
  or oversized identity payloads. Preserve the reference's signature
  self-verification before transmission.
- `SecurityConfig` selects exactly one TCP protocol from the local key type:
  Falcon uses PQNoise, legacy identities use stock Noise. No downgrade list.
- QUIC offers only sntrup761 and requires a Falcon certificate identity when
  the local identity is Falcon. Legacy identities retain the upstream TLS
  key-exchange groups, for the Snapchain bridge and pre-upgrade deployments.
- TLS supports Falcon ephemeral certificate keys, self-signatures and
  CertificateVerify signatures using a private FN-DSA 0.4.0 profile. Its
  `compatible` policy negotiates Falcon when offered and preserves ECDSA for
  older peers. Its `falcon` policy requires Falcon identities and signatures;
  the default `legacy` policy preserves classical TLS authentication.
- The QUIC patch adds `Config::with_tls_policy` to select these client and
  server policies without changing stream or connection limits.

TLS policy is separate from the identity/key-exchange cutover. Negotiating a
Falcon TLS key while retaining an Ed25519 identity does not provide a fully
post-quantum connection. TCP PQNoise signs its channel binding directly with
Falcon and requires Falcon identities. See
[the upgrade guide](../../docs/falcon-upgrade.md) for the exact private TLS
profile, compatibility behavior and configuration. Activation remains deferred.

```sh
cargo test -p hypersnap-p2p -p libp2p-identity -p libp2p-tls -p quil-sntrup761
```
