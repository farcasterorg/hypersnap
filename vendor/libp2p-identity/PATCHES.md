# Falcon identity patch

Base: published `libp2p-identity 0.2.14` (MIT). Port Quilibrium's KeyType=5
approach onto this version without its Ed448 dependency or changes to the
classical key types. FN-DSA is pinned to the same 0.4.0 profile used by
`hypersnap-falcon`, which supplies strict decoding. Falcon keys participate
in protobuf import/export, signing, verification, peer-ID derivation,
conversions and domain-derived secrets. Private bytes use shared zeroizing
storage. QuickCheck is restored as a dev dependency for the shipped upstream
tests.

See [transport provenance and differences](../../crates/hypersnap-p2p/README.md).
