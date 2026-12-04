# TLS policy selection

Base: upstream `libp2p-quic 0.13.1`, with its original license notices retained.

`Config::with_tls_policy` rebuilds the private Rustls client and server configs
using the selected `libp2p_tls::HandshakePolicy`. Existing stream limits,
timeouts, MTU settings and identity remain unchanged. The original constructor
continues to select `Legacy`; callers can explicitly opt into `Compatible` or
`Falcon`. The node and shuttle pass their configured TLS policy through this
method before constructing the transport.

The published crate omits the unpublished `libp2p-muxer-test-harness` dependency
used by its stream-compliance tests. The needed helper is bundled as a local
test module from [rust-libp2p v0.56.0](https://github.com/libp2p/rust-libp2p/blob/libp2p-v0.56.0/muxers/test-harness/src/lib.rs),
with the upstream MIT license retained. The unused memory-ring-buffer
constructor is omitted, imports refer directly to `futures`, and the two test
entry points have module visibility. The compliance checks are unchanged.

See [the TLS patch](../libp2p-tls/PATCHES.md) and
[the upgrade guide](../../docs/falcon-upgrade.md#libp2p-transport).
