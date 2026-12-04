# Falcon-512 upgrade

This implements account custody, app signers, validator consensus signatures and
an opt-in Falcon libp2p transport
using the pinned `hypersnap-falcon` profile. **Activation is not scheduled.**
`EngineVersion::V25` enables message authentication; no mainnet, testnet or
devnet schedule includes it. Existing validator sets and fork heights are unchanged.
Choosing the block boundaries, including the coordination between shard zero,
data shards and their validator sets, remains a separate rollout decision.

## Cryptographic profile

The implementation pins `fn-dsa` and `fn-dsa-comm` to **0.4.0**. This is the
upstream FN-DSA-512 draft profile, not a promise of wire compatibility with
legacy Falcon or an eventual final FN-DSA standard. Upstream documents possible
format changes before 1.0: <https://github.com/pornin/rust-fn-dsa>.
Changing this dependency's encoding requires a protocol upgrade.

Public keys are 897 bytes, secret keys 1345 bytes and signatures exactly 666
bytes. Decoding checks headers, coefficient bounds and canonical padding.
Key IDs are `keccak256(encoded_public_key)`, 32 bytes. Signatures use an empty
FN-DSA context and no prehash, over `domain || payload`. See
[`hypersnap-falcon`](../crates/hypersnap-falcon/README.md) and its fixed vectors
for interoperability. A wallet must use this exact profile.

## Message envelopes and relay

| Scheme | `signer` | `signature` |
| --- | --- | --- |
| 1, Ed25519 | Ed25519 public key | Original 64-byte signature over `hash` |
| 3, Ed25519 + Falcon | Ed25519 public key | Original 64 bytes followed by canonical `HyperSignatureExtension` |
| 4, Falcon | Falcon key ID | 666-byte Falcon signature |

Falcon signs `hypersnap-msg-v1 || data_bytes`, covering the complete signed
data rather than its legacy 20-byte hash. When `data_bytes` is absent, protobuf
encoding of `data` supplies the bytes. When both are present, they must agree.
Ordinary content may retain unknown protobuf fields in `data_bytes`.
Custody operations and key registration/removal require canonical protobuf,
including canonical bodies, because they contain secondary authorizations.

Scheme 3's extension carries version 1, the Falcon signature and its key ID.
`KEY_ADD` additionally carries the Falcon public key and a Falcon custody
approval. Other messages cannot carry those extra fields. Both signatures
are required for a registered pair; neither half alone authorizes it.

The shuttle projects a committed scheme-3 message to scheme 1 by removing the
extension and restoring the signature-scheme tag. It preserves `data_bytes`,
the hash, Ed25519 signer and Ed25519 signature. It skips Falcon-only messages,
native FIDs and custody operations. Snapchain still applies its own admission
rules, signer state, nonces and scopes. A valid relay projection does not
guarantee admission on a destination whose state has diverged.

After a FID migrates, stripping the Falcon extension makes its messages invalid
on Hypersnap. Historical messages remain readable. Unmigrated FIDs retain
their existing authentication until they migrate; merely enabling V25 cannot
invent Falcon public keys for existing accounts.

## Custody and app keys

`CUSTODY_MIGRATION` (170) and `CUSTODY_ROTATION` (171) route through shard zero
and replay on the owning data shard. Native accounts' authority is replicated
on all data shards. The protobuf body fields are outside the old body oneof,
so historical decoding cannot replace an existing cast or link body with them.

To migrate an existing FID:

1. Prepare `CustodyMigrationBody` version 1 with a new custody public key,
   optional distinct recovery key, nonce and deadline. Deadlines and message
   timestamps are Farcaster seconds. The nonce is nonzero and initializes the
   new Falcon custody namespace. It does not reuse the classical nonce counter.
2. Clear the body's `eip712_signature` and encode `MessageData` canonically.
   Hash `hypersnap-custody-migration-v1 || encoded_data` with Keccak-256.
   The existing Ethereum custody owner signs EIP-712 primary type
   `HypersnapSignature(bytes32 digest)`, domain name `Hypersnap`, version `1`.
   `registry::migration_typed_data` constructs this payload. The signature
   must have low S and an accepted recovery identifier.
3. Fill that approval, encode the final data and sign the envelope with the
   new Falcon custody key. This proves possession. Submit to shard zero.

Migration is one-way and can happen once per FID. Afterwards Ethereum custody
alone cannot authorize Hypersnap signer changes. Existing Ed25519 keys need
an explicit Falcon pairing to send new messages on Hypersnap.

For a **Falcon-only `KEY_ADD`**, use key type 2 and the full public key in
`KeyAddBody.key`. Metadata type is zero and metadata/registration transaction
hash are empty. The current custody key signs
`hypersnap-keyadd-falcon-v1 || encoded_data_with_custody_signature_empty`.
The new app key signs the final message envelope as proof of possession.

For a **paired `KEY_ADD`**, retain a complete, signed legacy key-type-1
`KEY_ADD`, including its EIP-712 custody approval and SignedKeyRequest metadata.
The Falcon custody approval signs
`hypersnap-keyadd-v1 || original_data_bytes || falcon_public_key`.
The new app key signs `hypersnap-msg-v1 || original_data_bytes`, and both
signatures go into the extension. The pairing is immutable for that Falcon
key; a live Ed25519 key cannot be paired to two Falcon keys within the FID.
An active pair retains its requesting FID on updates.

Both forms share the existing scope and TTL limits and a 1000-active-key cap.
Falcon-only keys additionally accept explicit channel action scopes; paired
keys retain Snapchain's scope set. Channel owner/member role checks still apply.
Scopes are checked against the authenticated registry. Key use advances the
data shard's sliding TTL after a successful content merge, at the existing
five-minute update granularity. Shard zero checks key registration and scopes
without relying on the data shard's independent activity clock.

`KEY_REMOVE` uses a 32-byte Falcon key ID or the registered Ed25519 partner.
Custody removal is a Falcon-only envelope signed by current custody; its inner
signature is empty. Self-removal uses the app's registered envelope scheme.
Custody operations share a strictly increasing custody nonce. Self-removal
uses a separate, strictly increasing per-key nonce that survives revocation
and re-registration; an app cannot consume the custody owner's nonce. Revoked
keys remain archived for verification of historical messages and snapshots.

Rotation is signed by current custody or the registered recovery key. The new
custody key also signs `hypersnap-custody-rotation-pop-v1 || encoded_data`, with
`new_key_signature` empty. Rotation replaces custody/recovery keys and advances
the custody nonce; it does not revoke app keys. An empty new recovery key
removes recovery authority.

Native registration also accepts scheme 4 at V25. Put the custody/recovery
public keys in `HyperNativeOnboardBody`, leave its classical signature empty,
and use the last 20 bytes of the custody key ID as the existing proof-of-work
identifier. That identifier is not an Ethereum authorization. The Falcon
custody key signs the registration envelope. The native registration fork and
proof-of-work rules still apply. `native_register --falcon` supports this path.

## Authenticated state, snapshots and APIs

Custody, signer records, pair bindings, revocations and nonces are stored in
dedicated rows under database prefix 26. Each row has a trie leaf under message
type 255, committing its kind, key and a full 32-byte BLAKE3 value digest.
Post-upgrade message leaves additionally commit a 32-byte digest of the complete
signature envelope; the old message ID remains unchanged for relay compatibility.

Replication carries these rows and the archived verification key for ordinary
Falcon messages. Import validates the leaf/value relationship and signatures;
the existing account/shard root checks authenticate the complete snapshot.
Pair admission does not depend on uncommitted legacy helper indexes. Nonces
and revocations therefore survive snapshot restoration. Pre-upgrade snapshots
reject Falcon entries, and pre-upgrade transaction roots ignore the newly
understood custody fields just as older protobuf decoders did.

`GetFalconCustody(FidRequest)` reads authoritative custody and its current nonce
from shard zero. `GetSigner` accepts either a Falcon key ID or an Ed25519
partner. `GetSignersByFid` returns the migrated account's Falcon signers,
including their public keys and self-removal nonce, plus shard-zero custody.
The HTTP signer endpoints expose the same additional fields. Their legacy
`currentUserNonce` remains the classical counter; use `falconCustody.nonce`
after migration. Signer page tokens from before migration must be restarted.
`ValidateMessage` resolves Falcon authorization against local state rather
than reporting success on structural signature checks alone.

## Validators

Consensus votes, proposals, proposal parts and commit certificates use Falcon
once the validator set at the signed height binds a Falcon key to each stable
validator address. The historical 32-byte Ed25519 address remains an identifier
in blocks. It no longer authenticates that validator after the upgrade.
Verification and proposal recovery resolve that height's configured binding.
The same Falcon key supplies the new libp2p peer identity. Full-proposal author
checks, sync peers, discovery and mesh diagnostics support those peer IDs.

`generate_keys --falcon` emits a legacy key, Falcon key, Falcon peer ID and validator-set
entry. Configure the local encoded secret in `consensus.falcon_private_key`.
Keep the historical validator set unchanged. A future set will use entries of
the form `ED25519_IDENTITY_HEX:FALCON_PUBLIC_KEY_HEX` at the agreed `effective_at`
height. All members of a set must use one scheme. Missing or mismatched local
Falcon secrets fail startup. No activation-height example is supplied here to
avoid selecting the rollout boundary prematurely.

Domains are `hypersnap-consensus-vote-v1`,
`hypersnap-consensus-proposal-v1` and
`hypersnap-consensus-proposal-part-v1`. Duplicate certificate signers cannot
count twice toward quorum. Proofs of ownership of external Ethereum/Solana
addresses continue using those external systems' signature schemes.

## Libp2p transport

The transport ports the approach in Quilibrium's Rust monorepo: a Falcon
`libp2p-identity` key type, NTRU PQNoise over TCP, and NTRU key exchange for QUIC.
The dependency patches are local to this repository; builds do not depend on a
checkout of Quilibrium. See [`hypersnap-p2p`](../crates/hypersnap-p2p/README.md)
for provenance and the exact differences from the reference implementation.

Falcon identities use protobuf `KeyType = 5`. Peer IDs are SHA2-256 multihashes
of the encoded public key, rather than the inline Ed25519 IDs. Strict signed
gossipsub and Identify use the Falcon identity. The network uses the same pinned
FN-DSA **0.4.0** profile as messages and consensus; Quilibrium's **0.3** signing
keys/signatures are not interchangeable with it.

TCP negotiates `/hypersnap/pqnoise/sntrup761/fndsa-0.4/1.0.0`: Quilibrium's
`clatter` PQNoise `pqxx` handshake with sntrup761, ChaCha20-Poly1305 and SHA-256.
Both peers sign the channel-binding hash with Falcon, using
`hypersnap-pqnoise-static-key-v1:` as the signature prefix. The upgraded
protocol requires canonical Falcon identity payloads and offers no classical
Noise fallback. The NTRU backend is pinned to `pqcrypto-ntruprime = 0.1.6`,
with Quilibrium's known-answer vectors retained.

QUIC retains Quilibrium's fresh-certificate resolver and private-use sntrup761
TLS group. It also supports Falcon for the X.509 certificate key, certificate
self-signature and both TLS 1.3 CertificateVerify signatures. The long-term
libp2p identity signs the certificate's ephemeral public key through the
existing libp2p extension. The TLS key is generated independently of that
identity and signs the complete role-specific TLS transcript input.

`gossip.tls_handshake` selects the QUIC authentication policy:

| Value | Offered and accepted authentication | Certificate selection |
| --- | --- | --- |
| `legacy` (default) | Existing classical signature schemes | ECDSA P-256 |
| `compatible` | Falcon plus the existing classical schemes | Falcon when the peer offers it; otherwise ECDSA P-256 |
| `falcon` | Falcon only | Falcon; a classical-only peer is rejected |

This applies to both inbound and outbound connections. `compatible` permits
staging the TLS upgrade while continuing to connect to peers that only support
ECDSA TLS authentication. `falcon` requires a Falcon libp2p identity and never
falls back to ECDSA. Fresh-certificate generation failures can reuse a cached
certificate of the selected algorithm, but cannot switch algorithms.

The TLS policy does not change peer IDs, identity verification or key exchange.
A legacy identity in `compatible` mode can negotiate a Falcon TLS key with an
upgraded peer, but its identity binding and key exchange remain classical.
With a Falcon identity, every policy continues to require a Falcon remote
identity and sntrup761 key exchange. Thus TLS compatibility does not bridge
the separate identity cutover. Full Falcon authentication of QUIC requires
both `gossip.post_quantum = true` and `gossip.tls_handshake = "falcon"`.

The Falcon TLS profile is private to this implementation and pinned to FN-DSA
0.4.0; it is not a standardized Falcon/FIPS TLS profile. Its SignatureScheme
is `0xfe31`, in the [TLS private-use range](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.2.3).
The X.509 key and signature AlgorithmIdentifiers use
`2.25.102889135356291200573909763079760113079`, with absent parameters. This is
a [UUID-derived OID](https://www.itu.int/en/ITU-T/asn1/pages/uuid/uuids.aspx)
from UUIDv5(URL, `https://hypersnap.network/crypto/fn-dsa-512/0.4.0/tls-v1`).
The SPKI contains the raw 897-byte Falcon-512 key; signatures contain the raw
666-byte FN-DSA signature. Signing uses empty FN-DSA context and `HASH_ID_RAW`:
the certificate signs DER TBSCertificate bytes, and CertificateVerify signs
the TLS-provided context and transcript hash without an additional prehash.
Certificates expire one day after creation, with five minutes of tolerance
for a peer's clock being behind. Verification checks validity, matching
algorithm identifiers, the self-signature, the identity extension and the
expected peer ID where supplied. Both endpoints must implement this exact
profile to negotiate Falcon TLS.

`gossip.post_quantum` defaults to **false**. Enabling it requires
`consensus.falcon_private_key` for validators and read nodes. The node then
uses Falcon for gossip and both transport identity paths. Configure its new
peer ID in bootstrap addresses, direct peers and external allowlists. Switching
this flag requires a coordinated restart with the relevant validator-set
cutover; it does not activate message rules or choose any block heights.
Do not enable it on a live deployment before that rollout is agreed.

The shuttle has a separate `hypersnap.post_quantum` flag, also false by default.
When enabled it persists a new Falcon identity for its Hypersnap connection in
a separate state slot. `hypersnap.tls_handshake` selects the same TLS policies
and defaults to `legacy`. Its Snapchain identity and classical Noise/QUIC
settings are preserved: Snapchain requires `post_quantum = false` and
`tls_handshake = "legacy"`. This keeps network authentication independent on
the two sides while the relay projects dual-signed messages into their
original Ed25519 envelopes. No transport policy changes any message activation
or validator-set block height; those rollout decisions remain deferred.

## Validation

```sh
cargo test -p hypersnap-falcon --offline
cargo test -p hypersnap-p2p -p libp2p-identity -p libp2p-tls -p quil-sntrup761 --offline
cargo test -p libp2p-quic --features tokio --test stream_compliance --offline
cargo test --lib --offline post_quantum::tests
cargo test --lib --offline signature_verification
cargo test --lib --offline shuttle::
cargo test --test consensus_test --offline falcon_network_upgrade_and_recovery
cargo test --release --test consensus_test --offline benchmark_falcon_block_processing -- --ignored --nocapture
cargo check --workspace --all-targets --offline
```

The crypto crate includes fixed vectors, strict decoding and domain separation
tests. Integration tests cover relay byte preservation, stripping/substitution,
migration/rotation approvals, nonce replay, expiry, revocation, snapshot
commitments, engine storage, native registration and validator boundaries.
Transport tests cover peer-ID derivation, identity serialization, malformed
handshake payloads, transcript binding, encrypted framing, all TLS policy
pairings, rejection of forged identity bindings and invalid certificates,
NTRU key exchange, Falcon gossip over TCP and QUIC, ECDSA compatibility,
legacy Snapchain gossip, and persisted shuttle identities across restart.
Run the fixed vectors on every validator architecture before rollout. This
change does not constitute an independent cryptographic audit or a live-network
upgrade rehearsal.

### Validator network test

`tests/consensus_tests/falcon.rs` runs four validators with shard zero and two
data shards through the real QUIC transport, RPC admission, consensus actors,
RocksDB storage and certified synchronization. It commits Ed25519 messages,
pauses at a test-only height of 32, then restarts the same databases with Falcon
peer identities, strict Falcon TLS and Falcon validator signatures. Message
rules also activate through a test-only Devnet schedule. No deployment height
or production schedule is selected by this test.

After activation, the test migrates custody, registers Falcon application keys,
rejects a damaged signature and commits Falcon messages on both data shards.
It queues a 128-message Falcon burst while a quorum is offline, restores the
quorum and requires a committed chunk above the parallel-verification threshold.
It then checks a restart retaining the database and a fresh-database catch-up
while the remaining three validators keep committing. Every persisted block
and shard certificate is checked against its historical validator set, including
Ed25519 history fetched over Falcon transport. All four validators must agree
on block hashes and stored messages. L1 events and the coordinated pause are
provided by the harness; this is a local network test.

### Block processing benchmark

`tests/consensus_tests/falcon_bench.rs` is an ignored, release-only performance
gate for Ed25519, Falcon-only and dual-signed messages. The default p95 budget
is 500 ms, half the default one-second consensus block interval. Override it
explicitly with `HYPERSNAP_FALCON_BENCH_BUDGET_MS` when testing another deployment
budget. Ordinary debug test runs skip this benchmark.

The aggregate fixture `tests/fixtures/falcon_load_sample.json` records 100
consecutive chunks from each of two live shards, sampled on December 4, 2026
from `85.237.203.140:3383`. This short, quiet sample contained 29 user messages:
one message per chunk at p95 and at most three. It does not establish peak or
day-long traffic. The benchmark tests 1 and 3 messages, plus 100 and the default
1,000-message cap for headroom.

Each scheme uses 1,024 accounts and a mix of 50% casts, 45% reactions and 5%
links, with distinct payloads and targets. Two independent engine databases
hold identical authorized account state. Account setup and client signing are
outside the timer. Each measured iteration includes proposal execution,
protobuf encoding/decoding, fresh execution by an independent validator,
three-of-four precommit signing and verification, and both database commits.
The test checks that no input messages were dropped, both engines advanced
and both state roots match. It reports 20 samples after two warmups per size,
including p50, p95, maximum, per-stage p95 and proposal bytes as JSON.

This measures local processing time. It does not include WAN delivery, quorum
timeouts, production-sized databases or a promise of synchronous disk flush.
Run it on intended validator hardware as part of deployment qualification.

Profiling the initial 1,000-message run identified repeated decoding of the
previous block while entering nested FID encoding scopes. The fallback height
lookup is now lazy: replay retains its already selected execution height
without rereading the tip for each account and message. This removes redundant
work without changing validation ordering or fork rules. Regression tests
check nested historical execution and standalone admission on both sides of
the activation boundary.

The sequential baseline after the lazy height lookup change was measured on
December 4, 2026 with an Apple M1 Max (10 cores, 64 GiB RAM), Rust 1.95.0 and a
release build. All cases passed the unchanged 500 ms budget:

| Messages per shard chunk | Ed25519 p95 | Falcon p95 | Dual p95 |
| --- | ---: | ---: | ---: |
| 1 | 0.70 ms | 1.42 ms | 1.66 ms |
| 3 | 1.18 ms | 1.95 ms | 1.99 ms |
| 100 | 23.91 ms | 31.54 ms | 38.93 ms |
| 1,000 | 316.70 ms | 436.15 ms | 483.56 ms |

Before the lazy lookup change, the 1,000-message p95 times were 2,817.96 ms,
3,563.38 ms and 3,346.22 ms respectively. The dual-signature case still has
little margin at the full cap on this machine. Configuration and results from
both runs are saved in [falcon-block-benchmark.json](falcon-block-benchmark.json).

### Parallel signature verification

Proposal execution and validation in both the data-shard engine and shard-zero
engine preverify message signatures in a shared worker pool. It uses at most
eight workers and leaves one of the available CPUs outside the pool. Batches
with fewer than 32 messages, machines with fewer than three available CPUs,
and thread-creation failures use the existing sequential verifier.

Preverification is bounded to 4,096 messages and 8 MiB of cryptographic inputs
per batch. Inputs above those limits continue through ordinary validation.
Registry key lookups remain on the execution thread. Workers receive immutable
Ed25519 or Falcon message-signature inputs and never access mutable state.

Only successful cryptographic checks are memoized. Each result is bound to the
algorithm/domain, complete public key, payload and signature using length-prefixed
inputs and a 256-bit BLAKE3 digest. The cache is local to a synchronous replay
scope and is discarded on return or unwind. Legacy signature-scheme rules,
message hashes, structural checks, authorization, expiry, scope, pairing,
revocation and state/trie writes still run in their original order. A missing
key, changed input or failed precheck falls back to the ordinary verifier, so
keys introduced during the same block remain supported. Control-message
custody signatures and validator certificate signatures retain their existing
verification paths.

Tests compare serial and parallel state roots, events, validation failures and
database writes for legacy and Falcon data shards and for shard-zero controls.
Trie nodes are compared after decoding their unordered child collections;
application and event records must match byte for byte. Additional cases cover
signature/key/payload substitution, domain separation, historical rules,
scope/expiry/revocation, in-block key registration and revocation, small batches,
work limits, nested scopes, unwinding and thread isolation.

For a comparison using the same release binary and workload, run the benchmark
normally and again with `HYPERSNAP_FALCON_BENCH_SERIAL=1`. That benchmark-only
setting disables speculative verification during proposal execution and
validation. Both runs retain the same processing budget and correctness checks.
The JSON run metadata records the mode and worker count.

Using the same M1 Max and release binary for both modes, the 1,000-message
comparison measured the following p95 times. All 12 cases in each mode passed
the unchanged 500 ms processing budget:

| Signatures | Serial total | Parallel total | Serial validation | Parallel validation |
| --- | ---: | ---: | ---: | ---: |
| Ed25519 | 338.18 ms | 265.93 ms | 124.07 ms | 84.68 ms |
| Falcon | 414.64 ms | 400.04 ms | 146.96 ms | 123.81 ms |
| Dual | 498.99 ms | 396.49 ms | 194.86 ms | 140.25 ms |

Total time includes proposer execution, encoding/decoding, certificate checks
and both database commits. The validation column is the independent validator's
execution stage. The Falcon validation improvement was 15.7%; the dual-signature
improvement was 28.0%. End-to-end p95 gains were 3.5% and 20.5%, respectively.
Database commit time varies between runs and remains included in the budget.
Full results for both modes are in
[falcon-block-benchmark.json](falcon-block-benchmark.json).
