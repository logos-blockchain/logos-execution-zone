# LEZ Code

Experimental receive identifiers for LEZ.

Status: reference implementation, pending upstream agreement.
Not an adopted ecosystem standard.

Public v0 reference: [LEZ #1208](https://github.com/logos-blockchain/logos-execution-zone/pull/1208),
[Core #91](https://github.com/logos-blockchain/logos-execution-zone-module/pull/91) and
[design discussion #1197](https://github.com/logos-blockchain/logos-execution-zone/issues/1197).
Private v1 is a separate stacked extension; public code and existing PRs remain valid.

## Version 0 (public)

- Encoding: Bech32m (BIP-350).
- Mainnet HRP: lez.
- Testnet HRP: tlez.
- Canonical representation: lowercase ASCII.
- Payload length: 34 bytes.

| Offset | Length | Meaning |
| --- | --- | --- |
| 0 | 1 | Format version (0x00) |
| 1 | 1 | Key type (0x00, Schnorr) |
| 2 | 32 | Initial signing-key commitment |

Account IDs are derived through AccountId::for_initial_key.

The decoder requires an explicit expected network and rejects
unsupported versions, key types, invalid checksums, malformed
payloads and noncanonical representations.

## Version 1 candidate (regular private)

The candidate is additive: no change to public v0 or bridge metadata.
The text representation is the case-sensitive ASCII prefix `lezp:` plus
canonical, unpadded RFC 4648 Base64url. The binary envelope is 1266 bytes;
the full text is exactly 1693 characters. The suite and prefix are draft
assignments, not adopted protocol values.

| Offset | Length | Meaning |
| --- | --- | --- |
| 0 | 1 | Format version (0x01) |
| 1 | 1 | Regular private NPK + ML-KEM-768 VPK suite (0x01) |
| 2 | 32 | Post-genesis LEZ ZoneId |
| 34 | 32 | Nullifier public key (NPK) |
| 66 | 1184 | ML-KEM-768 viewing public key (VPK) |
| 1250 | 16 | First 16 bytes of SHA-256 over checksum domain and previous bytes |

The checksum domain is ASCII `LEZ/PrivateReceive/v1` followed by a NUL byte.
The review fingerprint uses the same body, but a separate ASCII domain
`LEZ/PrivateReceive/Review/v1` followed by a NUL byte, and the first 16 bytes
of SHA-256. Only compare the full fingerprint through a trusted independent
channel when verifying identity; a checksum or fingerprint alone cannot
authenticate a recipient. Mixed structurally valid keys can derive an account
no recipient controls. A wallet must export from its verified owned regular
account record and must never interpret a private code as a public one.

Use `private::PrivateReceiveCode::from_account` with the expected account ID
and its public keys. The regular account ID is derived by the existing
`AccountId::for_regular_private_account` helper, not a new derivation.
`private::PrivateReceiveCode::decode` requires the expected ZoneId independently
of the input. It rejects noncanonical/malformed encodings, wrong checksum,
version, suite, zone and invalid viewing keys. The fallible pinned ML-KEM
decoder checks the canonical modulus representation before encoding or
returning a decoded key. Use the public `validate_viewing_public_key` helper
for explicit legacy key-pair entry too. The codec itself is offline and
does not check wallet ownership, network availability, or current chain state.

The authoritative expected domain is the protocol's post-genesis ZoneId.
Network labels are selected deployment metadata, not a second invented
protocol ID. Callers must obtain trusted zone context, match it against the
current online sequencer, refuse pre-genesis/channel IDs and refuse automatic
repinning following reset. The current protocol derives ZoneId from channel
ID and genesis hash; identical cloned genesis inputs have identical ZoneIds.
This format does not attempt to distinguish forks or exact clones that the
protocol does not distinguish.

Only public receive key material is carried. Do not expose wallet secrets,
request metadata or private receive codes to unnecessary services. Prefer
copy/paste or a QR of the exact same text; no resolver, mandatory registry,
Storage dependency or alternative QR encoding is part of this candidate.

Golden vector: `tests/vectors/private-v1.txt` contains three lines: code,
32-byte account ID in lowercase hex, 16-byte review fingerprint in lowercase
hex. Synthetic inputs: ZoneId 0x22 repeated 32 times, NPK 0x09 repeated 32
times, VPK from the pinned ML-KEM-768 test seed 0x03 repeated 64 times. The
public key is only a fixture, not a usable receiving identity. The envelope,
checksum, account ID and fingerprint were independently composed using Python
from the public fixture bytes for cross-implementation verification.

## CLI and native FFI

Existing public `receive-code encode` / `decode` commands and public FFI
symbols retain their exact formats and ABI. Both public and private CLI
codec operations run offline before loading wallet configuration or storage.

For private encode, provide the independently known regular account ID
and trusted post-genesis ZoneId; stdin is exactly two public-key hex lines
(NPK 64 characters, VPK 2368 characters). For inspection, stdin is the code.
Do not pass private receive material in command-line arguments or unnecessary
logs. A single terminal line ending is accepted as presentation whitespace.

```text
wallet receive-code encode-private --zone <64-zone-hex> --account-id <existing-base58-id> < public-receive-keys.txt
wallet receive-code decode-private --zone <64-zone-hex> < private-code.txt
```

Encoding prints the code, derived regular account ID, zone and recipient
fingerprint. Inspection prints the latter three without echoing the input
code or raw receive keys. This is an offline codec interface, not proof of
account ownership or a wallet export workflow. The application exporting
receive material must obtain the keys from its verified owned account.

Native access is additive:
- `wallet_ffi_encode_private_receive_code`: explicit zone, independently
  known account ID, NPK and bounded VPK bytes. Returns a canonical C string
  released with `primitives_ffi_free_cstring`.
- `wallet_ffi_decode_private_receive_code`: explicit expected zone, bounded
  code bytes and caller-owned `FfiPrivateReceiveCode` output. The fixed-size
  struct holds zone, derived ID, NPK, VPK and fingerprint. No allocation
  ownership passes to the caller; output is written only on success.
- Null pointers and incorrect lengths are rejected before slice construction.
  No pointer can prove arbitrary C memory validity: the caller must meet
  documented pointer validity, lifetime, alignment and non-overlap contracts.
  Invalid key and account ID return existing typed FFI errors; wrong zone or
  malformed code returns invalid argument. Neither function touches a wallet,
  network, signing path or transaction journal.

The native codec API is distinct from the existing foreign-private
transaction FFI identity ABI. The latter's raw pointer/identity checking
needs independent hardening before untrusted data is forwarded. Use the
validated and exact derived identity returned from the new decode API,
never an independently supplied contradictory account ID. A live wallet
must check trusted zone freshness and bind its reviewed payment intent
before actual Send integration.

## Bridge interoperability

The optional bridge feature converts between LEZ Code and
existing DepositMetadata without changing its serialization.

Legacy bridge metadata carries no network identifier.
Conversion into LEZ Code requires an explicit network context.

## Scope

Public v0 and regular-private v1 candidate receive codes only.
No private secret keys, signing, RPC calls, private PDA/shared code support,
or consensus changes. The bridge conversion remains public-only.

## Open design questions

- Public v0 execution-zone binding; private v1 uses post-genesis protocol ZoneId, subject to upstream agreement.
- Receive identity semantics after signing-key rotation.
- Final wire format and crate ownership.
- Private v1 wallet module integration, official dependency adoption and live acceptance.
- Single QR practical scanning and review/draft authorization binding.

The experimental format must not be treated as a production
interoperability guarantee until these questions are resolved.

## Validation

cargo test -p receive_codec --lib
cargo test -p receive_codec --features bridge --lib

After building the wallet and core_ffi native library (on supported hosts),
run the external CLI and C contract smoke tests with the synthetic fixture.
For example on macOS:

```sh
python3 lez/wallet/tests/private_receive_code_cli.py target/debug/wallet
clang -std=c11 -I lez/core_ffi lez/core_ffi/tests/private_receive_code.c \
  -L target/debug -lcore_ffi -Wl,-rpath,"$(pwd)/target/debug" -o /tmp/lez-private-code-c-test
/tmp/lez-private-code-c-test lez/receive_codec/tests/vectors/private-v1.txt
```

Use the pinned Rapidsnark dependency already available in the normal LEZ
build environment; the offline codec itself does not depend on proving.
