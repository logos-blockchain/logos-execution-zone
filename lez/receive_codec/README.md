# LEZ Code

Experimental public receive identifier for LEZ.

Status: reference implementation, pending upstream agreement.
Not an adopted ecosystem standard.

## Version 0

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

## Bridge interoperability

The optional bridge feature converts between LEZ Code and
existing DepositMetadata without changing its serialization.

Legacy bridge metadata carries no network identifier.
Conversion into LEZ Code requires an explicit network context.

## Scope

Public account identities only.
No private keys, signing, RPC calls or consensus changes.

## Open design questions

- Execution-zone binding.
- Receive identity semantics after signing-key rotation.
- Final wire format and crate ownership.
- Integration into CLI, FFI and wallet modules.

The experimental format must not be treated as a production
interoperability guarantee until these questions are resolved.

## Validation

cargo test -p receive_codec --lib
cargo test -p receive_codec --features bridge --lib
