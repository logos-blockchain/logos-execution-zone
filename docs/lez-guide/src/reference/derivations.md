# Account-id derivations

All ids are 32 bytes. All hashes are SHA-256. Each derivation starts with a 32-byte domain prefix so that ids of different kinds cannot collide.

## Account ids

| Kind | Inputs after the prefix | Prefix begins | Source |
|---|---|---|---|
| Public, key-owned | the account's **nonce-0** key, double hashed with a per-key-type prefix | `/LEE/v0.3/AccountId/Public/` | `AccountId::for_initial_key`. The account rotates its key per nonce; the id commits only to the first. See [Keys, nonces and rotation](../build/keys-and-rotation.md) |
| Public PDA | program account id, seed | `/LEE/v0.2/AccountId/PDA/` | `AccountId::for_public_pda` |
| Private, regular | nullifier public key, viewing public key | `/LEE/v0.3/AccountId/Private/` | `lee/state_machine/core/src/nullifier.rs` |
| Private PDA | program account id, seed, nullifier public key, viewing public key | `/LEE/v0.3/AccountId/PrivatePDA/` | `AccountId::for_private_pda` |
| Blinded address | account id, 32-byte factor | `/LEE/v0.3/AccountId/Blinded/` | `AccountId::blinded` |
| System program | a public PDA of `system_upgrader`, whose seed hashes the name, padded to 32 bytes, after `/LEE/SystemUpgrader/v1/Name` | `/LEE/v0.2/AccountId/PDA/` | `AccountId::from_system_program_name`, `PdaSeed::for_system_program` |
| Shadow program | the image id | `/LEE/v0.3/AccountId/Shadow/` | `AccountId::for_shadow_program` |
| Immutable-program mirror | the program header's account id | `/LEE/v0.3/AccountId/ImmutMirror/` | `AccountId::for_immutable_mirror` |

The functions without a file are in `lee/state_machine/core/src/program/mod.rs`, except `AccountId::for_initial_key`, which is in `lee/state_machine/core/src/account.rs`.

## Fixed ids

| Id | Value | Meaning |
|---|---|---|
| `NATIVE_TOKEN_PROGRAM_ID` | 32 zero bytes | the native token |
| `PROGRAM_LOADER_ACCOUNT_ID` | 32 bytes of `0xFE` | the program loader |
| `SYSTEM_UPGRADER_ACCOUNT_ID` | 32 bytes of `0xFD` | `system_upgrader`, the owner every system program's id derives from |
| `CLOCK_PROGRAM_ACCOUNT_ID` | `/LEZ/ClockProgramAccount/0000000` | the clock. One account; earlier versions had three, at `0000001`, `0000010` and `0000050`, and a read now picks its own granularity instead |

## What follows from the derivations

- **A public PDA is the same for everyone.** Program and seed fix it.
- **A private PDA is per key holder.** Two groups using the same program and seed get different accounts, because their keys differ.
- **A blinded address is per factor.** One account has as many addresses as its owner cares to make, and they are unlinkable without the factors.
- **A program deployed twice has two ids**, so two disjoint families of PDAs.

## Keys

One mnemonic feeds two separate trees, which share only the BIP-39 seed. Both are hardened-only.

| Key | Derivation |
|---|---|
| seed | `mnemonic.to_seed(passphrase)`, 64 bytes |
| public tree root secret | from the seed, keyed by a master domain string |
| public tree child secret | `first32(HMAC-SHA512("/LEE-Keys/v1/Child/Public" ‖ index_be)` keyed by the **parent secret**`)`. Hardened only, and there is no chain code: the parent secret is the HMAC key |
| a public account's key | derived per nonce from that secret, so an account rotates its signing key as it is used. See [Keys and rotation](../build/keys-and-rotation.md) |
| private `ssk` | `first32(HMAC-SHA512` keyed `"LEE_seed"`, iterated 2048 times over the seed`)` |
| `ask` | `SHA256("/LEE-Keys/v1/Authorization/Secret" ‖ ssk ‖ index_be)` |
| `nsk` | `SHA256("/LEE-Keys/v1/Nullifier/Secret" ‖ ask)` |
| `npk` | `SHA256("/LEE-Keys/v1/Nullifier/Public" ‖ nsk)` |
| `vsk = (d, z)` | `HMAC-SHA512("/LEE-Keys/v1/Viewing/Secret" ‖ ssk ‖ index)` keyed `"/LEE-Keys/v1/Viewing/Seed"`, split in two |
| `vpk` | the ML-KEM-768 encapsulation key from seed `(d, z)` |

`ssk` names two different keys: the private tree's secret spending key, and the public tree's Schnorr secret key. Sources: `lee/key_protocol/src/key_management/secret_holders.rs`, `lee/key_protocol/src/key_management/key_tree/keys_public.rs`.

## Group keys

A group secret derives keys for shared accounts (`lee/key_protocol/src/key_management/group_key_holder.rs`):

| For | Derived from |
|---|---|
| a group-owned private PDA | the secret, the program's image id, the seed |
| a shared regular account | the secret, a derivation seed |

The two use different domain prefixes. Every member derives the same keys, so the same account ids.
