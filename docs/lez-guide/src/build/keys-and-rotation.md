# Keys, nonces and rotation

The wallet does not keep one key for a public account: every transaction it signs names a fresh key for the account's next nonce, and the chain tracks only the current one. Per-nonce rotation came with [bunker mode](https://github.com/logos-blockchain/logos-execution-zone/pull/1135). Since the wallet never signs twice with one key, a public key it has revealed on chain is already retired and no longer controls the account.

## What a public account is

You hold one 32-byte secret, and the wallet derives a key pair per nonce from it.

The account id is fixed for life, derived from the nonce-0 key alone:

```text
id = SHA256(prefix ‖ key type ‖ commitment of the nonce-0 key)
```

That is `AccountId::for_initial_key` (`lee/state_machine/core/src/account.rs`). Every stored key names its scheme by a type byte, which the id hashes without interpreting. The byte's values are a `KeyType` (`lee/signature_schemes/src/lib.rs`): the list is append-only and holds `Schnorr` and `Wots`, so more schemes can be added later.

## Key types

A new account's initial key, public or private, is a WOTS+ key (`lee/signature_schemes/src/wots.rs`): a hash-based one-time signature, from FIPS 205 at the parameters of SLH-DSA-SHA2-128f, at the leaves of a Merkle tree of height 2. Each rotation count's key is one such tree, so it holds 4 one-time keys. The account stores the tree's 32-byte public key as is, and a signature is 609 bytes: the leaf index, a randomizer, the one-time signature and the 2-node path to the root (`lee/signature_schemes/src/wots/SPEC.md`).

A `Schnorr` (BIP-340) key is stored as a hash of its public key, which appears only beside a signature (`lee/signature_schemes/src/schnorr.rs`). Its signature is 96 bytes with the public key, so a WOTS+ signer adds 513 bytes to a public transaction and to its storage fee.

An account keeps its key type from one rotation to the next unless a transaction changes it: `--next-key-type wots` or `--next-key-type schnorr` sets the type every signer of a command rotates to, including the accounts a manual rotation names.

### One-time keys

A WOTS+ leaf must never sign two different messages. Signing is deterministic, so re-sending the same signed transaction is always safe; signing different content at the same rotation count takes the tree's next leaf. The wallet records, per account and rotation count, how many leaves it has used, in `storage.leaves` beside its storage, and saves the record before a transaction leaves the wallet:

- a dry run, or a transaction built only to measure its size, uses no leaf
- signing again at a rotation count a transaction was already sent at asks for confirmation first
- once a count's 4 leaves are used, the wallet refuses to sign at it until a transaction is included and the count advances, or until a [manual rotation](#rotating-a-key-manually) replaces the key
- an imported or restored account takes leaves from the last one down at its current count, since another wallet may have used the first ones

Two wallets signing for one account at the same count can still pick the same leaf; use one wallet per account.

Because the id commits to the first key and nothing else, rotation changes what signs without changing where you are.

## Where the current key lives

In an actor state. The `signature` system program holds each account's current key type, a commitment to its signing key, and a rotation count: the number of times the key has been set (`lee/state_machine/core/src/signing_key.rs`). Every signed transaction and every `SetKey` adds one, so the count equals the nonce until a manual rotation. Only that program writes the record. For a public account it does so only on a `SetKey` message, and its handler is native, run by the state machine rather than a guest (`lee/state_machine/src/signature/program.rs`); a private account's record is written in the proof ([Private accounts](#private-accounts)).

So "what key does this account use now" is a state read, not something you can compute from the id.

## Watching it happen

`--scope all` prints the signature program's record alongside the balance, captured on a local devnet:

```
$ wallet account get --scope all --account-id Public/Ba2756x4...
Balance 9999944009032, nonce 9
Record of program 4bfm5whUyngutaHD2uj1kwa6PWtKK6U7URfwq3vHypry
00e927d53f9453e95c048342959d29e116b739e9d263f686a9aecbb9f3bfe00d5d09000000000000000000000000000000
```

Send one transaction from it:

```
$ wallet auth-transfer send --from Public/Ba2756x4... --to alice --amount 1
Transaction hash is 34bbded2aa32730d4f8b9f84a383c52b5537c5529829f1da1893f3dbb96eb8fd
Transaction is included in block 590
```

Then read it again:

```
$ wallet account get --scope all --account-id Public/Ba2756x4...
Balance 9999944004599, nonce 10
Record of program 4bfm5whUyngutaHD2uj1kwa6PWtKK6U7URfwq3vHypry
005cf79f6021860f8401a84798f0398260c28b4e71647b3dd38a64a24727427a0d0a000000000000000000000000000000
```

The nonce went from 9 to 10, the key changed from `00e927d5…` to `005cf79f…` and the rotation count, the record's last 16 bytes, from 9 to 10, while the account id did not move. The next signature is checked against that record, held by the signature program `4bfm5whU…`, so rotation needs no announcement: it is a message like any other. Each signer's signature actor sends itself a `SetKey` for the key the transaction committed to, and that message runs last, after everything else the transaction does, so nothing within the transaction sees the new key. It happens even when a transaction reverts after its fee is charged: the effects are dropped, but every signer's key rotates and its nonce advances.

## Private accounts

A regular private account signs too, inside its proof. Its id commits to its initial key, derived from its authorization secret key `ask` ([Derivations](../reference/derivations.md#keys)), and the signature program holds its current key and rotation count in the account's private state, so the record and every rotation stay off chain.

Signing does not hand `ask` to the prover. A [private witness](transactions.md#private-transactions) that authorizes carries the nullifier secret key, a signature and the account's next key (`PrivateAuthorization`, `lee/state_machine/core/src/circuit_io.rs`). For each such witness the executor sends the account's signature actor one `Authorize` message, after the root call and the fee and before any other rotation. All private signers sign one digest, covering the transaction's root call and every private signer's next key in witness order (`private_authorization_digest`, `lee/state_machine/core/src/signing_key.rs`). The signature program's guest, run in the proof, checks the signature against the stored key, or against the initial key when none is stored, and stores the next key at one past the rotation count (`lez/programs/signature/core/src/lib.rs`). A wrong signature fails the proof.

A witness that only nullifies, as a recipient's does, does not sign, and its key does not rotate.

A private transaction whose public part fails still rotates its fee payer: the [fee fallback](transactions.md#private-fees) holds the payer's state after the fee and its rotation. The other private signers keep their keys.

A group's shared account is a regular account whose members derive one `ask`, so any member signs for it. Nothing checks that its next key is the one derived from `ask`, so one member can rotate it to a key the others lack.

## Rotating a key manually

`wallet account rotate-key` replaces keys without a spend, for a key that is exhausted or unsafe, such as a WOTS+ key whose 4 leaves were all used by transactions that were never included. The root call is a message to the signature program, whose guest runs in the proof. From each account's secret, a public account's key secret or a private account's `ask`, it rebuilds the account id, refuses a secret that does not own it, and sends the account's signature actor `SetKey { rotation_count, next }` (`ManualRotation`, `PrivateManualRotation`, `lez/programs/signature/core/src/lib.rs`). The prover therefore sees the secret; the reference wallet proves on the owner's machine. `SetKey` applies only at one past the stored rotation count, so it cannot be replayed (`SignatureState::after_set_key`, `lee/state_machine/core/src/signing_key.rs`). A public account's nonce does not change.

Another private account pays the fee, because paying signs with the payer's current key, the one a rotation retires. The wallet refuses a payer among the rotated accounts. The protocol accepts one: the root call's `SetKey` runs before the payer's `Authorize`, so the payer signs with the key it rotates to. Public and private accounts rotate in separate transactions, and public accounts rotated together are linked to each other on chain.

## What a transaction carries

One witness entry per public signer, in the same order as `nonces` ([Public transactions](transactions.md#public-transactions)). This public witness is signature data, unrelated to the [private witness](transactions.md#private-transactions) a private account's owner hands the prover. Each entry holds that signer's authentication data and a commitment to its next key, and every signer signs a message that covers the transaction plus all signers' next key commitments together (`lee/state_machine/src/transaction_message.rs`).

Entries pair with `nonces` positionally and carry no account id of their own, so a count that does not match the signers is refused outright, and an entry in the wrong position fails authentication rather than a name check. A signature also commits to the next key, so you cannot sign now and decide later what the account rotates to.

Signatures also cover the zone id, a hash of the zone's L1 channel id and its genesis, so the same transaction cannot be replayed on another zone ([The zone a signature is for](../integrate/wallet-sdk.md#the-zone-a-signature-is-for)).

## What this breaks

The protocol accepts a next key equal to the current one, but the wallet derives a fresh key for every nonce, which hardware holding one fixed key cannot do, so the wallet refuses Keycard accounts outright with `Keycard accounts are not supported: a Keycard key cannot rotate`.

An initial key is also how a never-used account is admitted: you pay one with `--to-initial-key`, and name one in `wallet program call` as `ik:<hex>`. An account that has transacted is addressed by its id as usual.

## Sending several transactions at once

Because each signature commits to the next key, a queue of transactions from one account is a chain, not a set. The mempool enforces that:

- one pending transaction per account and nonce, and the first one seen wins
- a transaction whose nonce is ahead of the account's is admitted only on top of a pending one, and only against the key that pending transaction commits to
- at most `mempool_max_per_account` of them, 16 by default (`lez/sequencer/core/src/config.rs`)

So build a batch in order, against the keys each step rotates to. Submitted out of order, the later ones are refused rather than queued.
