# Keys, nonces and rotation

A public account does not have a key. It has a sequence of them, one per nonce, and the chain remembers only the current one. This is the part of the model most likely to surprise someone who has used a chain where an address is a public key.

## What a public account is

You hold one 32-byte secret. From it the wallet derives a key pair per nonce, so the key that signs your tenth transaction is not the key that signed your first.

The account id is fixed for life and is derived from the **nonce-0** key alone:

```text
id = SHA256(prefix ‖ SHA256(type prefix ‖ key commitment of c₀))
```

That is a double hash with a per-key-type prefix, `AccountId::for_initial_key` (`lee/state_machine/core/src/account.rs`). Only `Schnorr` is allowed as an initial key type today.

Because the id commits to the first key and nothing else, rotation changes what signs without changing where you are.

## Where the current key lives

In an actor state, like everything else. The `signature` system program holds each account's current signing key, written at settlement (`lee/state_machine/core/src/signing_key.rs`, applied in `lee/state_machine/src/state/mod.rs`). There is no guest code behind that program: it exists to own that state.

So "what key does this account use now" is a state read, not something you can compute from the id.

## What a transaction carries

One witness entry per public signer, in the same order as `nonces`. Each entry holds that signer's authentication data **and its next key**, and every signer signs a message that covers the transaction plus all signers' next keys together (`lee/state_machine/src/transaction_message.rs`).

Two consequences worth knowing. An entry out of order, or for an account not in `nonces`, is refused. And a signature commits to the next key, so you cannot sign a transaction now and decide later what the account rotates to.

Signatures also cover the zone id, so the same transaction cannot be replayed on another chain. See [Transactions](transactions.md).

## What this breaks

Hardware that holds one fixed key cannot take part. A Keycard cannot derive the next key, so Keycard accounts are refused outright with `Keycard accounts are not supported: a Keycard key cannot rotate`. [Using a Keycard](../use/keycard.md) explains the state of that.

An initial key is also how a never-used account is admitted: you pay one with `--to-initial-key`, and the wallet's actor grammar accepts `ik:<hex>` for the same reason. An account that has transacted is addressed by its id as usual.

## Sending several transactions at once

Because each signature commits to the next key, a queue of transactions from one account is a chain, not a set. The mempool enforces that:

- one pending transaction per account and nonce, and the first one seen wins
- a transaction whose nonce is ahead of the account's is admitted only on top of a pending one, and only against the key that pending transaction commits to
- at most `mempool_max_per_account` of them, 16 by default (`lez/sequencer/core/src/config.rs`)

So building a batch means building it in order against the keys each step rotates to. Submit them out of order and the later ones are refused rather than queued.
