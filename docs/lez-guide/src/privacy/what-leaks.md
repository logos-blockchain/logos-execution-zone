# What a private transaction reveals

A private transaction hides what happens inside private actors. It does not hide everything. Each section below is a published part of a private transaction, from `ProvenExecution` (`lee/state_machine/core/src/circuit_io.rs`) or the message around it, and what an observer learns from it.

## The boundary

The boundary is the list of messages that crossed between private and public actors. Every entry is in the clear. For each crossing an observer sees:

- the destination actor;
- the sender, at the address it presented;
- the full message bytes;
- the grants and PDA seeds that came with it.

This is the main leak, and it is by design: the sequencer has to run the public handler, so it has to see the message.

What you control is the sender address. A private sender can present a blinded address. The public side then sees a pseudonym, not the account.

Rule of thumb: anything a private actor says to a public actor is public. Only who said it can be hidden.

## The public context

Published in full: the public actors the transaction declares, the accounts it authorizes, which AsyncMessages it asked to deliver in the transaction, and the presented private actors whose grants a public root holds. An observer learns which public actors a private transaction was prepared to touch, even if some were never reached.

## The public root

If the root message targets a public actor, it is published. If it targets a private actor, it is not.

## Private actions

For each private account the transaction touched, one entry:

- a nullifier, which marks an old version as spent;
- a commitment to the new version;
- an encrypted note with the new contents.

None of the three names an account or links to earlier entries. Each action also carries the commitment-tree root it was proven against, which shows roughly when the proof was built.

The reference wallet pads every private transaction up to seven private actions and every note to at least 512 bytes (`lez/wallet/src/account_manager.rs`); a note for a larger account ships at its own length. For transactions it builds, an observer cannot tell one private account from six. Eight is the zone's hard cap (`MAX_PRIVATE_ACTIONS` in `lez/programs/fee/core/src/market.rs`, enforced in `lez/chain_state/src/classify.rs`), so a count of eight is the only one that shows as itself. The count covers more than the accounts touched: a message being collected, any pending credits the wallet claimed alongside, and a fee payer brought in from outside the transaction.

## Sealed async messages

A stored message sent by a private actor is published as a commitment and an encrypted note. Sender, destination and contents are hidden. An observer learns that this transaction sent a sealed message, and its padded size.

## Clear publications

A durable async message from a private actor is published sealed or in the clear, at the sender's choice; one from a public actor is always in the clear. A private sender that publishes in the clear can pay a certified address without holding the recipient's viewing keys, and pays for it by publishing the body in full: destination, contents, and `from` as the sender presented it. The reference wallet presents a fresh blinded alias there, so the sender's canonical address stays hidden. The alias is fresh per message except for the fee payer, which keeps one alias per transaction: a sender that also pays the fee shows the same alias as the fee payment, so the two are linked. Settlement only requires that the destination is bound, on chain or by a recovery binding in the same transaction (`lee/state_machine/src/validated_state_diff/mod.rs`).

There is no CLI flag or FFI call for it, and the wallet never picks clear on its own: `async_destinations` only seals or adds recovery bindings. A library caller requests it, through `NativeTokenTransfer::transfer_clear` or by listing the message in `AsyncDelivery::clear_messages` (`lez/wallet/src/lib.rs`).

When a public account pays a private one, everyone sees the amount and the destination address. A fresh blinded address does not identify the recipient, but every payment to it is linked.

## Recovery bindings

A newly registered receive address is published with its encrypted note. An observer learns that an address was registered, and by which transaction.

## Validity windows

Published. A tight window narrows down when the transaction was built and can hint at what it does (a deadline, a vote period).

## Program claims

A disclosed claim names the program and its image. An undisclosed claim only says "some immutable program", but a private actor that messages a public one still shows its program as the sender's. See [Program identity](../build/programs.md#program-identity-in-a-private-transaction).

## Signatures and nonces

If a public account in the transaction is authorized by signature, its id and nonce are published. That account is then linked to everything else the transaction shows.

## What is not published

- The contents and ids of private accounts.
- Messages between private actors that were delivered inside the transaction.
- The inputs and responses of private handlers.
- Events emitted by private handlers. They are dropped.

## Metadata outside the transaction

- Timing. When a transaction lands, and how it correlates with others.
- Network. Who submitted it, unless the user takes care.
- Patterns. A pseudonym used twice is linkable to itself.
- Fees. A private transaction pays either through a reserve proven inside itself, which crosses to the fee inbox, or through a fee declaration by one of its public signers, which links that signer to the transaction as any signature does (`lez/chain_state/src/classify.rs`). The reserve amount is public, and the payer rides that crossing as its sender, so it is presented the same way any other boundary sender is: blinded by default, canonical if the prover chooses. The reserve is an upper bound rather than the fee, since a surplus is refunded ([Private fees](../build/transactions.md#private-fees)). The refund target is published: by default the payer's blinded alias, or a public account the prover names (`--refund-to` in the wallet), which links that account to the transaction.

## Worked example: a private voter

Dana holds a ballot in a private actor and votes in a public election.

| Field | What an observer sees |
|---|---|
| Boundary | one message to the public tally: `Vote { proposal: 7, choice: Yes }`, from a blinded address of the voting program |
| Private actions | seven entries that name no account |
| Program claim | the voting program, disclosed |
| Signatures | none |

They learn that a valid ballot voted Yes on proposal 7. They do not learn that it was Dana's.

## Worked example: a public salary to a private employee

A public company account sends a native credit of 3,000 to an employee's address as an async message.

| Field | What an observer sees |
|---|---|
| The public transaction | the company's account, the amount, the destination address |
| The publication | the same, stored |
| Later, a private transaction | seven entries that name no account; only timing ties it to the publication |

They learn that the company paid 3,000 to an address. They do not learn who owns the address, or when or whether it was collected. To hide the amount too, the company pays from a private account, which seals the message.
