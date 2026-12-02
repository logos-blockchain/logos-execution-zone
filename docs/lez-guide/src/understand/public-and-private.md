# Public and private, in plain terms

Every account on LEZ is one or the other, chosen when it is created. The difference is not what a program can do with it. The difference is what everyone else can see.

## A public account

Its contents are on chain in the clear, readable by anyone, forever. Its balance, every program's state on it, its nonce. Reading one is a query:

```
wallet account get --scope all --account-id Public/<id>
```

Transactions touching it are executed by the sequencer and land in one block. The fee is charged per transaction rather than per account: a user public transaction declares its fee, and a privacy-preserving one pays from a reserve proven inside itself or through a public signer's declaration ([Fees, today](../build/transactions.md#fees-today)). Omitting either is rejected, with `MissingFeeDeclaration` or `MissingPrivateFee`.

## A private account

The chain does not hold its contents. It holds a commitment, which is a hash, and an encrypted note that only the owner's keys can open.

Nobody can read it, including the sequencer. That has a consequence people find surprising: you cannot read it either, not directly. Your wallet has to scan the chain for notes it can decrypt and build a local picture. That is what this does:

```
wallet account sync-private
wallet account get --scope all --account-id Private/<id>
```

Run them the other way round and the account looks uninitialized, because the wallet has not looked yet ([Reading the chain](../use/reading-the-chain.md#a-private-account)).

Transactions touching a private account are executed on your own machine and proved there. The sequencer verifies the proof without learning what it proved.

## What a private transaction still shows

Private does not mean invisible. [What a private transaction reveals](../privacy/what-leaks.md) is the exhaustive version, field by field; this is the summary.

| Hidden | Published |
|---|---|
| the contents of a private account | that a transaction happened, and when |
| the ids of private accounts, unless a sender presents canonically or a payer is handed a canonical address | every effect on a public account, in full: amounts, recipients, the lot |
| which accounts a private transaction touched | the number of private actions, which is accounts touched plus one for each stored message collected or claimed, padded to seven ([Private actions](../privacy/what-leaks.md#private-actions)) |
| the inputs and responses of private handlers | which programs ran, unless proven [undisclosed](../build/programs.md#program-identity-in-a-private-transaction), which is not the default |
| messages between private actors delivered inside the transaction | the validity window the handler set |
| events emitted by private handlers, which are dropped entirely | a stored message's destination binding, so it can be collected |
| how much work the proof covered | the fee reserve, a public amount priced from that work, so it bounds it |
| | the refund account, if the transaction names a public one rather than the payer's blinded alias ([`--refund-to`](../use/wallet-setup.md#the-commands)) |

Effects on public accounts are the largest source of leaks in practice: if a private transaction pays a public address, the amount and the recipient are public, and the designs in the catalog are mostly about managing that. A private action's nullifier, commitment and note carry no account id and cannot be linked to an account or to each other, and the wallet blinds every private sender with a fresh factor per message.

Outside the transaction itself: timing, how a transaction correlates with others, who submitted it at the network level, and any pseudonym reused twice.

## What follows from the model

These limits are structural; no implementation work removes them.

Nobody can make a private actor act. Advancing a private account needs a proof, and only the owner can produce one. A program cannot reach into a private account on a schedule, on a trigger, or on anyone else's transaction.

A message to a stranger's private actor must be stored rather than delivered. The sender cannot run the recipient's handler, so the message waits on chain until the owner collects it, in their own transaction, with their own proof. If the recipient never collects it, nothing returns ([A stored message cannot bounce](../privacy/limits.md#a-stored-message-cannot-bounce)).

One transaction can collect several stored messages: one as its root, the rest as claims queued ahead of it. The reference wallet claims only native credits, at most four per send, so a proof clears up to five credits, and any other kind of message still costs a proof of its own.

Events from private handlers are dropped, so if anything off chain must learn a fact, a public actor has to announce it.

## The mistake to avoid

"Is this program private?" is not a question with an answer. The same program serves both kinds of account, so privacy is decided per transaction, by which accounts it touches, and by the client that builds it.

A design can hold all its state privately and still leak everything through its shape. The common failure is deriving an address deterministically from a value that some specific party already knows, then treating the address as private. The issuer of a credential knows which accounts it issued to. The organizer of a vote knows the option keys they published. In both cases a deterministic derivation turns "private" into "readable by exactly the party the design was hiding from", and the catalog works through several of these, including designs that do not work and why.
