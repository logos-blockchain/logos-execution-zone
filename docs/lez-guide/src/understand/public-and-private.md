# Public and private, in plain terms

Every account on LEZ is one or the other, chosen when it is created.

## A public account

Its contents are on chain in the clear, readable by anyone. Its balance, every program's state on it, its nonce. Reading one is a query:

```
wallet account get --scope all --account-id Public/<id>
```

Transactions touching it are executed by the sequencer. The fee is charged per transaction rather than per account, and a user transaction without one is rejected, except a sequencer stake operation (`MissingFeeDeclaration` for a public one, `MissingPrivateFee` for a private one; [Private fees](../build/transactions.md#private-fees)).

## A private account

The chain does not hold its plaintext contents. It holds a commitment, which is a hash, and an encrypted note that only the owner's keys can open.

Since the chain holds no plaintext, your wallet does not read the account directly: it scans the chain for notes it can decrypt and builds a local picture:

```
wallet account sync-private
wallet account get --scope all --account-id Private/<id>
```

Run them the other way round and the account looks uninitialized, because the wallet has not looked yet ([Reading the chain](../use/reading-the-chain.md#a-private-account)).

Transactions touching a private account are executed on your own machine and proved there. The sequencer verifies the proof without learning the private information used in the proof.

## What a private transaction still shows

[What a private transaction reveals](../privacy/what-leaks.md) takes each published field of a private transaction in turn; in summary:

| Hidden | Published |
|---|---|
| the contents of a private account | that a transaction happened, and when |
| the ids of private accounts, unless a sender presents canonically or a payer is handed a canonical address | every effect on a public account, in full: amounts, recipients, the lot |
| which accounts a private transaction touched | the number of private actions, which is accounts touched plus one for each stored message collected or claimed and one for a fee payer brought in from outside, padded ([Private actions](../privacy/what-leaks.md#private-actions)) |
| the inputs and responses of private handlers | which programs ran, unless proven [undisclosed](../build/programs.md#program-identity-in-a-private-transaction), which is not the default; a private actor that messages a public one shows its program either way |
| messages between private actors delivered inside the transaction | the validity windows the handler set |
| events emitted by private handlers, which are dropped entirely | a stored message's destination binding, so it can be collected |
| how much work the proof covered | the fee reserve (or a public signer's fee declaration); the fee is priced from the transaction's size, a flat verification charge and its public execution, not from the private work |
| | the refund account, if the transaction names a public one rather than the payer's blinded alias ([`--refund-to`](../use/wallet-setup.md#the-commands)) |

Effects on public accounts are the largest source of leaks in practice: if a private transaction pays a public address, the amount and the recipient are public. A private action's nullifier, commitment and note carry no account id and do not link to an account or to each other. The wallet presents each private sender under a fresh alias per message or grant, with two exceptions: a grant over a mentioned actor whose mention names an address is presented at that address, and the fee payer's balance actor uses one alias per transaction, bound to its refund.

Outside the transaction itself: timing, how a transaction correlates with others, who submitted it at the network level, and any pseudonym reused twice.

## What follows from the model

These follow from the model, except the per-send claim limit, which is the reference wallet's.

Nobody can make a private actor act. Advancing a private account needs a proof, and only its key holders can produce one. A program cannot reach into a private account on a schedule, on a trigger, or on anyone else's transaction.

A message to a stranger's private actor must be stored rather than delivered. The sender cannot run the recipient's handler, so the message waits on chain until the owner collects it, in their own transaction, with their own proof. If the recipient never collects it, nothing goes back to the sender ([A stored message is never returned](../privacy/limits.md#a-stored-message-is-never-returned)).

One transaction can collect several stored messages; with the reference wallet, a proof clears up to five native credits, and each other message costs a proof of its own ([Collecting costs a proof](../privacy/limits.md#collecting-costs-a-proof)).

Events from private handlers are dropped, so if anything off chain must learn a fact, a public actor has to announce it.

## The mistake to avoid

"Is this program private?" is not a question with an answer. The same program can serve both kinds of account, so privacy is decided per transaction, by which accounts it touches, and by the client that builds it.

A design can hold all its state privately and still leak everything through its shape. The common failure is deriving an address deterministically from a value that some specific party already knows, then treating the address as private. The issuer of a credential knows which accounts it issued to. The organizer of a vote knows the option keys they published. In both cases a deterministic derivation turns "private" into "recognizable by exactly the party the design was hiding from".
