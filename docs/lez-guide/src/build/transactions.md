# Transactions, public and private

A transaction delivers one [root](messages.md#order-of-execution) message and runs everything that message triggers. A public transaction is signed by its accounts and executed by the sequencer. A private transaction carries a proof that the private handlers ran correctly, and the sequencer executes only the public handlers.

## Public transactions

A public transaction contains:

| Part | Content |
|---|---|
| Root | the actor to deliver to, and the message bytes |
| Declared actors | every public actor the execution may reach |
| Authorized accounts | the accounts that sign |
| Nonces and witnesses | one witness entry per public signer, in `nonces` order: its authentication data and the account's next key. See [Keys, nonces and rotation](keys-and-rotation.md) |
| Fee declaration | payer, gas limit, tip, maximum fee |
| Admission evidence | proof that a not-yet-existing account id is a real public address |

The sequencer checks the signatures and nonces, reserves the fee, runs the root and everything it triggers, and applies the result. If execution fails, or its effects would write system state a user transaction may not (the clock, the fee accounts, the bridge account other than a rise in its balance, bridge state on any account, or the system upgrader's registry), the state changes are dropped, but the payer still pays and every signer's nonce still advances. A transaction malformed before execution (a bad signature, an undeclared root) is refused instead and pays nothing.

A failed execution is charged the full gas limit, except `UnboundAsyncDestination` and a nonzero guest exit code, which pay the cycles that ran (`charged_cycles`, `lee/state_machine/src/validated_state_diff/mod.rs`); a revert for writing system state also pays only the cycles that ran. The reference wallet declares the simulated cycles plus a margin, so a revert its simulation missed, such as a validity window, pays the simulated cycles plus that margin (25% by default), and a guest panic sent with `--allow-revert` pays the configured limit. The receipt says only `success: false` and the fee, not why.

### Declaring actors

The engine runs a public handler only for an actor the transaction declared. To an undeclared actor, a SyncMessage fails the transaction; an AsyncMessage is stored for later if the address is private (or, in a privacy-preserving transaction, delivered at once when it is one of the submitter's own private actors and the submitter promotes it, [AsyncMessage](messages.md#asyncmessage)), and fails if it is public, since there is nowhere to store it.

So the builder of the transaction decides, by declaring or not, whether the destination is handled now.

### Admission

Before any public actor receives a message, its account must be admitted: shown to derive from a public key or a PDA. It passes if one of these is true:

- it already exists on chain;
- it signed the transaction;
- the transaction carries evidence for it: the public key or the program-and-seed that hashes to its id;
- the sender granted a seed that derives it.

Admission stops messages from creating state at ids nobody can ever control. In practice, the first payment to a fresh public account must carry that account's public key, or the transaction reverts and the payer is still charged. The reference wallet simulates first, so it refuses to send such a transfer (`declared public but not admitted`) unless given `--allow-revert`; `--to-initial-key` attaches the key.

### Fees

A public transaction pays for execution and for the bytes it adds to the block. The fee is reserved before execution and the unused part refunded after. Exempt shapes: genesis transactions, sequencer injections with an empty witness set, meaning bridge deposits and system upgrades, and sequencer-stake operations. The clock and fee-distribution transactions are stripped before classification and never pay. Any other user transaction that omits its fee is rejected, with `MissingFeeDeclaration` for a public one and `MissingPrivateFee` for a private one.

## Private transactions

A private transaction involves at least one private account. Its public part is:

| Part | Content |
|---|---|
| Proof | one receipt of the privacy circuit |
| Private actions | per private account touched: a nullifier, a new commitment, an encrypted note |
| Boundary | the messages that crossed between private and public actors, in order |
| Async messages | stored messages sent by private actors, each sealed to its recipient or published in the clear |
| Recovery bindings | newly registered receive addresses |
| Public root | the root message, if it targets a public actor |
| Validity windows | the intersection of its private handlers' windows; public handlers' are checked at settlement |
| Program claims | which program images the proof relied on |
| Proven fee | the fee's tip, refund target and, when the payer's pre-state covers the fee alone, fallback, when the proof pays the fee |

It may also carry signatures, when a public account in it must be authorized, and a signer can then pay through a fee declaration in place of the proven fee ([Private fees](#private-fees)).

### Three runs of one engine

The same execution engine runs three times:

1. Dry run, on the user's machine. All handlers run, public and private, and the wallet learns which messages will cross from public to private.
2. Private part, on the user's machine and inside the circuit. Only private handlers run; each message that crosses to the public side is written to the boundary instead of being executed.
3. Public part, on the sequencer. Only public handlers run; each time a message crosses, the sequencer compares it with the next boundary entry, and a mismatch fails the transaction.

The two halves check each other:

- A message from private to public is a demand. The proof says "my handler sent exactly this", and the sequencer carries it out.
- A message from public to private is an assumption. The proof says "I assumed the public side would send exactly this", and the sequencer confirms it did.

A demand runs against live state, so transactions prepared against the same public balance compose at settlement: `two_deshielded_transfers_to_one_recipient_compose_at_settlement` in `lee/state_machine/src/state/tests/privacy_preserving.rs` prepares two against a recipient balance of 400 and settles the first against 400 and the second against 437.

The dry run meters the public part against `DEFAULT_PUBLIC_CYCLE_BUDGET` (32M cycles), but settlement allows at most `MAX_GAS_EXEC` (10M), so a public part between the two passes the dry run and fails at settlement out of gas, charged or dropped as any failure is ([What the handler returns](messages.md#what-the-handler-returns)).

### An example

Alice pays 10 from her private balance to Bob's public balance.

1. Root: `Transfer { to: bob, amount: 10 }` to `(alice_private, native)`. This actor is private, so the root is not published.
2. In the proof: Alice's handler debits her and sends `Credit(10)` to `(bob, native)` as an async message. Bob's actor is public and declared, so the message crosses.
3. Boundary: one private-to-public entry holding the credit, plus the fee credit into the fee inbox ([Private fees](#private-fees)).
4. On the sequencer: the proof verifies. Bob's handler runs with `Credit(10)` from the boundary and his balance grows.

An observer sees Bob receive 10 from "some private balance actor" and a new commitment, but not Alice's account, her balance or her other activity.

### Collecting a stored message

A stored message is collected by a private transaction, as its root or as a claim ([Order of execution](messages.md#order-of-execution)). The proof shows the message is in the chain's commitment tree and spends a nullifier only the receiver can derive, so it is collected at most once ([Collecting](private-accounts.md#collecting)). Nothing crosses to the public side unless the handler sends something there.

### Proving cost

The user's machine produces one inner proof per message delivered to a private actor, and one proof for the circuit that checks them all. Two things reduce the count:

- Public handlers are never proven; the sequencer runs them.
- The native token needs no inner proof; the circuit computes it directly.

So collecting a native credit is one proof. A token transfer between two of your own private accounts is three when the credit is delivered in the same transaction: two handler runs and the circuit.

### Private fees

A private transaction pays through a reserve proven inside itself: one native credit crossing into the fee inbox, settled at the block's base fees. The reserve is an upper bound rather than the fee: a surplus above `MIN_PRIVATE_REFUND` is refunded to the proof's refund target, or else to the payer's bound alias, and a smaller or unrefundable one is kept as tip (`lez/chain_state/src/apply.rs`). A refund to the payer's alias is a stored credit, collected like any other ([Collecting](private-accounts.md#collecting)); a refund target is a public account and is credited at once. A private transaction with a public signer can instead pay through that signer's fee declaration, as a public one does (`lez/chain_state/src/classify.rs`). Use `--dry-run` on a wallet command to price one before sending.

## Choosing the form

You do not choose it in the program. The wallet builds a public transaction when every account involved is public, and a private one otherwise. A program written with AsyncMessages for payouts and SyncMessages for atomic steps works in both without changes.
