# System programs and the block

## The block

A block is a list of transactions. The sequencer adds two of its own at the end: the fee distribution, then the clock tick. The clock transaction must be exactly the one expected for the block's id and timestamp, or the block is invalid (`lez/chain_state/src/apply.rs`).

User transactions cannot modify the clock accounts or the fee accounts. A transaction whose result changes one of them is rejected.

## Native token

The native token is the simplest complete actor program, and worth reading in full (`lee/state_machine/core/src/native_token.rs`).

<!-- verbatim: lee/state_machine/core/src/native_token.rs -->
```rust
pub enum Message {
    Transfer { to: AccountId, amount: Balance },
    Credit(Balance),
    ReadState,
}
```

- `Transfer` needs a grant over the balance actor it debits, which the caller attaches. It debits the receiver's own balance and **sends** `Credit` to the destination as an async message.
- `Credit` is accepted only from the native token program itself.
- `ReadState` replies to the sender with a `StateReply`, a separate type rather than a variant of this one, and the reply hands back the grant the reader lent with `with_lent_grant` so the reader can act on what it read.

There is one actor per account: `Actor::native_balance(account_id)`. A program that holds funds uses `custody_transfer` with a PDA seed (see [Authorization](authorization.md)).

## Clock

The clock program is one actor at a fixed account (`lez/programs/clock`), `CLOCK_PROGRAM_ACCOUNT_ID`, holding `{ block_id, timestamp }`. The sequencer sends it `Tick` as the last transaction of every block, so every other transaction in block N sees block N-1's time.

A program reads it, and the read is rounded:

| Message | Reply | Rounded to |
|---|---|---|
| `ReadBlockId { granularity }` | `Reply::BlockId(u64)` | a multiple of `granularity` blocks |
| `ReadTimestamp { granularity }` | `Reply::Timestamp(ms)` | a multiple of `granularity` milliseconds |

Granularity replaces the three fixed clocks earlier versions shipped. With a granularity of 50 at block 57 you are told 50, which is the same coarseness the old every-50-blocks clock gave, chosen per read instead of per account.

Two constraints come with reading. Only an actor can read the clock, so a transaction whose root goes straight to it fails. And the reply arrives as a message, which means the reader needs `actor_entrypoint!(raw ..)`: the typed entrypoint would try to decode the reply as the reader's own message type.

`test_programs/guest/src/bin/cooldown.rs` is the pattern, abbreviated here to its control flow. It sends itself to the clock, recognises the reply by its sender, and only then does its work:

```rust
lee_core::actor_entrypoint!(raw handle_message);

fn handle_message(input: &ReceiveInput) -> Response {
    let clock = clock_core::clock_actor();
    if input.from != Some(clock) {
        return Response::keep_state().send_sync(
            clock,
            &clock_core::Message::ReadTimestamp { granularity: 1 },
        );
    }
    let Reply::Timestamp(now) = Reply::from_message(&input.message) else {
        panic!("Cooldown reads only the clock's timestamp");
    };
    // ... compare `now` against the stored timestamp, then record it
}
```

Checking the sender matters: `Reply::from_message` decodes without verifying who sent it, so a program that skips the `input.from` check will accept a forged reply from anything that can reach it.

**Reading costs validity.** A private transaction that read the clock stays valid only while the rounded value is still the one it read. A granularity of 1 expires almost immediately; a coarse one survives.

### Gating on time without reading

Most deadlines do not need a read at all. A response can carry a validity window, and the block being built either satisfies it or the transaction does not land. `test_programs/guest/src/bin/time_locked_transfer.rs`, in full:

<!-- verbatim: test_programs/guest/src/bin/time_locked_transfer.rs -->
```rust
lee_core::actor_entrypoint!(handle_message);

fn handle_message(
    input: &ReceiveInput,
    (amount, deadline, receiver): (u128, Timestamp, AccountId),
) -> Response {
    let payer = Actor::native_balance(input.receiver.account_id);
    Response::keep_state().timestamp_window(deadline..).send(
        SyncMessage::new(
            payer,
            &native_token::Message::Transfer {
                to: receiver,
                amount,
            },
        )
        .with_grants([payer]),
    )
}
```

Three things are worth drawing out of those eighteen lines.

It keeps no state and never learns the time. The deadline arrives in the message, and `timestamp_window(deadline..)` says the transaction is only valid from that moment on. No clock message, no assertion, no reply to wait for.

`Actor::native_balance(..)` addresses the native token program's state on an account, which is how a program moves balance: by sending to the balance actor rather than writing a number.

`.with_grants([payer])` is the program handing authority to the message it sends. Authority is scoped and passed explicitly rather than inherited from whoever signed the transaction. [Authorization](authorization.md) covers it.

**So: window or read?** A window is cheaper, needs no reply, and covers "not before" and "not after". Read the clock only when the program has to store the time or branch on it.

## Fee

The fee program holds the fee market's state and distributes each block's fees to the producer. It runs only as the sequencer's system transaction. It is a good example of the reply pattern: it asks a native balance actor for its state and continues when the reply arrives (`lez/programs/fee/src/main.rs`).

## Bridge

The bridge pays out deposits made on L1 from its custody PDA (`lez/programs/bridge/src/main.rs`). The sequencer injects one transaction per finalized deposit.

Withdrawals are not available. `wallet bridge withdraw` still exists as a command, and the program refuses it with `Withdraws are disabled in the current version of LEZ`, so value moves onto a zone and does not yet move back off it.

- The root goes to a **receipt** actor: a PDA derived from the deposit's id.
- The handler requires the receipt to be empty, writes a marker, and pays the recipient from the bridge's custody PDA.
- A second delivery of the same deposit finds the marker and fails.

The receipt actor is the standard way to make something happen exactly once.

Because of [admission](transactions.md), a deposit to an account that does not exist yet must name the recipient by public key, not by bare id.

## Sequencer stake

The stake program holds the committee's stakes and the channel configuration. Staking, unstaking and slashing all go through it, and so does changing the channel's parameters: two thirds of the accredited keys holding a standing vote for the same values replace them, and only `finality_depth` is fixed at genesis. A key's stake is released once the configuration removing it is `finality_depth` L1 blocks deep, which is L1 depth rather than a count of zone blocks, so [Finality](../integrate/finality.md) is where that number comes from.

It is also where system upgrades are approved. `system_upgrader` is the fifth builtin, the only one seeded immutable, and the root every other system program's address derives from as a PDA. Its messages are `Schedule`, `Apply`, `Cancel` and `Install`. Three of them carry committee approvals; `Apply` carries none and is instead valid only in the block it was scheduled for, which is what makes the activation height the commitment rather than the approval. The operator side is the `approve_system_change` binary and the `submitSystemApproval` and `getSystemProposals` RPCs (`lez/programs/system_upgrader`).

`getSystemProposals` reports the threshold alongside the queue, and on a fresh devnet it answers `{"threshold":2,"proposals":[]}`. That 2 is a floor, not a count: the threshold is two thirds of the committee but never fewer than two, deliberately, so a single-key committee cannot upgrade itself unilaterally. Channel params voting has no such floor, which is why a lone sequencer can change parameters but cannot approve a system change. Expect to need a second staked key to exercise this at all.

## Cross-zone messaging

Cross-zone messaging was removed. Earlier versions shipped inbox and outbox programs for messages between zones; nothing in the current tree does, so a design that assumed them needs rethinking rather than porting.

## What is not there

- No randomness beacon.
- No oracle program.
- No scheduler. Nothing runs unless a transaction delivers a message. Designs that need something to happen "at time T" rely on someone sending a transaction after T.
