# Guest API cheat sheet

Everything a handler uses is in `lee_core::program` and `lee_core::account` (`lee/state_machine/core/src/program/mod.rs`, `account.rs`).

## Entry

```rust
lee_core::actor_entrypoint!(handle_message);       // message decoded with Borsh
lee_core::actor_entrypoint!(raw handle_message);   // handler decodes it

fn handle_message(input: &ReceiveInput, message: MyMessage) -> Response { .. }
fn handle_message(input: &ReceiveInput) -> Response { .. }                    // raw form
```

A panic anywhere fails the whole transaction.

## Input

```rust
pub struct ReceiveInput {
    pub receiver: Actor,
    pub from: Option<Actor>,
    pub grants: BTreeSet<Actor>,
    pub pre_state: ActorState,
    pub message: MessageData,      // Vec<u8>
}

input.from_own_program()           // sender is an actor of the receiver's program
input.is_authorized()              // grants.contains(&receiver)
```

| Field | Value |
|---|---|
| `receiver` | the actor this run is for |
| `from` | the sending actor, at the address it presented. `None` when the transaction's author submitted the message. A collected stored message keeps its original sender. |
| `grants` | the actors whose grants this delivery carries, and which this handler may attach to its own sync messages |
| `pre_state` | the actor's state before this message; empty if never written |

## Actors and ids

```rust
Actor::new(account_id, program_account_id)
Actor::native_balance(account_id)

AccountId::for_public_pda(&program_account_id, &seed)
AccountId::from_system_program_name(&SystemProgramName::new(b"clock"))
account_id.blinded(&factor)

PdaSeed::new([u8; 32])
```

## Response

```rust
Response::keep_state()
Response::set_state(bytes)                 // anything Into<ActorState>

    .send_sync(to, &message)                    // SyncMessage, message Borsh-encoded
    .send_async(to, &message)                    // AsyncMessage, message Borsh-encoded
    .send(SyncMessage::new(to, &message).with_pda_seeds([seed]))
    .send(AsyncMessage { to, message: raw_bytes })

    .event(ProgramEvent { selector, data })

    .block_window(from..)                  // also ..to and ..
    .timestamp_window(from..)
    .try_block_window(from..to)?           // a closed range may be empty
    .try_timestamp_window(from..to)?
```

| Message | Delivered | Carries seeds | If the receiver fails |
|---|---|---|---|
| `SyncMessage` | now | yes | the whole transaction fails |
| `AsyncMessage` to a declared public actor | now | no | the whole transaction fails |
| `AsyncMessage` to one of the submitter's private actors, promoted | now | no | the whole transaction fails |
| `AsyncMessage` to any other address | stored | no | the sender is not affected |

Window bounds: the start is inclusive, the end is exclusive.

## Helpers

```rust
write_once(&pre_state, data)     // returns data; panics if the state holds something different
```

## Native token

```rust
use lee_core::native_token::{self, Message};

Message::Transfer { to, amount }        // needs is_authorized; sends Credit async
Message::Credit(amount)                 // only from the native token program
Message::ReadState                      // replies to the sender with StateReply

native_token::custody_transfer(from_pda, seed, to, amount)   // a SyncMessage with the seed attached
```

## Clock

```rust
use clock_core::{Message, Reply};

// read it, rounded to a granularity you choose, and handle the reply
let clock = clock_core::clock_actor();
Response::keep_state().send_sync(clock, &Message::ReadTimestamp { granularity: 60_000 })
// ... the reply arrives as Reply::Timestamp(ms); the reader needs actor_entrypoint!(raw ..)

// or gate on time without reading at all
Response::keep_state().timestamp_window(deadline..)
```

## Errors you can trigger

These fail the transaction. Most come from the engine (`ExecutionError`, `lee/state_machine/core/src/execution_state.rs`). `UnsignedAuthority` and `DuplicateActor` are `InvalidTransaction` (`lee/state_machine/src/transaction_message.rs`), rejected before execution and reported as `LeeError::InvalidInput`. The last is a `LeeError`.

| Error | Cause |
|---|---|
| `UndeclaredActor` | a SyncMessage to an actor the transaction did not declare and cannot run |
| `UnheldGrant` | a SyncMessage attaches a grant its sender does not hold |
| `UnsignedAuthority` | an actor marked `Signer` whose account did not sign |
| `DuplicateActor` | the same actor declared twice |
| `UnmarkedPrivateSigner` | a declared private signer that no authorized witness marks |
| `UnadmittedPublicActor` | a message to a public account that does not exist and came with no evidence |
| `TransitionInputMismatch` | a handler's proof was made for a different input |
| `BoundaryMismatch`, `CrossMessageMismatch` | the public side did not do what the proof assumed |
| `LoaderOutsidePublicExecution` | a message to the program loader inside a private transaction |
| `EmptyValidityWindowIntersection` | two handlers' validity windows do not overlap. A caller sees it as `LeeError::OutOfValidityWindow` |
| `UnboundAsyncDestination` | an AsyncMessage **from a public actor** to an address with no recovery binding, which includes any undeclared public account. Raised at settlement, so it is a `LeeError` (`lee/state_machine/src/error.rs`), not an `ExecutionError` |

## Testing

A handler is a function. Build a `ReceiveInput` and call it:

```rust
let input = ReceiveInput {
    receiver: Actor::new(account, PROGRAM),
    from: None,
    grants: BTreeSet::from([Actor::new(account, PROGRAM)]),
    pre_state: ActorState::from(state_bytes),
    message: borsh::to_vec(&message).unwrap(),
};
let transition = handle_message(&input, message).into_transition(input);
assert_eq!(transition.response.post_state, Some(expected));
assert_eq!(transition.response.sync_messages, vec![..]);
```
