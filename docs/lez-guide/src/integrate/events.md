# Events

An event is how a program tells the outside world that something happened, without putting it in state.

## Emitting

```rust
pub struct ProgramEvent {
    /// Selector bytes allowing to distinguish event type. By convention, the
    /// first 8 bytes of `sha256("<program>::<EventName>")`.
    pub selector: [u8; 8],
    /// The arbitrary event-data emitted in the program output.
    pub data: Vec<u8>,
}
```

A handler attaches one with `Response::event(..)`. The selector lets a consumer filter by event type without decoding the data; the record's `program_account_id` says which program emitted it.

Source: `lee/state_machine/core/src/program/mod.rs`.

## Consuming

The indexer records each event with its context:

```rust
pub struct EventRecord {
    pub block_id: BlockId,
    pub tx_index: u32,
    pub tx_hash: HashType,
    pub program_account_id: AccountId,
    pub selector: Selector,
    pub data: Vec<u8>,   // base64 over the wire
}
```

> The indexer keeps no events by default. `event_filter` defaults to keeping nothing, and a query or subscription the filter does not cover is refused as `UncoveredEventQuery` rather than answered with an empty list. Under any filter but archival, that includes one naming no program, and one naming no selector for a program declared with a selector list. The indexer warns at startup: "Configured event filter keeps no events". Set `"event_filter": "archival"` to keep everything, as the debug and docker all-in-one configurations do, or name the sources you want: `{"sources": [{"program_id": "<base58 program account id>", "selectors": ["<16 hex chars>"]}]}`, leaving out `selectors` to keep all of that program's events; an empty `selectors` list, or a program named twice, is refused at startup. Coverage is tracked per block range, so changing the filter later splits history into segments, and a ranged query is answered only if every segment it touches covers it.

Query them with `getEvents`, or stream them with `subscribeToEvents`. The two take different filters, because a live stream has no block range:

```rust
pub struct GetEventsFilter {
    pub from_block: Option<BlockId>,
    pub to_block: Option<BlockId>,
    pub tx_hash: Option<HashType>,
    pub program_account_id: Option<AccountId>,
    pub selector: Option<Selector>,
}

pub struct EventSubscriptionFilter {
    pub tx_hash: Option<HashType>,
    pub program_account_id: Option<AccountId>,
    pub selector: Option<Selector>,
}
```

Every field is optional with one exception: a `getEvents` call must carry either `tx_hash` or `from_block`, and is rejected otherwise. With `tx_hash` set, the block range fields are ignored. Filtering on `program_account_id` plus `selector` is the normal case: one program's one event type.

A ranged query is checked against the tip first, so `FromPastTip`, `ToPastTip` or `Inverted` come before anything else: on a fresh indexer, asking for blocks 0 to 2000 gives `to_block 2000 exceeds the indexed tip 0` rather than a span error. `SpanExceeded` only follows, once the range is inside the tip, if it asks for more than 1000 blocks at once. The response is separately capped at 8 MiB of estimated encoded size, past which the call fails with `EventResponseTooLarge`. A client reading history therefore pages through it in ranges.

Source: `lez/indexer/service/protocol/src/lib.rs` and `lez/indexer/service/src/service.rs`.

## The rule that shapes designs

Events emitted by a private handler are dropped. Not encrypted, not deferred: discarded. A private actor's handler runs inside a proof, and its events do not leave it. Public actors that run in the same privacy-preserving transaction keep theirs: the indexer records them like any public transaction's events.

So if an indexer or a UI has to learn that something happened, the announcement must come from a public actor. The usual shape is that the private actor sends a message to a public one, which emits the event as part of its own handling. The private side proves the fact; the public side publishes it.

See also [What you cannot do privately](../privacy/limits.md).

## What events are not

They are not state. Nothing reads them back on chain, no handler can see another actor's events, and a program cannot condition on one. If a fact needs to be enforced, it belongs in an actor's state where a handler can assert on it. Events are for observers.
