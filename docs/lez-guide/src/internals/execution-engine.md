# The execution engine

One engine runs every transaction. The sequencer uses it directly for a public transaction; a prover uses the same code inside the circuit for a private one. Either way the program receives the same input: `ReceiveInput` has no field that says which case it is in.

`a_generated_call_graph_runs_the_same_whole_and_split` generates a call graph and asserts it produces the same result run whole and run split across the boundary (`lee/state_machine/core/src/execution_state/tests.rs`).

Source: `lee/state_machine/core/src/execution_state.rs`, about 1,700 lines, with settlement in `lee/state_machine/src/validated_state_diff/mod.rs`, the public execution environment in `lee/state_machine/src/validated_state_diff/public_backend.rs`, and the RISC Zero executor wrapper that runs one handler in `lee/state_machine/src/program/mod.rs`.

## The shapes

```rust
pub enum TransactionEntry<R>      // the root: a sync message, or a consumed async one
pub struct PublicExecutionContext // actors, authorized accounts, promotions, private signers
pub struct WholeExecution<'w>     // a transaction with both halves
pub struct PrivatePart<'w>        // the half that runs under proof
pub struct PublicPart             // the half the sequencer runs
pub struct Delivery<S>            // one message on its way to one actor
pub enum BoundaryStep             // a crossing between the halves
pub enum Placement                // whether an actor is public or private
pub struct TransitionView<'e>     // one handler invocation, as the engine sees it
```

A transaction is not "public" or "private" as a whole; it is a sequence of segments on either side of a boundary (`WholeExecution`), and the engine tracks which half it is in.

## Delivery order

A work stack, processed depth first, in the order [Order of execution](../build/messages.md#order-of-execution) gives.

A test states the async ordering: `a_parents_async_messages_precede_its_childrens_and_never_run_their_recipients`. A parent's async messages come before its children's, and an async message does not run its recipient inside the sending transaction. The companion on the private side is `a_promoted_private_async_message_keeps_its_own_presentation_and_crosses_after_the_calls`: async crosses the boundary after the calls, not with them.

For program authors, this means a handler that sends two messages cannot assume they interleave. The first subtree finishes entirely first, and `a_failing_descendant_of_c1_stops_the_transaction_before_c2` asserts the consequence: a failure deep inside the first subtree stops the transaction before the second message is ever delivered.

Re-entry works by staging. If a handler is invoked again inside the same transaction, it sees the state the earlier invocation left, not the state the transaction started with.

## No depth cap

The engine puts no bound on how deep the message tree may go, and no bound on fan-out.

What bounds a transaction instead:

| Execution | Bound |
|---|---|
| Public | the transaction's declared `gas_limit`, at most `MAX_GAS_EXEC` (10M cycles, also the cap on a whole block), shared across every transition in the transaction |
| Private | prover time for the private part; the public part is metered at settlement, against its declared `gas_limit` less the proof's verification cost when a public signer pays the fee, otherwise against what the block has left of `MAX_GAS_EXEC` and no more than the fee reserve pays for past the tip. The sequencer's RPC and gossip validation also refuse a submitted private transaction whose boundary (or fee fallback boundary) has more than `MAX_BOUNDARY_STEPS` (1024) steps, which bounds the messages that cross between the halves |

`a_long_self_send_chain_completes_in_every_part` builds a chain of 128 self-sends on a public actor and asserts all 129 invocations run both whole and in the public part of the split run, and `a_long_self_send_chain_fits_the_public_budget` (`lee/state_machine/src/state/tests/chained_calls.rs`) asserts a root plus 64 self-sends fits LEE's default public budget, `DEFAULT_PUBLIC_CYCLE_BUDGET` (32M cycles), which is larger than the 10M a LEZ transaction may declare. The budget is the bound, not a depth counter. `transitions_share_one_budget` (`lee/state_machine/src/validated_state_diff/tests.rs`) confirms the budget is shared across every transition rather than granted per handler.

The missing cap is one of the [limits that are missing](../reference/constants.md#limits-that-are-missing), and may be closed before release.

## The boundary

When execution crosses between public and private, the engine records a `BoundaryStep`. Each crossing carries a message whose sender and recipient are `Actor`s, and an `Actor` is `{ account_id, program_account_id }`.

That second field is the one with privacy consequences. Blinding a sender replaces the account id and leaves the program account id in the clear, so a boundary crossing always reveals which program was on the private side. [Programs, deployment and identity](../build/programs.md) covers what that means for an undisclosed claim, and it is the reason an undisclosed program's identity survives only a transaction that never crosses the boundary.

The engine also predicts the messages that will cross, and the circuit checks the prediction. The mismatch errors (`MissingPredictedCrossMessages`, `UnusedPredictedCrossMessages`, `BoundaryMismatch`, `CrossMessageMismatch`, `IncompleteBoundary`) all mean the prover and the sequencer disagree about what crossed. `a_nested_mixed_graph_is_predicted_bracketed_and_replayed_through_every_part` exercises the whole mechanism on a nested graph, and `a_nested_boundary_settles_both_public_writes` checks that a crossing nested inside another still settles correctly.

## Settlement

For a private transaction the sequencer does not re-run the private handlers. It verifies the proof, then runs the public part (the handlers of the public actors the transaction reaches) in the order the traversal emitted them, against live state.

A prepared private transaction still settles later against public state that has since moved, because that state was never in the proof. And every guard on public state has to be strong on its own, because the sequencer will not re-derive the reasoning that produced it.

## Where to read next

[The privacy circuit](privacy-circuit.md) is the other half: what the proof covers.

## How this chapter was checked

Most claims above cite a named test in the tree. [Sources](../reference/sources.md#how-it-was-checked) says how to run them and what a pass does and does not prove.
