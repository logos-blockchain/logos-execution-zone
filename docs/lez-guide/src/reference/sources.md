# Sources

The guide was first written from the code of pull request 935, "transactional actors with side-effects", before it merged (as `fa68310f6`), and has since been updated against `dev`, last merged into it at commit `126ade1f4`. Most of it was read from the code, not run. The exceptions say so where they appear: the terminal transcripts in keys and rotation, accounts and transfers and running a node were captured on a local devnet, and the C ABI chapter says what building and linking it verified.

## In the repository

| Topic | File |
|---|---|
| Handler interface, messages, responses, validity windows, account-id derivations | `lee/state_machine/core/src/program/mod.rs` |
| Accounts, actors | `lee/state_machine/core/src/account.rs` |
| The execution engine: delivery, authorization, the boundary | `lee/state_machine/core/src/execution_state.rs` |
| Native token | `lee/state_machine/core/src/native_token.rs` |
| Private witnesses, the public fields of a private transaction | `lee/state_machine/core/src/circuit_io.rs` |
| Recovery bindings, sealed messages | `lee/state_machine/core/src/recovery.rs`, `sealing.rs` |
| The privacy circuit | `lee/privacy_preserving_circuit/src/` |
| Settlement, admission, publication of async messages | `lee/state_machine/src/validated_state_diff/` |
| Group keys | `lee/key_protocol/src/key_management/group_key_holder.rs` |
| Shipped programs | `lez/programs/` (token, clock, fee, bridge, sequencer stake, AMM and others) |
| Block rules for system transactions | `lez/chain_state/src/apply.rs`, `lez/common/src/transaction.rs` |
| Wallet: sending, collecting, groups | `lez/wallet/src/` |
| Worked example and tutorial | `examples/program_deployment/` |

## Outside the repository

- `logos-co/logos-lez-rln` on GitHub: the Logos RLN membership registry, a plan/apply program. The [RLN entry](../catalog/rln.md) is a toy version of it. Read: its README, instruction set, effect types and registration logic. Not read: its Merkle program in full, and the off-chain modules that make and verify the proofs.

## What was not examined

- The AMM and the associated-token-account program under the actor model.
- Cross-zone messaging.
- Shadow programs.
- The wallet's handling of blinded addresses, beyond the engine's support for them.
- Proving times. Proof counts in the book come from the engine's structure, not from measurement.

## How the internals chapters were checked

Every claim in [The execution engine](../internals/execution-engine.md) and [The privacy circuit](../internals/privacy-circuit.md) corresponds to a named test in the tree. `RISC0_DEV_MODE=1 cargo nextest run -p lee -p lee_core` runs them, among the 607 tests in `lee` and `lee_core`.

That is deliberately a weaker claim than "those chapters are correct". A passing test proves the behaviour it asserts; it does not prove the prose characterises that behaviour well. The test names are quoted so a reader can check the characterisation against the assertion rather than taking it on trust.

Dev mode skips real proof generation, so these runs exercise the circuit's logic, its assertions and its output, but not the cryptographic soundness of the proofs themselves. The tests that do prove for real are the slow ones, and they are plain `#[test]` rather than feature-gated.

## Where this guide came from

This guide unifies two earlier books, both by Sergio Chouhy. One documented the actor interface against pull request 935 before it merged; its chapters form Parts III to V here, and it has been removed rather than kept, so there is only ever one copy of that material. The other documented the plan/apply interface, and it is kept at `docs/program-development-book/` because plan/apply is what the `v0.3.x` releases run. [Which interface you are writing for](../understand/which-interface.md) says which applies to you.

Both were written before 935 merged, so the names they predicted have been brought in line with the code that shipped: `Call` is `SyncMessage`, `Cast` is `AsyncMessage`, `Response::call` and `Response::cast` are `send_sync` and `send_async`, `define_actor_logic!` is `actor_entrypoint!`, `WholeTransaction` is `WholeExecution`, and `Scope` is `Mode`.
