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
| Shipped programs | `lez/programs/` (bridge, clock, fee, sequencer stake, system upgrader); token and AMM are in `logos-blockchain/lez-programs` |
| Block rules for system transactions | `lez/chain_state/src/apply.rs`, `lez/common/src/transaction.rs` |
| Wallet: sending, collecting, groups | `lez/wallet/src/` |
| Worked example and tutorial | `examples/program_deployment/` |

## Outside the repository

- `logos-co/logos-lez-rln` on GitHub: the Logos RLN membership registry, an actor program. The [RLN entry](../catalog/rln.md) is a toy version of it. Read: its README, instruction set, message types and registration logic. Not read: its Merkle program in full, and the off-chain modules that make and verify the proofs.

## What was not examined

- The AMM and the associated-token-account program under the actor model.
- Cross-zone messaging.
- Shadow programs.
- The wallet's handling of blinded addresses, beyond the engine's support for them.
- Proving times. Proof counts in this guide come from the engine's structure, not from measurement.

## How the internals chapters were checked

Most claims in [The execution engine](../internals/execution-engine.md) and [The privacy circuit](../internals/privacy-circuit.md) cite a named test in the tree. `RISC0_DEV_MODE=1 cargo nextest run -p lee -p lee_core` runs them, among the 607 tests in `lee` and `lee_core`.

A passing test proves the behaviour it asserts, not that the prose characterises it well; the test names are quoted so a reader can check one against the other.

Dev mode skips real proof generation, so these runs exercise the circuit's logic, assertions and output, not the cryptographic soundness of the proofs. Without `RISC0_DEV_MODE`, the tests that generate proofs prove for real and are slow; they are plain `#[test]`, not feature-gated.

## Where this guide came from

This guide grew out of an earlier book by Sergio Chouhy that documented the actor interface against pull request 935 before it merged. Its chapters form Parts III to V here.

It predates the merge of 935, and its names map to the shipped code as follows: `Call` is `SyncMessage`, `Cast` is `AsyncMessage`, `Response::call` and `Response::cast` are `send_sync` and `send_async`, `define_actor_logic!` is `actor_entrypoint!`, `WholeTransaction` is `WholeExecution`, and `Scope` is `Mode`.
