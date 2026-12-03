# Sources

The guide describes the code on `dev`, last checked at commit `09ff4d0ca`.

## How it was checked

- Run on a local devnet: [Setting up the wallet](../use/wallet-setup.md), [Accounts and transfers](../use/accounts-and-transfers.md), [Reading the chain](../use/reading-the-chain.md), the [quickstart](../build/quickstart.md), [the example programs](../build/examples.md), the [toolchain](../build/toolchain.md), the key record in [Keys, nonces and rotation](../build/keys-and-rotation.md), the channel parameter vote in [System programs](../build/system-programs.md), [Running a node](../integrate/running-a-node.md), [Reading state](../integrate/reading-state.md) and [Events](../integrate/events.md). The terminal output in those chapters was captured from those runs.
- Built and linked from C: [The C ABI](../integrate/core-ffi.md), which says what that verified.
- Read from the code: the model chapters in Parts I and III, the privacy chapters, and the reference. Each claim names the file it comes from.
- Backed by tests: most claims in [The execution engine](../internals/execution-engine.md) and [The privacy circuit](../internals/privacy-circuit.md) cite a named test in `lee` or `lee_core`, which `RISC0_DEV_MODE=1 cargo nextest run -p lee -p lee_core` runs. Dev mode skips real proof generation, so these runs check the circuit's logic, not the cryptographic soundness of the proofs.
- Designs, not programs: the catalog's programs are worked designs, so their snippets show the shape of a handler and are not compiled. Where an entry describes a real program, it says which repository holds it.
- On every pull request, CI checks that each repository path the guide cites exists, that its links resolve, that the snippets marked verbatim still match their source, and that the diagrams regenerate unchanged.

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

## Not covered

- The AMM and the associated-token-account program under the actor model.
- Cross-zone messaging: no program in the tree sends messages between zones.
- Shadow programs.
- Performance: proving times and proof counts in this guide are not benchmarks.

## Where this guide came from

This guide grew out of an earlier book on the actor interface, written before it shipped. Its chapters form Parts III to V here. That book used earlier names: `Call` is now `SyncMessage`, `Cast` is `AsyncMessage`, `Response::call` and `Response::cast` are `send_sync` and `send_async`, `define_actor_logic!` is `actor_entrypoint!`, `WholeTransaction` is `WholeExecution`, and `Scope` is `Mode`.
