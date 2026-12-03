# Protocol constants and limits

Values read from the code at commit `126ade1f4`. Check them against your checkout.

| Constant | Value | Where |
|---|---|---|
| Program segments per program | at most 20 | `MAX_PROGRAM_SEGMENTS`, `lee/program_loader/src/lib.rs` |
| Bytecode per segment account | 96 KiB, the wallet's chunk size rather than a limit the loader enforces | `MAX_SEGMENT_DATA_LEN`, same file |
| Execution budget of a public transaction | its declared `gas_limit`, at most 10M cycles, which also caps a whole block's execution | `MAX_GAS_EXEC`, `lez/programs/fee/core/src/market.rs` |
| Default public cycle budget in LEE, used on execution paths that carry no transaction budget (the private dry-run simulator among them) | 32M cycles (32 × 2^20) | `DEFAULT_PUBLIC_CYCLE_BUDGET`, `lee/state_machine/src/program/mod.rs` |
| Private actions per wallet-built private transaction | padded to 7 | `PADDED_PRIVATE_ACTIONS`, `lez/wallet/src/account_manager.rs` |
| Note padding | 512 bytes | `CIPHERTEXT_PAD_SIZE`, same file |
| Clock | one account; each `ReadBlockId` or `ReadTimestamp` names its own granularity | `lez/programs/clock/core/src/lib.rs` |
| Note encryption | ML-KEM-768 | `lee/state_machine/core/src/encryption` |
| Private actions per private transaction | at most 8, counting each account, the collected root message and each claim | `MAX_PRIVATE_ACTIONS`, `lez/programs/fee/core/src/market.rs` |
| Stored messages one transaction collects | one as its root, plus claims queued ahead of it, within the cap above | `claims`, `lee/state_machine/core/src/execution_state.rs` |

## Limits that are missing

Nothing caps these two, though both may change:

- The size of an actor's state.
- The number of messages one transaction may send. Execution is bounded by the cycle budget, not by a count.

Design as if both were capped: keep state small and bounded, and keep conversations short.

## Interim choices

| Choice | Effect on a design |
|---|---|
| The wallet claims only pending native credits, at most four per send (`MAX_SWEPT_CLAIMS`, `lez/wallet/src/lib.rs`) | a proof clears up to five credits; any other stored message costs a proof of its own |
| Padding to seven private actions | past seven the wallet pads with nothing and warns, so the transaction is still built but its exact count is not hidden |
