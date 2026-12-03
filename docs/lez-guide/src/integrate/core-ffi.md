# The C ABI

`lez/core_ffi` exposes the wallet and a sequencer over a C ABI for callers not writing Rust ([Building on the wallet library](wallet-sdk.md) is the Rust API), with a generated header at `lez/core_ffi/core_ffi.h`.

The crate builds three ways, declared in `lez/core_ffi/Cargo.toml`:

| `crate-type` | For |
|---|---|
| `cdylib` | a shared library to load at runtime |
| `staticlib` | linking into a binary or an iOS or Android build |
| `rlib` | depending on it from Rust, though the Rust API is better |

It has two independent halves, each usable alone: `sequencer_ffi_*` runs a node in your process, and `wallet_ffi_*` drives a wallet.

## Building and linking it

`cargo build --release -p core_ffi` compiles the L1 stack, risc0 and the zone SDK, and the sequencer along with them, because this crate exposes a node as well as a wallet. Expect tens of minutes cold, and a 568 MB `libcore_ffi.a` or a 94 MB `libcore_ffi.dylib` at the end. A caller that only wants to send a transaction still builds all of it.

Linking on macOS needs extra frameworks, because the prover pulls in Metal:

```bash
cc -o app app.c target/release/libcore_ffi.a \
   -framework Security -framework CoreFoundation -framework SystemConfiguration \
   -framework Metal -framework Foundation -lc++
```

Leave out `Metal` and `Foundation` and the link fails on undefined `_MTLCreateSystemDefaultDevice`.

## Which sequencer the wallet talks to

Every wallet constructor takes a sequencer pointer, and that pointer decides where transactions go (`client_for`, `lez/core_ffi/src/wallet/lifecycle.rs`):

| You pass | The wallet uses |
|---|---|
| a pointer from `sequencer_ffi_start_sequencer` | that in-process sequencer directly, with no network in between |
| null | an HTTP client built from the sequencer address in the wallet's config file |

A null pointer is not an error: it points an FFI wallet at a remote node, which is what most callers want. Passing a real pointer is for embedding a node and a wallet in one process, and the pointer must outlive every handle built from it.

## The sequencer side

Seventeen functions. Lifecycle is `sequencer_ffi_setup`, then `sequencer_ffi_start_sequencer`, and `sequencer_ffi_stop_sequencer`, mirroring the `setup` and `start` subcommands of `sequencer_service`, with options taken as JSON. `sequencer_ffi_is_healthy` answers the same question as the node's `/health` route, and `sequencer_ffi_init_logger` turns on logging.

The rest are ten reads, which ask the in-process sequencer directly rather than the indexer: account, block, block by hash, block by transaction hash, block range, last block, transaction, transactions by account (at most 100 per call, more returns `InvalidArgument`), events, executor status. Plus `sequencer_ffi_send_transaction`, and `sequencer_ffi_free_query_block_id_by_transaction` to free what one read returns.

For history rather than current state, use the indexer ([Reading state from a client](reading-state.md) explains the split).

## The wallet side

Seventy functions, in groups that mostly match the CLI:

| Group | What it covers |
|---|---|
| Lifecycle | `create_new`, `open`, `save`, `destroy`, `restore_data`, `set_password`, `storage_is_encrypted` |
| Accounts | create public and private, import either, list, resolve, read, balance, account view, initial key |
| Transfers | six shapes: `public`, `shielded`, `deshielded`, `private`, `shielded_owned`, `private_owned` |
| Keys | export and rebuild private account keys, including from raw bytes |
| PDAs | derive a public or private PDA account id |
| Pending | list and receive |
| Program loader | create and update a header, write a segment, deploy, update |
| Generic transactions | send an arbitrary public or private transaction, message already encoded |
| Fees | `get_fee_state`, `set_fee_params`, `set_dry_run`, `set_allow_revert` |
| Sync | `sync_to_block`, `get_last_synced_block`, `get_current_block_height`, `poll_transaction_status` |
| Labels | add, check availability, list for an account |
| Shared accounts | `create_new_group`, `create_sealing_key`, `create_private_shared_account`, `invite_shared_account`, `join_shared_account` (which needs the wallet's sealing key first, else `Unapplicable`) |
| Bridge | withdraw to L1, which the bridge program rejects in this version |

`wallet_ffi_create_new` starts a fresh wallet at the chain tip, the same as the CLI, and falls back to genesis when the node is unreachable. On a first run, nothing before the tip is scanned unless you call `wallet_ffi_rescan_private_accounts`, which rediscovers private accounts from genesis.

The six transfer shapes exist because the public and private combinations have different arguments: you pass an account id for a recipient you can name, and key material for one you cannot. The `_owned` pair is for a private recipient this wallet owns, where the credit is applied in the transaction instead of waiting in the mailbox.

With `set_dry_run` on, a send simulates and reports its cost instead of going out, which is how a non-Rust client prices a transaction. See [Accounts and transfers](../use/accounts-and-transfers.md) for what the numbers mean.

## Two conventions that will bite you

Check the error before you dereference. Most sequencer reads and `sequencer_ffi_send_transaction` return a `PointerResult`, a struct of a `value` pointer and an `error` field, and the pointer is only valid when the error is clear. Its own doc comment says "Pointer is not guaranteed" (`lez/core_ffi/src/primitives/result.rs`). Most wallet calls instead return an `FfiOperationError` and write through out pointers, which hold nothing usable unless it is `Success`.

Free what you are given. Twenty-one `*_free_*` functions are declared: eight `wallet_ffi_free_*` for account data, account identity, account lists, label lists, pending message lists, programs, transaction results and transfer results; one `sequencer_ffi_free_*`; and twelve for the shared types, strings and keys among them, eleven `primitives_ffi_free_*` plus `primitves_ffi_free_ffi_account_opt`, which the header misspells and a C caller must spell the same way. A string is freed with `primitives_ffi_free_cstring` and private account keys with a `primitives_ffi_free_private_account_keys` call, not with a `wallet_ffi_` call: doc comments in the header that name `wallet_ffi_free_string` or `wallet_ffi_free_private_account_keys` point at functions that are not declared. Nothing is reference counted and nothing is freed for you.

## What is verified here

The build and link recipe above, creating a wallet from C with a null sequencer pointer, and freeing its mnemonic with `primitives_ffi_free_cstring`, are all exercised. The rest of the surface is documented from the header and the Rust behind it, not from a C caller, so treat a signature in `core_ffi.h` as authoritative over any description here.

## Getting the header

`core_ffi.h` is generated with cbindgen and committed, so you can read it without building anything. It is the authoritative signature list, 99 declarations long.

The indexer has a separate header at `lez/indexer/ffi/indexer_ffi.h`, not covered here.
