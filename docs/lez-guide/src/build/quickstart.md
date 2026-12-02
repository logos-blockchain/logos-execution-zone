# Quickstart: your first program on LEZ

The shortest path from an empty shell to a program you wrote running on chain and changing an account. It takes about half an hour, most of it waiting for builds.

Everything here runs against a local sequencer. Nothing touches a public network.

> **A program is a Rust program.** It compiles to a RISC Zero guest, its entry point is the `actor_entrypoint!` macro, and its types come from the `lee_core` crate, so writing one means writing Rust. That is only true of programs: a client, a wallet or a service in any language talks to LEZ over JSON-RPC or the [C ABI](../integrate/core-ffi.md), and never compiles a guest.

## What you need

Rust (the workspace pins a toolchain in `rust-toolchain.toml`), the RISC Zero toolchain (`rzup install`), Docker for reproducible guest builds, and the system packages the repository's `README.md` lists: on Debian or Ubuntu `build-essential clang libclang-dev libssl-dev pkg-config`, on macOS `pkg-config openssl`.

Install the wallet from the repository root:

```bash
cargo install --path lez/wallet --force --locked
```

`--locked` builds against the repository's `Cargo.lock` rather than resolving every dependency afresh.

## Start a node

The quickest node for writing programs is the sequencer alone, with no L1 and no indexer:

```bash
just run-sequencer-standalone
```

The first run sets up a home at `lez/sequencer/service/sequencer_home` and then starts it; later runs reuse it. It produces blocks every 15 seconds and answers the wallet, which is everything this chapter needs. [Running a node](../integrate/running-a-node.md) says what standalone leaves out.

The full stack is three processes, each in its own terminal, and they must start in this order. Use it when you need the indexer's queries or blocks written to an L1.

The Logos L1 node, from Docker:

```bash
just run-bedrock
```

The indexer, which answers questions about what happened:

```bash
RUST_LOG=info cargo run -p indexer_service lez/indexer/service/configs/debug/indexer_config.json
```

The sequencer, which produces blocks. Set it up once, then start it:

```bash
cargo run -p sequencer_service -- setup lez/sequencer/service/sequencer_home \
  --config lez/sequencer/service/networks/local.json \
  --funding-public-key 2e03b2eff5a45478e7e79668d2a146cf2c5c7925bce927f2b1c67f2ab4fc0d26 \
  --create-channel

RUST_LOG=info cargo run -p sequencer_service -- start lez/sequencer/service/sequencer_home
```

That public key is the local Bedrock node's funded key, fixed for the debug configuration. `--create-channel` is the step that brings the zone into existence: a zone is a channel on the L1, and every block the sequencer later produces is written into it. You only do it once.

## Point the wallet at it

```bash
wallet change-network local
wallet check-health
```

Make `change-network` the first wallet command you run. A wallet with no configuration writes one pointing at `https://testnet.lez.logos.co`, so without it every command below runs against the public testnet rather than your node. `local` means `http://127.0.0.1:3040`; `change-network` also takes `testnet` or any sequencer URL. Alternatively `just run-wallet <args>` uses the repository's debug configuration in `lez/wallet/configs/debug`, which already points at the local node.

On first run the wallet asks for a password twice. An empty password leaves the wallet store unencrypted, which is fine for a local devnet. A non-empty one is then required by every later command, or read from `LEE_WALLET_PASSWORD`.

You should see `✅All looks good!`.

## Build the example programs

```bash
RISC0_DOCKER_CONTAINER_TAG=r0.1.91.1 \
CARGO_TARGET_DIR=target/examples/program_deployment/methods \
  cargo risczero build --manifest-path examples/program_deployment/methods/guest/Cargo.toml

export EXAMPLES=$(pwd)/target/examples/program_deployment/methods/riscv32im-risc0-zkvm-elf/docker
```

Both environment variables matter, and `just build-artifact` sets both, which is why copying a bare `cargo risczero build` from elsewhere gives you something different.

`RISC0_DOCKER_CONTAINER_TAG` pins the builder image. Without it you get whatever your local `cargo-risczero` defaults to, which at the time of writing is an older image, and a different image produces a different image id for the same source. `CARGO_TARGET_DIR` is what puts the output under that methods directory rather than the workspace root, so it is also what makes the `EXAMPLES` path above correct.

Each program then lands at `$EXAMPLES/<name>.bin`. The rest of this chapter runs from `examples/program_deployment`.

## What you are about to deploy

`hello_world.rs` is the whole program, fourteen lines including the comment:

<!-- verbatim: examples/program_deployment/methods/guest/src/bin/hello_world.rs -->
```rust
use lee_core::program::{ReceiveInput, Response};

// Hello-world example program.
//
// This program reads an arbitrary sequence of bytes as its message
// and appends those bytes to this program's own actor state on the receiving account.

lee_core::actor_entrypoint!(handle_message);

fn handle_message(input: &ReceiveInput, greeting: Vec<u8>) -> Response {
    let mut bytes = input.pre_state.to_vec();
    bytes.extend(greeting);
    Response::set_state(bytes)
}
```

Three things are worth seeing before you run it, because every program has the same shape.

`actor_entrypoint!` is the whole of the plumbing. It writes a `main` that reads the input, decodes your message type, calls your function and writes the response back. You never write `main`.

The handler takes a `&ReceiveInput` and your own message type, here `Vec<u8>`, decoded for you. `input.pre_state` is this program's state on the receiving account, and nothing else: not the balance, not another program's state.

A `Response` is what you return rather than something you mutate. `Response::set_state(bytes)` replaces this actor's state; `keep_state()` leaves it; both can carry messages to other actors. There is no way to write anywhere else, which is the model's one rule.

Its manifest needs three dependencies, `lee_core`, `borsh` and `risc0-zkvm`, and nothing else. [Toolchain](toolchain.md#a-program-crate) shows them for a crate outside this repository.

## Two accounts

You need an account for the program to write to, and a funded account to pay the fees.

```bash
wallet account new public --label first
```

The payer has to hold native tokens already: a fresh account cannot pay for its own claim. On a local devnet, import one of the genesis-funded secrets the `wallet-import-test-accounts` recipe in the `Justfile` uses:

```bash
wallet account import public --secret <one of the two secrets in that recipe>
```

Take the secrets from the recipe rather than from here, because they change with the devnet's genesis.

New accounts start uninitialized. Confirm it:

```bash
wallet account get --scope all --account-id Public/<first account id>
```

It prints `Account is Uninitialized`. The `Public/` prefix tells the wallet which state to query.

## Run it

```bash
cargo run --bin run_hello_world $EXAMPLES/hello_world.bin <first account id> <payer account id>
```

The runner deploys the program and then sends it a message, in that order, so there is no separate deploy step. It returns once the sequencer has accepted the message, not once a block includes it, so wait for the next block (up to 15 seconds locally) before reading the account or running another command that pays from the same account. Run too soon and the read says `Account is Uninitialized`, or the next send is refused because the payer's nonce is already pending. Watch the sequencer's terminal to see the block land.

Then read the account back:

```bash
wallet account get --raw --scope all --account-id Public/<first account id>
```

```json
{
  "actor_states": {
    "<hello_world program account id>": "486f6c61206d756e646f21"
  },
  "nonce": 0
}
```

`actor_states` maps a program account id to that program's state on this account. Note that the command prints a `Label:` line above the JSON when the account has one, so this is not pure JSON and will not pipe straight into `jq`. Decode the value:

```bash
echo 486f6c61206d756e646f21 | xxd -r -p
```

`Hola mundo!`. You have deployed a program and changed an account with it.

Without `--raw` the wallet prints each actor state separately and decodes the state of programs it recognizes.

## The same program, privately

```bash
wallet account new private --label first-private
wallet auth-transfer send --from Public/<payer account id> --to first-private --amount 1000000000
cargo run --bin run_hello_world_private $EXAMPLES/hello_world.bin <private account id> <payer account id>
```

The transfer is not optional. The payer account pays to deploy the program, but a private execution pays its fee from inside the proof, out of a private account, and the new one holds nothing: without it the runner fails with `Fee reserve of … fails`. The transfer itself is paid by the public sender, and one billion covers every private run in this guide's examples.

This one takes minutes rather than seconds, ten on a laptop is not unusual: your machine is executing the program and proving it, rather than the sequencer executing it. Expect no change to the program. The bytecode is identical, and the only difference is the privacy of the account it was pointed at.

Reading it back needs one extra step, because the chain holds only a commitment and an encrypted note:

```bash
wallet account sync-private
wallet account get --raw --scope all --account-id Private/<private account id>
```

Before the sync the wallet still shows only the balance the transfer left, with no `hello_world` state, because it has not yet scanned the chain for notes it can decrypt. After it, the state reads the same `Hola mundo!` as the public run, and the nonce is a large number rather than 0: a private account's nonce is a hash chain, not a counter.

## What just happened

Without its comment, the program at `examples/program_deployment/methods/guest/src/bin/hello_world.rs` is nine lines:

```rust
use lee_core::program::{ReceiveInput, Response};

lee_core::actor_entrypoint!(handle_message);

fn handle_message(input: &ReceiveInput, greeting: Vec<u8>) -> Response {
    let mut bytes = input.pre_state.to_vec();
    bytes.extend(greeting);
    Response::set_state(bytes)
}
```

That is the whole programming model in one function. The handler receives one message addressed to one actor, sees that actor's current state in `input.pre_state`, and returns a new state. It cannot read or write anything else. [Accounts, actors and state](actors.md) explains what an actor is, and [Handlers and messages](messages.md) explains what else a handler may return.

`actor_entrypoint!` is the macro that decodes the message, calls the handler and commits the result. The same binary served both the public and the private run, because a program never learns whether its account is public or private. That property is the reason the privacy model works, and its limits are in [What a private transaction reveals](../privacy/what-leaks.md).

## Deploying without a runner

The runners deploy for you by calling `deploy_program` (`examples/program_deployment/src/lib.rs`), which creates the header and segment accounts, chunks the ELF, and marks the program immutable. To do it yourself, create the accounts first and use the loader directly:

```bash
wallet account new public --label my-header
wallet account new public --label my-seg-0   # and seg-1, seg-2, ...
wallet program-loader deploy \
  --elf $EXAMPLES/hello_world.bin \
  --header my-header \
  --segments my-seg-0 my-seg-1 my-seg-2 \
  --immutable \
  --payer Public/<payer account id>
```

`--payer` names who pays for every segment and header transaction. Without it the wallet picks a payer from the accounts being written, which are new and hold nothing, so the deploy fails on its fee reserve.

The CLI chunks the ELF but does not create accounts: you need one segment account per `MAX_SEGMENT_DATA_LEN` of 96 KiB, and a wrong count fails before anything is sent, with `Program bytecode splits into 3 segment(s) but 2 were supplied`. A deploy that fails partway cannot currently be resumed over the same accounts.

## Next

[The example programs](examples.md) walks the rest of the examples in the repository, each one adding a single idea: authorization, a message enum, sending to another actor, program-derived accounts, and gating on time.
