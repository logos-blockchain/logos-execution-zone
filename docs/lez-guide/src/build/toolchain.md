# Toolchain: build, deploy, test

The worked example is `examples/program_deployment`.

## A program crate

A guest program is a binary crate that depends on `lee_core`. Its source is a handler and one macro line:

```rust
use lee_core::program::{ReceiveInput, Response};

lee_core::actor_entrypoint!(handle_message);

fn handle_message(input: &ReceiveInput, greeting: Vec<u8>) -> Response {
    let mut bytes = input.pre_state.to_vec();
    bytes.extend(greeting);
    Response::set_state(bytes)
}
```

The second parameter can be any type that implements `BorshDeserialize`. In practice it is an enum of the messages the program accepts.

A guest crate outside this repository depends on `lee_core` by git, pinned to the release your node runs:

```toml
[dependencies]
lee_core = { git = "https://github.com/logos-blockchain/logos-execution-zone", tag = "v0.4.1" }
borsh = { version = "1.5.7", features = ["derive"] }
risc0-zkvm = { version = "3.1.0", default-features = false, features = ["std"] }
```

The same three lines serve the guest build and host unit tests.

Put the message types in a separate `core` crate, as the shipped programs do (`lez/programs/clock/core`, or `logos-blockchain/lez-programs: programs/token/core`). Wallets, tests and other programs need the types without the guest code.

## Building

```text
RISC0_DOCKER_CONTAINER_TAG=r0.1.91.1 \
CARGO_TARGET_DIR=target/<methods dir> \
  cargo risczero build --manifest-path <methods dir>/guest/Cargo.toml
```

The output is one `.bin` file per binary in the guest crate, under `target/<methods dir>/riscv32im-risc0-zkvm-elf/docker/`.

Two caps apply to the program's own memory layout rather than to its size on chain, and the loader checks both when it computes the image id in the header transaction, so a deployment that exceeds either fails there, after its segments are already written and paid for: at most 8 loadable segments (`MAX_LOAD_SEGMENTS`), and at most 4 MiB of loadable memory (`MAX_LOADABLE_MEMORY`). Large static arrays and a big `.bss` are what hit them. The 20-segment limit is separate: it bounds the bytecode chain the loader writes.

Pin the image tag: the image decides the image id, so a different builder gives a different id for identical source, and without the tag you get the default image of your installed `cargo-risczero`, which changes between its releases. A default older than the pin can fail outright: `cargo-risczero` 3.0.5 defaults to `r0.1.88.0`, whose rustc 1.88 is too old for dependencies of this workspace's guests, so its build stops before producing a `.bin`. `CARGO_TARGET_DIR` keeps each guest crate's output apart and puts it under `target/<methods dir>` at the workspace root, as the path above assumes; without it the output lands in the target directory of the guest crate's workspace (`target/riscv32im-risc0-zkvm-elf/docker/` at the root, for a guest inside this repository), shared with every other guest built there. `just build-artifact` sets both, so a bare `cargo risczero build` copied from elsewhere gives a different result.

## Deploying

```text
wallet account new public --label hello-header
wallet account new public --label hello-seg-0   # and seg-1, seg-2, ...
wallet program-loader deploy --elf path/to/hello_world.bin \
  --header hello-header --segments hello-seg-0 hello-seg-1 hello-seg-2 --immutable \
  --payer Public/<funded account>
```

`deploy` takes no positional path. The accounts must exist already with an empty `program_loader` state, and the wallet chunks the ELF but never creates accounts. `--payer` pays every segment and header transaction; without it the wallet picks a payer from those new, empty accounts and the deploy fails on its fee reserve. You need one segment account per 96 KiB of the user ELF inside the `.bin` (`MAX_SEGMENT_DATA_LEN`), so a typical program takes several; a wrong count fails before anything is sent, with `Program bytecode splits into 3 segment(s) but 2 were supplied`. A deploy that fails partway cannot be resumed over the same accounts. `wallet program-loader --help` lists the arguments.

## Accounts

```text
wallet account new public  --label my-account
wallet account new private --label my-private-account
wallet account get --scope all --account-id Public/<id>
wallet account get --scope all --account-id Private/<id>
```

The `Public/` or `Private/` prefix tells the wallet which state to read: a public account from the sequencer, a private one from the wallet's own synced copy. Without `--raw`, the wallet prints each actor state on the account separately.

## Sending a message

`wallet program call` sends one public transaction to any deployed program, with the message already Borsh-encoded as hex:

```text
wallet program call --program <program id> --message-hex <hex> \
  --to <account>[:sign] --payer Public/<funded account>
```

The program id is the header account id that `program-loader deploy` prints. `--to` is the actor the message goes to, and `:sign` makes the signature authorize it, which is what `input.is_authorized()` sees. Repeat `--actor` for every other actor the call touches. `wallet program call --help` gives the full actor syntax, including PDAs. For the hello world program the message is a `Vec<u8>`, so `Hola` is its four-byte little-endian length then the bytes: `04000000486f6c61`.

A private call, or a client of your own, needs code. Each example has a small runner that loads the wallet, deploys the program (some can instead reuse one they are given), selects the program's actor on an account, and submits a transaction:

```text
cargo run --bin run_hello_world -- ...
cargo run --bin run_hello_world_private -- ...
```

The program is the same; the public runner builds and signs a `PublicTransaction` itself, and the private one hands a `ProgramCatalog` to the wallet's `send_privacy_preserving_tx`. Read `examples/program_deployment/src/bin/` for the code; it is the template for your own client.

## Receiving stored messages

```text
wallet pending list
wallet pending receive --position <n>
```

## Testing a handler

A handler is an ordinary function. Test it without a prover, a chain or a wallet by building the input by hand. The clock program's tests show the shape (`lez/programs/clock/src/main.rs`):

```rust
const CLOCK: AccountId = AccountId::new([1; 32]);

fn data(block_id: u64) -> ClockAccountData {
    ClockAccountData { block_id, timestamp: 1_700_000_057 }
}

fn tick(block_id: u64) -> Message {
    Message::Tick { timestamp: 1_700_000_057, block_id }
}

fn run_on(account_id: AccountId, from: Option<Actor>, pre: ClockAccountData, message: Message)
    -> Transition
{
    let receiver = Actor::new(account_id, CLOCK);
    let input = ReceiveInput {
        receiver,
        from,
        grants: std::collections::BTreeSet::new(),
        pre_state: ActorState::from(pre.to_bytes()),
        message: borsh::to_vec(&message).unwrap(),
    };
    handle_message(&input, message).into_transition(input)
}

#[test]
#[should_panic(expected = "The clock program runs only on the clock account")]
fn another_account_is_refused() {
    let _transition = run_on(AccountId::new([2; 32]), None, data(9), tick(10));
}
```

Test each message as three questions:

1. With an honest sender and authorization, is the new state right and are the right messages sent?
2. With the wrong sender, is it refused?
3. Without authorization, is it refused?

Because a handler sees only its own state and its input, these tests cover each handler on its own. What they do not cover is the conversation between actors. For that, run a local sequencer and the wallet, as the integration tests under `integration_tests/` do.

## Proving in development

Set `RISC0_DEV_MODE=1` to skip real proving while developing. Private transactions then build in seconds. The proofs are fakes, so the sequencer accepts them only if it runs with `RISC0_DEV_MODE=1` too; otherwise it refuses them with `Invalid privacy preserving execution circuit proof`. Never use it on a real network.

## Versioning

Decide on the first day how your actor state and your messages are versioned. Both outlive the code: state stays on accounts, and async messages stay in mailboxes. See [Upgrades](programs.md#upgrades).
