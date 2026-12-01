# Logos Execution Zone (LEZ)

Logos Execution Zone (LEZ) is a programmable blockchain that cleanly separates public and private state while keeping them fully interoperable. Developers can build apps that operate across transparent and privacy-preserving accounts without changing their logic. Privacy is enforced by the protocol itself through zero-knowledge proofs (ZKPs), so it is always available and automatic.


## Documentation

Two books live under `docs/`, both built with [mdbook](https://rust-lang.github.io/mdBook/):

- [The LEZ guide](docs/lez-guide/src/introduction.md) is the place to start. It runs from what LEZ is, through using it with a wallet, writing programs for it, and integrating a client with it, to a reference and the engine internals. It documents the actor interface, which shipped in `v0.4.0` and is what the live testnet runs. Releases before that run plan/apply and two legacy deployments run an older interface still, so read [Which interface you are writing for](docs/lez-guide/src/understand/which-interface.md) if you are pinned to one of them.
- [The program development book](docs/program-development-book/src/introduction.md) documents the plan/apply interface of the `v0.3.x` releases, with a catalog of worked designs.

```bash
mdbook build docs/lez-guide
mdbook build docs/program-development-book
```

[The testnet tutorials](docs/LEZ%20testnet%20v0.1%20tutorials/) cover wallet setup, a token transfer and Keycard against the public testnet.

## Background

These features are provided by the Logos Execution Environment (LEE). Traditional public blockchains expose a fully transparent state: the mapping from account IDs to account values is entirely visible. LEE introduces a parallel _private state_ that coexists with the public one. Together, public and private accounts form a partition of the account ID space: public IDs are visible on-chain, while private accounts are accessible only to holders of the corresponding viewing keys. Consistency across both states is enforced by ZKPs.

Public accounts are stored on-chain as a visible map from IDs to account states, and their values are updated in place. Private accounts are never stored on-chain in raw form. Each update produces a new commitment that binds the current value while keeping it hidden. Previous commitments remain on-chain, but a nullifier set marks old versions as spent, ensuring that only the most recent private state can be used in execution.

### Programmability and selective privacy

LEZ aims to deliver full programmability in a hybrid public/private model, with the same flexibility and composability as public blockchains. Developers write and deploy programs in LEZ without addressing privacy concerns. The protocol automatically supports executions that involve any combination of public and private accounts. From the program’s perspective, all accounts look the same, and privacy is enforced transparently. This lets developers focus on business logic while the system guarantees privacy and correctness.

To our knowledge, this design is unique to LEZ. Other privacy-focused programmable blockchains often require developers to explicitly handle private inputs inside their app logic. In LEZ, privacy is protocol-level: programs do not change, accounts are treated uniformly, and private execution works out of the box.

---

## Example: Creating and transferring tokens across states

1. Token creation (public execution)
   - Alice submits a transaction that executes the token program `New` function on-chain.
   - A new public token definition account is created.
   - The minted tokens are recorded on-chain in Alice’s public account.

2. Transfer from public to private (local / privacy-preserving execution)
   - Alice runs the token program `Transfer` function locally, sending to Bob’s private account.
   - A ZKP of correct execution is generated.
   - The proof is submitted to the blockchain and verified by validators.
   - Alice’s public balance is updated on-chain.
   - Bob’s private balance remains hidden, while the transfer is provably correct.

3. Transferring private to public (local / privacy-preserving execution)
   - Bob executes the token program `Transfer` function locally, sending to Charlie’s public account.
   - A ZKP of correct execution is generated.
   - Bob’s private account and balance still remain hidden.
   - Charlie's public account is modified with the new tokens added.
4. Transferring public to public (public execution):
   - Alice submits a transaction to execute the token program `Transfer` function on-chain, specifying Charlie's public account as recipient.
   - The execution is handled on-chain without ZKPs involved.
   - Alice's and Charlie's accounts are modified according to the transaction.

5. Transfer from public to public (public execution)
   - Alice submits an on-chain transaction to run `Transfer`, sending to Charlie’s public account.
   - Execution is handled fully on-chain without ZKPs.
   - Alice’s and Charlie’s public balances are updated.

### Key points:

- The same token program is used in every execution.
- The only difference is execution mode: public execution updates visible state on-chain, while private execution relies on ZKPs.
- Validators verify proofs only for privacy-preserving transactions, keeping processing efficient.

---

## The account’s model

To achieve both state separation and full programmability, LEZ uses a stateless program model. Programs hold no internal state. All persistent data is stored in accounts passed explicitly into each execution. This enables precise access control and visibility while preserving composability across public and private states.

### Execution types

LEZ supports two execution types:

- Public execution runs transparently on-chain.
- Private execution runs off-chain and is verified on-chain with ZKPs.

Both public and private executions use the same Risc0 VM bytecode. Public transactions are executed directly on-chain like any standard RISC-V VM call, without proof generation. Private transactions are executed locally by users, who generate Risc0 proofs that validators verify instead of re-executing the program.

This design keeps public transactions as fast as any RISC-V–based VM and makes private transactions efficient for validators. It also supports parallel execution similar to Solana, improving throughput. The main computational cost for privacy-preserving transactions is on the user side, where ZK proofs are generated.

---

---

---

# Versioning

We release versions as git tags (e.g. `v0.1.0`). If no critical issues with version is found you can expect it to be immutable. All further features and fixes will be a part of the next tag. As the project is in active development we don't provide backward compatibility yet.
For each tag we publish docker images of our services.
If you depend on this project you can pin your rust dependency to a git tag like this:

```toml
lee_core = { git = "https://github.com/logos-blockchain/logos-execution-zone.git", tag = "v0.1.0" }
```

# Install dependencies

### Install build dependencies

- On Linux
  Ubuntu / Debian

```sh
apt install build-essential clang libclang-dev libssl-dev pkg-config
```

- On Fedora

```sh
sudo dnf install clang clang-devel openssl-devel pkgconf
```

- On Mac

```sh
xcode-select --install
brew install pkg-config openssl
```

### Install Rust

```sh
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
```

### Install Risc0

```sh
curl -L https://risczero.com/install | bash
```

### Then restart your shell and run

```sh
rzup install
```

# Run tests

The LEZ repository includes both unit and integration test suites.

### Unit tests

```bash
# RISC0_DEV_MODE=1 is used to skip proof generation and reduce test runtime overhead
RISC0_DEV_MODE=1 cargo test --release
```

### Integration tests

```bash
export LEE_WALLET_HOME_DIR=$(pwd)/integration_tests/configs/debug/wallet/
# RISC0_DEV_MODE=1 skips proof generation; RUST_LOG=info enables runtime logs
RUST_LOG=info RISC0_DEV_MODE=1 cargo test -p integration_tests --release -- --nocapture
```

# Run the sequencer and node

## Running Manually

### Normal mode

The sequencer and logos blockchain node can be run locally:

1.  On one terminal, from the LEZ repository, resolve and run the Cargo-authoritative Bedrock node:
    - `just run-bedrock`

2.  On another terminal go to the `logos-blockchain/logos-execution-zone` repo and run indexer service:
    - `RUST_LOG=info cargo run -p indexer_service lez/indexer/service/configs/debug/indexer_config.json`

3.  On another terminal go to the `logos-blockchain/logos-execution-zone` repo and run the sequencer:
    - `cargo run -p sequencer_service -- setup lez/sequencer/service/sequencer_home --config lez/sequencer/service/networks/local.json --funding-public-key 2e03b2eff5a45478e7e79668d2a146cf2c5c7925bce927f2b1c67f2ab4fc0d26 --create-channel` (once; the key is the local Bedrock node's funded key)
    - `RUST_LOG=info cargo run -p sequencer_service -- start lez/sequencer/service/sequencer_home`
4.  (To run the explorer): on another terminal go to `logos-blockchain/logos-execution-zone/lez/explorer_service` and run the following:
    - `cargo install cargo-leptos`
    - `cargo leptos build --release`
    - `cargo leptos serve --release`

### Notes on cleanup

After stopping services above you need to remove 3 folders to start cleanly:

1.  In the `logos-blockchain/logos-blockchain` folder `state` (not needed in case of docker setup)
2.  In the `logos-execution-zone` folder `lez/sequencer/service/sequencer_home`
3.  In the `logos-execution-zone` folder `lez/indexer/service/rocksdb-<channel id>`

### Normal mode (`just` commands)

We provide a `Justfile` for developer and user needs, you can run the whole setup with it. The only difference will be that logos-blockchain (bedrock) will be started from docker.

#### 1'st Terminal

```bash
just run-bedrock
```

#### 2'nd Terminal

```bash
just run-indexer
```

#### 3'rd Terminal

```bash
just run-sequencer
```

#### 4'th Terminal

```bash
just run-explorer
```

#### 5'th Terminal

You can run any command our wallet support by passing it as an argument for `just run-wallet`, for example:

```bash
just run-wallet check-health
```

This will use a wallet binary built from this repo and not the one installed in your system if you have some. Also another wallet home directory will be used. This is done to not to mess up with your local wallet and to easily clean generated files (see next section).

#### Shutdown

1. Press `ctrl-c` in every terminal
2. Run `just clean` to clean runtime data

### Standalone mode

The sequencer can be run in standalone mode with:

```bash
just run-sequencer-standalone
```

## Running with Docker

The root `docker-compose.yml` runs the whole local stack: a dev Bedrock node, a four-sequencer devnet, the indexer and the explorer. The Bedrock image is built from the Cargo-authoritative node, so resolve it first:

```bash
just resolve-bedrock-node
docker compose up                          # add --profile monitoring for Prometheus, Loki + Grafana
docker compose up indexer_service          # or just a service and what it depends on
```

Bedrock, sequencer and indexer state persist in volumes, so `docker compose stop`/`start` and
rebuilds resume where they left off. To start over from a fresh chain:

```bash
docker compose down -v   # or `just clean`, which also wipes local run data
```

Every host port, image and key path can be overridden; `.env.local` lists them with their
defaults. To run only Bedrock, use `just run-bedrock`.

With that you can send transactions from local wallet to the Sequencer running inside Docker using `lez/wallet/configs/debug` as well as exploring blocks by opening `http://localhost:8080`.

> [!CAUTION]
>
> ## Caution for local image builds
>
> If you're going to build sequencer image locally you should better adjust default docker settings and set `defaultKeepStorage` at least `25GB` so that it can keep layers properly cached.
>
> `docker compose up` builds the sequencer and indexer images in parallel, which needs more memory than Docker's default. Give Docker around 14GB, otherwise the build fails with `cannot allocate memory`.
