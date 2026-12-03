# Setting up the wallet

The wallet is the command-line client for LEZ: it holds your keys, builds and signs transactions, proves private ones, and reads state back.

Install it from the repository root:

```bash
cargo install --path lez/wallet --force --locked
```

The wallet keeps its configuration (`wallet_config.json`) and keys (`storage.json`) in the directory `LEE_WALLET_HOME_DIR` names, or in `~/.lee/wallet` when it is unset. Give each network its own home:

```bash
export LEE_WALLET_HOME_DIR=~/lez-wallets/devnet
```

Make pointing it at a node the first wallet command you run. With no configuration it writes one pointing at `https://testnet.lez.logos.co`, right for the public testnet and wrong for a local devnet:

```bash
wallet change-network local
```

`local` is `http://127.0.0.1:3040`, `testnet` is the public one, and anything else is taken as a sequencer URL. `just run-wallet <args>` instead sets `LEE_WALLET_HOME_DIR` to the repository's debug configuration in `lez/wallet/configs/debug`, which already points at the local node. A new wallet starts its private sync at the tip of the network it is set up against; run first, `change-network` is applied before that setup, so the cursor starts at the tip of the node you named. On an existing wallet `change-network` does not move that cursor, which stays at the old network's height; [Reading the chain](reading-the-chain.md#scanning-from-genesis) says how to scan again. Then check it can reach the node:

```bash
wallet check-health
```

The first command you run sets the wallet up: it asks for a password twice (or takes `LEE_WALLET_PASSWORD` when that is set, even to an empty value) and prints a recovery phrase, the only way to restore the accounts generated from it (not imported keys, groups or labels): write it down. A shared account's keys come from a random group secret instead, so keep each group secret too ([What the owner must keep](../build/private-accounts.md#what-the-owner-must-keep)). An empty password leaves the store unencrypted, fine for a local devnet; a non-empty one is required by every later command, or read from `LEE_WALLET_PASSWORD`.

## The commands

| Command | What it does |
|---|---|
| `wallet account` | create, import, label, list, read and sync accounts, resolve a label to its id, and show an account's keys |
| `wallet auth-transfer` | send native tokens, at any public/private combination |
| `wallet chain-info` | `current-block-id`, `block`, `transaction` |
| `wallet pending` | list and receive messages waiting in a mailbox |
| `wallet program-loader` | deploy and update programs |
| `wallet program` | send one public transaction to any program, naming the actors it touches and which of them the signature authorizes |
| `wallet bridge` | withdraw to L1. Withdrawals are disabled in this version: the bridge program panics with `Withdraws are disabled in the current version of LEZ` |
| `wallet group` | group keys: `new`, `list`, `remove`, `invite`, `join`, `new-sealing-key` |
| `wallet keycard` | Keycard signing, not usable: the command exists only in a build with the `keycard` cfg flag, which nothing in the repository sets, and signing is refused because a Keycard holds one fixed key while the wallet signs each nonce of a public account with a newly derived one (`lez/wallet/src/keycard_support.rs`). Hardware and firmware steps: `docs/LEZ testnet v0.1 tutorials/keycard.md` |
| `wallet config` | `get`, `set` and `description` of configuration fields |
| `wallet change-network` | point the wallet at a different node |
| `wallet set-password` | set, change or remove the storage password |
| `wallet restore-keys` | restore keys from a mnemonic at a given depth |
| `wallet check-health` | confirm the wallet reaches the node and its privacy circuit id matches the node's |

Eight flags are global and work on any subcommand:

| Flag | What it does |
|---|---|
| `--dry-run` | simulate the transaction the command would send and report its cost instead of sending it ([what it checks](accounts-and-transfers.md#pricing-it-first)) |
| `--gas-limit GAS` | declare this execution gas limit on a public transaction, instead of the cycles a simulation measures plus the configured margin |
| `--max-fee AMOUNT` | cap a public transaction's fee, instead of its reserve at the headroom's base fees. The sequencer rejects a cap below what a dry run reports |
| `--tip AMOUNT` | tip on top of the base fees, declared on a public transaction or paid inside a proof |
| `--fee-headroom BLOCKS` | price the fee at the base fees this many blocks of the steepest climb past the quote, instead of the configured headroom |
| `--fee-payer ACCOUNT_ID_WITH_PRIVACY` | pay a private transaction's fee from this account: `Private/<id>` for an owned private account, whether or not the transaction mentions it, or `Public/<id>` for a public account the transaction already signs with |
| `--refund-to ACCOUNT_ID` | refund the surplus to this public account instead of the payer's blinded alias |
| `--allow-revert` | send a public transaction even though its simulation reverts; it still pays its fee. The simulation misses validity windows |

`--fee-payer` needs the privacy prefix (`Public/` or `Private/`), while `--refund-to` takes a bare base58 public id without one. `--refund-to` is meant for a transaction that already credits that account publicly, such as a deshield: any other target links the transaction to it, which the wallet logs as a warning (shown only with `RUST_LOG=warn` or a more verbose level, since the wallet logs errors alone by default).

On a public transaction, pinning both `--gas-limit` and `--max-fee` (without `--dry-run`) skips the simulation, so the wallet checks neither the fee nor whether the action reverts.

`wallet help`, and `--help` on any subcommand, prints the authoritative arguments. Shell completions are in the repository's `completions/` directory.

## Where to go next

[Accounts and transfers](accounts-and-transfers.md) creates accounts and moves tokens in every public and private combination, [Reading the chain](reading-the-chain.md) gets state back out, and [Pending messages](pending-messages.md) collects a message someone sent you while you were offline.

To write programs rather than use them, skip to the [Quickstart](../build/quickstart.md).
