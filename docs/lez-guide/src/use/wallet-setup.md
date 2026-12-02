# Setting up the wallet

The wallet is the command-line client for LEZ. It holds your keys, builds and signs transactions, proves private ones, and reads state back. Everything in this part of the guide uses it.

Install it from the repository root:

```bash
cargo install --path lez/wallet --force --locked
```

Point it at a node first, and make that the first wallet command you run. A wallet with no configuration writes one pointing at `https://testnet.lez.logos.co`, which is what you want for the public testnet and not what you want for a local devnet:

```bash
wallet change-network local
```

`local` is `http://127.0.0.1:3040`, `testnet` is the public one, and anything else is taken as a sequencer URL. Alternatively, `just run-wallet <args>` uses the repository's debug configuration in `lez/wallet/configs/debug`, which already points at the local node. A new wallet starts its private sync at the tip of the network it is set up against, so on a wallet that already exists, `change-network` keeps a cursor from the old network; [Reading the chain](reading-the-chain.md#scanning-from-genesis) says how to scan again. Then check it can reach the node:

```bash
wallet check-health
```

On first run it asks for a password twice. An empty password leaves the store unencrypted, which is fine for a local devnet. A non-empty one is required by every later command, or read from `LEE_WALLET_PASSWORD`.

## The commands

| Command | What it does |
|---|---|
| `wallet account` | create, list, read and sync accounts |
| `wallet auth-transfer` | send native tokens, at any public/private combination |
| `wallet chain-info` | `current-block-id`, `block`, `transaction` |
| `wallet pending` | list and receive messages waiting in a mailbox |
| `wallet program-loader` | deploy and update programs |
| `wallet program` | send one public transaction to any program, naming the actors it touches and which of them the signature authorizes |
| `wallet bridge` | withdraw to L1. Withdrawals are disabled in this version: the bridge program panics with `Withdraws are disabled in the current version of LEZ` |
| `wallet group` | group keys: create, new sealing key, invite, join |
| `wallet keycard` | use a Keycard for signing instead of stored keys. Only present in a build with the `keycard` cfg flag set, which nothing in the repository sets. Signing through a Keycard is refused with `Keycard accounts are not supported: a Keycard key cannot rotate` (`lez/wallet/src/keycard_support.rs`): a Keycard holds one fixed key, and public accounts rotate theirs per nonce. The hardware and firmware steps are in `docs/LEZ testnet v0.1 tutorials/keycard.md` |
| `wallet config` | `get` and `set` configuration |
| `wallet change-network` | point the wallet at a different node |
| `wallet set-password` | set, change or remove the storage password |
| `wallet restore-keys` | restore keys from a mnemonic at a given depth |
| `wallet check-health` | confirm the wallet is connected to a node |

Eight flags are global, so they work on any subcommand:

| Flag | What it does |
|---|---|
| `--dry-run` | simulate the transaction the command would send and report its cost instead of sending it |
| `--gas-limit GAS` | declare this execution gas limit on a public transaction, instead of the cycles a simulation measures plus the configured margin |
| `--max-fee AMOUNT` | cap a public transaction's fee, instead of its reserve at the headroom's base fees. The sequencer rejects a cap below what a dry run reports |
| `--tip AMOUNT` | tip on top of the base fees, declared on a public transaction or paid inside a proof |
| `--fee-headroom BLOCKS` | price the fee at the base fees this many blocks of the steepest climb past the quote, instead of the configured headroom |
| `--fee-payer ACCOUNT_ID_WITH_PRIVACY` | pay a private transaction's fee from this account: `Private/<id>` for an owned private account, whether or not the transaction mentions it, or `Public/<id>` for a public account the transaction already signs with |
| `--refund-to ACCOUNT_ID` | refund the surplus to this public account instead of the payer's blinded alias |
| `--allow-revert` | send a public transaction even though its simulation reverts; it still pays its fee |

`--fee-payer` needs the privacy prefix. `--refund-to` takes a bare public id, and is meant for a transaction that already credits that account publicly, such as a deshield: any other target links the transaction to it, which the wallet warns about.

Pinning both `--gas-limit` and `--max-fee` skips the simulation, so the wallet stops checking the fee for you.

`wallet help`, and `--help` on any subcommand, prints the authoritative arguments. Shell completions are in the repository's `completions/` directory.

## Where to go next

[Accounts and transfers](accounts-and-transfers.md) creates accounts and moves tokens between them in every public and private combination. [Reading the chain](reading-the-chain.md) covers getting state back out. [Pending messages](pending-messages.md) covers collecting a message someone sent you while you were offline.

If you are here to write programs rather than use them, skip to the [Quickstart](../build/quickstart.md).
