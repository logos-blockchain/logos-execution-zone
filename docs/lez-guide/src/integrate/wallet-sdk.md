# Building on the wallet library

`WalletCore` is the Rust client. It holds keys, builds and signs transactions, proves private ones, scans for notes a user can decrypt, and submits. Every runner under `examples/program_deployment/src/bin/` is a short client built on it, so those files are worked examples.

Source: `lez/wallet/src/lib.rs`, with account handling in `lez/wallet/src/account_manager.rs`.

## The shape of a client

```rust
let mut wallet_core = WalletCore::from_env()?;

// accounts
let (account_id, _) = wallet_core.create_new_account_public(None);   // or Some(chain_index)
let nonces = wallet_core.get_accounts_nonces(&[account_id]).await?;
wallet_core.store_persistent_data()?;

// reading
wallet_core.get_account(AccountIdWithPrivacy::Public(account_id)).await?;
wallet_core.get_account_public(account_id).await?;   // or this, for a bare id
wallet_core.get_account_balance(account_id).await?;
wallet_core.get_account_view(Actor::new(account_id, program_account_id)).await?;
wallet_core.get_last_block_id().await?;
wallet_core.get_block(block_id).await?;
wallet_core.get_transaction(tx_hash).await?;

// the mailbox
wallet_core.get_publications(from_position, limit).await?;
wallet_core.owned_pending_messages().await?;
wallet_core.find_pending_message(..).await?;

// submitting
wallet_core.send_pub_tx(..).await?;
wallet_core.send_privacy_preserving_tx(accounts, root, message_bytes, &programs).await?;
```

`store_persistent_data` is not optional. Keys created in memory and not stored are lost, which is why the examples' `deploy_program` helper calls it after creating the header and segment accounts.

## Naming an account

An account is named by an `AccountIdentity`, which has nine variants:

| Variant | Use |
|---|---|
| `Public(id)` | a public account this wallet owns and will sign for |
| `PublicNoSign(id)` | a public account to touch without signing, even if owned |
| `PublicForeign { .. }` | someone else's public account, known by its initial key |
| `PublicPda { .. }` | a public program-derived account |
| `PublicKeycard { .. }` | a public account signed by a Keycard; refused in every build, because a Keycard key cannot rotate (`lez/wallet/src/keycard_support.rs`) |
| `PrivateOwned(id)` | a private account whose keys and kind the wallet holds |
| `PrivateForeign { .. }` | a private account known only by its public keys: a destination you can send async messages to but cannot witness |
| `PrivateShared { .. }` | a shared regular private account with externally supplied keys, as from a group key |
| `PrivatePdaShared { .. }` | a shared private PDA, likewise |

The distinction that catches people: `PrivateForeign` is a send-only identity. You can address an async message to it, and you cannot produce a witness for it, because a witness needs the account's nullifier secret key (or the authorization secret key it derives from), which only the holder has. That asymmetry is why the mailbox exists ([Private accounts](../build/private-accounts.md)).

Select a program's actor state on an identity before using it:

```rust
let account = AccountIdentity::PrivateOwned(account_id)
    .select_program_actor_state(program_account_id);
```

## Submitting a private transaction

```rust
wallet_core
    .send_privacy_preserving_tx(vec![account], 0, Program::serialize_message(msg)?, &programs)
    .await?;
```

The `programs` argument must list every program the call graph may reach, keyed by deployed account id, each marked disclosed, undisclosed or shadow ([Programs, deployment and identity](../build/programs.md)). A program the execution dispatches to and that was not supplied cannot be proven.

Proving happens in process ([how long it takes](../understand/what-lez-is.md#what-it-costs)). `RISC0_DEV_MODE=1` skips real proving during development, and must never be used against a real network.

A refused submission comes back with its cause; [The sequencer's own RPC](reading-state.md#the-sequencers-own-rpc) lists the refusals and their codes.

## Deployment from Rust

The examples' helper is the shortest correct deployment, and unlike the CLI it creates the accounts.

```rust
pub async fn deploy_program<C: WalletSequencerClient>(
    wallet_core: &mut WalletCore<C>,
    bytecode: Vec<u8>,
    payer: AccountId,
) -> anyhow::Result<AccountId>
```

`WalletCore` is generic over its sequencer client, so a function taking one needs that parameter, and a struct holding one has to name the client type. `WalletCore::from_env()` returns a `WalletCore<SequencerClient>`, the HTTP client. It decodes the `ProgramBinary`, computes the user ELF's length divided by `MAX_SEGMENT_DATA_LEN`, rounded up, creates a header account and that many segment accounts, and calls `ProgramLoader(wallet_core).deploy(header, &segments, bytecode, true, Some(payer))`, hardcoding immutable. `wallet program-loader deploy` does none of the account creation, which is why the CLI needs the accounts to exist first.

`payer` must already be funded: a freshly claimed account cannot pay for its own claim.

Source: `examples/program_deployment/src/lib.rs`.

## The zone a signature is for

Every signature covers a zone id, a domain-separated SHA-256 of the channel id and the genesis hash, so a transaction signed for one zone cannot be replayed on another. Each genesis gets its own zone from a salt: the configuration may set one (no shipped network config does), otherwise one is drawn on first use and kept at `<home>/genesis_salt`. A chain recreated on the same channel is therefore normally a different zone, and the old chain's signatures stop verifying. The trap: recreating from a kept home reuses that file, so when the rest of the genesis is fixed, as with a founding set's signed stake entries in the config, the zone id repeats and the old chain's signatures replay. A solo sequencer that stakes itself at genesis signs that stake afresh each time, with fresh signing randomness, so its genesis hash and zone change even with the salt kept: a `local.json` chain recreated from a kept home came back with a new zone id. `setup --create-channel` refuses a kept salt whose store is gone, unless the config sets one; `start` does not check. Delete the file when you mean to start a new chain.

A client either pins `zone_id` in its wallet configuration, and is then safe against being pointed at a different chain, or leaves it unset and trusts whatever its sequencer reports from `getZoneId`. Pin it for anything holding value.

## Where to start reading

`run_hello_world.rs` is the minimal public client. `run_hello_world_private.rs` is the same thing privately. The public runner builds and signs its transaction by hand (fee, nonces, admission evidence); the private one builds an account mention from an `AccountIdentity` and passes it with a `ProgramCatalog` to `send_privacy_preserving_tx`.
