//! Sequecner FFI tests.

#![expect(
    clippy::tests_outside_test_module,
    reason = "Integration tests live at crate root and don't care about these lints"
)]
#![expect(
    clippy::cast_possible_truncation,
    clippy::as_conversions,
    clippy::arithmetic_side_effects,
    reason = "We don't care about it in tests"
)]

use std::time::Duration;

use anyhow::{Context as _, Result};
use core_ffi::{
    primitives::types::{
        FfiOption,
        actor::FfiDeclaredActor,
        transaction::{FfiTransaction, FfiTransactionKind},
    },
    sequencer::api::query::FfiAccountTransactionsCursor,
};
use integration_tests::{
    ffi_helpers::{primitives as primitives_ffi_helpers, sequencer as sequencer_ffi_helpers},
    get_account,
};
use lee::{AccountId, Actor};
use logos_blockchain_zone_sdk::{
    adapter::Node as _, key_management_system_service::keys::Ed25519Key,
};
use sequencer_service_rpc::RpcClient as _;
use test_fixtures::config::bedrock_channel_id;
use tracing::info;

#[test]
fn sequencer_ffi_join_setup_and_simple_queries_test() -> Result<()> {
    let sequencer_ffi_helpers::JoiningSetup {
        ctx,
        node,
        ownership_id,
        sequencer_ffi: sequencer_ffi_res,
        sequencer_home: _sequencer_home,
    } = sequencer_ffi_helpers::joining_setup(true)?;

    let ownership_id = ownership_id.expect("Must be Some on staked join");

    let sequencer_ffi =
    // SAFETY: sequencer_ffi_helpers::joining_setup guarantees validity.
    unsafe {&*sequencer_ffi_res.value} ;

    let joining_sequencer_key =
        Ed25519Key::from_bytes(&sequencer_ffi_helpers::JOINER_SIGNING_KEY).public_key();

    let joined_at = ctx
        .block_on(|ctx| ctx.sequencer_client().get_last_block_id())?
        .unwrap_or(0);
    sequencer_ffi_helpers::wait_for_sequencer_ffi_block(sequencer_ffi, joined_at)?;
    tracing::info!(joined_at, "Joining sequencer synced to block");

    // A tip past `joined_at` under the joining key is a block this node built.
    let mut poll_flag = false;
    for _ in 0..180 {
        let state = ctx
            .runtime()
            .block_on(node.channel_state(bedrock_channel_id()))
            .context("Failed to read Bedrock channel state")?
            .context("Bedrock channel does not exist")?;

        let turn = state
            .accredited_keys
            .get(usize::from(state.tip_sequencer))
            .copied();

        if turn == Some(joining_sequencer_key.into_unverified())
            && ctx
                .block_on(|ctx| ctx.sequencer_client().get_last_block_id())?
                .unwrap_or(0)
                > joined_at
        {
            poll_flag = true;
            break;
        }

        std::thread::sleep(Duration::from_secs(1));
    }

    if !poll_flag {
        anyhow::bail!("The joining sequencer failed to build a block on its turn");
    }
    info!("Joining sequencer produced a block on its round-robin turn");

    // Both nodes agree, block for block, over everything they share.
    let common = ctx
        .block_on(|ctx| ctx.sequencer_client().get_last_block_id())?.unwrap_or(0)
        .min({
            let res =
            // SAFETY: sequencer_ffi created by FFI, it is valid.
            unsafe {
                sequencer_ffi_helpers::sequencer_ffi_query_last_block(std::ptr::from_ref(sequencer_ffi))
            };
            if res.error.is_ok() && res.is_some {
                Ok(res.block_id)
            } else {
                Err(anyhow::anyhow!("Failed to get last block id from FFI"))
            }
        }?);
    for id in 1..=common {
        let leader_block = ctx.block_on(|ctx| async {
            ctx.sequencer_client()
                .get_block(id)
                .await?
                .with_context(|| format!("Leader is missing block {id}"))
        })?;

        let joiner_block_hash = {
            let joiner_block_res =
            // SAFETY: sequencer_ffi created by FFI, it is valid.
            unsafe {
                sequencer_ffi_helpers::sequencer_ffi_query_block(std::ptr::from_ref(sequencer_ffi), id)
            };
            if joiner_block_res.error.is_ok() {
                let joiner_block_opt =
                // SAFETY: FFI ensures validity of value.
                unsafe { joiner_block_res.value.read() };

                let ffi_hash = if joiner_block_opt.is_some {
                    Ok(
                        // SAFETY: FFI ensures validity of value.
                        unsafe { joiner_block_opt.value.read().header.hash },
                    )
                } else {
                    Err(anyhow::anyhow!("Block is missing in FFI"))
                };

                // SAFETY: FFI ensures validity of value.
                unsafe {
                    primitives_ffi_helpers::primitives_ffi_free_ffi_block_opt(
                        joiner_block_res.value,
                    );
                };

                ffi_hash
            } else {
                Err(anyhow::anyhow!("Failed to get last block from FFI"))
            }
        }?;
        anyhow::ensure!(
            leader_block.header.hash.0 == joiner_block_hash.data,
            "Chain divergence at block {id}: leader {:?} vs joiner {:?}",
            leader_block.header.hash.0,
            joiner_block_hash.data
        );
    }
    info!(
        shared_blocks = common,
        "Leader and joining sequencer agree on all shared blocks"
    );

    let ownership_account = ctx.block_on(|ctx| async {
        get_account(ctx, ownership_id)
            .await
            .context("Failed to read the stake ownership account")
    })?;

    assert_eq!(
        sequencer_ffi_helpers::queried_account(sequencer_ffi, ownership_id),
        Some(ownership_account)
    );
    assert_eq!(
        sequencer_ffi_helpers::queried_account(sequencer_ffi, AccountId::new([0xAB; 32])),
        None,
        "an account the chain never touched is absent, not empty"
    );

    info!(%ownership_id, "Leader and joining sequencer agree on the account");

    // SAFETY: sequencer_ffi created by FFI, it is valid.
    unsafe {
        sequencer_ffi_helpers::sequencer_ffi_stop_sequencer(sequencer_ffi_res.value);
    }

    Ok(())
}

#[test]
fn sequencer_ffi_acc_id_to_tx_map() -> Result<()> {
    let sequencer_ffi_helpers::JoiningSetup {
        ctx,
        node,
        ownership_id: owner_id,
        sequencer_ffi: sequencer_ffi_res,
        sequencer_home: _sequencer_home,
    } = sequencer_ffi_helpers::joining_setup(true)?;

    let owner_id = owner_id.expect("Must be Some on staked join");

    let sequencer_ffi =
    // SAFETY: sequencer_ffi_helpers::joining_setup guarantees validity.
    unsafe {&*sequencer_ffi_res.value} ;

    let joining_sequencer_key =
        Ed25519Key::from_bytes(&sequencer_ffi_helpers::JOINER_SIGNING_KEY).public_key();

    let joined_at = ctx
        .block_on(|ctx| ctx.sequencer_client().get_last_block_id())?
        .unwrap_or(0);
    sequencer_ffi_helpers::wait_for_sequencer_ffi_block(sequencer_ffi, joined_at)?;
    tracing::info!(joined_at, "Joining sequencer synced to block");

    // A tip past `joined_at` under the joining key is a block this node built.
    let mut poll_flag = false;
    for _ in 0..180 {
        let state = ctx
            .runtime()
            .block_on(node.channel_state(bedrock_channel_id()))
            .context("Failed to read Bedrock channel state")?
            .context("Bedrock channel does not exist")?;

        let turn = state
            .accredited_keys
            .get(usize::from(state.tip_sequencer))
            .copied();

        if turn == Some(joining_sequencer_key.into_unverified())
            && ctx
                .block_on(|ctx| ctx.sequencer_client().get_last_block_id())?
                .unwrap_or(0)
                > joined_at
        {
            poll_flag = true;
            break;
        }

        std::thread::sleep(Duration::from_secs(1));
    }

    if !poll_flag {
        anyhow::bail!("The joining sequencer failed to build a block on its turn");
    }
    info!("Joining sequencer produced a block on its round-robin turn");

    // Both nodes agree, block for block, over everything they share.
    let common = ctx
        .block_on(|ctx| ctx.sequencer_client().get_last_block_id())?.unwrap_or(0)
        .min({
            let res =
            // SAFETY: sequencer_ffi created by FFI, it is valid.
            unsafe {
                sequencer_ffi_helpers::sequencer_ffi_query_last_block(std::ptr::from_ref(sequencer_ffi))
            };
            if res.error.is_ok() && res.is_some {
                Ok(res.block_id)
            } else {
                Err(anyhow::anyhow!("Failed to get last block id from FFI"))
            }
        }?);

    // Reading block vector, then re-reading blocks from hashes to test ffi functionality.

    let joiner_block_vec_res =
            // SAFETY: FFI ensures validity of value.
            unsafe {
                sequencer_ffi_helpers::sequencer_ffi_query_block_vec(sequencer_ffi,
                FfiOption::from_value(common), common )
            };

    assert!(
        joiner_block_vec_res.error.is_ok(),
        "Block vec fetch must be successfull"
    );

    let joiner_block_vec =
    // SAFETY: FFI ensures validity of value.
    unsafe { joiner_block_vec_res.value.read() };

    for i in 0..(common.saturating_sub(1) as usize) {
        let ffi_block =
        // SAFETY: FFI ensures validity of value.
        unsafe{joiner_block_vec.get(i)};

        let ffi_block_hash = ffi_block.header.hash;

        let ffi_block_got_by_hash_res =
        // SAFETY: FFI ensures validity of value.
        unsafe{
            sequencer_ffi_helpers::sequencer_ffi_query_block_by_hash(sequencer_ffi, ffi_block_hash)
        };

        assert!(
            ffi_block_got_by_hash_res.error.is_ok(),
            "Block fetch must be successfull"
        );

        let ffi_block_got_by_hash_opt =
        // SAFETY: FFI ensures validity of value.
        unsafe{ ffi_block_got_by_hash_res.value.read() };

        assert!(ffi_block_got_by_hash_opt.is_some, "Block must be present");

        let ffi_block_got_by_hash =
        // SAFETY: FFI ensures validity of value.
        unsafe{ ffi_block_got_by_hash_opt.value.read() };

        assert_eq!(
            ffi_block_got_by_hash.header.hash.data, ffi_block_hash.data,
            "Block hashes of blocks fetched by id and hash must be the same"
        );

        // SAFETY: FFI ensures validity of value.
        unsafe {
            primitives_ffi_helpers::primitives_ffi_free_ffi_block_opt(
                ffi_block_got_by_hash_res.value,
            );
        }

        let leader_block = ctx.block_on(|ctx| async {
            ctx.sequencer_client()
                .get_block((i + 1) as u64)
                .await?
                .with_context(|| format!("Leader is missing block {}", i + 1))
        })?;

        anyhow::ensure!(
            leader_block.header.hash.0 == ffi_block_hash.data,
            "Chain divergence at block {}: leader {:?} vs joiner {:?}",
            i + 1,
            leader_block.header.hash.0,
            ffi_block_hash.data
        );
    }
    info!(
        shared_blocks = common,
        "Leader and joining sequencer agree on all shared blocks"
    );

    // Every block the joining sequencer produces distributes fees to its payout
    // account, which is this ownership account, so the number of transactions
    // indexed against it grows for as long as the node runs. `common` bounds it:
    // there is at most one such transaction per block.

    // Deliberately wrong to begin with: the query must overwrite it. If it doesn't, a short
    // page still claims a next page, and the check below fails.
    let mut next_cursor = FfiAccountTransactionsCursor {
        entry: u64::MAX,
        tx: u64::MAX,
        is_some: true,
    };
    let owner_id_transactions_res =
    // SAFETY: FFI ensures validity of value.
    unsafe{
        sequencer_ffi_helpers::sequencer_ffi_query_transactions_by_account(
            sequencer_ffi,
            owner_id.into(),
            FfiAccountTransactionsCursor {
                entry: 0,
                tx: 0,
                is_some: false,
            },
            common,
            false,
            &raw mut next_cursor,
        )
    };

    assert!(
        owner_id_transactions_res.error.is_ok(),
        "Transaction vec fetch must be successfull"
    );

    let owner_id_transactions =
    // SAFETY: the vector stays allocated until it is freed below.
    unsafe { owner_id_transactions_res.value.as_ref() }
        .context("Transaction vec must be present")?;
    anyhow::ensure!(
        !next_cursor.is_some || owner_id_transactions.len == common as usize,
        "A page of {} transactions, short of the {common} asked for, came with a next cursor",
        owner_id_transactions.len
    );

    // The root call is what the transaction is: the Stake that opened the
    // record, or one of the block rewards that followed it.
    let staking = Actor::new(owner_id, programs::sequencer_stake_account_id());
    let fee_state = Actor::new(
        system_accounts::fee_state_account_id(),
        programs::fee_account_id(),
    );
    let mut stake_txs = 0_usize;
    let mut reward_txs = 0_usize;
    for i in 0..owner_id_transactions.len {
        let owner_id_tx =
        // SAFETY: `i` is below the vector's length.
        unsafe { owner_id_transactions.get(i) };

        let (root, actors, message) = public_call(owner_id_tx)
            .with_context(|| format!("Transaction {i} against {owner_id} is not public"))?;
        anyhow::ensure!(
            actors
                .iter()
                .any(|declared| AccountId::from(declared.actor.account_id) == owner_id),
            "Transaction {i} does not declare {owner_id}"
        );

        if root == staking {
            let sequencer_stake_core::Message::Stake {
                sequencer_key,
                amount,
                ..
            } = borsh::from_slice(message)?
            else {
                anyhow::bail!("Transaction {i} sends {root:?} a message other than Stake");
            };
            anyhow::ensure!(
                sequencer_key.to_bytes() == joining_sequencer_key.to_bytes()
                    && amount == sequencer_ffi_helpers::FUNDING_BALANCE,
                "Transaction {i} stakes {amount} for {sequencer_key:?}"
            );
            stake_txs += 1;
        } else if root == fee_state {
            let fee_core::Message::Distribute { producer, .. } = borsh::from_slice(message)? else {
                anyhow::bail!("Transaction {i} sends {root:?} a message other than Distribute");
            };
            anyhow::ensure!(
                producer == owner_id,
                "Transaction {i} rewards {producer}, not {owner_id}"
            );
            reward_txs += 1;
        } else {
            anyhow::bail!(
                "Transaction {i} against {owner_id} calls {root:?}, which is neither the Stake \
                 transaction nor a block reward"
            );
        }
    }

    // One Stake opened the record, and re-reading the channel must not index it
    // a second time.
    assert_eq!(
        stake_txs, 1,
        "expected exactly one Stake transaction against {owner_id}, got {stake_txs}"
    );
    // The test waited for a block of the joining sequencer's own, so its payout
    // account has been credited at least once.
    assert!(
        reward_txs >= 1,
        "expected at least one block reward against {owner_id}, got none"
    );
    info!(
        reward_txs,
        "Joining sequencer's ownership account indexes 1 Stake and the block rewards"
    );

    // SAFETY: FFI ensures validity of value.
    unsafe {
        primitives_ffi_helpers::primitives_ffi_free_ffi_block_vec(joiner_block_vec_res.value);
    }

    // SAFETY: FFI ensures validity of value.
    unsafe {
        primitives_ffi_helpers::primitives_ffi_free_ffi_transaction_vec(
            owner_id_transactions_res.value,
        );
    }

    // SAFETY: sequencer_ffi created by FFI, it is valid.
    unsafe {
        sequencer_ffi_helpers::sequencer_ffi_stop_sequencer(sequencer_ffi_res.value);
    }

    Ok(())
}

#[test]
fn sequencer_ffi_starting_events_produced_correctly() -> Result<()> {
    let sequencer_ffi_helpers::JoiningSetup {
        ctx,
        node,
        ownership_id: _,
        sequencer_ffi: sequencer_ffi_res,
        sequencer_home: _sequencer_home,
    } = sequencer_ffi_helpers::joining_setup(true)?;

    let sequencer_ffi =
    // SAFETY: sequencer_ffi_helpers::joining_setup guarantees validity.
    unsafe {&*sequencer_ffi_res.value} ;

    let joining_sequencer_key =
        Ed25519Key::from_bytes(&sequencer_ffi_helpers::JOINER_SIGNING_KEY).public_key();

    let joined_at = ctx
        .block_on(|ctx| ctx.sequencer_client().get_last_block_id())?
        .unwrap_or(0);
    sequencer_ffi_helpers::wait_for_sequencer_ffi_block(sequencer_ffi, joined_at)?;
    tracing::info!(joined_at, "Joining sequencer synced to block");

    // A tip past `joined_at` under the joining key is a block this node built.
    let mut poll_flag = false;
    for _ in 0..180 {
        let state = ctx
            .runtime()
            .block_on(node.channel_state(bedrock_channel_id()))
            .context("Failed to read Bedrock channel state")?
            .context("Bedrock channel does not exist")?;

        let turn = state
            .accredited_keys
            .get(usize::from(state.tip_sequencer))
            .copied();

        if turn == Some(joining_sequencer_key.into_unverified())
            && ctx
                .block_on(|ctx| ctx.sequencer_client().get_last_block_id())?
                .unwrap_or(0)
                > joined_at
        {
            poll_flag = true;
            break;
        }

        std::thread::sleep(Duration::from_secs(1));
    }

    if !poll_flag {
        anyhow::bail!("The joining sequencer failed to build a block on its turn");
    }
    info!("Joining sequencer produced a block on its round-robin turn");

    let res =
            // SAFETY: sequencer_ffi created by FFI, it is valid.
            unsafe {
                sequencer_ffi_helpers::sequencer_ffi_query_last_block(std::ptr::from_ref(sequencer_ffi))
            };
    let last_common_block = if res.error.is_ok() && res.is_some {
        res.block_id
    } else {
        return Err(anyhow::anyhow!("Failed to get last block id from FFI"));
    };

    // SAFETY: sequencer_ffi created by FFI, it is valid.
    let events_res = unsafe {
        sequencer_ffi_helpers::sequencer_ffi_query_events(
            sequencer_ffi,
            1,
            FfiOption::from_value(last_common_block),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
        )
    };

    // We already produce events on a first couple of blocks
    // so there should be some

    assert!(events_res.error.is_ok(), "FFI must fetch events");

    // SAFETY: ensured by FFI.
    let events_vec = unsafe { events_res.value.read() };

    // Sanity checks: there is exactly 6 events in first block
    // All produced by the same transaction.
    assert_eq!(events_vec.len, 6);

    // SAFETY: ensured by FFI.
    let event_1 = unsafe { events_vec.get(0) };

    let producer_id = event_1.program_account_id;

    assert_eq!(event_1.block_id, 1);

    // SAFETY: ensured by FFI.
    let event_2 = unsafe { events_vec.get(1) };
    // SAFETY: ensured by FFI.
    let event_3 = unsafe { events_vec.get(2) };
    // SAFETY: ensured by FFI.
    let event_4 = unsafe { events_vec.get(3) };
    // SAFETY: ensured by FFI.
    let event_5 = unsafe { events_vec.get(4) };
    // SAFETY: ensured by FFI.
    let event_6 = unsafe { events_vec.get(5) };

    assert_eq!(event_2.block_id, 1);
    assert_eq!(event_3.block_id, 1);
    assert_eq!(event_4.block_id, 1);
    assert_eq!(event_5.block_id, 1);
    assert_eq!(event_6.block_id, 1);

    assert_eq!(event_2.program_account_id.data, producer_id.data);
    assert_eq!(event_3.program_account_id.data, producer_id.data);
    assert_eq!(event_4.program_account_id.data, producer_id.data);
    assert_eq!(event_5.program_account_id.data, producer_id.data);
    assert_eq!(event_6.program_account_id.data, producer_id.data);

    // SAFETY: events_res created by FFI, it is valid.
    unsafe {
        primitives_ffi_helpers::primitives_ffi_free_ffi_event_record_vec(events_res.value);
    }

    // SAFETY: sequencer_ffi created by FFI, it is valid.
    unsafe {
        sequencer_ffi_helpers::sequencer_ffi_stop_sequencer(sequencer_ffi_res.value);
    }

    Ok(())
}

/// The root actor, declared actors and root message of a public `tx`, borrowed from the FFI.
fn public_call(tx: &FfiTransaction) -> Option<(Actor, &[FfiDeclaredActor], &[u8])> {
    let FfiTransactionKind::Public = tx.kind else {
        return None;
    };

    let message =
        // SAFETY: the kind says the public body is the live one, allocated as long as `tx`.
        &unsafe { tx.body.public_body.as_ref() }?.message;
    let (actors, root) = (&message.public_context.actors, &message.root);

    Some((
        root.to.into(),
        // SAFETY: the FFI builds its vectors from `Vec`s, so `entries` holds `len` values.
        unsafe { std::slice::from_raw_parts(actors.entries, actors.len) },
        // SAFETY: as above.
        unsafe { std::slice::from_raw_parts(root.message.entries, root.message.len) },
    ))
}

/// A node started like `sequencer_service start` serves its RPC and ops server where told to.
#[test]
fn sequencer_ffi_serves_rpc_and_ops() -> Result<()> {
    let rpc_addr = free_local_addr()?;
    let metrics_addr = free_local_addr()?;
    let sequencer_ffi_helpers::JoiningSetup {
        ctx,
        sequencer_ffi: sequencer_ffi_res,
        sequencer_home: _sequencer_home,
        ..
    } = sequencer_ffi_helpers::joining_setup_no_stake_on(rpc_addr, metrics_addr)?;

    let sequencer_ffi =
    // SAFETY: sequencer_ffi_helpers::joining_setup_no_stake_on guarantees validity.
    unsafe { &*sequencer_ffi_res.value };

    // SAFETY: sequencer_ffi created by FFI, it is valid.
    assert!(unsafe { sequencer_ffi_helpers::sequencer_ffi_is_healthy(sequencer_ffi) });

    let health = http_get(metrics_addr, "/health")?;
    assert!(
        health.starts_with("HTTP/1.1 200") && health.contains(r#""status":"ok""#),
        "{health}"
    );
    let metrics = http_get(metrics_addr, "/metrics")?;
    assert!(metrics.starts_with("HTTP/1.1 200"), "{metrics}");

    let rpc = test_fixtures::setup::sequencer_client(rpc_addr)?;
    let rpc_block = ctx.runtime().block_on(rpc.get_last_block_id())?;
    info!(rpc_block, "Joining sequencer answers on its RPC address");

    // SAFETY: sequencer_ffi created by FFI, it is valid.
    unsafe {
        sequencer_ffi_helpers::sequencer_ffi_stop_sequencer(sequencer_ffi_res.value);
    }

    // Stopping released both addresses.
    std::net::TcpListener::bind(rpc_addr).context("RPC address still taken")?;
    std::net::TcpListener::bind(metrics_addr).context("Ops address still taken")?;

    Ok(())
}

/// A loopback address nothing listens on.
fn free_local_addr() -> Result<std::net::SocketAddr> {
    Ok(std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?)
}

/// The whole response to a plain `GET path`.
fn http_get(addr: std::net::SocketAddr, path: &str) -> Result<String> {
    use std::io::{Read as _, Write as _};

    let mut stream = std::net::TcpStream::connect(addr)?;
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
    )?;
    let mut response = String::new();
    stream.read_to_string(&mut response)?;
    Ok(response)
}
