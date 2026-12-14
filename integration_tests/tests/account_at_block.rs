//! Reads of accounts at past finalized blocks through `getAccountAtBlock` and
//! `getAccountViewAtBlock`.

#![expect(
    clippy::tests_outside_test_module,
    reason = "We don't care about these in tests"
)]

use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use integration_tests::{TestContext, public_mention};
use lee::{AccountId, Actor};
use sequencer_service_rpc::{
    BLOCK_NOT_FINAL_ERROR_CODE, ClientError, RpcClient as _, SequencerClient,
};
use tokio::test;
use wallet::cli::{
    Command, SubcommandReturnValue, programs::native_token_transfer::AuthTransferSubcommand,
};

/// Finalization can lag several minutes under CI load.
const FINALIZE_TIMEOUT: Duration = Duration::from_mins(12);

/// Polls the last finalized block id until it reaches `target`.
async fn wait_for_finalized(sequencer: &SequencerClient, target: u64) -> Result<u64> {
    let poll = async {
        loop {
            let finalized = sequencer
                .get_last_final_block_id()
                .await
                .context("Failed to read the last finalized block id")?
                .unwrap_or(0);
            if finalized >= target {
                return Ok::<_, anyhow::Error>(finalized);
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    };
    tokio::time::timeout(FINALIZE_TIMEOUT, poll)
        .await
        .with_context(|| format!("Timed out waiting for block {target} to finalize"))?
}

async fn balance_at(sequencer: &SequencerClient, account_id: AccountId, block_id: u64) -> u128 {
    sequencer
        .get_account_at_block(account_id, block_id)
        .await
        .expect("a kept finalized block answers")
        .map_or(0, |account| {
            account
                .data
                .native_balance()
                .expect("a native balance decodes")
        })
}

#[test]
async fn an_account_reads_as_it_was_after_each_finalized_block() -> Result<()> {
    let mut ctx = TestContext::new().await?;
    let sender = ctx.existing_public_accounts()[0];
    let receiver = ctx.existing_public_accounts()[1];

    let command = Command::AuthTransfer(AuthTransferSubcommand::Send {
        from: public_mention(sender),
        to: Some(public_mention(receiver)),
        to_npk: None,
        to_vpk: None,
        to_keys: None,
        to_initial_key: None,
        amount: 100,
    });
    let SubcommandReturnValue::TransactionExecuted { tx_hash } =
        wallet::cli::execute_subcommand(ctx.wallet_mut(), command).await?
    else {
        bail!("Expected TransactionExecuted return value");
    };

    let sequencer = ctx.sequencer_client();
    let included = async {
        loop {
            if let Some((_tx, block_id)) = sequencer.get_transaction(tx_hash).await? {
                return Ok::<_, anyhow::Error>(block_id);
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    };
    let block_id = tokio::time::timeout(Duration::from_mins(2), included)
        .await
        .context("Timed out waiting for the transfer's block")??;
    let final_tip = wait_for_finalized(sequencer, block_id).await?;

    // The receiver holds the 100 from the transfer's block on, and the state there is the one
    // the final tier moved past.
    let before = balance_at(sequencer, receiver, block_id - 1).await;
    let after = balance_at(sequencer, receiver, block_id).await;
    assert_eq!(after, before + 100);
    assert_eq!(balance_at(sequencer, receiver, final_tip).await, after);

    // A view reads the same state, narrowed to the one actor state.
    let view = sequencer
        .get_account_view_at_block(Actor::native_balance(receiver), block_id)
        .await?
        .context("the receiver exists after the transfer")?;
    assert_eq!(view.data.native_balance(), Ok(after));
    assert_eq!(view.data.actor_states.len(), 1);

    // A block past the final tip is refused as not final yet.
    let not_final = sequencer
        .get_account_at_block(receiver, final_tip + 1_000)
        .await
        .expect_err("a block past the final tip is refused");
    let ClientError::Call(error) = not_final else {
        bail!("Expected a call error, got {not_final:?}");
    };
    assert_eq!(error.code(), BLOCK_NOT_FINAL_ERROR_CODE);

    Ok(())
}
