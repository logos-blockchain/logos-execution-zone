#![expect(
    clippy::arithmetic_side_effects,
    reason = "We don't care about these in tests"
)]

use std::time::Duration;

use anyhow::{Context as _, Result};
use common::transaction::LeeTransaction;
use integration_tests::{
    TIME_TO_WAIT_FOR_BLOCK_SECONDS, TestContext, public_mention,
    utils::{account_balance, get_account, new_account, send},
};
use lee::{
    AccountId,
    program::Program,
    signature::{PublicAccountSecret, initial_key},
    test_utils::TestSigner,
};
use sequencer_service_protocol::TransactionSubscriptionFilter;
use sequencer_service_rpc::RpcClient as _;
use tokio::test;
use wallet::{
    AccountIdentity, DEFAULT_MAX_FEE, ExecutionFailureKind,
    account::Label,
    cli::{
        CliAccountMention, Command, SubcommandReturnValue, account::AccountSubcommand,
        programs::native_token_transfer::AuthTransferSubcommand,
    },
    program_facades::{CreditDelivery, native_token_transfer::NativeTokenTransfer},
};

/// The sender's post-transfer balance is `before - amount - fee`.
///
/// The fee is dynamic, so sender assertions are relative while
/// recipient assertions stay exact.
fn assert_sender_paid_fee(before: u128, after: u128, amount_sent: u128) {
    let fee = before
        .checked_sub(amount_sent)
        .and_then(|rest| rest.checked_sub(after))
        .expect("sender balance must drop by at least the transferred amount");
    assert!(
        fee > 0 && fee <= DEFAULT_MAX_FEE,
        "a charged transfer must pay a fee within the protocol ceiling, got {fee}"
    );
}

#[test]
async fn successful_transfer_to_existing_account() -> Result<()> {
    let mut ctx = TestContext::new().await?;

    let sender = ctx.existing_public_accounts()[0];
    let receiver = ctx.existing_public_accounts()[1];
    let sender_before = account_balance(&ctx, sender).await?;
    let receiver_before = account_balance(&ctx, receiver).await?;

    let command = Command::AuthTransfer(AuthTransferSubcommand::Send {
        from: public_mention(sender),
        to: Some(public_mention(receiver)),
        to_npk: None,
        to_vpk: None,
        to_keys: None,
        to_initial_key: None,
        amount: 100,
    });
    let result = wallet::cli::execute_subcommand(ctx.wallet_mut(), command).await?;
    let SubcommandReturnValue::TransactionExecuted { tx_hash } = result else {
        anyhow::bail!("Expected TransactionExecuted return value");
    };

    tracing::info!("Waiting for next block creation");
    tokio::time::sleep(Duration::from_secs(TIME_TO_WAIT_FOR_BLOCK_SECONDS)).await;

    tracing::info!("Checking correct balance move");
    let acc_1_balance = account_balance(&ctx, sender).await?;
    let acc_2_balance = account_balance(&ctx, receiver).await?;

    tracing::info!(?acc_1_balance, "Balance of sender");
    tracing::info!(?acc_2_balance, "Balance of receiver");

    assert_eq!(acc_2_balance, receiver_before + 100);
    assert_sender_paid_fee(sender_before, acc_1_balance, 100);

    // The recipient already exists, so the protocol doesn't require its signature, and the
    // wallet must never sign with a key it doesn't need to use. Assert the transfer's witness
    // set contains exactly the sender's signature, not the recipient's.
    let (tx, _block_id) = ctx
        .sequencer_client()
        .get_transaction(tx_hash)
        .await?
        .context("transfer transaction should be included in a block")?;
    let LeeTransaction::Public(tx) = tx else {
        anyhow::bail!("Expected a public transaction");
    };
    let signers: Vec<_> = tx.message().nonces.keys().copied().collect();
    assert_eq!(
        signers,
        vec![sender],
        "only the sender should sign a transfer to an existing account"
    );
    assert_eq!(
        tx.witness_set().entries().len(),
        signers.len(),
        "the witness set should hold exactly the sender's entry"
    );

    Ok(())
}

#[test]
pub async fn successful_transfer_to_new_account() -> Result<()> {
    let mut ctx = TestContext::new().await?;

    let new_persistent_account_id = new_account(&mut ctx, false, None).await?;

    let sender = ctx.existing_public_accounts()[0];
    let sender_before = account_balance(&ctx, sender).await?;
    send(
        &mut ctx,
        public_mention(sender),
        public_mention(new_persistent_account_id),
        100,
    )
    .await?;

    tracing::info!("Checking correct balance move");
    let acc_1_balance = account_balance(&ctx, sender).await?;
    let acc_2_balance = account_balance(&ctx, new_persistent_account_id).await?;

    tracing::info!(?acc_1_balance, "Balance of sender");
    tracing::info!(?acc_2_balance, "Balance of receiver");

    assert_eq!(acc_2_balance, 100);
    assert_sender_paid_fee(sender_before, acc_1_balance, 100);

    Ok(())
}

// A recipient absent from public state whose key this wallet does not hold: named by its public
// key, the transfer carries that key's identity evidence, so its first credit lands.
#[test]
async fn a_foreign_recipient_named_by_its_initial_key_receives_its_first_credit() -> Result<()> {
    let mut ctx = TestContext::new().await?;

    let sender = ctx.existing_public_accounts()[0];
    let recipient_secret = PublicAccountSecret::new([77; 32]);
    let recipient_key = initial_key(&recipient_secret);
    let recipient = TestSigner::from(&recipient_secret).account_id();
    assert!(
        ctx.sequencer_client()
            .get_account(recipient, None)
            .await?
            .is_none()
    );

    let command = Command::AuthTransfer(AuthTransferSubcommand::Send {
        from: public_mention(sender),
        to: None,
        to_npk: None,
        to_vpk: None,
        to_keys: None,
        to_initial_key: Some(recipient_key),
        amount: 100,
    });
    wallet::cli::execute_subcommand(ctx.wallet_mut(), command).await?;
    tokio::time::sleep(Duration::from_secs(TIME_TO_WAIT_FOR_BLOCK_SECONDS)).await;

    assert_eq!(account_balance(&ctx, recipient).await?, 100);

    Ok(())
}

/// A transfer beyond the sender's balance is refused by the wallet before it
/// ever reaches the sequencer: the native-transfer facade balance-checks the
/// amount client-side and returns `InsufficientFundsError`. Nothing is
/// submitted, so nothing moves, nothing is charged, and no nonce burns.
///
/// A raw over-balance transfer that bypassed this check and reached settlement
/// would be *charged-reverted*, not dropped (the guest panics inside metered
/// execution, which `is_chargeable` keeps and reverts) — that path is covered
/// at the settlement level by
/// `chain_state`'s `a_charged_action_that_reverts_is_charged_not_block_rejected`.
#[test]
async fn transfer_beyond_balance_is_refused_client_side() -> Result<()> {
    let ctx = TestContext::new().await?;

    let sender = ctx.existing_public_accounts()[0];
    let receiver = ctx.existing_public_accounts()[1];
    let sender_before = account_balance(&ctx, sender).await?;
    let receiver_before = account_balance(&ctx, receiver).await?;
    let sender_nonce_before = get_account(&ctx, sender).await?.nonce.0;

    let refused = NativeTokenTransfer(ctx.wallet())
        .transfer(
            AccountIdentity::Public(sender),
            AccountIdentity::Public(receiver),
            sender_before * 2,
            CreditDelivery::Automatic,
        )
        .await
        .map(|(tx_hash, _)| tx_hash);
    assert!(
        matches!(refused, Err(ExecutionFailureKind::InsufficientFundsError)),
        "an over-balance transfer must be refused client-side, got: {refused:?}",
    );

    tracing::info!("Checking nothing was submitted: no move, no charge, no nonce burn");
    let sender_after = account_balance(&ctx, sender).await?;
    let receiver_after = account_balance(&ctx, receiver).await?;
    let sender_nonce_after = get_account(&ctx, sender).await?.nonce.0;

    assert_eq!(receiver_after, receiver_before, "nothing was transferred");
    assert_eq!(
        sender_after, sender_before,
        "a refused transfer must not be charged",
    );
    assert_eq!(
        sender_nonce_after, sender_nonce_before,
        "a refused transfer must not consume the replay nonce",
    );

    Ok(())
}

/// A transfer of the sender's whole balance passes the client-side balance check, but settlement
/// holds the sender's fee before the transfer runs, so the transfer would revert and still pay.
/// The wallet simulates it with the fee held and refuses it: nothing is submitted.
#[test]
async fn a_transfer_the_held_fee_leaves_unfunded_is_refused() -> Result<()> {
    let ctx = TestContext::new().await?;

    let sender = ctx.existing_public_accounts()[0];
    let receiver = ctx.existing_public_accounts()[1];
    let sender_before = account_balance(&ctx, sender).await?;
    let sender_nonce_before = get_account(&ctx, sender).await?.nonce.0;

    let refused = NativeTokenTransfer(ctx.wallet())
        .transfer(
            AccountIdentity::Public(sender),
            AccountIdentity::Public(receiver),
            sender_before,
            CreditDelivery::Automatic,
        )
        .await
        .map(|(tx_hash, _)| tx_hash);
    assert!(
        matches!(refused, Err(ExecutionFailureKind::SimulatedRevert(_))),
        "a transfer the held fee leaves unfunded must be refused, got: {refused:?}",
    );

    assert_eq!(account_balance(&ctx, sender).await?, sender_before);
    assert_eq!(
        get_account(&ctx, sender).await?.nonce.0,
        sender_nonce_before,
        "a refused transfer must not consume the replay nonce",
    );

    Ok(())
}

#[test]
async fn two_consecutive_successful_transfers() -> Result<()> {
    let mut ctx = TestContext::new().await?;

    let sender = ctx.existing_public_accounts()[0];
    let receiver = ctx.existing_public_accounts()[1];
    let sender_before = account_balance(&ctx, sender).await?;
    let receiver_before = account_balance(&ctx, receiver).await?;

    // First transfer
    send(
        &mut ctx,
        public_mention(sender),
        public_mention(receiver),
        100,
    )
    .await?;

    tracing::info!("Waiting for next block creation");
    tokio::time::sleep(Duration::from_secs(TIME_TO_WAIT_FOR_BLOCK_SECONDS)).await;

    tracing::info!("Checking correct balance move after first transfer");
    let acc_1_balance = account_balance(&ctx, sender).await?;
    let acc_2_balance = account_balance(&ctx, receiver).await?;

    tracing::info!(?acc_1_balance, "Balance of sender");
    tracing::info!(?acc_2_balance, "Balance of receiver");

    assert_eq!(acc_2_balance, receiver_before + 100);
    assert_sender_paid_fee(sender_before, acc_1_balance, 100);
    let sender_after_first = acc_1_balance;

    tracing::info!("First TX Success!");

    // Second transfer
    send(
        &mut ctx,
        public_mention(sender),
        public_mention(receiver),
        100,
    )
    .await?;

    tracing::info!("Waiting for next block creation");
    tokio::time::sleep(Duration::from_secs(TIME_TO_WAIT_FOR_BLOCK_SECONDS)).await;

    tracing::info!("Checking correct balance move after second transfer");
    let acc_1_balance = account_balance(&ctx, sender).await?;
    let acc_2_balance = account_balance(&ctx, receiver).await?;

    tracing::info!(?acc_1_balance, "Balance of sender");
    tracing::info!(?acc_2_balance, "Balance of receiver");

    assert_eq!(acc_2_balance, receiver_before + 200);
    assert_sender_paid_fee(sender_after_first, acc_1_balance, 100);

    tracing::info!("Second TX Success!");

    Ok(())
}

/// A fresh account holds nothing, so it cannot pay the fee for its own transaction: the wallet
/// finds no funded signer to pay, and named as the payer anyway, admission refuses the
/// submission (`PayerCannotFund`). A new account is bootstrapped by a credit from a funded
/// account instead.
#[test]
async fn fresh_account_cannot_pay_for_its_own_transaction() -> Result<()> {
    let mut ctx = TestContext::new().await?;

    let account_id = new_account(&mut ctx, false, None).await?;
    // A recipient this wallet holds no key for, so the fresh account is the only signer.
    let foreign_recipient = AccountId::new([7; 32]);
    // The foreign recipient is not admitted, so the action would revert too; let the wallet send
    // it so admission judges the payer first.
    ctx.wallet_mut().set_allow_revert(true);

    let refused = send(
        &mut ctx,
        public_mention(account_id),
        public_mention(foreign_recipient),
        0,
    )
    .await;
    let err = refused.expect_err("the wallet must find no payer for an unfunded signer");
    assert!(
        err.to_string().contains("no funded signing account"),
        "expected the wallet to find no fee payer, got: {err}",
    );

    let refused = ctx
        .wallet()
        .send_pub_tx_paid_by(
            vec![AccountIdentity::Public(account_id).balance()],
            0,
            Program::serialize_message(lee_core::native_token::Message::Transfer {
                to: foreign_recipient,
                amount: 0,
            })?,
            Some(account_id),
        )
        .await;
    let err =
        refused.expect_err("an unfunded account must not be able to pay for its own transaction");
    // Pin the specific rejection: a bare `is_err()` would pass equally on a
    // network or wallet-build failure. The wallet surfaces the sequencer's
    // fee-admission message, so match the `PayerCannotFund` text — distinct from
    // every other admission rejection.
    assert!(
        err.to_string().contains("Incorrect fee"),
        "expected a PayerCannotFund rejection, got: {err}",
    );

    tracing::info!("Checking the account was never touched");
    assert!(
        ctx.sequencer_client()
            .get_account(account_id, None)
            .await?
            .is_none()
    );

    Ok(())
}

#[test]
async fn successful_transfer_using_from_label() -> Result<()> {
    let mut ctx = TestContext::new().await?;

    // Assign a label to the sender account
    let label = Label::new("sender-label");
    let command = Command::Account(AccountSubcommand::Label {
        account_id: public_mention(ctx.existing_public_accounts()[0]),
        label: label.clone(),
    });
    wallet::cli::execute_subcommand(ctx.wallet_mut(), command).await?;

    // Send using the label instead of account ID
    let sender = ctx.existing_public_accounts()[0];
    let receiver = ctx.existing_public_accounts()[1];
    let sender_before = account_balance(&ctx, sender).await?;
    let receiver_before = account_balance(&ctx, receiver).await?;
    send(
        &mut ctx,
        CliAccountMention::Label(label),
        public_mention(receiver),
        100,
    )
    .await?;

    tracing::info!("Waiting for next block creation");
    tokio::time::sleep(Duration::from_secs(TIME_TO_WAIT_FOR_BLOCK_SECONDS)).await;

    tracing::info!("Checking correct balance move");
    let acc_1_balance = account_balance(&ctx, sender).await?;
    let acc_2_balance = account_balance(&ctx, receiver).await?;

    assert_eq!(acc_2_balance, receiver_before + 100);
    assert_sender_paid_fee(sender_before, acc_1_balance, 100);

    tracing::info!("Successfully transferred using from_label");

    Ok(())
}

#[test]
async fn successful_transfer_using_to_label() -> Result<()> {
    let mut ctx = TestContext::new().await?;

    // Assign a label to the receiver account
    let label = Label::new("receiver-label");
    let command = Command::Account(AccountSubcommand::Label {
        account_id: public_mention(ctx.existing_public_accounts()[1]),
        label: label.clone(),
    });
    wallet::cli::execute_subcommand(ctx.wallet_mut(), command).await?;

    // Send using the label for the recipient
    let sender = ctx.existing_public_accounts()[0];
    let receiver = ctx.existing_public_accounts()[1];
    let sender_before = account_balance(&ctx, sender).await?;
    let receiver_before = account_balance(&ctx, receiver).await?;
    send(
        &mut ctx,
        public_mention(sender),
        CliAccountMention::Label(label),
        100,
    )
    .await?;

    tracing::info!("Waiting for next block creation");
    tokio::time::sleep(Duration::from_secs(TIME_TO_WAIT_FOR_BLOCK_SECONDS)).await;

    tracing::info!("Checking correct balance move");
    let acc_1_balance = account_balance(&ctx, sender).await?;
    let acc_2_balance = account_balance(&ctx, receiver).await?;

    assert_eq!(acc_2_balance, receiver_before + 100);
    assert_sender_paid_fee(sender_before, acc_1_balance, 100);

    tracing::info!("Successfully transferred using to_label");

    Ok(())
}

#[test]
async fn transaction_stream_gets_two_consecutive_successful_transfers() -> Result<()> {
    let mut ctx = TestContext::new().await?;

    let sender = ctx.existing_public_accounts()[0];
    let receiver = ctx.existing_public_accounts()[1];
    let sender_before = account_balance(&ctx, sender).await?;
    let receiver_before = account_balance(&ctx, receiver).await?;

    let mut tx_stream = ctx
        .sequencer_ws_client()
        .subscribe_to_transactions(TransactionSubscriptionFilter {
            tx_hash: None,
            affects_account: Some(sender),
        })
        .await?;

    // First transfer
    send(
        &mut ctx,
        public_mention(sender),
        public_mention(receiver),
        100,
    )
    .await?;

    tracing::info!("Waiting for next block creation");
    tokio::time::sleep(Duration::from_secs(TIME_TO_WAIT_FOR_BLOCK_SECONDS)).await;

    tracing::info!("Checking correct balance move after first transfer");
    let acc_1_balance = account_balance(&ctx, sender).await?;
    let acc_2_balance = account_balance(&ctx, receiver).await?;

    tracing::info!(?acc_1_balance, "Balance of sender");
    tracing::info!(?acc_2_balance, "Balance of receiver");

    assert_eq!(acc_2_balance, receiver_before + 100);
    assert_sender_paid_fee(sender_before, acc_1_balance, 100);
    let sender_after_first = acc_1_balance;

    tracing::info!("First TX Success!");

    // Second transfer
    send(
        &mut ctx,
        public_mention(sender),
        public_mention(receiver),
        100,
    )
    .await?;

    tracing::info!("Waiting for next block creation");
    tokio::time::sleep(Duration::from_secs(TIME_TO_WAIT_FOR_BLOCK_SECONDS)).await;

    tracing::info!("Checking correct balance move after second transfer");
    let acc_1_balance = account_balance(&ctx, sender).await?;
    let acc_2_balance = account_balance(&ctx, receiver).await?;

    tracing::info!(?acc_1_balance, "Balance of sender");
    tracing::info!(?acc_2_balance, "Balance of receiver");

    assert_eq!(acc_2_balance, receiver_before + 200);
    assert_sender_paid_fee(sender_after_first, acc_1_balance, 100);

    tracing::info!("Second TX Success!");

    let resp_1 = tx_stream
        .next()
        .await
        .ok_or_else(|| anyhow::anyhow!("First response must be present"))??;
    let resp_2 = tx_stream
        .next()
        .await
        .ok_or_else(|| anyhow::anyhow!("Second response must be present"))??;

    let tx_1 = resp_1
        .tx
        .ok_or_else(|| anyhow::anyhow!("First tx must be present"))?;
    let tx_2 = resp_2
        .tx
        .ok_or_else(|| anyhow::anyhow!("Second tx must be present"))?;

    assert!(tx_1.affected_public_account_ids().contains(&sender));
    assert!(tx_2.affected_public_account_ids().contains(&sender));

    Ok(())
}
