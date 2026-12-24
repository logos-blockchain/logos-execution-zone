#![expect(
    clippy::tests_outside_test_module,
    reason = "We don't care about these in tests"
)]

use anyhow::{Context as _, Result};
use integration_tests::{
    TestContext, private_mention, public_mention,
    utils::{account_balance, get_account, new_account, send, wait_for_inclusion},
};
use lee::{
    AccountId,
    program::Program,
    signature::{INITIAL_KEY_TYPE, KeyType},
    test_utils::TestSigner,
};
use lee_core::{
    account::{ActorState, Nonce},
    native_token::Message,
    signing_key::signature_program_id,
};
use sequencer_service_rpc::RpcClient as _;
use tokio::test;
use wallet::{
    AccountIdentity, ExecutionFailureKind,
    program_facades::{CreditDelivery, native_token_transfer::NativeTokenTransfer},
};

/// Sends `sender`'s transfer to `recipient` with no client-side balance check, paid by `payer`
/// or by the sender.
async fn raw_transfer(
    ctx: &TestContext,
    sender: AccountId,
    recipient: AccountId,
    amount: u128,
    payer: Option<AccountId>,
) -> Result<common::HashType> {
    let tx_hash = ctx
        .wallet()
        .send_pub_tx_paid_by(
            vec![
                AccountIdentity::Public(sender).balance(),
                AccountIdentity::PublicNoSign(recipient).balance(),
            ],
            0,
            Program::serialize_message(Message::Transfer {
                to: recipient,
                amount,
            })?,
            payer,
        )
        .await?;
    wait_for_inclusion(ctx, tx_hash).await?;
    Ok(tx_hash)
}

fn test_signer(ctx: &TestContext, account_id: AccountId) -> Result<TestSigner> {
    Ok(TestSigner::from(
        ctx.wallet()
            .storage()
            .key_chain()
            .pub_account_secret(account_id)
            .context("the wallet holds the account")?,
    ))
}

/// The account's nonce and the key the chain stores for it.
async fn stored_key(ctx: &TestContext, account_id: AccountId) -> Result<(Nonce, ActorState)> {
    let account = get_account(ctx, account_id).await?;
    Ok((
        account.nonce,
        account.data.actor_state(signature_program_id()).clone(),
    ))
}

#[test]
async fn each_transfer_rotates_the_senders_key() -> Result<()> {
    let mut ctx = TestContext::new().await?;
    let sender = ctx.existing_public_accounts()[0];
    let receiver = ctx.existing_public_accounts()[1];
    let signer = test_signer(&ctx, sender)?;

    for _ in 0..3 {
        let (before, _) = stored_key(&ctx, sender).await?;
        send(
            &mut ctx,
            public_mention(sender),
            public_mention(receiver),
            10,
        )
        .await?;

        let (nonce, key) = stored_key(&ctx, sender).await?;
        assert_eq!(nonce.0, before.0 + 1);
        assert_eq!(key, signer.signature_state(nonce));
    }

    Ok(())
}

/// A second transfer at a pending nonce is refused; the mempool keeps the first.
#[test]
async fn a_second_transfer_at_a_pending_nonce_is_refused() -> Result<()> {
    let ctx = TestContext::new().await?;
    let sender = ctx.existing_public_accounts()[0];
    let receiver = ctx.existing_public_accounts()[1];
    let (nonce, _) = stored_key(&ctx, sender).await?;
    let transfer = async |amount| {
        NativeTokenTransfer(ctx.wallet())
            .transfer(
                AccountIdentity::Public(sender),
                AccountIdentity::Public(receiver),
                amount,
                CreditDelivery::Automatic,
            )
            .await
            .map(|(tx_hash, _)| tx_hash)
    };

    let first = transfer(10).await?;
    let second = transfer(11).await;
    assert!(
        matches!(second, Err(ExecutionFailureKind::SequencerClientError(_))),
        "the mempool refuses a second transaction at a pending nonce, got {second:?}"
    );

    wait_for_inclusion(&ctx, first).await?;
    let third = transfer(12).await?;
    wait_for_inclusion(&ctx, third).await?;
    assert_eq!(stored_key(&ctx, sender).await?.0.0, nonce.0 + 2);

    Ok(())
}

#[test]
async fn a_shield_rotates_its_public_signers_key() -> Result<()> {
    let mut ctx = TestContext::new().await?;
    let sender = ctx.existing_public_accounts()[0];
    let signer = test_signer(&ctx, sender)?;
    let (before, _) = stored_key(&ctx, sender).await?;
    let recipient = new_account(&mut ctx, true, None).await?;

    send(
        &mut ctx,
        public_mention(sender),
        private_mention(recipient),
        10,
    )
    .await?;

    let (nonce, key) = stored_key(&ctx, sender).await?;
    assert_eq!(nonce.0, before.0 + 1);
    assert_eq!(key, signer.signature_state(nonce));

    Ok(())
}

#[test]
async fn a_transfer_paid_by_a_co_signer_rotates_both_keys() -> Result<()> {
    let mut ctx = TestContext::new().await?;
    let sender = ctx.existing_public_accounts()[0];
    let recipient = ctx.existing_public_accounts()[1];
    let payer = new_account(&mut ctx, false, None).await?;
    send(
        &mut ctx,
        public_mention(sender),
        public_mention(payer),
        1_000_000_000,
    )
    .await?;
    let (sender_before, _) = stored_key(&ctx, sender).await?;

    let tx_hash = raw_transfer(&ctx, sender, recipient, 10, Some(payer)).await?;

    let (tx, _) = ctx
        .sequencer_client()
        .get_transaction(tx_hash)
        .await?
        .context("the transfer is included")?;
    let common::transaction::LeeTransaction::Public(tx) = tx else {
        anyhow::bail!("Expected a public transaction");
    };
    assert_eq!(tx.witness_set().entries().len(), 2);

    let (nonce, key) = stored_key(&ctx, sender).await?;
    assert_eq!(nonce.0, sender_before.0 + 1);
    assert_eq!(key, test_signer(&ctx, sender)?.signature_state(nonce));
    let (payer_nonce, payer_key) = stored_key(&ctx, payer).await?;
    assert_eq!(payer_nonce, Nonce(1));
    assert_eq!(
        payer_key,
        test_signer(&ctx, payer)?.signature_state(payer_nonce)
    );

    Ok(())
}

/// An over-balance transfer reaches settlement, which charges its fee, reverts it, rotates the
/// key and advances the nonce; the next transfer signs at the new nonce.
#[test]
async fn a_charged_revert_rotates_the_key_and_the_next_transfer_follows() -> Result<()> {
    let mut ctx = TestContext::new().await?;
    let sender = ctx.existing_public_accounts()[0];
    let recipient = ctx.existing_public_accounts()[1];
    let signer = test_signer(&ctx, sender)?;
    let (before, _) = stored_key(&ctx, sender).await?;
    let sender_balance = account_balance(&ctx, sender).await?;
    let recipient_balance = account_balance(&ctx, recipient).await?;

    // The transfer reverts in simulation; let the wallet send it to be charged.
    ctx.wallet_mut().set_allow_revert(true);
    raw_transfer(&ctx, sender, recipient, sender_balance * 2, None).await?;
    ctx.wallet_mut().set_allow_revert(false);

    assert_eq!(account_balance(&ctx, recipient).await?, recipient_balance);
    assert!(account_balance(&ctx, sender).await? < sender_balance);
    let (nonce, key) = stored_key(&ctx, sender).await?;
    assert_eq!(nonce.0, before.0 + 1);
    assert_eq!(key, signer.signature_state(nonce));

    send(
        &mut ctx,
        public_mention(sender),
        public_mention(recipient),
        10,
    )
    .await?;

    assert_eq!(
        account_balance(&ctx, recipient).await?,
        recipient_balance + 10
    );
    let (next, next_key) = stored_key(&ctx, sender).await?;
    assert_eq!(next.0, before.0 + 2);
    assert_eq!(next_key, signer.signature_state(next));

    Ok(())
}

/// A new account signs its first transfer with its initial WOTS+ key, rotates to Schnorr, then
/// back to WOTS+.
#[test]
async fn rotate_a_new_account_from_wots_to_schnorr_and_back() -> Result<()> {
    assert_eq!(INITIAL_KEY_TYPE, KeyType::Wots);
    let mut ctx = TestContext::new().await?;
    let funder = ctx.existing_public_accounts()[0];
    let recipient = ctx.existing_public_accounts()[1];
    let account = new_account(&mut ctx, false, None).await?;
    send(
        &mut ctx,
        public_mention(funder),
        public_mention(account),
        1_000_000_000,
    )
    .await?;
    let signer = test_signer(&ctx, account)?
        .rotating_to(KeyType::Schnorr, Nonce(1))
        .rotating_to(KeyType::Wots, Nonce(2));

    for (next, key_type) in [(Nonce(1), KeyType::Schnorr), (Nonce(2), KeyType::Wots)] {
        ctx.wallet_mut().set_next_key_type(Some(key_type));
        send(
            &mut ctx,
            public_mention(account),
            public_mention(recipient),
            10,
        )
        .await?;
        let (nonce, key) = stored_key(&ctx, account).await?;
        assert_eq!(nonce, next);
        assert_eq!(key, signer.signature_state(nonce));
    }
    ctx.wallet_mut().set_next_key_type(None);

    Ok(())
}
