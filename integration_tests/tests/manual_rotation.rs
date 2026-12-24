#![expect(
    clippy::tests_outside_test_module,
    reason = "We don't care about these in tests"
)]

//! Manual key rotation through the wallet, against a running sequencer.

use anyhow::{Context as _, Result};
use integration_tests::{
    TestContext, private_mention, public_mention,
    utils::{get_account, new_account, send, sync_private, wait_for_inclusion},
};
use lee::{
    AccountId,
    signature::{INITIAL_KEY_TYPE, KeyType, PublicAccountSecret, private_key_state},
};
use lee_core::{
    account::{ActorState, Nonce},
    signing_key::{RotationCount, SignatureState, signature_program_id},
};
use tokio::test;
use wallet::cli::{
    CliAccountMention, Command, SubcommandReturnValue, account::AccountSubcommand,
    execute_subcommand,
};

/// Rotates the public `accounts`, paid by `fee_payer`, and waits for inclusion.
async fn rotate_key(
    ctx: &mut TestContext,
    accounts: &[AccountId],
    fee_payer: AccountId,
) -> Result<()> {
    rotate_mentions(
        ctx,
        accounts.iter().copied().map(public_mention).collect(),
        fee_payer,
    )
    .await
}

async fn rotate_mentions(
    ctx: &mut TestContext,
    accounts: Vec<CliAccountMention>,
    fee_payer: AccountId,
) -> Result<()> {
    let command = Command::Account(AccountSubcommand::RotateKey {
        accounts,
        fee_payer: private_mention(fee_payer),
    });
    let SubcommandReturnValue::TransactionExecuted { tx_hash } =
        execute_subcommand(ctx.wallet_mut(), command).await?
    else {
        anyhow::bail!("rotate-key returns its transaction hash");
    };
    wait_for_inclusion(ctx, tx_hash).await
}

fn secret(ctx: &TestContext, account: AccountId) -> Result<PublicAccountSecret> {
    ctx.wallet()
        .storage()
        .key_chain()
        .pub_account_secret(account)
        .cloned()
        .context("the wallet holds the account")
}

/// The account's nonce and the key the chain stores for it.
async fn stored_key(ctx: &TestContext, account: AccountId) -> Result<(Nonce, ActorState)> {
    let account = get_account(ctx, account).await?;
    Ok((
        account.nonce,
        account.data.actor_state(signature_program_id()).clone(),
    ))
}

/// The rotation count of the account's stored key: 0 before its first key is set.
async fn rotation_count(ctx: &TestContext, account: AccountId) -> Result<RotationCount> {
    let (_, stored) = stored_key(ctx, account).await?;
    Ok(SignatureState::count_of(SignatureState::stored(&stored)?))
}

/// The signature state holding the account's key at `rotation_count`.
fn rotated(secret: &PublicAccountSecret, rotation_count: RotationCount) -> ActorState {
    SignatureState {
        key: lee::signature::key_state(secret, INITIAL_KEY_TYPE, rotation_count),
        rotation_count,
    }
    .encode()
}

const fn plus(count: RotationCount, by: u128) -> RotationCount {
    RotationCount(
        count
            .0
            .checked_add(by)
            .expect("a test's rotation count fits"),
    )
}

#[test]
async fn a_manually_rotated_account_signs_again_at_the_same_nonce() -> Result<()> {
    let mut ctx = TestContext::new().await?;
    let account = ctx.existing_public_accounts()[0];
    let receiver = ctx.existing_public_accounts()[1];
    let fee_payer = ctx.existing_private_accounts()[0];
    let secret = secret(&ctx, account)?;
    let (nonce, _) = stored_key(&ctx, account).await?;
    let count = rotation_count(&ctx, account).await?;

    rotate_key(&mut ctx, &[account], fee_payer).await?;
    assert_eq!(
        stored_key(&ctx, account).await?,
        (nonce, rotated(&secret, plus(count, 1))),
        "the key is replaced and the nonce is unchanged"
    );
    let tx_hash = send(
        &mut ctx,
        public_mention(account),
        public_mention(receiver),
        1,
    )
    .await?;
    wait_for_inclusion(&ctx, tx_hash).await?;
    assert_eq!(
        stored_key(&ctx, account).await?,
        (Nonce(nonce.0 + 1), rotated(&secret, plus(count, 2))),
        "the rotated key signed"
    );
    Ok(())
}

#[test]
async fn a_second_manual_rotation_at_a_nonce_takes_the_next_count() -> Result<()> {
    let mut ctx = TestContext::new().await?;
    let account = ctx.existing_public_accounts()[0];
    let fee_payer = ctx.existing_private_accounts()[0];
    let secret = secret(&ctx, account)?;
    let (nonce, _) = stored_key(&ctx, account).await?;
    let count = rotation_count(&ctx, account).await?;

    for rotations in 1..=2 {
        rotate_key(&mut ctx, &[account], fee_payer).await?;
        assert_eq!(
            stored_key(&ctx, account).await?,
            (nonce, rotated(&secret, plus(count, rotations)))
        );
    }
    Ok(())
}

#[test]
async fn a_batch_rotates_two_accounts_manually() -> Result<()> {
    let mut ctx = TestContext::new().await?;
    let accounts = [
        ctx.existing_public_accounts()[0],
        ctx.existing_public_accounts()[1],
    ];
    let fee_payer = ctx.existing_private_accounts()[0];
    let before = [
        (
            stored_key(&ctx, accounts[0]).await?.0,
            rotation_count(&ctx, accounts[0]).await?,
        ),
        (
            stored_key(&ctx, accounts[1]).await?.0,
            rotation_count(&ctx, accounts[1]).await?,
        ),
    ];

    rotate_key(&mut ctx, &accounts, fee_payer).await?;

    for (account, (nonce, count)) in accounts.into_iter().zip(before) {
        let secret = secret(&ctx, account)?;
        assert_eq!(
            stored_key(&ctx, account).await?,
            (nonce, rotated(&secret, plus(count, 1)))
        );
    }
    Ok(())
}

#[test]
async fn a_fresh_account_is_rotated_manually_at_nonce_zero() -> Result<()> {
    let mut ctx = TestContext::new().await?;
    let account = new_account(&mut ctx, false, None).await?;
    let fee_payer = ctx.existing_private_accounts()[0];
    let secret = secret(&ctx, account)?;

    rotate_key(&mut ctx, &[account], fee_payer).await?;

    assert_eq!(
        stored_key(&ctx, account).await?,
        (Nonce(0), rotated(&secret, RotationCount(1)))
    );
    assert_eq!(
        ctx.wallet().current_signing_key(account).await?,
        (INITIAL_KEY_TYPE, RotationCount(1))
    );
    Ok(())
}

/// The signature state the wallet holds for its private `account`.
fn private_signature_state(
    ctx: &TestContext,
    account: AccountId,
) -> Result<Option<SignatureState>> {
    let found = ctx
        .wallet()
        .storage()
        .key_chain()
        .private_account(account)
        .context("the wallet owns the private account")?;
    Ok(SignatureState::stored(
        found.account.data.actor_state(signature_program_id()),
    )?)
}

#[test]
async fn a_private_account_is_rotated_manually_then_spends() -> Result<()> {
    assert_eq!(INITIAL_KEY_TYPE, KeyType::Wots);
    let mut ctx = TestContext::new().await?;
    let account = ctx.existing_private_accounts()[1];
    let fee_payer = ctx.existing_private_accounts()[0];
    let receiver = ctx.existing_public_accounts()[0];
    let ask = ctx
        .wallet()
        .storage()
        .key_chain()
        .private_account(account)
        .context("the wallet owns the private account")?
        .key_chain
        .private_key_holder
        .authorization_secret_key;
    let count = SignatureState::count_of(private_signature_state(&ctx, account)?);

    rotate_mentions(&mut ctx, vec![private_mention(account)], fee_payer).await?;
    sync_private(&mut ctx).await?;
    assert_eq!(
        private_signature_state(&ctx, account)?,
        Some(SignatureState {
            key: private_key_state(&ask, KeyType::Wots, plus(count, 1)),
            rotation_count: plus(count, 1),
        }),
        "the private key is replaced"
    );

    let tx_hash = send(
        &mut ctx,
        private_mention(account),
        public_mention(receiver),
        1,
    )
    .await?;
    wait_for_inclusion(&ctx, tx_hash).await?;
    sync_private(&mut ctx).await?;
    assert_eq!(
        private_signature_state(&ctx, account)?.map(|state| state.rotation_count),
        Some(plus(count, 2)),
        "the rotated key signed"
    );
    Ok(())
}
