#![expect(
    clippy::tests_outside_test_module,
    reason = "Integration test file, not inside a #[cfg(test)] module"
)]
#![expect(
    clippy::shadow_unrelated,
    reason = "Sequential wallet commands naturally reuse the `command` binding"
)]

//! Shared account integration tests.
//!
//! Demonstrates:
//! 1. Group creation and GMS distribution via seal/unseal.
//! 2. Shared regular private account creation via `account new private-gms`.
//! 3. Funding a shared account from a public account, by id or by its keys as a shared account.
//! 4. Syncing discovers the funded shared account state.
//! 5. A member spending the shared account.

use std::time::Duration;

use anyhow::{Context as _, Result};
use integration_tests::{
    TIME_TO_WAIT_FOR_BLOCK_SECONDS, TestContext,
    config::private_fee,
    private_mention, public_mention,
    utils::{account_balance, charged_bytes, receive_pending, send, sync_private},
};
use lee::AccountId;
use tokio::test;
use wallet::{
    account::Label,
    cli::{
        Command, SubcommandReturnValue,
        account::{AccountSubcommand, NewSubcommand},
        group::GroupSubcommand,
        programs::native_token_transfer::AuthTransferSubcommand,
    },
    storage::key_chain::SharedAccountDerivation,
};

/// Create a group, create a shared account from it, and verify registration.
#[test]
async fn group_create_and_shared_account_registration() -> Result<()> {
    let mut ctx = TestContext::new().await?;

    // Create a group
    let command = Command::Group(GroupSubcommand::New {
        name: "test-group".into(),
    });
    wallet::cli::execute_subcommand(ctx.wallet_mut(), command).await?;

    // Verify group exists
    assert!(
        ctx.wallet()
            .storage()
            .key_chain()
            .group_key_holder(&Label::new("test-group"))
            .is_some()
    );

    // Create a shared regular private account from the group
    let command = Command::Account(AccountSubcommand::New(NewSubcommand::PrivateGms {
        group: "test-group".into(),
        label: Some("shared-acc".into()),
        pda: false,
        seed: None,
        actor: None,
        derivation_id: None,
    }));

    let result = wallet::cli::execute_subcommand(ctx.wallet_mut(), command).await?;
    let SubcommandReturnValue::RegisterAccount {
        account_id: shared_account_id,
    } = result
    else {
        anyhow::bail!("Expected RegisterAccount return value");
    };

    // Verify shared account is registered in storage
    let entry = ctx
        .wallet()
        .storage()
        .key_chain()
        .shared_private_account(shared_account_id)
        .context("Shared account not found in storage")?;
    assert_eq!(entry.group_label, Label::new("test-group"));
    assert!(matches!(
        entry.derivation,
        SharedAccountDerivation::Regular { .. }
    ));

    tracing::info!(%shared_account_id, "Shared account registered");
    Ok(())
}

/// GMS seal/unseal round-trip via invite/join, verify key agreement.
#[test]
async fn group_invite_join_key_agreement() -> Result<()> {
    let mut ctx = TestContext::new().await?;

    // Generate a sealing key
    let command = Command::Group(GroupSubcommand::NewSealingKey);
    wallet::cli::execute_subcommand(ctx.wallet_mut(), command).await?;

    // Create a group
    let command = Command::Group(GroupSubcommand::New {
        name: "alice-group".into(),
    });
    wallet::cli::execute_subcommand(ctx.wallet_mut(), command).await?;

    // Seal GMS for ourselves (simulating invite to another wallet)
    let sealing_sk = ctx
        .wallet()
        .storage()
        .key_chain()
        .sealing_secret_key()
        .context("Sealing key not found")?;
    let sealing_pk = key_protocol::key_management::group_key_holder::SealingPublicKey::from_bytes(
        lee_core::encryption::ViewingPublicKey::from_seed(&sealing_sk.d, &sealing_sk.z).to_bytes(),
    );

    let holder = ctx
        .wallet()
        .storage()
        .key_chain()
        .group_key_holder(&Label::new("alice-group"))
        .context("Group not found")?;
    let sealed = holder.seal_for(&sealing_pk)?;
    let sealed_hex = hex::encode(&sealed);

    // Join under a different name (simulating Bob receiving the sealed GMS)
    let command = Command::Group(GroupSubcommand::Join {
        name: "bob-copy".into(),
        sealed: sealed_hex,
    });
    wallet::cli::execute_subcommand(ctx.wallet_mut(), command).await?;

    // Both derive the same keys for the same derivation seed
    let alice_holder = ctx
        .wallet()
        .storage()
        .key_chain()
        .group_key_holder(&Label::new("alice-group"))
        .unwrap();
    let bob_holder = ctx
        .wallet()
        .storage()
        .key_chain()
        .group_key_holder(&Label::new("bob-copy"))
        .unwrap();

    let seed = [42_u8; 32];
    let alice_npk = alice_holder
        .derive_keys_for_shared_account(&seed)
        .nullifier_public_key;
    let bob_npk = bob_holder
        .derive_keys_for_shared_account(&seed)
        .nullifier_public_key;

    assert_eq!(
        alice_npk, bob_npk,
        "Key agreement: same GMS produces same keys"
    );

    tracing::info!("Key agreement verified via invite/join");
    Ok(())
}

/// Fund a shared account from a public account via auth-transfer, then sync.
#[test]
async fn fund_shared_account_from_public() -> Result<()> {
    let mut ctx = TestContext::new().await?;

    // Create group and shared account
    let command = Command::Group(GroupSubcommand::New {
        name: "fund-group".into(),
    });
    wallet::cli::execute_subcommand(ctx.wallet_mut(), command).await?;

    let command = Command::Account(AccountSubcommand::New(NewSubcommand::PrivateGms {
        group: "fund-group".into(),
        label: None,
        pda: false,
        seed: None,
        actor: None,
        derivation_id: None,
    }));
    let result = wallet::cli::execute_subcommand(ctx.wallet_mut(), command).await?;
    let SubcommandReturnValue::RegisterAccount {
        account_id: shared_id,
    } = result
    else {
        anyhow::bail!("Expected RegisterAccount return value");
    };

    // Sync private accounts
    sync_private(&mut ctx).await?;

    // Fund from a public account
    let from_public = ctx.existing_public_accounts()[0];
    let command = Command::AuthTransfer(AuthTransferSubcommand::Send {
        from: public_mention(from_public),
        to: Some(private_mention(shared_id)),
        to_npk: None,
        to_vpk: None,
        to_keys: None,
        to_initial_key: None,
        to_shared: false,
        amount: 100,
    });
    wallet::cli::execute_subcommand(ctx.wallet_mut(), command).await?;

    tokio::time::sleep(Duration::from_secs(TIME_TO_WAIT_FOR_BLOCK_SECONDS)).await;

    // Sync private accounts
    sync_private(&mut ctx).await?;

    // Verify the shared account was updated
    let entry = ctx
        .wallet()
        .storage()
        .key_chain()
        .shared_private_account(shared_id)
        .context("Shared account not found after sync")?;

    tracing::info!(
        balance = entry.account.data.native_balance().unwrap(),
        "Shared account funded"
    );
    assert_eq!(
        entry.account.data.native_balance().unwrap(),
        100,
        "Shared account should have received 100"
    );

    Ok(())
}

/// Creates a group named `group` and a regular shared account from it, returning its id.
async fn new_shared_account(ctx: &mut TestContext, group: &str) -> Result<AccountId> {
    let command = Command::Group(GroupSubcommand::New { name: group.into() });
    wallet::cli::execute_subcommand(ctx.wallet_mut(), command).await?;
    let command = Command::Account(AccountSubcommand::New(NewSubcommand::PrivateGms {
        group: group.into(),
        label: None,
        pda: false,
        seed: None,
        actor: None,
        derivation_id: None,
    }));
    let SubcommandReturnValue::RegisterAccount { account_id } =
        wallet::cli::execute_subcommand(ctx.wallet_mut(), command).await?
    else {
        anyhow::bail!("Expected RegisterAccount return value");
    };
    sync_private(ctx).await?;
    Ok(account_id)
}

fn shared_balance(ctx: &TestContext, account_id: AccountId) -> Result<u128> {
    let entry = ctx
        .wallet()
        .storage()
        .key_chain()
        .shared_private_account(account_id)
        .context("Shared account not found")?;
    Ok(entry.account.data.native_balance()?)
}

/// A member spends the shared account under its shared witness, paying the amount and the fee.
#[test]
async fn a_member_spends_the_shared_account() -> Result<()> {
    const FUNDED: u128 = 1_000_000_000;
    let mut ctx = TestContext::new().await?;
    let shared_id = new_shared_account(&mut ctx, "spend-group").await?;
    let funder = ctx.existing_public_accounts()[0];
    let recipient = ctx.existing_public_accounts()[1];

    send(
        &mut ctx,
        public_mention(funder),
        private_mention(shared_id),
        FUNDED,
    )
    .await?;
    tokio::time::sleep(Duration::from_secs(TIME_TO_WAIT_FOR_BLOCK_SECONDS)).await;
    sync_private(&mut ctx).await?;
    assert_eq!(shared_balance(&ctx, shared_id)?, FUNDED);

    let recipient_before = account_balance(&ctx, recipient).await?;
    let sent = send(
        &mut ctx,
        private_mention(shared_id),
        public_mention(recipient),
        40,
    )
    .await?;
    tokio::time::sleep(Duration::from_secs(TIME_TO_WAIT_FOR_BLOCK_SECONDS)).await;
    sync_private(&mut ctx).await?;

    assert_eq!(
        shared_balance(&ctx, shared_id)?,
        FUNDED - 40 - private_fee(charged_bytes(&ctx, sent).await)
    );
    assert_eq!(
        account_balance(&ctx, recipient).await?,
        recipient_before + 40
    );
    Ok(())
}

/// A sender holding only the shared account's keys reaches it with `--to-shared`; without the
/// flag the same keys name a regular account.
#[test]
async fn a_sender_by_keys_reaches_the_shared_account_with_to_shared() -> Result<()> {
    let mut ctx = TestContext::new().await?;
    let shared_id = new_shared_account(&mut ctx, "keys-group").await?;
    let key_chain = ctx.wallet().storage().key_chain();
    let entry = key_chain
        .shared_private_account(shared_id)
        .context("Shared account not found")?;
    let keys = key_chain
        .derive_shared_account_keys(entry)
        .context("Group not found")?;
    let (npk, vpk) = (keys.nullifier_public_key, keys.viewing.public_key);
    assert_eq!(AccountId::for_shared_private_account(&npk, &vpk), shared_id);

    let command = Command::AuthTransfer(AuthTransferSubcommand::Send {
        from: public_mention(ctx.existing_public_accounts()[0]),
        to: None,
        to_npk: Some(hex::encode(npk.0)),
        to_vpk: Some(hex::encode(vpk.to_bytes())),
        to_keys: None,
        to_initial_key: None,
        to_shared: true,
        amount: 100,
    });
    wallet::cli::execute_subcommand(ctx.wallet_mut(), command).await?;
    tokio::time::sleep(Duration::from_secs(TIME_TO_WAIT_FOR_BLOCK_SECONDS)).await;
    sync_private(&mut ctx).await?;
    receive_pending(&mut ctx).await?;
    tokio::time::sleep(Duration::from_secs(TIME_TO_WAIT_FOR_BLOCK_SECONDS)).await;
    sync_private(&mut ctx).await?;

    // A funded private account of the wallet pays the receipt's fee, so the credit arrives whole.
    assert_eq!(shared_balance(&ctx, shared_id)?, 100);
    assert!(
        ctx.wallet()
            .storage()
            .key_chain()
            .shared_private_account(AccountId::from((&npk, &vpk)))
            .is_none(),
        "nothing reaches the regular account under the same keys"
    );
    Ok(())
}
