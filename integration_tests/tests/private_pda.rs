#![expect(
    clippy::tests_outside_test_module,
    reason = "We don't care about these in tests"
)]

use std::{collections::BTreeMap, time::Duration};

use anyhow::{Context as _, Result};
use common::transaction::LeeTransaction;
use integration_tests::{
    TIME_TO_WAIT_FOR_BLOCK_SECONDS, TestContext, get_account, utils::sync_private,
    verify_commitment_is_in_state,
};
use lee::{
    AccountId, Actor, privacy_preserving_transaction::circuit::ProgramCatalog, program::Program,
    test_utils::TestSigner,
};
use lee_core::{
    NullifierPublicKey, PrivateAccountKind,
    encryption::ViewingPublicKey,
    native_token::Message as NativeMessage,
    program::{PdaSeed, SyncMessage},
};
use sequencer_service_rpc::SequencerClient;
use test_guest_core::Script;
use testnet_initial_state::initial_pub_accounts_private_keys;
use tokio::test;
use wallet::{
    AccountIdentity, AsyncDelivery, WalletCore, WalletSequencerClient as _,
    cli::{
        Command, SubcommandReturnValue,
        account::{AccountSubcommand, NewSubcommand},
        group::GroupSubcommand,
    },
};

/// Funds a private PDA with a native transfer from a public sender, initializing it under its
/// owner's `nsk`; the fee comes from a funded private account of the wallet.
async fn fund_private_pda(
    wallet: &WalletCore<SequencerClient>,
    sender: AccountId,
    pda: AccountIdentity,
    amount: u128,
) -> Result<()> {
    let transfer = Program::serialize_message(NativeMessage::Transfer {
        to: pda.account_id(),
        amount,
    })
    .context("failed to serialize the native transfer message")?;
    wallet
        .send_tx(
            vec![
                AccountIdentity::Public(sender).balance(),
                pda.balance().without_authorization(),
            ],
            0,
            transfer,
            &ProgramCatalog::default(),
            None,
            AsyncDelivery::default(),
        )
        .await
        .map_err(|e| anyhow::anyhow!("funding the private PDA failed: {e}"))?;
    Ok(())
}

/// Spends from a private PDA to a fresh private-foreign recipient, sealing its credit.
///
/// The wallet must hold the PDA's state (i.e. it must have been synced after a receive). The
/// PDA's own actor under the proxy program is the root; it transfers out of the PDA's native
/// balance under the seed that binds the PDA to the proxy.
async fn spend_private_pda(
    wallet: &WalletCore<SequencerClient>,
    pda: AccountIdentity,
    recipient_npk: NullifierPublicKey,
    recipient_vpk: ViewingPublicKey,
    seed: PdaSeed,
    amount: u128,
    (proxy_id, spend_program): (AccountId, &ProgramCatalog),
) -> Result<()> {
    let recipient = AccountIdentity::PrivateForeign {
        npk: recipient_npk,
        vpk: recipient_vpk,
        kind: PrivateAccountKind::Regular {
            initial_key: lee_core::signing_key::TEST_INITIAL_KEY,
        },
    };
    let to = recipient.account_id();
    let (_, async_messages) = wallet
        .seal_destination(recipient.balance())
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let accounts = vec![
        pda.clone().select_program_actor_state(proxy_id),
        pda.balance(),
    ];
    let spend = Script::default().send(
        SyncMessage::new(accounts[1].actor(), &NativeMessage::Transfer { to, amount })
            .with_pda_seeds(vec![seed]),
    );
    wallet
        .send_tx(
            accounts,
            0,
            Program::serialize_message(spend)
                .context("failed to serialize the proxy's spend script")?,
            spend_program,
            None,
            async_messages,
        )
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(())
}

/// The native balance the wallet last synced for the shared account `id`.
fn shared_balance(ctx: &TestContext, id: AccountId) -> Result<u128> {
    Ok(ctx
        .wallet()
        .storage()
        .key_chain()
        .shared_private_account(id)
        .context("shared account missing after sync")?
        .account
        .data
        .native_balance()
        .unwrap())
}

/// Deploys the scripted proxy at `proxy_signer`'s account and returns the catalog that runs it.
async fn deploy_proxy(ctx: &TestContext, proxy_signer: &TestSigner) -> Result<ProgramCatalog> {
    let proxy = test_programs::scripted();
    let proxy_id = proxy_signer.account_id();
    // The circuit anchors the PDAs' authority binding to `proxy_id`'s real on-chain image, so
    // the proxy must actually be deployed there through `program_loader`, not just known
    // locally — one `WriteSegment` per `MAX_SEGMENT_DATA_LEN` chunk of the ELF (linked
    // tail-to-head), then a `CreateHeader` naming `proxy_id` itself as the header.
    let payer = &initial_pub_accounts_private_keys()[0];
    let payer_signer = TestSigner::from(&payer.secret);
    let payer_nonce = get_account(ctx, payer.account_id).await?.nonce;

    // Segments only ever hold `user_elf`.
    let user_elf = proxy.user_elf().expect("valid ProgramBinary");
    let chunks: Vec<&[u8]> = user_elf
        .chunks(program_loader_core::MAX_SEGMENT_DATA_LEN)
        .collect();
    // Base 230 avoids colliding with other fixed account ids in this test.
    let segment_signers: Vec<TestSigner> = (0..chunks.len())
        .map(|i| TestSigner::new(u8::try_from(i).unwrap().saturating_add(230)))
        .collect();
    let segment_ids: Vec<AccountId> = segment_signers.iter().map(TestSigner::account_id).collect();

    let mut next_payer_nonce = payer_nonce.0;
    for i in (0..chunks.len()).rev() {
        let segment = Actor::new(segment_ids[i], lee_core::program::PROGRAM_LOADER_ACCOUNT_ID);
        let segment_message = lee::public_transaction::Message::try_new_with_fees(
            segment,
            lee::test_utils::signed_by(vec![segment], [segment_ids[i], payer.account_id]),
            BTreeMap::from([
                (segment_ids[i], lee_core::account::Nonce(0)),
                (payer.account_id, lee_core::account::Nonce(next_payer_nonce)),
            ]),
            program_loader_core::Message::WriteSegment {
                bytecode: chunks[i].to_vec(),
                next_segment: segment_ids.get(i.saturating_add(1)).copied(),
            },
            common::test_utils::test_fee_declaration(payer.account_id),
        )?;
        let segment_witness_set = lee::test_utils::witness_for_zone(
            &segment_message,
            &ctx.default_zone_id().await?,
            &[&segment_signers[i], &payer_signer],
        );
        ctx.sequencer_client()
            .send_transaction(LeeTransaction::Public(lee::PublicTransaction::new(
                segment_message,
                segment_witness_set,
            )))
            .await?;
        next_payer_nonce = next_payer_nonce.saturating_add(1);

        // Segments link tail-to-head: the next chunk's `WriteSegment` must see this one
        // already on chain before it can reference it.
        tokio::time::sleep(Duration::from_secs(TIME_TO_WAIT_FOR_BLOCK_SECONDS)).await;
    }

    let header = Actor::new(proxy_id, lee_core::program::PROGRAM_LOADER_ACCOUNT_ID);
    let header_message = lee::public_transaction::Message::try_new_with_fees(
        header,
        lee::test_utils::signed_by(vec![header], [proxy_id, payer.account_id]),
        BTreeMap::from([
            (proxy_id, lee_core::account::Nonce(0)),
            (payer.account_id, lee_core::account::Nonce(next_payer_nonce)),
        ]),
        program_loader_core::Message::CreateHeader {
            first_segment: segment_ids[0],
            immutable: true,
        },
        common::test_utils::test_fee_declaration(payer.account_id),
    )?;
    let header_witness_set = lee::test_utils::witness_for_zone(
        &header_message,
        &ctx.default_zone_id().await?,
        &[proxy_signer, &payer_signer],
    );
    ctx.sequencer_client()
        .send_transaction(LeeTransaction::Public(lee::PublicTransaction::new(
            header_message,
            header_witness_set,
        )))
        .await?;

    tokio::time::sleep(Duration::from_secs(TIME_TO_WAIT_FOR_BLOCK_SECONDS)).await;

    Ok(ProgramCatalog::from([(proxy_id, proxy)]))
}

/// A private transfer funds Alice's private PDA, which she then spends from.
///
/// This exercises the full private PDA lifecycle: receive → sync → spend → sync → assert.
#[test]
async fn a_private_pda_receives_and_spends() -> Result<()> {
    let mut ctx = TestContext::new().await?;

    // ── Build alice's key chain ──────────────────────────────────────────────────────────────────
    let (alice_id, _alice_chain_index) = ctx.wallet_mut().create_new_account_private(None);
    let (alice_nsk, alice_npk, alice_vpk) = {
        let account = ctx
            .wallet()
            .storage()
            .key_chain()
            .private_account(alice_id)
            .expect("Account was just created, should be present");
        let kc = account.key_chain;
        (
            kc.private_key_holder.nullifier_secret_key(),
            kc.nullifier_public_key,
            kc.viewing_public_key.clone(),
        )
    };

    // The scripted proxy is deployed fresh, so its header target must be a real key the
    // wallet signs for — `program_loader` requires `is_authorized` for `CreateHeader`.
    let proxy_signer = TestSigner::new(209);
    let proxy_id = proxy_signer.account_id();
    let seed = PdaSeed::new([42; 32]);
    let amount: u128 = 100;
    let spend_program = deploy_proxy(&ctx, &proxy_signer).await?;

    let alice_pda_id = AccountId::for_private_pda(&proxy_id, &seed, &alice_npk, &alice_vpk);
    let sender = ctx.existing_public_accounts()[0];
    // Alice's wallet records the PDA it allocates, so sync follows it from its first nullifier.
    ctx.wallet_mut()
        .storage_mut()
        .key_chain_mut()
        .insert_private_account(
            alice_pda_id,
            PrivateAccountKind::Pda {
                account_id: proxy_id,
                seed,
            },
            lee::Account::default(),
        )?;

    // ── Receive ──────────────────────────────────────────────────────────────────────────────────

    tracing::info!("Sending to alice_pda");
    fund_private_pda(
        ctx.wallet_mut(),
        sender,
        AccountIdentity::PrivatePdaShared {
            authority: proxy_id,
            seed,
            nsk: alice_nsk,
            vpk: alice_vpk.clone(),
        },
        amount,
    )
    .await?;

    tracing::info!("Waiting for block");
    tokio::time::sleep(Duration::from_secs(TIME_TO_WAIT_FOR_BLOCK_SECONDS)).await;

    // Sync so alice's wallet stores the PDA's first state.
    sync_private(&mut ctx).await?;

    // The PDA must have the correct balance.
    let pda_account = ctx
        .wallet()
        .get_account_private(alice_pda_id)
        .context("alice_pda not found after sync")?;
    assert_eq!(pda_account.data.native_balance().unwrap(), amount);

    // The PDA's commitment must be in the sequencer's state.
    let commitment = ctx
        .wallet()
        .get_private_account_commitment(alice_pda_id)
        .context("commitment for alice_pda missing")?;
    assert!(
        verify_commitment_is_in_state(commitment, ctx.sequencer_client()).await,
        "alice_pda commitment not in state after receive"
    );

    // ── Spend ─────────────────────────────────────────────────────────────────────────────────────

    // A fresh recipient — a hardcoded npk not in any wallet.
    let recipient_npk = NullifierPublicKey([0xAA; 32]);
    let recipient_vpk = ViewingPublicKey::from_seed(&[0_u8; 32], &[1_u8; 32]);
    let amount_spend: u128 = 13;

    tracing::info!("Alice spending from alice_pda");
    spend_private_pda(
        ctx.wallet_mut(),
        AccountIdentity::PrivateOwned(alice_pda_id),
        recipient_npk,
        recipient_vpk,
        seed,
        amount_spend,
        (proxy_id, &spend_program),
    )
    .await?;

    tracing::info!("Waiting for block");
    tokio::time::sleep(Duration::from_secs(TIME_TO_WAIT_FOR_BLOCK_SECONDS)).await;

    sync_private(&mut ctx).await?;

    // After spending, the PDA should have the remaining balance.
    let pda_spent = ctx
        .wallet()
        .get_account_private(alice_pda_id)
        .context("alice_pda not found after spend sync")?;
    assert_eq!(
        pda_spent.data.native_balance().unwrap(),
        amount - amount_spend
    );

    // The post-spend commitment must be in state.
    let post_spend_commitment = ctx
        .wallet()
        .get_private_account_commitment(alice_pda_id)
        .context("post-spend commitment for alice_pda missing")?;
    assert!(
        verify_commitment_is_in_state(post_spend_commitment, ctx.sequencer_client()).await,
        "alice_pda post-spend commitment not in state"
    );

    tracing::info!("Private PDA receive-and-spend test passed");
    Ok(())
}

/// A group PDA the wallet creates for a deployed actor receives and spends.
///
/// The PDA is created through `account new private-gms --pda --actor`, so its keys and its
/// authority binding both name the actor's on-chain account.
#[test]
async fn a_group_pda_of_a_deployed_actor_receives_and_spends() -> Result<()> {
    let mut ctx = TestContext::new().await?;

    let proxy_signer = TestSigner::new(209);
    let proxy_id = proxy_signer.account_id();
    let spend_program = deploy_proxy(&ctx, &proxy_signer).await?;
    let seed = PdaSeed::new([42; 32]);
    let amount: u128 = 100;

    wallet::cli::execute_subcommand(
        ctx.wallet_mut(),
        Command::Group(GroupSubcommand::New {
            name: "pda-group".into(),
        }),
    )
    .await?;
    let SubcommandReturnValue::RegisterAccount { account_id: pda_id } =
        wallet::cli::execute_subcommand(
            ctx.wallet_mut(),
            Command::Account(AccountSubcommand::New(NewSubcommand::PrivateGms {
                group: "pda-group".into(),
                label: None,
                pda: true,
                seed: Some(hex::encode(seed.as_ref())),
                actor: Some(proxy_id),
                derivation_id: None,
            })),
        )
        .await?
    else {
        anyhow::bail!("Expected RegisterAccount return value");
    };
    let pda = ctx
        .wallet()
        .resolve_private_account(pda_id)
        .context("group PDA not registered")?;

    // ── Receive ──────────────────────────────────────────────────────────────────────────────────

    let sender = ctx.existing_public_accounts()[0];
    fund_private_pda(ctx.wallet_mut(), sender, pda.clone(), amount).await?;
    tokio::time::sleep(Duration::from_secs(TIME_TO_WAIT_FOR_BLOCK_SECONDS)).await;
    sync_private(&mut ctx).await?;

    assert_eq!(shared_balance(&ctx, pda_id)?, amount);

    // ── Spend ─────────────────────────────────────────────────────────────────────────────────────

    let amount_spend: u128 = 13;
    spend_private_pda(
        ctx.wallet_mut(),
        pda,
        NullifierPublicKey([0xAA; 32]),
        ViewingPublicKey::from_seed(&[0_u8; 32], &[1_u8; 32]),
        seed,
        amount_spend,
        (proxy_id, &spend_program),
    )
    .await?;
    tokio::time::sleep(Duration::from_secs(TIME_TO_WAIT_FOR_BLOCK_SECONDS)).await;
    sync_private(&mut ctx).await?;

    assert_eq!(shared_balance(&ctx, pda_id)?, amount - amount_spend);
    Ok(())
}
