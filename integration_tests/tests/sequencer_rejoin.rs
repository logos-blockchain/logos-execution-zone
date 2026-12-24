#![expect(
    clippy::tests_outside_test_module,
    clippy::arithmetic_side_effects,
    reason = "We don't care about these in tests"
)]

//! B unstakes in full, leaves the committee, gets its stake back, then rejoins, approved by the
//! two that stayed.

use std::time::Duration;

use anyhow::{Context as _, Result, ensure};
use integration_tests::{
    account_balance, committee, get_account, init_logger, wait_for_same_chain, wait_until,
};
use lee::{AccountId, program::Program, test_utils::TestSigner};
use sequencer_service_rpc::RpcClient as _;
use test_fixtures::{
    MultiZoneTestContextBuilder, TestContext, ZoneTestContextBuilder,
    config::{self, MultiNodeTestContextConfig, SequencerPartialConfig},
    spawn_channel_observer,
};
use tokio::test;
use tracing::info;
use wallet::{AccountIdentity, AccountMention, program_facades::sequencer_stake::SequencerStake};

/// What genesis stakes each founding sequencer.
const STAKE: u128 = system_accounts::DEFAULT_MINIMUM_SEQUENCER_STAKE;

#[test]
async fn a_sequencer_leaves_the_committee_and_rejoins() -> Result<()> {
    init_logger();

    let channel = config::bedrock_channel_id();
    let partial = SequencerPartialConfig {
        block_create_timeout: Duration::from_secs(2),
        // Covers the storage price doubling at the devnet's first epoch rotations.
        priority_fee_percent: 150,
        ..SequencerPartialConfig::default()
    };

    let mut ctx = MultiZoneTestContextBuilder::default()
        .with_zone(
            ZoneTestContextBuilder::new(MultiNodeTestContextConfig {
                num_nodes: 3,
                bedrock_channel: channel,
            })
            .with_sequencer_partial_config(partial)
            .with_gossip(),
        )
        .build()
        .await
        .context("Failed to build the three-sequencer test context")?;

    let key_b = config::sequencer_signing_key_from_seed(1).public_key();
    let stake_key_b = sequencer_stake_core::SequencerKey::new(key_b.to_bytes())
        .context("Sequencer B's channel signing public key is not a valid Ed25519 point")?;

    let observer = spawn_channel_observer(ctx.bedrock_addr(), channel)?;

    // B's genesis stake sits on an account only this key can sign for.
    let owner_b = config::founding_stake_owner_secret(1);
    let ownership_b = TestSigner::from(&owner_b).account_id();
    let funds_b = system_accounts::stake_funds_account_id(&ownership_b);
    ctx.wallet_mut()
        .storage_mut()
        .key_chain_mut()
        .add_imported_public_account(owner_b);

    let config_id = system_accounts::sequencer_stake_config_account_id();
    let stake_id = programs::sequencer_stake_account_id();

    let settlement =
        TestSigner::from(&config::default_public_accounts_for_wallet()[0].0).account_id();

    wait_until("B to be accredited", || async {
        Ok(committee(&observer, channel)
            .await?
            .0
            .contains(&key_b.to_bytes()))
    })
    .await?;
    info!("B accredited from channel creation");

    // B leaves. Its fee is paid by another account, so the settlement account moves by the
    // released stake alone.
    let payer = TestSigner::from(&config::default_public_accounts_for_wallet()[1].0).account_id();
    let settlement_before = account_balance(&ctx, settlement).await?;
    send_stake_tx(
        &ctx,
        ownership_b,
        payer,
        vec![AccountIdentity::PublicNoSign(config_id).select_program_actor_state(stake_id)],
        &sequencer_stake_core::Message::UnstakeRequest {
            sequencer_key: stake_key_b,
            amount: STAKE,
            destination: settlement,
        },
    )
    .await
    .context("Failed to submit B's UnstakeRequest")?;
    info!("B requested a full unstake");

    wait_until("B to leave the committee", || async {
        Ok(!committee(&observer, channel)
            .await?
            .0
            .contains(&key_b.to_bytes()))
    })
    .await?;
    info!("B removed from the Bedrock committee");

    wait_until("B's stake to be released", || async {
        Ok(get_account(&ctx, funds_b)
            .await?
            .data
            .native_balance()
            .unwrap()
            == 0)
    })
    .await?;
    ensure!(
        account_balance(&ctx, settlement).await? == settlement_before + STAKE,
        "the released stake should have reached the settlement account"
    );
    ensure!(
        stake_entry(&ctx, stake_key_b).await?.is_none(),
        "a fully released key should have no config entry left"
    );
    info!("B's stake released in full");

    // B rejoins on the same ownership account, which stays claimed after an exit.
    let admission = integration_tests::admission(
        ctx.sequencer_client(),
        config::sequencer_signing_key_from_seed(1).as_bytes(),
        ownership_b,
        &[0, 2],
    )
    .await?;
    SequencerStake(ctx.wallet())
        .send_stake(
            AccountIdentity::Public(ownership_b),
            AccountIdentity::Public(settlement),
            stake_key_b,
            STAKE,
            Some(admission),
        )
        .await
        .map_err(|err| anyhow::anyhow!("Failed to submit B's re-stake: {err:?}"))?;

    wait_until("B's re-stake to land", || async {
        Ok(get_account(&ctx, funds_b)
            .await?
            .data
            .native_balance()
            .unwrap()
            == STAKE)
    })
    .await?;
    info!("B staked again");

    wait_until("B to be accredited again", || async {
        Ok(committee(&observer, channel)
            .await?
            .0
            .contains(&key_b.to_bytes()))
    })
    .await?;
    info!("B back in the Bedrock committee");

    // Rejoining is only real if B writes to the channel again.
    wait_until("the round-robin turn to reach B again", || async {
        Ok(committee(&observer, channel).await?.1 == Some(key_b))
    })
    .await?;

    let a = ctx
        .sequencer_client_by_node_ids(channel, 0)
        .context("Missing sequencer A")?;
    let b = ctx
        .sequencer_client_by_node_ids(channel, 1)
        .context("Missing sequencer B")?;
    let resumed_at = a.get_last_block_id().await?;
    wait_until("the chain to advance past B's rejoin", || async {
        Ok(a.get_last_block_id().await? > resumed_at)
    })
    .await?;
    wait_for_same_chain(a, b).await?;
    info!("B produces again and both sequencers agree on the chain");

    Ok(())
}

/// Sends `message` to `ownership`'s `sequencer_stake` actor, declaring `others` too; `payer`
/// covers the fee.
async fn send_stake_tx(
    ctx: &TestContext,
    ownership: AccountId,
    payer: AccountId,
    others: Vec<AccountMention>,
    message: &sequencer_stake_core::Message,
) -> Result<()> {
    let data = Program::serialize_message(message.clone())
        .context("Failed to serialize the sequencer_stake message")?;
    let root = AccountIdentity::Public(ownership)
        .select_program_actor_state(programs::sequencer_stake_account_id());
    let mut accounts = vec![root];
    accounts.extend(others);
    ctx.wallet()
        .send_pub_tx_paid_by(accounts, 0, data, Some(payer))
        .await
        .map_err(|err| anyhow::anyhow!("Failed to submit sequencer_stake transaction: {err:?}"))?;
    Ok(())
}

/// The `sequencer_stake` config entry for `sequencer_key`, if any.
async fn stake_entry(
    ctx: &TestContext,
    sequencer_key: sequencer_stake_core::SequencerKey,
) -> Result<Option<sequencer_stake_core::SequencerEntry>> {
    let account = get_account(ctx, system_accounts::sequencer_stake_config_account_id())
        .await
        .context("Failed to read the sequencer_stake config account")?;
    let config = sequencer_stake_core::SequencerStakeConfig::from_bytes(
        account
            .data
            .actor_state(programs::sequencer_stake_account_id())
            .as_ref(),
    )
    .context("config account data did not decode as a SequencerStakeConfig")?;
    Ok(config.entries.get(&sequencer_key).copied())
}
