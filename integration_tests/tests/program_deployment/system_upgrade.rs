use std::time::Duration;

use anyhow::{Context as _, Result};
use common::{HashType, transaction::LeeTransaction};
use integration_tests::{
    TestContext, get_account, get_account_view, new_account, wait_until, wait_until_within,
};
use lee::{AccountId, Actor};
use lee_core::{
    BlockId,
    program::{PROGRAM_LOADER_ACCOUNT_ID, ProgramHeader, ProgramId, SystemProgramName},
};
use program_loader_core::LoaderActorState as _;
use sequencer_service_rpc::{RpcClient as _, SequencerClient};
use test_fixtures::{
    MultiZoneTestContextBuilder, ZoneTestContextBuilder,
    config::{self, MultiNodeTestContextConfig, SequencerPartialConfig},
};
use tokio::test;
use wallet::program_facades::program_loader::ProgramLoader;

/// The minimum delay, plus room for the `Schedule` to land even after a reorg.
const UPGRADE_DELAY: BlockId = system_upgrader_core::MIN_UPGRADE_DELAY + 40;
const APPROVAL_LIFETIME: BlockId = 60;
/// Room to wait out [`UPGRADE_DELAY`] on a slow runner.
const ACTIVATION_TIMEOUT: Duration = Duration::from_mins(15);

fn fast_blocks() -> SequencerPartialConfig {
    SequencerPartialConfig {
        block_create_timeout: Duration::from_secs(2),
        ..SequencerPartialConfig::default()
    }
}

/// Approvals of `proposal` by every sequencer in a two-node zone, the whole committee.
async fn committee_approvals(
    ctx: &TestContext,
    proposal: &system_upgrader_core::Proposal,
    valid_until: BlockId,
) -> Result<Vec<system_upgrader_core::Approval>> {
    use sequencer_stake_core::ed25519_dalek::{Signer as _, SigningKey};

    let committee = get_account_view(ctx, system_upgrader_core::committee_actor()).await?;
    let (channel_id, salt) = sequencer_stake_core::SequencerStakeConfig::from_bytes(
        committee
            .data
            .actor_state(programs::sequencer_stake_account_id()),
    )
    .and_then(|config| Some((config.channel_id?, config.salt)))
    .context("the committee config has no channel id")?;
    let message = system_upgrader_core::approval_message(channel_id, salt, proposal, valid_until);

    [
        config::CHANNEL_SIGNING_KEY,
        *config::sequencer_signing_key_from_seed(1).to_bytes(),
    ]
    .iter()
    .map(|secret| {
        let key = SigningKey::from_bytes(secret);
        Ok(system_upgrader_core::Approval {
            signer: sequencer_stake_core::SequencerKey::new(key.verifying_key().to_bytes())
                .context("a sequencer key is a curve point")?,
            valid_until,
            signature: key.sign(&message).to_bytes().to_vec(),
        })
    })
    .collect()
}

async fn image_id(sequencer: &SequencerClient, program: AccountId) -> Result<ProgramId> {
    let header = sequencer
        .get_account_view(Actor::new(program, PROGRAM_LOADER_ACCOUNT_ID), None)
        .await?
        .unwrap_or_default();
    let header =
        ProgramHeader::from_loader_actor_state(header.data.actor_state(PROGRAM_LOADER_ACCOUNT_ID))
            .context("no program header")?;
    Ok(header.image_id)
}

/// A two-sequencer zone, gossiping: the approval threshold needs both.
async fn two_node_zone() -> Result<TestContext> {
    MultiZoneTestContextBuilder::default()
        .with_zone(
            ZoneTestContextBuilder::new(MultiNodeTestContextConfig {
                num_nodes: 2,
                ..MultiNodeTestContextConfig::default()
            })
            .with_sequencer_partial_config(fast_blocks())
            .with_gossip(),
        )
        .build()
        .await
}

/// Uploads `user_elf` as a segment chain; returns the segment ids, head first.
async fn upload(ctx: &mut TestContext, user_elf: &[u8]) -> Result<Vec<AccountId>> {
    let payer = ctx.existing_public_accounts()[0];
    let mut segment_ids = Vec::new();
    for _ in 0..program_loader_core::segment_count(user_elf) {
        segment_ids.push(new_account(ctx, false, None).await?);
    }
    let segments = program_loader_core::build_segments(user_elf, &segment_ids)?;

    // Segments link to the next one, so the chain is written tail first. Only segments: the
    // header stays the system program's own.
    for (segment_id, segment) in segment_ids.iter().zip(segments).rev() {
        let tx_hash = ProgramLoader(ctx.wallet())
            .write_segment(
                *segment_id,
                segment.bytecode,
                segment.next_segment,
                Some(payer),
            )
            .await
            .map_err(|err| anyhow::anyhow!("{err}"))?;
        ctx.wallet().poll_transaction(tx_hash).await?;
    }
    Ok(segment_ids)
}

/// Submits the whole committee's approvals of `proposal` to one sequencer and waits until gossip
/// has carried both to the other; whichever produces next builds the change from them.
async fn submit_approvals(
    ctx: &TestContext,
    proposal: &system_upgrader_core::Proposal,
) -> Result<()> {
    let now = ctx
        .sequencer_client()
        .get_last_block_id()
        .await?
        .unwrap_or(0);
    for approval in
        committee_approvals(ctx, proposal, now.saturating_add(APPROVAL_LIFETIME)).await?
    {
        let signed = system_upgrader_core::SignedApproval {
            proposal: *proposal,
            approval,
        };
        ctx.sequencer_client()
            .submit_system_approval(sequencer_service_rpc::HexBytes(borsh::to_vec(&signed)?))
            .await?;
    }
    let (channel_id, _) = ctx.zones_iter().next().context("the test has a zone")?;
    let other = ctx
        .sequencer_components_iter(*channel_id)
        .context("the zone has sequencers")?
        .nth(1)
        .context("the zone has a second sequencer")?;
    wait_until("the other sequencer to hold both approvals", || async {
        let report = other.sequencer_client.get_system_proposals().await?;
        Ok(report
            .proposals
            .iter()
            .any(|held| held.proposal_hash.0 == proposal.hash() && held.approvals.len() == 2))
    })
    .await
}

/// Submits only the first committee key's approval of `proposal`.
async fn submit_one_approval(
    ctx: &TestContext,
    proposal: &system_upgrader_core::Proposal,
) -> Result<()> {
    let now = ctx
        .sequencer_client()
        .get_last_block_id()
        .await?
        .unwrap_or(0);
    let approval = committee_approvals(ctx, proposal, now.saturating_add(APPROVAL_LIFETIME))
        .await?
        .into_iter()
        .next()
        .context("the committee has a key")?;
    let signed = system_upgrader_core::SignedApproval {
        proposal: *proposal,
        approval,
    };
    ctx.sequencer_client()
        .submit_system_approval(sequencer_service_rpc::HexBytes(borsh::to_vec(&signed)?))
        .await?;
    Ok(())
}

/// `name`'s pending upgrade, as the registry holds it.
async fn scheduled(
    ctx: &TestContext,
    name: &SystemProgramName,
) -> Result<Option<system_upgrader_core::ScheduledUpgrade>> {
    let registry = get_account_view(ctx, system_upgrader_core::registry_actor()).await?;
    let registry = system_upgrader_core::Registry::from_bytes(
        registry
            .data
            .actor_state(system_upgrader_core::SYSTEM_UPGRADER_ACCOUNT_ID),
    )
    .context("the registry decodes")?;
    Ok(registry.scheduled(name))
}

/// Has the committee approve `bridge`'s upgrade to the chain at `first_segment`, and waits until
/// the producer has scheduled it; returns its activation height.
async fn schedule_bridge_upgrade(
    ctx: &TestContext,
    first_segment: AccountId,
    image_id: ProgramId,
) -> Result<BlockId> {
    let now = ctx
        .sequencer_client()
        .get_last_block_id()
        .await?
        .unwrap_or(0);
    let activation_height = now.saturating_add(UPGRADE_DELAY);
    submit_approvals(
        ctx,
        &system_upgrader_core::Proposal::Schedule {
            name: programs::BRIDGE_NAME,
            first_segment,
            image_id,
            immutable: false,
            activation_height,
        },
    )
    .await?;
    let expected = system_upgrader_core::ScheduledUpgrade {
        first_segment,
        image_id,
        immutable: false,
        activation_height,
    };
    wait_until("the upgrade to be scheduled", || async {
        Ok(scheduled(ctx, &programs::BRIDGE_NAME).await? == Some(expected))
    })
    .await?;
    Ok(activation_height)
}

/// Waits until every sequencer in the zone runs `program` as `expected`.
async fn every_sequencer_runs(
    ctx: &TestContext,
    program: AccountId,
    expected: ProgramId,
) -> Result<()> {
    let (channel_id, _) = ctx.zones_iter().next().context("a zone")?;
    for sequencer in ctx
        .sequencer_components_iter(*channel_id)
        .context("the zone's sequencers")?
    {
        wait_until("every sequencer to run the new code", || async {
            Ok(image_id(&sequencer.sequencer_client, program).await.ok() == Some(expected))
        })
        .await?;
    }
    Ok(())
}

/// Has `program`, running the scripted guest, write into a fresh account's actor state, and
/// checks it did.
async fn run_scripted_write(ctx: &mut TestContext, program: AccountId) -> Result<()> {
    let written = vec![1_u8, 2, 3];
    let (target, _) = run_script(
        ctx,
        program,
        test_guest_core::Script::write(written.clone()),
    )
    .await?;
    let view = get_account_view(ctx, target).await?;
    assert_eq!(view.data.actor_state(program).as_ref(), written.as_slice());
    Ok(())
}

/// Runs `script` on `program` from a fresh account, returning its actor and the transaction.
async fn run_script(
    ctx: &mut TestContext,
    program: AccountId,
    script: test_guest_core::Script,
) -> Result<(Actor, HashType)> {
    let payer = ctx.existing_public_accounts()[0];
    let target_id = new_account(ctx, false, None).await?;
    let signers = [target_id, payer];
    let nonces: std::collections::BTreeMap<_, _> = signers
        .into_iter()
        .zip(ctx.wallet_mut().get_accounts_nonces(&signers).await?)
        .collect();
    let target = Actor::new(target_id, program);
    let message = lee::public_transaction::Message::try_new_with_fees(
        target,
        lee::test_utils::signed_by([target], nonces.keys().copied()),
        nonces,
        script,
        common::test_utils::test_fee_declaration(payer),
    )?;
    let signers = signers.map(|id| {
        lee::test_utils::TestSigner::from(
            ctx.wallet()
                .storage()
                .key_chain()
                .pub_account_secret(id)
                .expect("the wallet holds both secrets"),
        )
    });
    let witness_set = lee::test_utils::witness_for_zone(
        &message,
        &ctx.default_zone_id().await?,
        &[&signers[0], &signers[1]],
    );
    let tx_hash = wallet::WalletSequencerClient::send_transaction(
        ctx.sequencer_client(),
        LeeTransaction::Public(lee::PublicTransaction::new(message, witness_set)),
    )
    .await?;
    ctx.wallet().poll_transaction(tx_hash).await?;
    Ok((target, tx_hash))
}

/// The new code is uploaded, the committee's approvals of `bridge`'s upgrade are submitted to one
/// sequencer and gossiped to the other, the producer schedules it, and from the block it activates
/// in `bridge` runs it while blocks keep coming.
#[test]
async fn an_approved_system_upgrade_goes_live_at_its_height() -> Result<()> {
    let new_code = test_programs::scripted();
    let bridge = programs::bridge_account_id();
    let mut ctx = two_node_zone().await?;

    assert_eq!(
        image_id(ctx.sequencer_client(), bridge).await?,
        programs::bridge().id()
    );
    // `bridge`'s PDA holds the unissued supply; nothing in this test draws on it.
    let supply_before = get_account(&ctx, system_accounts::bridge_account_id()).await?;

    let segment_ids = upload(&mut ctx, &new_code.user_elf()?).await?;
    let activation_height = schedule_bridge_upgrade(&ctx, segment_ids[0], new_code.id()).await?;
    // Read before the height, so a chain still short of it after the read was short during it.
    let image_before = image_id(ctx.sequencer_client(), bridge).await?;
    if ctx
        .sequencer_client()
        .get_last_block_id()
        .await?
        .unwrap_or(0)
        < activation_height
    {
        assert_eq!(
            image_before,
            programs::bridge().id(),
            "nothing changes before the upgrade's height"
        );
    }

    wait_until_within("bridge to run the new code", ACTIVATION_TIMEOUT, || async {
        Ok(image_id(ctx.sequencer_client(), bridge).await? == new_code.id())
    })
    .await?;

    every_sequencer_runs(&ctx, bridge, new_code.id()).await?;
    assert_eq!(
        get_account(&ctx, system_accounts::bridge_account_id()).await?,
        supply_before,
        "an upgrade replaces code, not the program's accounts"
    );

    // `bridge` now runs the scripted guest, which the old code could not decode. Only an injected
    // deposit may write bridge state, so the script keeps it.
    let (_, tx_hash) = run_script(&mut ctx, bridge, test_guest_core::Script::default()).await?;
    let receipt = ctx
        .sequencer_client()
        .get_transaction_receipt(tx_hash)
        .await?
        .expect("the script's transaction is included");
    assert!(receipt.success, "the upgraded bridge runs the script");

    let upgraded_at = ctx
        .sequencer_client()
        .get_last_block_id()
        .await?
        .unwrap_or(0);
    wait_until("blocks to keep coming after the upgrade", || async {
        Ok(ctx
            .sequencer_client()
            .get_last_block_id()
            .await?
            .unwrap_or(0)
            > upgraded_at.saturating_add(2))
    })
    .await?;

    Ok(())
}

/// The committee schedules `bridge`'s upgrade and then one key, the cancel quorum's floor, cancels
/// it: the chain passes the activation height with `bridge` unchanged, and every block validates.
#[test]
async fn a_cancelled_system_upgrade_never_goes_live() -> Result<()> {
    let new_code = test_programs::scripted();
    let bridge = programs::bridge_account_id();
    let mut ctx = two_node_zone().await?;
    let segment_ids = upload(&mut ctx, &new_code.user_elf()?).await?;
    let activation_height = schedule_bridge_upgrade(&ctx, segment_ids[0], new_code.id()).await?;

    submit_one_approval(
        &ctx,
        &system_upgrader_core::Proposal::Cancel {
            name: programs::BRIDGE_NAME,
            first_segment: segment_ids[0],
            activation_height,
        },
    )
    .await?;
    wait_until("the upgrade to be cancelled", || async {
        Ok(scheduled(&ctx, &programs::BRIDGE_NAME).await?.is_none())
    })
    .await?;

    wait_until_within(
        "the chain to pass the cancelled upgrade's height",
        ACTIVATION_TIMEOUT,
        || async {
            Ok(ctx
                .sequencer_client()
                .get_last_block_id()
                .await?
                .unwrap_or(0)
                > activation_height.saturating_add(2))
        },
    )
    .await?;
    assert_eq!(
        image_id(ctx.sequencer_client(), bridge).await?,
        programs::bridge().id(),
        "a cancelled upgrade never applies"
    );

    Ok(())
}

/// The committee approves installing a new system program; the producer builds the `Install`,
/// and every sequencer runs the program at its system address while every block validates.
#[test]
async fn an_approved_system_program_installs_and_runs() -> Result<()> {
    let new_code = test_programs::scripted();
    let name = SystemProgramName::new(b"installed_program");
    let program = AccountId::from_system_program_name(&name);
    let mut ctx = two_node_zone().await?;
    let segment_ids = upload(&mut ctx, &new_code.user_elf()?).await?;

    submit_approvals(
        &ctx,
        &system_upgrader_core::Proposal::Install {
            name,
            first_segment: segment_ids[0],
            image_id: new_code.id(),
            immutable: false,
        },
    )
    .await?;

    every_sequencer_runs(&ctx, program, new_code.id()).await?;
    run_scripted_write(&mut ctx, program).await?;

    Ok(())
}
