#![expect(
    clippy::tests_outside_test_module,
    reason = "We don't care about these in tests"
)]

use anyhow::{Context as _, Result};
use common::Finality;
use integration_tests::{TestContext, new_account, wait_for_inclusion};
use lee::{AccountId, privacy_preserving_transaction::circuit::ProgramCatalog, program::Program};
use sequencer_service_protocol::GetEventsFilter;
use sequencer_service_rpc::RpcClient as _;
use tokio::test;
use wallet::{
    AccountIdentity, AsyncDelivery, ExecutionFailureKind,
    program_facades::program_loader::ProgramLoader,
};

async fn call_event_posting_program(
    ctx: &TestContext,
    program: AccountId,
    user: AccountId,
    event: u8,
) -> Result<common::HashType, ExecutionFailureKind> {
    ctx.wallet()
        .send_tx(
            vec![AccountIdentity::Public(user).select_program_actor_state(program)],
            0,
            Program::serialize_message(event).expect("Script should serialize"),
            &ProgramCatalog::from([(program, test_programs::event_poster())]),
            None,
            AsyncDelivery::default(),
        )
        .await
        .map(|(hash, _)| hash)
}

async fn deploy(ctx: &mut TestContext, program: &Program) -> Result<AccountId> {
    let payer = ctx.existing_public_accounts()[0];
    let header = new_account(ctx, false, None).await?;
    let mut segments = Vec::new();
    for _ in program
        .user_elf()?
        .chunks(program_loader_core::MAX_SEGMENT_DATA_LEN)
    {
        segments.push(new_account(ctx, false, None).await?);
    }
    ProgramLoader(ctx.wallet())
        .deploy(header, &segments, program.elf().to_vec(), true, Some(payer))
        .await
}

#[test]
async fn get_events_at_genesis() -> Result<()> {
    let ctx = TestContext::new().await?;

    let events = ctx
        .sequencer_client()
        .get_events(
            GetEventsFilter {
                from_block: Some(1),
                to_block: Some(1),
                tx_hash: None,
                program_account_id: None,
                selector: None,
            },
            None,
        )
        .await;

    // Request must pass.
    assert!(events.is_ok());

    let events_vec = events.expect("After previous check must be ok");

    // Genesis events must be non-empty.
    assert!(!events_vec.is_empty());

    tracing::info!("Successfully retrieved genesis events");

    Ok(())
}

#[test]
async fn get_events_from_events_poster() -> Result<()> {
    let mut ctx = TestContext::new().await?;
    let program = deploy(&mut ctx, &test_programs::event_poster()).await?;
    let user = ctx.existing_public_accounts()[0];

    let hash = call_event_posting_program(&ctx, program, user, 1)
        .await
        .context("the transfer the user authorizes should be sent")?;
    wait_for_inclusion(&ctx, hash).await?;

    let (_, tx_block_id) = ctx
        .sequencer_client()
        .get_transaction(hash)
        .await?
        .ok_or_else(|| anyhow::anyhow!("Transaction with events not found"))?;

    tracing::info!("transaction with events included");

    // Wait so finality option is available.
    tokio::time::sleep(std::time::Duration::from_secs(60)).await;

    let events_at_hash = ctx
        .sequencer_client()
        .get_events(
            GetEventsFilter {
                from_block: None,
                to_block: None,
                tx_hash: Some(hash),
                program_account_id: None,
                selector: None,
            },
            None,
        )
        .await?;

    assert_eq!(events_at_hash.len(), 1);
    assert_eq!(
        events_at_hash.first().expect("There must be only one").data,
        vec![1]
    );

    let events_at_block = ctx
        .sequencer_client()
        .get_events(
            GetEventsFilter {
                from_block: Some(tx_block_id),
                to_block: None,
                tx_hash: None,
                program_account_id: None,
                selector: None,
            },
            Some(Finality::Final),
        )
        .await?;

    assert_eq!(events_at_block.len(), 1);
    assert_eq!(
        events_at_block
            .first()
            .expect("There must be only one")
            .data,
        vec![1]
    );

    Ok(())
}
