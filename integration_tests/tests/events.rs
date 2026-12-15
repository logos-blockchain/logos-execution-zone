#![expect(
    clippy::tests_outside_test_module,
    reason = "We don't care about these in tests"
)]

use anyhow::Result;
use integration_tests::TestContext;
use sequencer_service_protocol::GetEventsFilter;
use sequencer_service_rpc::RpcClient as _;
use tokio::test;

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
