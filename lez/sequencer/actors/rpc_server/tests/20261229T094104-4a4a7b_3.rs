#[allow(
    unused,
    clippy::all,
    clippy::pedantic,
    clippy::nursery,
    reason = "the unit file included verbatim to reach the private Service"
)]
mod service {
    include!("../src/actor/service.rs");
}
use common::test_utils::produce_dummy_empty_transaction;
use kameo::actor::Spawn as _;
use sequencer_executor_actor::mock::MockExecutorActor;
use sequencer_service_rpc::RpcServer as _;

#[tokio::test]
async fn missing_declaration_cause_reaches_client() {
    let mut executor = MockExecutorActor::new();
    executor
        .expect_handle_transaction()
        .once()
        .returning(|msg, _| {
            let err =
                sequencer_core::fees::screen(&msg.transaction, &lee::V03State::new()).unwrap_err();
            let sequencer_core::fees::Error::Classification(cause) = &err else {
                panic!("unexpected screen refusal: {err}")
            };
            let reason = cause.to_string();
            assert!(
                reason.contains("omits its required fee declaration"),
                "{reason}"
            );
            Err(sequencer_executor_actor::error::Error::IncorrectFee(
                err.into(),
            ))
        });
    let service = service::Service::new(MockExecutorActor::spawn(executor), None);
    let refusal = service
        .send_transaction(produce_dummy_empty_transaction())
        .await
        .unwrap_err();
    assert_eq!(refusal.code(), -32602);
    assert!(
        refusal.message().contains("fee declaration"),
        "lost cause: {refusal:?}"
    );
}
