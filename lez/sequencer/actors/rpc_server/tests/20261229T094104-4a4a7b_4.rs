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
use kameo::{
    Actor,
    actor::ActorRef,
    message::{Context, Message},
};
use sequencer_executor_actor::mock::MockExecutorActor;
use sequencer_gossip_actor::protocol::Publish;
use sequencer_service_rpc::RpcServer as _;
use std::{convert::Infallible, sync::Arc};
use tokio::sync::Notify;

struct Sink(usize);
impl Actor for Sink {
    type Args = Self;
    type Error = Infallible;
    async fn on_start(args: Self, _: ActorRef<Self>) -> Result<Self, Infallible> {
        Ok(args)
    }
}
impl Message<Publish> for Sink {
    type Reply = ();
    async fn handle(&mut self, msg: Publish, _: &mut Context<Self, ()>) {
        if let Publish::Transaction(_) = msg {
            self.0 += 1;
        }
    }
}
struct Pause(Arc<Notify>, Arc<Notify>);
impl Message<Pause> for Sink {
    type Reply = ();
    async fn handle(&mut self, Pause(entered, release): Pause, _: &mut Context<Self, ()>) {
        entered.notify_one();
        release.notified().await;
    }
}
struct Count;
impl Message<Count> for Sink {
    type Reply = usize;
    async fn handle(&mut self, _: Count, _: &mut Context<Self, usize>) -> usize {
        self.0
    }
}

#[tokio::test]
async fn accepted_transaction_reaches_busy_publisher() {
    use lee::signature::{INITIAL_KEY_TYPE, PublicAccountSecret, Signer};
    let common::transaction::LeeTransaction::Public(mut tx) = produce_dummy_empty_transaction()
    else {
        unreachable!()
    };
    let (&payer, &nonce) = tx.message.nonces.first_key_value().unwrap();
    tx.message.fee = Some(common::test_utils::test_fee_declaration(payer));
    let secret = PublicAccountSecret::new([1; 32]);
    tx.witness_set = lee::public_transaction::WitnessSet::sign(
        &tx.message,
        &[0; 32],
        &[Signer::new(
            &secret,
            nonce,
            INITIAL_KEY_TYPE,
            INITIAL_KEY_TYPE,
        )],
    );
    let sink = Sink::spawn_with_mailbox(Sink(0), kameo::mailbox::bounded(1));
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    sink.tell(Pause(entered.clone(), release.clone()))
        .await
        .unwrap();
    entered.notified().await;
    sink.tell(Count).try_send().unwrap();
    let mut executor = MockExecutorActor::new();
    executor
        .expect_handle_transaction()
        .once()
        .returning(|_, _| Ok(()));
    let service = service::Service::new(
        MockExecutorActor::spawn(executor),
        Some(sink.clone().recipient()),
    );
    let send = service.send_transaction(tx.into());
    let drain = async {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        release.notify_one();
    };
    let (result, ()) = tokio::join!(send, drain);
    result.expect("executor accepted the submission");
    assert_eq!(
        sink.ask(Count).await.unwrap(),
        1,
        "accepted transaction lost before gossip"
    );
}
