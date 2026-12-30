//! Proof for finding 20261229T094104-4a4a7b/1.
//!
//! Spec (lez-specs v0.4, Transaction submission, stateless check 2): the sequencer refuses a
//! transaction that "invoke[s] a sequencer-only program (the fee program or the system
//! upgrader) at the top level". A privacy-preserving transaction's `public_root` is its
//! top-level public call, yet `send_transaction` only inspects `public_call()`, which is `None`
//! for every privacy-preserving transaction, so such a call reaches the executor (admission and
//! the mempool) instead of being refused with -32602.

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

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use common::transaction::{LeeTransaction, fee_refund_invocation};
use kameo::actor::Spawn as _;
use lee::{
    AccountId,
    privacy_preserving_transaction::{
        Message as PrivateMessage, PrivacyPreservingTransaction, WitnessSet as PrivateWitnessSet,
        circuit::Proof,
    },
};
use sequencer_executor_actor::mock::MockExecutorActor;
use sequencer_service_rpc::RpcServer as _;

/// A privacy-preserving transaction whose top-level public call is the fee program's `Refund`.
fn private_tx_rooted_at_the_fee_program() -> LeeTransaction {
    let root = fee_refund_invocation(AccountId::new([1; 32]), 1)
        .execution
        .root
        .clone();
    assert!(
        sequencer_core::is_sequencer_only_program(root.to.program_account_id),
        "fixture: the root call targets the fee program, a sequencer-only program"
    );
    let mut message = PrivateMessage::default();
    message.execution.public_root = Some(root);
    LeeTransaction::PrivacyPreserving(PrivacyPreservingTransaction::new(
        message,
        PrivateWitnessSet::from_raw_parts(vec![], Proof::from_inner(vec![])),
    ))
}

#[tokio::test]
async fn a_private_transaction_invoking_the_fee_program_top_level_is_refused_at_the_door() {
    let forwarded = Arc::new(AtomicUsize::new(0));
    let mut mock = MockExecutorActor::new();
    {
        let forwarded = Arc::clone(&forwarded);
        mock.expect_handle_transaction().returning(move |_, _| {
            forwarded.fetch_add(1, Ordering::SeqCst);
            Ok(())
        });
    }
    let executor_ref = MockExecutorActor::spawn(mock);
    let svc = service::Service::new(executor_ref, None);

    let result = svc
        .send_transaction(private_tx_rooted_at_the_fee_program())
        .await;

    println!(
        "send_transaction -> {:?}; forwarded to executor {} time(s)",
        result.as_ref().map_err(|e| (e.code(), e.message().to_owned())),
        forwarded.load(Ordering::SeqCst)
    );
    assert_eq!(
        forwarded.load(Ordering::SeqCst),
        0,
        "spec step 2: a top-level sequencer-only call must be refused before admission, \
         but it was forwarded to the executor"
    );
    let err = result.expect_err("spec step 2: a top-level fee-program call must be refused");
    assert_eq!(err.code(), -32602, "spec: refused with InvalidParams");
}
