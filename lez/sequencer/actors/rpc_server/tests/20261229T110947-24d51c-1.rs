//! Proof for finding 20261229T110947-24d51c/1.
//!
//! `getAccountsNonces` and `getProofsAndRoot` take client-sized lists and the RPC service hands
//! them to the executor whole: nothing bounds the scan (one state lookup or Merkle-path build per
//! entry, under the executor's state) or the reply it allocates. Every other list-shaped query of
//! the Sequencer RPC section is bounded (`getBlockRange` at 1,024, `getPublications` at 256).
//!
//! Each test sends a list of a size that fits the 10 MiB request body (≈ 47 bytes per base58
//! account id, ≈ 7 bytes per small position) and asserts the executor is never asked to scan more
//! than 1,024 entries, the widest bound the section names. Both fail on the code as it stands.

#![allow(clippy::all, clippy::pedantic, clippy::nursery, unused)]

mod svc {
    include!("../src/actor/service.rs");
}

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use kameo::actor::Spawn as _;
use sequencer_executor_actor::{mock::MockExecutorActor, protocol::GetProofsAndRootReply};
use sequencer_service_protocol::{AccountId, Nonce};
use sequencer_service_rpc::RpcServer as _;

/// The widest bound the Sequencer RPC section names for any list-shaped query.
const WIDEST_SPEC_BOUND: usize = 1024;

/// Fits the 10 MiB request body as JSON (≈ 47 bytes per base58 id).
const CLIENT_SIZED_LEN: usize = 200_000;

#[tokio::test]
async fn get_accounts_nonces_bounds_the_client_sized_list() {
    let forwarded = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&forwarded);
    let mut mock = MockExecutorActor::new();
    mock.expect_handle_get_account_nonces()
        .returning(move |msg, _ctx| {
            seen.store(msg.account_ids.len(), Ordering::SeqCst);
            Ok(vec![Nonce::default(); msg.account_ids.len()])
        });
    let executor_ref = MockExecutorActor::spawn(mock);
    let service = svc::Service::new(executor_ref, None);

    let ids: Vec<AccountId> = (0..CLIENT_SIZED_LEN)
        .map(|i| {
            let mut value = [0_u8; 32];
            value[..8].copy_from_slice(&(i as u64).to_le_bytes());
            AccountId::new(value)
        })
        .collect();
    let result = service.get_accounts_nonces(ids).await;

    let scanned = forwarded.load(Ordering::SeqCst);
    println!("getAccountsNonces: executor scanned {scanned} ids, result ok = {}", result.is_ok());
    assert!(
        scanned <= WIDEST_SPEC_BOUND,
        "getAccountsNonces: the executor was asked to scan {scanned} client-supplied ids; \
         no bound is applied to `account_ids`"
    );
}

#[tokio::test]
async fn get_proofs_and_root_bounds_the_client_sized_lists() {
    let forwarded = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&forwarded);
    let mut mock = MockExecutorActor::new();
    mock.expect_handle_get_proofs_and_root()
        .returning(move |msg, _ctx| {
            seen.store(
                msg.commitments.len() + msg.message_positions.len(),
                Ordering::SeqCst,
            );
            Ok(GetProofsAndRootReply {
                proofs: vec![None; msg.commitments.len()],
                message_paths: vec![None; msg.message_positions.len()],
                root: [0; 32],
            })
        });
    let executor_ref = MockExecutorActor::spawn(mock);
    let service = svc::Service::new(executor_ref, None);

    let positions: Vec<u64> = (0..CLIENT_SIZED_LEN as u64).collect();
    let result = service.get_proofs_and_root(Vec::new(), positions).await;

    let scanned = forwarded.load(Ordering::SeqCst);
    println!("getProofsAndRoot: executor built {scanned} paths, result ok = {}", result.is_ok());
    assert!(
        scanned <= WIDEST_SPEC_BOUND,
        "getProofsAndRoot: the executor was asked to build {scanned} membership paths; \
         no bound is applied to `commitments` or `message_positions`"
    );
}
