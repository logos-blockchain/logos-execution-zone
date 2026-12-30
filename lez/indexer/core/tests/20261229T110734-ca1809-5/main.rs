//! Proof for finding 20261229T110734-ca1809/5.
//!
//! Spec (Indexer flow / Block consumption), step 2: "Validate the block against
//! the indexed tip ...; a re-delivered block already applied is skipped", and
//! "If ... a block does not validate or apply, the indexer **parks**".
//!
//! `accept_block` decides "already applied" before it validates, and decides it
//! on the header's claimed hash alone. An inscription that copies the header of
//! an applied block over a different body is not that block and does not
//! validate (its hash does not match its content), yet it is skipped as a
//! re-delivery instead of parking.

use common::test_utils::produce_dummy_block;
use indexer_core::{AcceptOutcome, BlockIngestError, block_store::IndexerStore};
use logos_blockchain_zone_sdk::Slot;

#[tokio::test]
async fn audit_5_block_with_an_applied_header_and_another_body_is_skipped_not_parked() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = IndexerStore::open_db(dir.path(), [1; 32], Vec::new(), Default::default())
        .expect("open store");

    let genesis = produce_dummy_block(1, None, vec![]);
    assert!(matches!(
        store.accept_block(&genesis, Slot::from(6)).await.expect("accept"),
        AcceptOutcome::Applied(_)
    ));
    // Control: a true re-delivery is skipped.
    assert!(matches!(
        store.accept_block(&genesis, Slot::from(7)).await.expect("accept"),
        AcceptOutcome::AlreadyApplied
    ));

    // Same header, different body: the header hash no longer commits to it.
    let mut forged = genesis.clone();
    forged.body.transactions.clear();
    assert_ne!(forged.header.hash, forged.recompute_hash());
    assert!(matches!(
        chain_state::validate_against_tip(None, &forged),
        Err(BlockIngestError::HashMismatch { .. })
    ));

    let outcome = store.accept_block(&forged, Slot::from(8)).await.expect("accept");
    assert!(
        matches!(outcome, AcceptOutcome::Parked(BlockIngestError::HashMismatch { .. })),
        "spec: a block that does not validate parks the indexer; this one was {} and no stall \
         was recorded ({:?})",
        match outcome {
            AcceptOutcome::AlreadyApplied => "skipped as already applied",
            AcceptOutcome::Applied(_) => "applied",
            AcceptOutcome::Parked(_) => "parked for another reason",
            AcceptOutcome::RetryableFailure(_) => "reported retryable",
        },
        store.get_stall_reason().expect("stall"),
    );
}
