//! Proof for finding 20261229T110734-ca1809/6.
//!
//! Spec (Indexer flow / Block consumption): "On startup the indexer checks that
//! its store still belongs to the chain the channel serves. On a mismatch it
//! refuses to start, unless `allow_chain_reset` is set, in which case it wipes
//! its store and re-indexes from the start." And: "one slot can carry several
//! L2 blocks".
//!
//! The startup anchor is the tip (or the parked block) at its L1 slot, and the
//! check reads that slot from its first message. When the same slot also holds
//! another inscription with the anchor's block id and a different hash, ahead
//! of the anchor, the check meets that one first and reports a different
//! chain. The channel has not changed: the indexer itself read both
//! inscriptions, parked on one and applied the other.
//!
//! The store, `accept_block` and `get_startup_anchor` (private, hence
//! `include!`) run unchanged. The channel read of
//! `chain_state::verify_chain_consistency` needs a Bedrock node, so the test
//! feeds the same slot content to `AnchorConsistencyCheck` with the loop that
//! function runs (consistency.rs: decode each block inscription with Borsh,
//! `observe` it, stop at the first verdict, then `finish`).

include!("../../src/lib.rs");

use common::test_utils::produce_dummy_block;

fn core_at(dir: &Path) -> IndexerCore {
    IndexerCore::open(
        IndexerConfig {
            consensus_info_polling_interval: std::time::Duration::from_millis(1),
            bedrock_config: config::ClientConfig {
                addr: "http://localhost:1".parse().expect("url"),
                auth: None,
            },
            channel_id: config::ChannelId::from([1; 32]),
            allow_chain_reset: false,
            backfill_batch_slots: config::default_backfill_batch_slots(),
            event_filter: config::EventFilterConfig::default(),
        },
        dir,
    )
    .expect("open core")
}

/// What `IndexerCore::new` concludes at the next start, the channel still
/// serving `inscriptions` (in this order) at `slot` and nothing after it.
fn startup_verdict(core: &IndexerCore, inscriptions: &[Vec<u8>], slot: Slot) -> ChainConsistency {
    let anchor = core
        .get_startup_anchor()
        .expect("anchor")
        .expect("a non-empty store has an anchor");
    let mut check = chain_state::AnchorConsistencyCheck::new(anchor);
    // The channel tip is the slot itself: the frontier check passes.
    check.check_frontier(Some(slot));
    for data in inscriptions {
        let block = borsh::from_slice::<Block>(data).ok();
        if check.observe(block.as_ref(), slot).is_some() {
            break;
        }
    }
    check.finish()
}

/// Slot 7 carries an invalid block 1 (its header hash does not match its body)
/// and then the valid block 1. The indexer parks on the first, resumes on the
/// second, and is caught up with no stall.
#[tokio::test]
async fn audit_6_rejected_block_ahead_of_the_tip_in_its_slot_fails_the_startup_check() {
    let dir = tempfile::tempdir().expect("tempdir");
    let core = core_at(dir.path());
    let slot = Slot::from(7);

    let good = produce_dummy_block(1, None, vec![]);
    let mut bad = good.clone();
    bad.header.hash = common::HashType([9; 32]);

    assert!(matches!(
        core.store.accept_block(&bad, slot).await.expect("accept"),
        AcceptOutcome::Parked(BlockIngestError::HashMismatch { .. })
    ));
    assert!(matches!(
        core.store.accept_block(&good, slot).await.expect("accept"),
        AcceptOutcome::Applied(_)
    ));
    core.store.set_zone_cursor(&slot).expect("cursor");
    assert!(
        core.store.get_stall_reason().expect("stall").is_none(),
        "the valid block resumed ingestion"
    );

    let channel = [
        borsh::to_vec(&bad).expect("borsh"),
        borsh::to_vec(&good).expect("borsh"),
    ];
    let verdict = startup_verdict(&core, &channel, slot);
    assert!(
        !matches!(verdict, ChainConsistency::Inconsistent(_)),
        "the channel is unchanged, yet the startup check reports a different chain and the \
         indexer refuses to start (or wipes its store): {}",
        match &verdict {
            ChainConsistency::Inconsistent(mismatch) => mismatch.to_string(),
            _ => String::new(),
        }
    );
}

/// Slot 7 carries the valid block 1 and then a competing block 1. The indexer
/// applies the first and parks on the second; it is stalled, as the spec says.
#[tokio::test]
async fn audit_6_parked_competing_block_behind_the_tip_in_its_slot_fails_the_startup_check() {
    let dir = tempfile::tempdir().expect("tempdir");
    let core = core_at(dir.path());
    let slot = Slot::from(7);

    let good = produce_dummy_block(1, None, vec![]);
    let competing = produce_dummy_block(1, Some(common::HashType([8; 32])), vec![]);
    assert_ne!(good.header.hash, competing.header.hash);

    assert!(matches!(
        core.store.accept_block(&good, slot).await.expect("accept"),
        AcceptOutcome::Applied(_)
    ));
    assert!(matches!(
        core.store
            .accept_block(&competing, slot)
            .await
            .expect("accept"),
        AcceptOutcome::Parked(BlockIngestError::UnexpectedBlockId { .. })
    ));
    core.store.set_zone_cursor(&slot).expect("cursor");
    assert!(core.store.get_stall_reason().expect("stall").is_some());

    let channel = [
        borsh::to_vec(&good).expect("borsh"),
        borsh::to_vec(&competing).expect("borsh"),
    ];
    let verdict = startup_verdict(&core, &channel, slot);
    assert!(
        !matches!(verdict, ChainConsistency::Inconsistent(_)),
        "the channel is unchanged, yet the startup check reports a different chain and the \
         parked indexer refuses to restart (or wipes its store): {}",
        match &verdict {
            ChainConsistency::Inconsistent(mismatch) => mismatch.to_string(),
            _ => String::new(),
        }
    );
}
