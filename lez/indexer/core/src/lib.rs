use std::{path::Path, sync::Arc};

use anyhow::Result;
use arc_swap::ArcSwap;
pub use chain_state::{AcceptOutcome, BlockIngestError, StallReason, timeout_node::TimeoutNode};
use chain_state::{Anchor, ChainConsistency, zone_indexer::ZoneIndexer};
use common::block::Block;
// TODO: Remove after testnet
use futures::StreamExt as _;
use logos_blockchain_zone_sdk::{CommonHttpClient, Slot, ZoneMessage, adapter::NodeHttpClient};
use retry::ApplyRetryGate;
use tracing::{error, info, warn};

use crate::{
    block_store::IndexerStore,
    config::IndexerConfig,
    status::{IndexerStatus, IndexerSyncStatus},
};

pub mod block_store;
pub mod config;
pub mod event_filter;
mod retry;
pub mod status;

/// Consecutive failed apply attempts of the same block before parking.
const APPLY_RETRY_LIMIT: u32 = 3;

/// Which slot the ingest loop is currently inside, so the read cursor only ever
/// moves on a slot boundary.
///
/// One L1 slot can carry several L2 blocks, and the channel stream resumes
/// *after* the stored slot. Advancing the cursor as each block is handled would
/// therefore put a later block in the same slot beyond the cursor whenever a
/// pass ends early, and nothing would ever read it again.
#[derive(Default)]
struct SlotProgress(Option<Slot>);

#[derive(Clone)]
pub struct IndexerCore {
    pub zone_indexer: Arc<ZoneIndexer<TimeoutNode<NodeHttpClient>>>,
    /// Direct node handle for queries outside `ZoneIndexer`'s streaming API.
    pub node: TimeoutNode<NodeHttpClient>,
    pub config: IndexerConfig,
    pub store: IndexerStore,
    /// Live ingestion status; updated by the ingest stream, read by `status`.
    pub status: Arc<ArcSwap<IndexerSyncStatus>>,
}

impl SlotProgress {
    /// Records that a message from `slot` is being handled, returning the slot
    /// that just completed, if this message begins a new one.
    fn enter(&mut self, slot: Slot) -> Option<Slot> {
        if self.0 == Some(slot) {
            return None;
        }
        self.0.replace(slot)
    }

    /// The slot in progress when the stream drained cleanly, which is therefore
    /// complete. Not called when a pass ends early: that slot must be re-read.
    const fn drained(self) -> Option<Slot> {
        self.0
    }
}

impl IndexerCore {
    /// Builds the core, then verifies the stored chain matches the channel's by
    /// re-reading the channel at the stored tip's position.
    ///
    /// On mismatch: refuse (error) unless `config.allow_chain_reset` is set, in which case wipe the
    /// store and re-index from scratch.
    pub async fn new(config: IndexerConfig, storage_dir: &Path) -> Result<Self> {
        let home = storage_dir.join(format!("rocksdb-{}", config.channel_id));
        let core = Self::open(config.clone(), storage_dir)?;
        match core.verify_chain_consistency().await? {
            // `Inconclusive` is deliberately treated the same as `Consistent`.
            //
            // We could not prove a reset, so proceed from the cursor without wiping
            // a possibly-valid store. A genuinely divergent chain is still caught
            // later when the ingest loop tries to apply and parks.
            ChainConsistency::Consistent | ChainConsistency::Inconclusive => Ok(core),
            ChainConsistency::Inconsistent(mismatch) if config.allow_chain_reset => {
                warn!(
                    %mismatch,
                    home = %home.display(),
                    "Chain reset detected. Wiping indexer store and re-indexing."
                );
                drop(core); // sole owner before the ingest task is spawned → closes the DB
                storage::indexer::RocksDBIO::destroy(&home)?;
                Self::open(config, storage_dir)
            }
            ChainConsistency::Inconsistent(mismatch) => Err(anyhow::anyhow!(
                "Indexer store at {} holds a different chain than the channel now serves \
                 ({mismatch}). Delete the indexer storage directory, point at a fresh one, or \
                 set `allow_chain_reset` in the indexer config.",
                home.display()
            )),
        }
    }

    /// Opens the store and builds the core without the chain-identity check.
    fn open(config: IndexerConfig, storage_dir: &Path) -> Result<Self> {
        // Namespace the DB by channel so indexers on different channels can
        // share a storage dir without their RocksDB state colliding.
        let home = storage_dir.join(format!("rocksdb-{}", config.channel_id));

        let basic_auth = config.bedrock_config.auth.clone().map(Into::into);
        let node = TimeoutNode::new(NodeHttpClient::new(
            CommonHttpClient::new(basic_auth),
            config.bedrock_config.addr.clone(),
        ));
        let zone_indexer =
            ZoneIndexer::new(config.channel_id, node.clone(), config.backfill_batch_slots);

        let store = IndexerStore::open_db(
            &home,
            *config.channel_id.as_ref(),
            Vec::new(),
            config.event_filter.to_filter()?,
            config.breakpoint_interval,
        )?;

        Ok(Self {
            zone_indexer: Arc::new(zone_indexer),
            store,
            node,
            config,
            status: Arc::new(ArcSwap::from_pointee(IndexerSyncStatus::starting())),
        })
    }

    /// Verifies whether the channel still serves the same chain the store was built from.
    /// This may change frequently during development where we reset the chain from time to
    /// time in devnet/testnet, but we do not expect [`ChainConsistency::Inconsistent`] in
    /// production.
    ///
    /// To compare the chains, we use an [`Anchor`] block that is either the parked L2 block
    /// while stalled, or the tip L2 block at its own inscription L1 slot.
    pub(crate) async fn verify_chain_consistency(&self) -> Result<ChainConsistency> {
        let Some(anchor) = self.get_startup_anchor()? else {
            // empty or cold store: nothing to compare
            return Ok(ChainConsistency::Inconclusive);
        };

        chain_state::verify_chain_consistency(
            &self.node,
            self.config.channel_id,
            &anchor,
            self.config.backfill_batch_slots,
        )
        .await
    }

    /// Builds the anchor for the startup check.
    ///
    /// - If stalled, returns the recorded _parked_ block
    /// - If not stalled, returns the validated tip at its _own_ inscription slot.
    /// - If the store is empty, returns `None`.
    fn get_startup_anchor(&self) -> Result<Option<Anchor>> {
        if let Some(stall) = self.store.get_stall_reason()? {
            return Ok(Some(Anchor::new(
                stall.l1_slot,
                stall.block_id.zip(stall.block_hash),
            )));
        }

        // not stalled, so anchor on the tip at its own inscription slot
        let Some(slot) = self
            .store
            .get_tip_slot()?
            .map_or_else(|| self.store.get_zone_cursor(), |slot| Ok(Some(slot)))?
        else {
            return Ok(None);
        };
        let Some(tip_id) = self.store.get_last_block_id()? else {
            return Ok(None);
        };
        let Some(tip) = self.store.get_block_at_id(tip_id)? else {
            return Ok(None);
        };
        Ok(Some(Anchor::new(slot, Some((tip_id, tip.header.hash)))))
    }

    /// Snapshot of the current ingestion status (sync state + indexed tip).
    ///
    /// Combines the ingest loop's live status with the L2 tip read fresh from the
    /// store, so callers (FFI/RPC) can tell "catching up" from "failed".
    #[must_use]
    pub fn status(&self) -> IndexerStatus {
        let sync = IndexerSyncStatus::clone(&self.status.load());
        // Log-and-fall-back rather than collapsing a store error into the same
        // `None` as "legitimately absent": a DB read failure must not silently
        // masquerade as "no tip yet" / "no stall recorded" in the snapshot.
        let indexed_block_id = match self.store.get_last_block_id() {
            Ok(id) => id,
            Err(err) => {
                warn!(
                    error = format_args!("{err:#}"),
                    "Failed to read last indexed block id for status"
                );
                None
            }
        };
        let stall_reason = match self.store.get_stall_reason() {
            Ok(reason) => reason,
            Err(err) => {
                warn!(
                    error = format_args!("{err:#}"),
                    "Failed to read stall reason for status"
                );
                None
            }
        };
        IndexerStatus {
            sync,
            indexed_block_id,
            stall_reason,
        }
    }

    /// Atomically publish a new ingestion status for readers of `status`.
    fn set_status(&self, status: IndexerSyncStatus) {
        self.status.store(Arc::new(status));
    }

    /// Advances the in-memory L1 read cursor past `slot` and persists it.
    /// A persist failure is only logged: the worst case is re-reading a batch
    /// after a restart, which ingestion handles idempotently.
    fn advance_cursor(&self, cursor: &mut Option<Slot>, slot: Slot) {
        *cursor = Some(slot);
        if let Err(err) = self.store.set_zone_cursor(&slot) {
            warn!(
                error = format_args!("{err:#}"),
                "Failed to persist indexer cursor"
            );
        }
    }

    /// Parks on an inscription that could not be parsed as an L2 block:
    /// records the stall and flips the status. The validated tip stays frozen.
    ///
    /// Returns `false` if the stall could not be recorded durably; the caller
    /// must then hold the cursor and retry instead of advancing past the slot.
    fn park_undeserializable(&self, slot: Slot, error: std::io::Error) -> bool {
        let error = anyhow::Error::new(error);

        // use `:#` to get the entire error chain
        let reason = format!("{error:#}");
        error!(%reason, "Failed to deserialize L2 block from zone-sdk");
        if let Err(err) =
            self.store
                .record_stall(None, slot, BlockIngestError::Deserialize(reason.clone()))
        {
            error!(
                error = format_args!("{err:#}"),
                "Failed to record stall reason"
            );
            self.set_status(IndexerSyncStatus::error(format!("store error: {err:#}")));
            return false;
        }
        self.set_status(IndexerSyncStatus::stalled(format!(
            "failed to deserialize L2 block: {reason}"
        )));
        true
    }

    pub fn subscribe_parse_block_stream(&self) -> impl futures::Stream<Item = Result<Block>> + '_ {
        let poll_interval = self.config.consensus_info_polling_interval;
        let initial_cursor = self
            .store
            .get_zone_cursor()
            .expect("Failed to load zone-sdk indexer cursor");

        async_stream::stream! {
            let mut cursor = initial_cursor;
            let mut retry_gate = ApplyRetryGate::new();

            if let Some(slot) = &cursor {
                info!(slot = slot.into_inner(), "Resuming indexer from cursor");
            } else {
                info!("Starting indexer from beginning of channel");
            }

            loop {
                let stream = match self.zone_indexer.next_messages(cursor).await {
                    Ok(s) => s,
                    Err(err) => {
                        error!(error = %err, "Failed to start zone-sdk next_messages stream");
                        self.set_status(IndexerSyncStatus::error(format!(
                            "cannot reach L1 / read channel: {err}"
                        )));
                        tokio::time::sleep(poll_interval).await;
                        continue;
                    }
                };
                let mut stream = std::pin::pin!(stream);

                let mut had_cycle_error = false;
                // The slot being consumed: every message of it seen so far is
                // handled, but another may follow, so the cursor may not move
                // onto it yet. One L1 slot can carry several L2 blocks, and the
                // stream resumes *after* the stored slot, so advancing inside a
                // slot would put a later message in it beyond the cursor
                // for ever if this pass ends early.
                let mut in_progress = SlotProgress::default();
                // Orders a slot's messages the same on every read.
                let mut last: Option<chain_state::L1Order> = None;

                while let Some(item) = stream.next().await {
                    let (msg, slot) = match item {
                        Ok(message) => message,
                        Err(err) => {
                            error!(error = %err, "Channel read failed, holding the cursor");
                            self.set_status(IndexerSyncStatus::error(format!(
                                "cannot read channel: {err}"
                            )));
                            had_cycle_error = true;
                            break;
                        }
                    };

                    let at = chain_state::L1Order {
                        slot: slot.into_inner(),
                        index: last
                            .filter(|last| last.slot == slot.into_inner())
                            .map_or(0, |last| last.index.saturating_add(1)),
                    };
                    last = Some(at);

                    // A message from a later slot means the previous one is complete.
                    if let Some(done) = in_progress.enter(slot) {
                        self.advance_cursor(&mut cursor, done);
                    }

                    let zone_block = match msg {
                        ZoneMessage::Block(b) => b,
                        ZoneMessage::Deposit(deposit) => {
                            // A deposit whose metadata builds no mint backs none.
                            let Ok(mint) = sequencer_bridge::deposit_mint(
                                deposit.op_id,
                                deposit.amount,
                                &Vec::from(deposit.metadata),
                            ) else {
                                continue;
                            };
                            let mint = common::transaction::LeeTransaction::Public(mint).hash();
                            if let Err(err) = self.store.record_l1_deposit(deposit.op_id, mint, Some(at)).await {
                                error!(error = format_args!("{err:#}"), "Failed to record L1 deposit, holding the cursor");
                                had_cycle_error = true;
                                break;
                            }
                            continue;
                        }
                        // FIXME: will be handled in prep of decentralized sequencers
                        ZoneMessage::Withdraw(_) => continue,
                    };

                    let block: Block = match borsh::from_slice(&zone_block.data) {
                        Ok(b) => b,
                        Err(error) => {
                            // The stall must be durable before the cursor moves.
                            if !self.park_undeserializable(slot, error) {
                                had_cycle_error = true;
                                break;
                            }
                            // L1 proceeds regardless
                            continue;
                        }
                    };

                    match self.store.accept_block_at(&block, slot, Some(at)).await {
                        // Indexer writes logs directly into DB, they are redundant here.
                        Ok(AcceptOutcome::Applied(_)) => {
                            retry_gate.reset();
                            info!(
                                block_id = block.header.block_id,
                                channel_id = %self.config.channel_id,
                                "Indexed L2 block"
                            );
                            self.set_status(IndexerSyncStatus::syncing());
                            yield Ok(block);
                        }
                        Ok(AcceptOutcome::AlreadyApplied) => {
                            info!(
                                block_id = block.header.block_id,
                                "Skipping already-applied block"
                            );
                        }
                        Ok(AcceptOutcome::Parked(ingest_err)) => {
                            error!(
                                block_id = block.header.block_id,
                                error = %ingest_err,
                                "Parked at block"
                            );
                            self.set_status(IndexerSyncStatus::stalled(ingest_err.to_string()));
                            // L1 proceeds regardless
                        }
                        Ok(AcceptOutcome::RetryableFailure(ingest_err)) => {
                            let attempts = retry_gate.register_failure(block.header.block_id);
                            if attempts >= APPLY_RETRY_LIMIT {
                                error!(
                                    block_id = block.header.block_id,
                                    attempts,
                                    error = %ingest_err,
                                    "Parked at block after failed apply attempts"
                                );
                                // The stall must be durable before the cursor moves.
                                if let Err(err) = self.store.record_stall(
                                    Some(&block.header),
                                    slot,
                                    ingest_err.clone(),
                                ) {
                                    error!(
                                        block_id = block.header.block_id,
                                        error = format_args!("{err:#}"),
                                        "Failed to record stall reason"
                                    );
                                    self.set_status(IndexerSyncStatus::error(format!(
                                        "store error: {err:#}"
                                    )));
                                    had_cycle_error = true;
                                    break;
                                }
                                self.set_status(IndexerSyncStatus::stalled(ingest_err.to_string()));
                                retry_gate.reset();
                            } else {
                                error!(
                                    block_id = block.header.block_id,
                                    attempt = attempts,
                                    max_attempts = APPLY_RETRY_LIMIT,
                                    error = %ingest_err,
                                    "Failed to apply block, will retry"
                                );
                                self.set_status(IndexerSyncStatus::error(format!(
                                    "apply failed, retrying: {ingest_err}"
                                )));
                                had_cycle_error = true;
                                break;
                            }
                        }
                        Err(err) => {
                            // Infrastructure error (DB read/write), not a bad block.
                            // will re-poll from the same cursor next cycle.
                            error!(
                                block_id = block.header.block_id,
                                error = format_args!("{err:#}"),
                                "Store error applying block"
                            );
                            self.set_status(IndexerSyncStatus::error(format!(
                                "store error: {err:#}"
                            )));
                            had_cycle_error = true;
                            break;
                        }
                    }
                }

                if had_cycle_error {
                    // The slot in progress is not finished, so the cursor stays
                    // below it and the next pass re-reads it whole.
                    tokio::time::sleep(poll_interval).await;
                    continue;
                }

                // The stream drained cleanly, so the slot in progress completed too.
                if let Some(done) = in_progress.drained() {
                    self.advance_cursor(&mut cursor, done);
                }

                // Stream drained. Stay Stalled if parked; otherwise we are caught up.
                // A store error here must not be collapsed to "no stall recorded":
                // that would wrongly flip us to caught-up, so we log and hold state.
                match self.store.get_stall_reason() {
                    Ok(None) => self.set_status(IndexerSyncStatus::caught_up()),
                    Ok(Some(_)) => {}
                    Err(err) => {
                        warn!(
                error = format_args!("{err:#}"),
                "Failed to read stall reason after draining stream, not marking caught up"
            );
                    }
                }
                tokio::time::sleep(poll_interval).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use common::{HashType, block::HashableBlockData};
    use logos_blockchain_zone_sdk::Slot;

    use super::*;
    use crate::config::{ChannelId, ClientConfig, EventFilterConfig, IndexerConfig};

    /// The cursor must not move while more of the same slot may still arrive.
    ///
    /// Two L2 blocks in one L1 slot: the first applies, the second stalls on an
    /// unavailable peer and the pass retries. If handling the first had advanced
    /// the cursor onto the slot, the retry would resume past it and the second
    /// block would never be read again, silently losing whatever it carried.
    #[test]
    fn a_slot_is_only_left_behind_once_it_is_finished() {
        let mut progress = SlotProgress::default();
        let slot = Slot::from(7);

        assert_eq!(
            progress.enter(slot),
            None,
            "nothing precedes the first slot"
        );
        assert_eq!(
            progress.enter(slot),
            None,
            "a second message in the same slot must not release it"
        );

        // The pass ends early here, so `drained` is never called and the cursor
        // is still below slot 7: the next pass re-reads it whole.
    }

    #[test]
    fn a_completed_slot_is_released_when_the_next_one_starts() {
        let mut progress = SlotProgress::default();

        assert_eq!(progress.enter(Slot::from(3)), None);
        assert_eq!(progress.enter(Slot::from(3)), None);
        assert_eq!(
            progress.enter(Slot::from(4)),
            Some(Slot::from(3)),
            "slot 3 is complete once a message from slot 4 arrives"
        );
        assert_eq!(progress.drained(), Some(Slot::from(4)));
    }

    #[test]
    fn draining_an_untouched_stream_releases_nothing() {
        assert_eq!(SlotProgress::default().drained(), None);
    }

    fn unreachable_core(dir: &std::path::Path) -> IndexerCore {
        let config = IndexerConfig {
            consensus_info_polling_interval: Duration::from_secs(1),
            bedrock_config: ClientConfig {
                addr: "http://localhost:1".parse().expect("url"),
                auth: None,
            },
            channel_id: ChannelId::from([1; 32]),
            allow_chain_reset: false,
            backfill_batch_slots: crate::config::default_backfill_batch_slots(),
            event_filter: EventFilterConfig::default(),
            breakpoint_interval: crate::config::default_breakpoint_interval(),
        };
        IndexerCore::open(config, dir).expect("open core")
    }

    fn test_block(block_id: u64, timestamp: u64) -> Block {
        HashableBlockData {
            block_id,
            prev_block_hash: HashType([0; 32]),
            timestamp,
            transactions: vec![],
            receipts: Vec::new(),
        }
        .into_pending_block()
    }

    #[tokio::test]
    async fn cold_store_is_inconclusive() {
        // An empty store has no cursor, so there is nothing to compare: the check
        // must be Inconclusive (not Consistent), and it returns before any L1 read.
        let dir = tempfile::tempdir().expect("tempdir");
        let core = unreachable_core(dir.path());
        assert!(matches!(
            core.verify_chain_consistency().await.expect("verify"),
            ChainConsistency::Inconclusive
        ));
    }

    #[tokio::test]
    async fn parked_store_with_unreachable_node_is_inconclusive() {
        // Network failure is not evidence of a reset: a parked store must stay
        // parked (Inconclusive), not error out or trip the wipe path.
        let dir = tempfile::tempdir().expect("tempdir");
        let core = unreachable_core(dir.path());
        let parked = test_block(5, 42);
        core.store
            .record_stall(
                Some(&parked.header),
                Slot::from(1_000),
                BlockIngestError::EmptyBlock,
            )
            .expect("record stall");
        assert!(matches!(
            core.verify_chain_consistency().await.expect("verify"),
            ChainConsistency::Inconclusive
        ));
    }

    #[tokio::test]
    async fn caught_up_store_with_unreachable_node_is_inconclusive() {
        let dir = tempfile::tempdir().expect("tempdir");
        let core = unreachable_core(dir.path());
        let genesis = common::test_utils::produce_dummy_block(1, None, vec![]);
        assert!(matches!(
            core.store
                .accept_block(&genesis, Slot::from(1_000))
                .await
                .expect("accept"),
            AcceptOutcome::Applied(_)
        ));
        core.store
            .set_zone_cursor(&Slot::from(1_000))
            .expect("set cursor");
        assert!(matches!(
            core.verify_chain_consistency().await.expect("verify"),
            ChainConsistency::Inconclusive
        ));
    }

    #[tokio::test]
    async fn startup_anchor_prefers_tip_slot_over_lagging_cursor() {
        // Cursor persist failures are warn-only, so the read cursor can lag the
        // tip by several blocks. The anchor must pair the tip with its own
        // inscription slot; pairing it with the stale cursor would make the scan
        // misread the chain's intermediate blocks as re-inscriptions.
        let dir = tempfile::tempdir().expect("tempdir");
        let core = unreachable_core(dir.path());

        let genesis = common::test_utils::produce_dummy_block(1, None, vec![]);
        core.store
            .accept_block(&genesis, Slot::from(1_000))
            .await
            .expect("accept");
        let block2 = common::test_utils::produce_dummy_block(2, Some(genesis.header.hash), vec![]);
        core.store
            .accept_block(&block2, Slot::from(1_005))
            .await
            .expect("accept");
        let block3 = common::test_utils::produce_dummy_block(3, Some(block2.header.hash), vec![]);
        core.store
            .accept_block(&block3, Slot::from(1_010))
            .await
            .expect("accept");

        // Cursor last persisted at the genesis slot: two blocks behind the tip.
        core.store
            .set_zone_cursor(&Slot::from(1_000))
            .expect("set cursor");

        let anchor = core.get_startup_anchor().expect("anchor").expect("present");
        let expected = Anchor::new(Slot::from(1_010), Some((3, block3.header.hash)));
        assert_eq!(anchor, expected);
    }
}
