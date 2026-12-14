use std::{collections::BTreeMap, num::NonZero, path::Path, sync::Arc};

use anyhow::{Context as _, Result, ensure};
use chain_state::{
    AcceptOutcome, BlockIngestError, L1Order, StallReason, Tip, apply_block_to_state,
    check_injected_deposits, validate_against_tip,
};
use common::{
    HashType,
    block::{BedrockStatus, Block, BlockHeader, TransactionReceipt},
    transaction::{LeeTransaction, TxEvents, injected_deposit_op_id},
};
use lee::{Account, AccountId, Actor, V03State};
use lee_core::BlockId;
use logos_blockchain_zone_sdk::{Slot, core::header::HeaderId};
use storage::indexer::RocksDBIO;
pub use storage::indexer::read_multiple::MAX_PAGE_LIMIT;
use tokio::sync::RwLock;
use tracing::{error, info, warn};

use crate::event_filter::EventFilter;

#[derive(Clone)]
pub struct IndexerStore {
    dbio: Arc<RocksDBIO>,
    current_state: Arc<RwLock<V03State>>,
    filter_segments: Vec<(EventFilter, BlockId)>,
    /// Final L1 deposits not yet minted, by op id.
    l1_deposits: Arc<RwLock<BTreeMap<[u8; 32], IndexedDeposit>>>,
}

/// A final deposit's mint, and where it sits on L1 when known.
#[derive(Clone, Copy, borsh::BorshSerialize, borsh::BorshDeserialize)]
struct IndexedDeposit {
    mint: HashType,
    at: Option<L1Order>,
}

impl IndexerStore {
    /// Opens the database for a new chain on channel `channel_id`, creating files if needed.
    ///
    /// A new store snapshots the state every `breakpoint_interval` blocks; an
    /// existing one opens only with the interval it was created with.
    pub fn open_db(
        location: &Path,
        channel_id: [u8; 32],
        genesis_seed: Vec<(AccountId, Account)>,
        event_filter: EventFilter,
        breakpoint_interval: NonZero<u64>,
    ) -> Result<Self> {
        let initial_state = testnet_initial_state::initial_state()
            .with_zone(channel_id)
            .with_public_accounts(genesis_seed);

        // In production `genesis_seed` is empty: configs and holdings are
        // reconstructed by replaying the genesis block, so this state matches the
        // sequencer's by construction (fingerprint below is the diagnostic). Tests
        // seed the producer's reward account, which no genesis block of theirs
        // stakes, and the test accounts.
        info!(
            fingerprint = %hex::encode(initial_state.genesis_fingerprint()),
            "Genesis fingerprint computed"
        );
        let dbio = RocksDBIO::open_or_create(location, &initial_state, breakpoint_interval)?;
        // An existing store keeps its seeded genesis, so a disagreement here
        // means the store was built by a different build.
        if let Some(stored) = dbio.get_breakpoint_opt(0)?
            && stored.genesis_fingerprint() != initial_state.genesis_fingerprint()
        {
            error!(
                stored_fingerprint = %hex::encode(stored.genesis_fingerprint()),
                "Stored genesis fingerprint does not match the configured one; the store keeps \
                 running on its own genesis"
            );
        }

        let current_state = dbio.final_state()?;
        let filter_segments = reconcile_filter_segments(&dbio, event_filter)?;
        let l1_deposits = match dbio.get_l1_deposits_bytes()? {
            Some(bytes) => borsh::from_slice(&bytes)?,
            None => BTreeMap::new(),
        };
        if filter_segments
            .last()
            .is_some_and(|(filter, _)| filter.keeps_nothing())
        {
            warn!(
                "Configured event filter keeps no events: none are captured and every event \
                 query is rejected as uncovered"
            );
        }

        Ok(Self {
            dbio: Arc::new(dbio),
            current_state: Arc::new(RwLock::new(current_state)),
            filter_segments,
            l1_deposits: Arc::new(RwLock::new(l1_deposits)),
        })
    }

    /// The filter ingest currently applies — the last recorded segment.
    #[must_use]
    pub fn live_filter(&self) -> &EventFilter {
        &self
            .filter_segments
            .last()
            .expect("reconcile seeds at least one segment")
            .0
    }

    /// Applied filters with the height each took effect at, oldest first; the
    /// events column only holds what the filter of its era kept.
    #[must_use]
    pub fn filter_segments(&self) -> &[(EventFilter, BlockId)] {
        &self.filter_segments
    }

    pub fn last_observed_l1_lib_header(&self) -> Result<Option<HeaderId>> {
        Ok(self
            .dbio
            .get_meta_last_observed_l1_lib_header_in_db()?
            .map(HeaderId::from))
    }

    pub fn get_last_block_id(&self) -> Result<Option<u64>> {
        self.dbio.get_meta_last_block_id_in_db().map_err(Into::into)
    }

    pub fn get_block_at_id(&self, id: u64) -> Result<Option<Block>> {
        Ok(self.dbio.get_block(id)?)
    }

    pub fn get_block_batch(&self, before: Option<BlockId>, limit: u64) -> Result<Vec<Block>> {
        Ok(self.dbio.get_block_batch(before, limit)?)
    }

    pub fn get_transaction_by_hash(&self, tx_hash: [u8; 32]) -> Result<Option<LeeTransaction>> {
        Ok(self
            .block_with_transaction(tx_hash)?
            .map(|(mut block, position)| block.body.transactions.swap_remove(position)))
    }

    /// `None` also for the trailing fee and clock transactions, which have no receipt.
    pub fn get_transaction_receipt_by_hash(
        &self,
        tx_hash: [u8; 32],
    ) -> Result<Option<TransactionReceipt>> {
        Ok(self
            .block_with_transaction(tx_hash)?
            .and_then(|(block, position)| block.body.receipts.get(position).copied()))
    }

    /// The block holding `tx_hash`, and the transaction's position in it.
    fn block_with_transaction(&self, tx_hash: [u8; 32]) -> Result<Option<(Block, usize)>> {
        let Some(block_id) = self.dbio.get_block_id_by_tx_hash(tx_hash)? else {
            return Ok(None);
        };
        let Some(block) = self.get_block_at_id(block_id)? else {
            return Ok(None);
        };
        Ok(block
            .body
            .transactions
            .iter()
            .position(|tx| tx.hash().0 == tx_hash)
            .map(|position| (block, position)))
    }

    pub fn get_events_for_block(&self, block_id: BlockId) -> Result<Option<Vec<TxEvents>>> {
        Ok(self.dbio.get_block_events(block_id)?)
    }

    pub fn get_events_range(
        &self,
        from: BlockId,
        to: BlockId,
    ) -> Result<Vec<(BlockId, Vec<TxEvents>)>> {
        Ok(self.dbio.get_block_events_range(from, to)?)
    }

    pub fn block_id_by_tx_hash(&self, tx_hash: [u8; 32]) -> Result<Option<BlockId>> {
        Ok(self.dbio.get_block_id_by_tx_hash(tx_hash)?)
    }

    pub fn get_block_by_hash(&self, hash: [u8; 32]) -> Result<Option<Block>> {
        let Some(id) = self.dbio.get_block_id_by_hash(hash)? else {
            return Ok(None);
        };
        self.get_block_at_id(id)
    }

    pub fn get_transactions_by_account(
        &self,
        acc_id: [u8; 32],
        offset: u64,
        limit: u64,
    ) -> Result<Vec<LeeTransaction>> {
        Ok(self.dbio.get_acc_transactions(acc_id, offset, limit)?)
    }

    pub fn genesis_id(&self) -> Result<Option<u64>> {
        self.dbio
            .get_meta_first_block_id_in_db()
            .map_err(Into::into)
    }

    pub fn last_block(&self) -> Result<Option<u64>> {
        self.dbio.get_meta_last_block_id_in_db().map_err(Into::into)
    }

    pub fn get_state_at_block(&self, block_id: u64) -> Result<V03State> {
        Ok(self.dbio.calculate_state_for_id(block_id)?)
    }

    pub fn get_zone_cursor(&self) -> Result<Option<Slot>> {
        let Some(bytes) = self.dbio.get_zone_sdk_indexer_cursor_bytes()? else {
            return Ok(None);
        };
        let cursor: Slot = serde_json::from_slice(&bytes)
            .context("Failed to deserialize stored zone-sdk indexer cursor")?;
        Ok(Some(cursor))
    }

    pub fn set_zone_cursor(&self, cursor: &Slot) -> Result<()> {
        let bytes =
            serde_json::to_vec(cursor).context("Failed to serialize zone-sdk indexer cursor")?;
        self.dbio.put_zone_sdk_indexer_cursor_bytes(&bytes)?;
        Ok(())
    }

    /// The L1 inscription slot of the validated tip, written atomically with it
    /// by [`Self::accept_block`]. `None` on a cold store or one written before
    /// the slot was recorded.
    pub fn get_tip_slot(&self) -> Result<Option<Slot>> {
        Ok(self.dbio.get_meta_tip_slot_in_db()?.map(Slot::from))
    }

    pub fn get_stall_reason(&self) -> Result<Option<StallReason>> {
        let Some(bytes) = self.dbio.get_stall_reason_bytes()? else {
            return Ok(None);
        };
        let stall: Option<StallReason> =
            serde_json::from_slice(&bytes).context("Failed to deserialize stored stall reason")?;
        Ok(stall)
    }

    pub fn set_stall_reason(&self, stall: &Option<StallReason>) -> Result<()> {
        let bytes = serde_json::to_vec(stall).context("Failed to serialize stall reason")?;
        self.dbio.put_stall_reason_bytes(&bytes)?;
        Ok(())
    }

    /// Clears a recorded stall marker if one is present, skipping the write otherwise.
    fn clear_stall_if_present(&self) -> Result<()> {
        if self.get_stall_reason()?.is_some() {
            self.set_stall_reason(&None)?;
        }
        Ok(())
    }

    /// Recalculation of final state directly from DB.
    ///
    /// Used for indexer healthcheck.
    pub fn recalculate_final_state(&self) -> Result<V03State> {
        Ok(self.dbio.final_state()?)
    }

    pub async fn account_current_state(&self, account_id: &AccountId) -> Result<Option<Account>> {
        Ok(self
            .current_state
            .read()
            .await
            .get_account_by_id_ref(*account_id)
            .cloned())
    }

    pub fn account_state_at_block(
        &self,
        account_id: &AccountId,
        block_id: u64,
    ) -> Result<Option<Account>> {
        Ok(self
            .get_state_at_block(block_id)?
            .get_account_by_id_ref(*account_id)
            .cloned())
    }

    pub async fn account_current_view(&self, actor: Actor) -> Result<Option<Account>> {
        let state = self.current_state.read().await;
        Ok(project_account(&state, actor))
    }

    pub fn account_view_at_block(&self, actor: Actor, block_id: u64) -> Result<Option<Account>> {
        Ok(project_account(&self.get_state_at_block(block_id)?, actor))
    }

    /// The last successfully applied block, or `None` on a cold store.
    /// Read fresh from the store each call.
    fn validated_tip(&self) -> Result<Option<Tip>> {
        let Some(block_id) = self.dbio.get_meta_last_block_id_in_db()? else {
            return Ok(None);
        };
        let Some(block) = self.dbio.get_block(block_id)? else {
            return Ok(None);
        };
        Ok(Some(Tip::from(&block)))
    }

    /// Record the stall reason.
    ///
    /// - First stall is stored verbatim
    /// - Subsequent stalls only bump `orphans_since`, preserving the original cause.
    pub fn record_stall(
        &self,
        header: Option<&BlockHeader>,
        l1_slot: Slot,
        error: BlockIngestError,
    ) -> Result<()> {
        let stall = self.get_stall_reason()?.map_or_else(
            || StallReason::new(header, l1_slot, error),
            StallReason::escalate,
        );
        self.set_stall_reason(&Some(stall))
    }

    /// Records a final L1 deposit at `at`, durably, before the cursor passes it.
    pub async fn record_l1_deposit(
        &self,
        op_id: [u8; 32],
        mint: HashType,
        at: Option<L1Order>,
    ) -> Result<()> {
        let mut deposits = self.l1_deposits.write().await;
        deposits.insert(op_id, IndexedDeposit { mint, at });
        self.dbio
            .put_l1_deposits_bytes(&borsh::to_vec(&*deposits)?)
            .context("Failed to persist L1 deposits")
    }

    /// Validates `block` against the tip and, if it chains, applies it atomically
    /// (scratch clone, commit only on full success) and advances the tip.
    /// Retryable apply failures return `RetryableFailure` without recording a stall
    /// or touching state; other failures record the stall and return `Parked`.
    pub async fn accept_block(&self, block: &Block, l1_slot: Slot) -> Result<AcceptOutcome> {
        self.accept_block_at(block, l1_slot, None).await
    }

    /// [`Self::accept_block`] for a block at `at` on L1: only a deposit before it backs its mints.
    pub async fn accept_block_at(
        &self,
        block: &Block,
        l1_slot: Slot,
        at: Option<L1Order>,
    ) -> Result<AcceptOutcome> {
        let tip = self.validated_tip()?;

        // Re-delivery of an already-applied block is idempotent, not a divergence
        if let Some(tip) = &tip
            && block.header.block_id <= tip.block_id
            && let Some(stored) = self.get_block_at_id(block.header.block_id)?
            && stored.header.hash == block.header.hash
        {
            return Ok(AcceptOutcome::AlreadyApplied);
        }

        // Validate before paying for the scratch clone; validation failures
        // are never retryable, so parking immediately is exact.
        let validated = {
            let deposits = self.l1_deposits.read().await;
            validate_against_tip(tip.as_ref(), block).and_then(|()| {
                check_injected_deposits(block, |op_id| {
                    deposits
                        .get(op_id)
                        .filter(|deposit| match (deposit.at, at) {
                            (Some(deposit_at), Some(block_at)) => deposit_at < block_at,
                            _ => true,
                        })
                        .map(|deposit| deposit.mint)
                })
            })
        };
        if let Err(err) = validated {
            self.record_stall(Some(&block.header), l1_slot, err.clone())?;
            return Ok(AcceptOutcome::Parked(err));
        }

        // TODO: we use scratch state to be atomic, but need to revisit how expensive a clone is
        let mut scratch = self.current_state.read().await.clone();
        let events = match apply_block_to_state(block, &mut scratch) {
            Ok(events) => events,
            Err(err) => {
                if err.is_retryable() {
                    return Ok(AcceptOutcome::RetryableFailure(err));
                }
                self.record_stall(Some(&block.header), l1_slot, err.clone())?;
                return Ok(AcceptOutcome::Parked(err));
            }
        };
        // The retained events come from the same application that produced `scratch`,
        // and are written in the same `put_block` batch as the block and that state.
        let events = self.live_filter().filter_block(events);

        let mut stored = block.clone();
        stored.bedrock_status = BedrockStatus::Finalized;
        self.dbio
            .put_block(&stored, [0_u8; 32], l1_slot.into_inner(), &scratch, &events)
            .context("Failed to persist accepted block")?;

        // Commit in-memory state (infallible) only after the DB write succeeded.
        *self.current_state.write().await = scratch;
        let minted: Vec<_> = block
            .body
            .transactions
            .iter()
            .filter_map(injected_deposit_op_id)
            .collect();
        if !minted.is_empty() {
            let mut deposits = self.l1_deposits.write().await;
            for op_id in &minted {
                deposits.remove(op_id);
            }
            // A minted entry left behind is harmless: its receipt refuses a second mint.
            if let Err(err) = self.dbio.put_l1_deposits_bytes(&borsh::to_vec(&*deposits)?) {
                warn!(
                    error = format_args!("{err:#}"),
                    "Failed to prune minted L1 deposits"
                );
            }
        }
        // Best-effort: the block is durably applied, so a failed stall clear must not
        // fail the apply. It self-heals on the next clear.
        if let Err(err) = self.clear_stall_if_present() {
            warn!(
                error = format_args!("{err:#}"),
                "Failed to clear stall marker after applying block"
            );
        }
        // Indexer writes logs directly into DB, they are redundant here.
        Ok(AcceptOutcome::Applied(Vec::new()))
    }
}

fn project_account(state: &V03State, actor: Actor) -> Option<Account> {
    state
        .get_account_by_id_ref(actor.account_id)
        .map(|account| account.project([actor.program_account_id]))
}

// A filter change takes effect at the next ingested block: rows up to the old
// tip were written under the previous filter and stay attributed to it.
fn reconcile_filter_segments(
    dbio: &RocksDBIO,
    configured: EventFilter,
) -> Result<Vec<(EventFilter, BlockId)>> {
    let mut segments: Vec<(EventFilter, BlockId)> = match dbio.get_event_filter_segments_bytes()? {
        Some(bytes) => borsh::from_slice(&bytes)?,
        None => Vec::new(),
    };
    ensure!(
        segments.is_sorted_by(|left, right| left.1 < right.1),
        "persisted event-filter segments are not strictly ascending"
    );
    let seam = dbio
        .get_meta_last_block_id_in_db()?
        .map_or(0, |tip| tip.saturating_add(1));
    ensure!(
        segments.last().is_none_or(|(_, from)| *from <= seam),
        "persisted event-filter segments start beyond the next block to ingest"
    );
    let change = match segments.last_mut() {
        Some((filter, _)) if *filter == configured => None,
        Some((filter, from)) if *from == seam => {
            *filter = configured;
            Some("replaced the last")
        }
        _ => {
            segments.push((configured, seam));
            Some("appended a new")
        }
    };
    if let Some(change) = change {
        dbio.put_event_filter_segments_bytes(&borsh::to_vec(&segments)?)?;
        info!(%change, from_block = seam, "Event filter changed");
    }
    Ok(segments)
}

#[cfg(test)]
fn open_default(home: &Path) -> IndexerStore {
    open_with(home, EventFilter::default())
}

#[cfg(test)]
fn open_with(home: &Path, filter: EventFilter) -> IndexerStore {
    IndexerStore::open_db(
        home,
        [0; 32],
        test_seed(),
        filter,
        storage::DEFAULT_BREAKPOINT_INTERVAL,
    )
    .expect("open store")
}

/// The producer's reward account claimed, mirroring the stake a real sequencer holds, so charged
/// blocks can credit it on the accept path, and the test accounts funded.
#[cfg(test)]
fn test_seed() -> Vec<(AccountId, Account)> {
    testnet_initial_state::initial_public_user_accounts()
        .into_iter()
        .map(|data| (data.account_id, Account::funded(data.balance)))
        .chain([common::test_utils::producer_seed()])
        .collect()
}

#[cfg(test)]
mod stall_reason_tests {
    use common::HashType;

    use super::*;

    #[tokio::test]
    async fn stall_reason_roundtrips_and_clears() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = open_default(dir.path());

        assert!(store.get_stall_reason().expect("get").is_none());

        let stall = StallReason {
            block_id: Some(7),
            block_hash: Some(HashType([1_u8; 32])),
            prev_block_hash: Some(HashType([2_u8; 32])),
            l1_slot: Slot::from(42),
            error: BlockIngestError::StateTransition {
                tx_index: 0,
                reason: "boom".to_owned(),
            },
            first_seen: Some(99),
            orphans_since: 3,
        };
        store.set_stall_reason(&Some(stall)).expect("set stall");

        let got = store.get_stall_reason().expect("get").expect("present");
        assert_eq!(got.block_id, Some(7));
        assert_eq!(got.orphans_since, 3);
        assert!(matches!(
            got.error,
            BlockIngestError::StateTransition { .. }
        ));
        assert_eq!(got.block_hash, Some(HashType([1_u8; 32])));
        assert_eq!(got.prev_block_hash, Some(HashType([2_u8; 32])));
        assert_eq!(got.l1_slot, Slot::from(42));
        assert_eq!(got.first_seen, Some(99));

        store.set_stall_reason(&None).expect("clear");
        assert!(store.get_stall_reason().expect("get").is_none());
    }
}

/// A block whose forced fee transaction carries the summary its transactions
/// settle to against `state`, which is advanced past the block.
#[cfg(test)]
fn settled_test_block(
    state: &mut lee::V03State,
    id: u64,
    prev_hash: Option<common::HashType>,
    txs: Vec<common::transaction::LeeTransaction>,
) -> common::block::Block {
    use common::{
        block::HashableBlockData,
        test_utils::producer_account_for_testing,
        transaction::{FeePayee, LeeTransaction, clock_invocation, fee_invocation},
    };
    let timestamp = id.saturating_mul(100);
    let (summary, payout, receipts) =
        chain_state::apply::derive_block_summary(state, &txs, id, timestamp)
            .expect("test transactions settle");
    let producer = producer_account_for_testing();
    let mut transactions = txs;
    transactions.push(LeeTransaction::Public(fee_invocation(
        summary,
        payout,
        FeePayee::Present(producer),
    )));
    transactions.push(LeeTransaction::Public(clock_invocation(id, timestamp)));
    let block = HashableBlockData {
        receipts,
        block_id: id,
        prev_block_hash: prev_hash.unwrap_or_default(),
        timestamp,
        transactions,
    }
    .into_pending_block();
    chain_state::apply::apply_block_to_state(&block, state).expect("settled block applies");
    block
}

/// A mirror build-state seeded like the store's genesis, so `settled_test_block` can credit fees
/// to the producer: crediting an unclaimed account is rejected.
#[cfg(test)]
fn claimed_build_state() -> lee::V03State {
    testnet_initial_state::initial_state().with_public_accounts(test_seed())
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, HashMap, HashSet};

    use common::test_utils::{
        create_transaction_native_token_transfer, create_transaction_native_token_transfer_in,
        produce_dummy_block,
    };
    use lee::{
        Actor,
        test_utils::{TestSigner, witness_for_zone},
    };
    use lee_core::program::{ProgramEvent, Response};
    use storage::{DBIO as _, indexer::indexer_cells::EventFilterSegmentsCellOwned};
    use tempfile::tempdir;
    use testnet_initial_state::initial_pub_accounts_private_keys;

    use super::*;
    use crate::event_filter::{SelectorFilter, covered_over_range};

    fn emitted(n: u8) -> ProgramEvent {
        ProgramEvent {
            selector: [n; 8],
            data: vec![n; 4],
        }
    }

    fn emitter_header_signer() -> TestSigner {
        TestSigner::new(201)
    }

    fn emitter_header_account_id() -> AccountId {
        emitter_header_signer().account_id()
    }

    // Deploys the `scripted` test guest through `program_loader`, chunked into `WriteSegment`s.
    // A funded genesis account co-signs every transaction as payer, since new accounts can't
    // self-pay.
    fn deploy_emitter_txs(zone: &[u8; 32]) -> Vec<LeeTransaction> {
        let payer = &initial_pub_accounts_private_keys()[0];
        let payer_signer = TestSigner::from(&payer.secret);
        let header_signer = emitter_header_signer();
        let header_id = emitter_header_account_id();
        let loader = lee_core::program::PROGRAM_LOADER_ACCOUNT_ID;

        // Segments only ever hold `user_elf`.
        let user_elf = test_programs::scripted()
            .user_elf()
            .expect("scripted program has a valid user_elf");
        let chunks: Vec<&[u8]> = user_elf
            .chunks(program_loader_core::MAX_SEGMENT_DATA_LEN)
            .collect();
        // Base 210 avoids colliding with `emitter_header_signer`'s seed 201.
        let segment_signers: Vec<TestSigner> = (0..chunks.len())
            .map(|i| TestSigner::new(u8::try_from(i).unwrap().saturating_add(210)))
            .collect();
        let segment_ids: Vec<AccountId> =
            segment_signers.iter().map(TestSigner::account_id).collect();

        let mut txs = Vec::with_capacity(chunks.len().saturating_add(1));
        let mut payer_nonce = 0_u128;
        for i in (0..chunks.len()).rev() {
            let to = Actor::new(segment_ids[i], loader);
            let segment_message = lee::public_transaction::Message::try_new_with_fees(
                to,
                vec![(to, lee::Authority::Signer)],
                BTreeMap::from([
                    (segment_ids[i], lee_core::account::Nonce(0)),
                    (payer.account_id, lee_core::account::Nonce(payer_nonce)),
                ]),
                program_loader_core::Message::WriteSegment {
                    bytecode: chunks[i].to_vec(),
                    next_segment: segment_ids.get(i.saturating_add(1)).copied(),
                },
                common::test_utils::test_fee_declaration(payer.account_id),
            )
            .expect("WriteSegment message should always be serializable");
            let segment_witness_set = witness_for_zone(
                &segment_message,
                zone,
                &[&segment_signers[i], &payer_signer],
            );
            txs.push(LeeTransaction::Public(lee::PublicTransaction::new(
                segment_message,
                segment_witness_set,
            )));
            payer_nonce = payer_nonce.saturating_add(1);
        }

        let header_to = Actor::new(header_id, loader);
        let header_message = lee::public_transaction::Message::try_new_with_fees(
            header_to,
            vec![(header_to, lee::Authority::Signer)],
            BTreeMap::from([
                (header_id, lee_core::account::Nonce(0)),
                (payer.account_id, lee_core::account::Nonce(payer_nonce)),
            ]),
            program_loader_core::Message::CreateHeader {
                first_segment: segment_ids[0],
                immutable: true,
            },
            common::test_utils::test_fee_declaration(payer.account_id),
        )
        .expect("CreateHeader message should always be serializable");
        let header_witness_set =
            witness_for_zone(&header_message, zone, &[&header_signer, &payer_signer]);
        txs.push(LeeTransaction::Public(lee::PublicTransaction::new(
            header_message,
            header_witness_set,
        )));

        txs
    }

    fn invoke_emitter_tx(zone: &[u8; 32], events: Vec<ProgramEvent>) -> LeeTransaction {
        // create message with payer so that it's not rejected due to missing fee declaration
        let payer = &initial_pub_accounts_private_keys()[0];
        let payer_signer = TestSigner::from(&payer.secret);
        // The payer's next nonce after `deploy_emitter_txs`'s chunked deploy.
        let user_elf = test_programs::scripted()
            .user_elf()
            .expect("scripted program has a valid user_elf");
        let chunk_count = user_elf
            .chunks(program_loader_core::MAX_SEGMENT_DATA_LEN)
            .count();
        let payer_nonce = u128::try_from(chunk_count.saturating_add(1)).unwrap();
        let header_id = emitter_header_account_id();
        let to = Actor::new(header_id, header_id);
        let message = lee::public_transaction::Message::try_new_with_fees(
            to,
            vec![(to, lee::Authority::None)],
            BTreeMap::from([(payer.account_id, payer_nonce.into())]),
            test_guest_core::Script {
                response: Response {
                    events,
                    ..Response::keep_state()
                },
                ..test_guest_core::Script::default()
            },
            common::test_utils::test_fee_declaration(payer.account_id),
        )
        .expect("script serializes");
        let witness_set = witness_for_zone(&message, zone, &[&payer_signer]);
        LeeTransaction::Public(lee::PublicTransaction::new(message, witness_set))
    }

    // Chains genesis, a block deploying the emitter guest, and a block invoking it;
    // returns the invoking transaction's hash.
    async fn seed_emitted_events(store: &IndexerStore) -> common::HashType {
        // The invoke is a charged transaction, so its block's forced fee tail
        // must carry the summary it settles to; `settled_test_block` derives it,
        // which needs a mirror `build_state` advanced past each block.
        let mut build_state = claimed_build_state();

        let genesis = produce_dummy_block(1, None, vec![]);
        chain_state::apply::apply_block_to_state(&genesis, &mut build_state)
            .expect("genesis applies");
        assert!(matches!(
            store.accept_block(&genesis, Slot::from(0)).await.unwrap(),
            AcceptOutcome::Applied(_)
        ));

        let zone = build_state.zone();
        let deploy_block = settled_test_block(
            &mut build_state,
            2,
            Some(genesis.header.hash),
            deploy_emitter_txs(&zone),
        );
        assert!(matches!(
            store
                .accept_block(&deploy_block, Slot::from(0))
                .await
                .unwrap(),
            AcceptOutcome::Applied(_)
        ));

        let invoke = invoke_emitter_tx(&zone, vec![emitted(0), emitted(1)]);
        let invoke_hash = invoke.hash();
        let invoke_block = settled_test_block(
            &mut build_state,
            3,
            Some(deploy_block.header.hash),
            vec![invoke],
        );
        assert!(matches!(
            store
                .accept_block(&invoke_block, Slot::from(0))
                .await
                .unwrap(),
            AcceptOutcome::Applied(_)
        ));

        invoke_hash
    }

    #[test]
    fn a_fresh_store_starts_from_the_initial_state() {
        let home = tempdir().unwrap();
        let storage = IndexerStore::open_db(
            home.as_ref(),
            [0; 32],
            Vec::new(),
            EventFilter::default(),
            storage::DEFAULT_BREAKPOINT_INTERVAL,
        )
        .unwrap();
        let genesis = storage.dbio.get_breakpoint_opt(0).unwrap().unwrap();

        assert_eq!(
            genesis.genesis_fingerprint(),
            testnet_initial_state::initial_state().genesis_fingerprint()
        );
    }

    #[test]
    fn correct_startup() {
        let home = tempdir().unwrap();

        let storage = open_default(home.as_ref());

        let final_id = storage.get_last_block_id().unwrap();

        assert_eq!(final_id, None);
    }

    #[tokio::test]
    async fn accept_block_applies_transfers_and_advances_tip() {
        let home = tempdir().unwrap();
        let store = open_default(home.as_ref());

        let initial_accounts = initial_pub_accounts_private_keys();
        let from = initial_accounts[0].account_id;
        let to = initial_accounts[1].account_id;
        let signer = TestSigner::from(&initial_accounts[0].secret);

        // Genesis (block 1): fee/clock only.
        let mut build_state = claimed_build_state();
        let initial_from = build_state
            .get_account_by_id(from)
            .data
            .native_balance()
            .unwrap();
        let initial_to = build_state
            .get_account_by_id(to)
            .data
            .native_balance()
            .unwrap();
        let genesis = produce_dummy_block(1, None, vec![]);
        chain_state::apply::apply_block_to_state(&genesis, &mut build_state)
            .expect("genesis applies");
        let mut prev_hash = genesis.header.hash;
        assert!(matches!(
            store.accept_block(&genesis, Slot::from(0)).await.unwrap(),
            AcceptOutcome::Applied(_)
        ));

        // Blocks 2..=11: one charged native transfer of 10 each (nonces 0..=9).
        for i in 0..10_u64 {
            let tx = create_transaction_native_token_transfer_in(
                &build_state.zone(),
                from,
                i.into(),
                to,
                10,
                &signer,
            );
            let block = settled_test_block(&mut build_state, i + 2, Some(prev_hash), vec![tx]);
            prev_hash = block.header.hash;
            assert!(matches!(
                store.accept_block(&block, Slot::from(0)).await.unwrap(),
                AcceptOutcome::Applied(_)
            ));
        }

        // The recipient gains exactly the transfers; the sender also pays fees.
        assert!(
            store
                .account_current_state(&from)
                .await
                .unwrap()
                .unwrap()
                .data
                .native_balance()
                .unwrap()
                < initial_from - 100
        );
        assert_eq!(
            store
                .account_current_state(&to)
                .await
                .unwrap()
                .unwrap()
                .data
                .native_balance()
                .unwrap(),
            initial_to + 100
        );
        // Tip advanced to the last applied block; a clean run leaves no stall.
        assert_eq!(store.get_last_block_id().unwrap(), Some(11));
        assert!(store.get_stall_reason().unwrap().is_none());
    }

    #[tokio::test]
    async fn account_state_at_block_reflects_history() {
        let home = tempdir().unwrap();
        let store = open_default(home.as_ref());

        let initial_accounts = initial_pub_accounts_private_keys();
        let from = initial_accounts[0].account_id;
        let to = initial_accounts[1].account_id;
        let signer = TestSigner::from(&initial_accounts[0].secret);

        let mut build_state = claimed_build_state();
        let initial_from = build_state
            .get_account_by_id(from)
            .data
            .native_balance()
            .unwrap();
        let initial_to = build_state
            .get_account_by_id(to)
            .data
            .native_balance()
            .unwrap();
        let genesis = produce_dummy_block(1, None, vec![]);
        chain_state::apply::apply_block_to_state(&genesis, &mut build_state)
            .expect("genesis applies");
        let mut prev_hash = genesis.header.hash;
        store.accept_block(&genesis, Slot::from(0)).await.unwrap();

        for i in 0..10_u64 {
            let tx = create_transaction_native_token_transfer_in(
                &build_state.zone(),
                from,
                i.into(),
                to,
                10,
                &signer,
            );
            let block = settled_test_block(&mut build_state, i + 2, Some(prev_hash), vec![tx]);
            prev_hash = block.header.hash;
            store.accept_block(&block, Slot::from(0)).await.unwrap();
        }

        // State at block N is inclusive of block N.
        // Block 1 (genesis, clock-only): no transfers yet.
        assert_eq!(
            store
                .account_state_at_block(&from, 1)
                .unwrap()
                .unwrap()
                .data
                .native_balance()
                .unwrap(),
            initial_from
        );
        assert_eq!(
            store
                .account_state_at_block(&to, 1)
                .unwrap()
                .unwrap()
                .data
                .native_balance()
                .unwrap(),
            initial_to
        );
        // Through block 5: 4 transfers applied (blocks 2..=5); the sender also
        // pays a fee per charged transfer.
        assert!(
            store
                .account_state_at_block(&from, 5)
                .unwrap()
                .unwrap()
                .data
                .native_balance()
                .unwrap()
                < initial_from - 40
        );
        assert_eq!(
            store
                .account_state_at_block(&to, 5)
                .unwrap()
                .unwrap()
                .data
                .native_balance()
                .unwrap(),
            initial_to + 40
        );
        // Through block 9: 8 transfers applied (blocks 2..=9).
        assert!(
            store
                .account_state_at_block(&from, 9)
                .unwrap()
                .unwrap()
                .data
                .native_balance()
                .unwrap()
                < initial_from - 80
        );
        assert_eq!(
            store
                .account_state_at_block(&to, 9)
                .unwrap()
                .unwrap()
                .data
                .native_balance()
                .unwrap(),
            initial_to + 80
        );
    }

    #[tokio::test]
    async fn accept_block_captures_emitted_events() {
        let home = tempdir().unwrap();
        let store = open_with(home.as_ref(), EventFilter::Archival);

        let invoke_hash = seed_emitted_events(&store).await;

        let groups = store
            .get_events_for_block(3)
            .unwrap()
            .expect("invoking block must have an events row");
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].tx_index, 0);
        assert_eq!(groups[0].tx_hash, invoke_hash);

        let events = &groups[0].events;
        assert_eq!(events.len(), 2);
        assert!(
            events
                .iter()
                .all(|event| event.account_id == emitter_header_account_id())
        );
        assert_eq!(events[0].event, emitted(0));
        assert_eq!(events[1].event, emitted(1));

        // The deploying block and genesis emit nothing, so the range holds only block 3.
        assert_eq!(
            store.get_events_range(1, 3).unwrap(),
            vec![(3, groups.clone())]
        );

        let block_id = store
            .block_id_by_tx_hash(invoke_hash.0)
            .unwrap()
            .expect("the invoking tx must resolve its block");
        assert_eq!(block_id, 3);
        let group = store
            .get_events_for_block(block_id)
            .unwrap()
            .and_then(|rows| rows.into_iter().find(|row| row.tx_hash == invoke_hash))
            .expect("tx-hash lookup must find the group");
        assert_eq!(group, groups[0]);

        let block = store.get_block_at_id(3).unwrap().unwrap();
        assert_eq!(
            store
                .get_transaction_receipt_by_hash(invoke_hash.0)
                .unwrap(),
            Some(block.body.receipts[0]),
        );
        let clock_hash = block.body.transactions.last().unwrap().hash();
        assert_eq!(
            store.get_transaction_receipt_by_hash(clock_hash.0).unwrap(),
            None,
            "the clock transaction has no receipt",
        );
    }

    #[tokio::test]
    async fn events_survive_store_reopen() {
        let home = tempdir().unwrap();
        let invoke_hash = {
            let store = open_with(home.as_ref(), EventFilter::Archival);
            seed_emitted_events(&store).await
        }; // drop releases the RocksDB lock

        // Reopening replays state from the breakpoints; the events rows must be untouched.
        let store = open_with(home.as_ref(), EventFilter::Archival);
        let groups = store
            .get_events_for_block(3)
            .unwrap()
            .expect("events must survive reopen");
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].tx_hash, invoke_hash);
        assert_eq!(groups[0].events.len(), 2);
    }

    #[tokio::test]
    async fn reaccepting_applied_block_does_not_duplicate_events() {
        let home = tempdir().unwrap();
        let store = open_with(home.as_ref(), EventFilter::Archival);

        seed_emitted_events(&store).await;
        let before = store.get_events_for_block(3).unwrap().unwrap();

        let replayed = store.get_block_at_id(3).unwrap().unwrap();
        assert!(matches!(
            store.accept_block(&replayed, Slot::from(0)).await.unwrap(),
            AcceptOutcome::AlreadyApplied
        ));

        assert_eq!(store.get_events_for_block(3).unwrap().unwrap(), before);
    }

    #[tokio::test]
    async fn default_filter_stores_no_events() {
        let home = tempdir().unwrap();
        let store = open_default(home.as_ref());

        let invoke_hash = seed_emitted_events(&store).await;

        // Nothing survives the filter, so block 3 gets no row at all — where the
        // archival run stores both emitted events.
        assert_eq!(store.get_events_for_block(3).unwrap(), None);
        assert!(store.get_events_range(1, 3).unwrap().is_empty());
        assert!(
            store
                .block_id_by_tx_hash(invoke_hash.0)
                .unwrap()
                .and_then(|block_id| store.get_events_for_block(block_id).unwrap())
                .is_none()
        );
    }

    #[tokio::test]
    async fn declared_source_filters_at_ingest() {
        let home = tempdir().unwrap();
        let filter = EventFilter::Sources(HashMap::from([(
            emitter_header_account_id(),
            SelectorFilter::Only(HashSet::from([emitted(1).selector])),
        )]));
        let store = open_with(home.as_ref(), filter);

        let invoke_hash = seed_emitted_events(&store).await;

        // The invoke emits `emitted(0)` and `emitted(1)`; only the declared selector lands.
        let groups = store
            .get_events_for_block(3)
            .unwrap()
            .expect("the retained event must still produce a row");
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].tx_hash, invoke_hash);
        assert_eq!(groups[0].events.len(), 1);
        assert_eq!(groups[0].events[0].account_id, emitter_header_account_id());
        assert_eq!(groups[0].events[0].event, emitted(1));
    }

    #[tokio::test]
    async fn blocks_without_events_have_no_row() {
        let home = tempdir().unwrap();
        let store = open_default(home.as_ref());

        let initial_accounts = initial_pub_accounts_private_keys();
        let from = initial_accounts[0].account_id;
        let to = initial_accounts[1].account_id;
        let signer = TestSigner::from(&initial_accounts[0].secret);

        let genesis = produce_dummy_block(1, None, vec![]);
        store.accept_block(&genesis, Slot::from(0)).await.unwrap();

        let tx = create_transaction_native_token_transfer(from, 0, to, 10, &signer);
        let block = produce_dummy_block(2, Some(genesis.header.hash), vec![tx]);
        store.accept_block(&block, Slot::from(0)).await.unwrap();

        assert_eq!(store.get_events_for_block(1).unwrap(), None);
        assert_eq!(store.get_events_for_block(2).unwrap(), None);
        assert!(store.get_events_range(1, 2).unwrap().is_empty());
    }

    #[test]
    fn fresh_open_records_the_configured_filter_from_genesis() {
        let home = tempdir().unwrap();
        let store = open_with(home.as_ref(), EventFilter::Archival);

        assert_eq!(store.filter_segments(), &[(EventFilter::Archival, 0)]);
    }

    #[tokio::test]
    async fn a_db_with_blocks_but_no_segments_seams_at_the_tip() {
        let home = tempdir().unwrap();
        let tip = {
            let store = open_with(home.as_ref(), EventFilter::Archival);
            seed_emitted_events(&store).await;
            store.get_last_block_id().unwrap().unwrap()
        };

        // What every upgrading deployment looks like: blocks already ingested, but no
        // segment history, because filtering did not exist when they were written.
        let initial_state = testnet_initial_state::initial_state();
        let dbio = RocksDBIO::open_or_create(
            home.as_ref(),
            &initial_state,
            storage::DEFAULT_BREAKPOINT_INTERVAL,
        )
        .unwrap();
        dbio.del::<EventFilterSegmentsCellOwned>(()).unwrap();
        drop(dbio);

        let reopened = open_with(home.as_ref(), EventFilter::Archival);

        assert_eq!(
            reopened.filter_segments(),
            &[(EventFilter::Archival, tip.saturating_add(1))]
        );
        // Those blocks were never filtered, so no query may claim them as covered.
        assert!(!covered_over_range(
            reopened.filter_segments(),
            1,
            tip,
            None,
            None
        ));
    }

    #[tokio::test]
    async fn unchanged_filter_reopen_keeps_a_single_segment() {
        let home = tempdir().unwrap();
        let store = open_with(home.as_ref(), EventFilter::Archival);
        seed_emitted_events(&store).await;
        assert_eq!(store.get_last_block_id().unwrap(), Some(3));
        drop(store);

        let reopened = open_with(home.as_ref(), EventFilter::Archival);

        assert_eq!(reopened.filter_segments(), &[(EventFilter::Archival, 0)]);
    }

    #[test]
    fn same_seam_filter_change_replaces_the_last_segment() {
        let home = tempdir().unwrap();
        drop(open_with(home.as_ref(), EventFilter::Archival));
        let reopened = open_default(home.as_ref());

        assert_eq!(reopened.filter_segments(), &[(EventFilter::default(), 0)]);
    }

    #[tokio::test]
    async fn filter_change_after_ingest_appends_a_segment_at_the_seam() {
        let home = tempdir().unwrap();
        let store = open_with(home.as_ref(), EventFilter::Archival);
        seed_emitted_events(&store).await;
        let tip = store.get_last_block_id().unwrap().unwrap();
        drop(store);

        let reopened = open_default(home.as_ref());

        assert_eq!(
            reopened.filter_segments(),
            &[
                (EventFilter::Archival, 0),
                (EventFilter::default(), tip.saturating_add(1)),
            ]
        );
    }

    #[tokio::test]
    async fn coverage_follows_the_segment_history_end_to_end() {
        let home = tempdir().unwrap();
        let tip = {
            let store = open_with(home.as_ref(), EventFilter::Archival);
            seed_emitted_events(&store).await;
            store.get_last_block_id().unwrap().unwrap()
        };

        let reopened = open_default(home.as_ref());
        let segments = reopened.filter_segments();

        assert!(covered_over_range(segments, 1, tip, None, None));
        assert!(!covered_over_range(
            segments,
            1,
            tip.saturating_add(1),
            None,
            None
        ));
        assert!(!covered_over_range(
            segments,
            tip.saturating_add(1),
            tip.saturating_add(1),
            None,
            None
        ));
    }

    #[tokio::test]
    async fn sources_segment_survives_reopen_regardless_of_insertion_order() {
        let filter = |entries: Vec<(AccountId, SelectorFilter)>| {
            EventFilter::Sources(entries.into_iter().collect())
        };
        let a = (AccountId::new([1; 32]), SelectorFilter::All);
        let b = (
            AccountId::new([2; 32]),
            SelectorFilter::Only(HashSet::from([[3; 8], [4; 8]])),
        );

        let home = tempdir().unwrap();
        let store = open_with(home.as_ref(), filter(vec![a.clone(), b.clone()]));
        seed_emitted_events(&store).await;
        drop(store);

        let reopened = open_with(home.as_ref(), filter(vec![b.clone(), a.clone()]));

        assert_eq!(reopened.filter_segments(), &[(filter(vec![a, b]), 0)]);
    }

    #[tokio::test]
    async fn append_then_same_seam_change_replaces_only_the_appended_segment() {
        let home = tempdir().unwrap();
        let store = open_with(home.as_ref(), EventFilter::Archival);
        seed_emitted_events(&store).await;
        let seam = store
            .get_last_block_id()
            .unwrap()
            .unwrap()
            .saturating_add(1);
        drop(store);

        let widened = EventFilter::Sources(HashMap::from([(
            AccountId::new([1; 32]),
            SelectorFilter::All,
        )]));
        drop(open_with(home.as_ref(), widened));
        let reopened = open_default(home.as_ref());

        assert_eq!(
            reopened.filter_segments(),
            &[(EventFilter::Archival, 0), (EventFilter::default(), seam),]
        );
    }

    #[tokio::test]
    async fn wipe_resets_the_segment_history() {
        let home = tempdir().unwrap();
        let store = open_with(home.as_ref(), EventFilter::Archival);
        seed_emitted_events(&store).await;
        drop(store);

        RocksDBIO::destroy(home.as_ref()).unwrap();

        let reopened = open_with(home.as_ref(), EventFilter::Archival);

        assert_eq!(reopened.filter_segments(), &[(EventFilter::Archival, 0)]);
    }

    #[tokio::test]
    async fn reaccepted_block_after_filter_change_keeps_its_original_events() {
        let home = tempdir().unwrap();
        let before = {
            let store = open_with(home.as_ref(), EventFilter::Archival);
            seed_emitted_events(&store).await;
            store.get_events_for_block(3).unwrap().unwrap()
        };

        let reopened = open_default(home.as_ref());
        assert_eq!(
            reopened.filter_segments(),
            &[(EventFilter::Archival, 0), (EventFilter::default(), 4)]
        );

        let replayed = reopened.get_block_at_id(3).unwrap().unwrap();
        assert!(matches!(
            reopened
                .accept_block(&replayed, Slot::from(0))
                .await
                .unwrap(),
            AcceptOutcome::AlreadyApplied
        ));

        assert_eq!(reopened.get_events_for_block(3).unwrap().unwrap(), before);
    }

    #[test]
    fn tampered_segment_bytes_refuse_to_open() {
        let home = tempdir().unwrap();
        drop(open_with(home.as_ref(), EventFilter::Archival));

        let initial_state = testnet_initial_state::initial_state();
        let dbio = RocksDBIO::open_or_create(
            home.as_ref(),
            &initial_state,
            storage::DEFAULT_BREAKPOINT_INTERVAL,
        )
        .unwrap();
        dbio.put_event_filter_segments_bytes(b"garbage").unwrap();
        drop(dbio);

        assert!(
            IndexerStore::open_db(
                home.as_ref(),
                [0; 32],
                Vec::new(),
                EventFilter::Archival,
                storage::DEFAULT_BREAKPOINT_INTERVAL
            )
            .is_err()
        );
    }

    #[test]
    fn non_ascending_segments_refuse_to_open() {
        let home = tempdir().unwrap();
        drop(open_with(home.as_ref(), EventFilter::Archival));

        let bad: Vec<(EventFilter, BlockId)> =
            vec![(EventFilter::Archival, 5), (EventFilter::Archival, 0)];
        let initial_state = testnet_initial_state::initial_state();
        let dbio = RocksDBIO::open_or_create(
            home.as_ref(),
            &initial_state,
            storage::DEFAULT_BREAKPOINT_INTERVAL,
        )
        .unwrap();
        dbio.put_event_filter_segments_bytes(&borsh::to_vec(&bad).unwrap())
            .unwrap();
        drop(dbio);

        assert!(
            IndexerStore::open_db(
                home.as_ref(),
                [0; 32],
                Vec::new(),
                EventFilter::Archival,
                storage::DEFAULT_BREAKPOINT_INTERVAL
            )
            .is_err()
        );
    }

    #[test]
    fn segments_beyond_the_next_block_refuse_to_open() {
        let home = tempdir().unwrap();
        drop(open_with(home.as_ref(), EventFilter::Archival));

        let ahead: Vec<(EventFilter, BlockId)> = vec![(EventFilter::Archival, 1)];
        let initial_state = testnet_initial_state::initial_state();
        let dbio = RocksDBIO::open_or_create(
            home.as_ref(),
            &initial_state,
            storage::DEFAULT_BREAKPOINT_INTERVAL,
        )
        .unwrap();
        dbio.put_event_filter_segments_bytes(&borsh::to_vec(&ahead).unwrap())
            .unwrap();
        drop(dbio);

        assert!(
            IndexerStore::open_db(
                home.as_ref(),
                [0; 32],
                Vec::new(),
                EventFilter::Archival,
                storage::DEFAULT_BREAKPOINT_INTERVAL
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn filtered_out_tx_still_resolves_its_block() {
        let home = tempdir().unwrap();
        let store = open_default(home.as_ref());
        let invoke_hash = seed_emitted_events(&store).await;

        // The events row was dropped by the filter, but the height is still known —
        // which is what lets the query layer reject instead of serving `[]`.
        let block_id = store
            .block_id_by_tx_hash(invoke_hash.0)
            .unwrap()
            .expect("the filtered-out tx must still resolve its block");
        assert_eq!(store.get_events_for_block(block_id).unwrap(), None);
    }
}

#[cfg(test)]
mod accept_tests {
    use common::{HashType, block::HashableBlockData, test_utils::produce_dummy_block};
    use lee::{Actor, test_utils::TestSigner};

    use super::*;

    // A block with a correct hash but empty body — enough to exercise the
    // acceptance checks (id/link/hash), which run before any state application.
    fn valid_hash_block(block_id: u64, prev: HashType) -> common::block::Block {
        HashableBlockData {
            block_id,
            prev_block_hash: prev,
            timestamp: 0,
            transactions: vec![],
            receipts: Vec::new(),
        }
        .into_pending_block()
    }

    #[tokio::test]
    async fn non_genesis_first_block_parks_with_unexpected_id() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = open_default(dir.path());

        let block = valid_hash_block(2, HashType([0_u8; 32]));
        let outcome = store
            .accept_block(&block, Slot::from(0))
            .await
            .expect("accept");

        assert!(matches!(
            outcome,
            AcceptOutcome::Parked(BlockIngestError::UnexpectedBlockId {
                expected: 1,
                got: 2
            })
        ));
        let stall = store.get_stall_reason().expect("get").expect("present");
        assert_eq!(stall.block_id, Some(2));
        assert_eq!(stall.orphans_since, 0);
    }

    #[tokio::test]
    async fn hash_mismatch_parks() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = open_default(dir.path());

        let mut block = valid_hash_block(1, HashType([0_u8; 32]));
        block.header.timestamp = 999; // invalidates the stored hash

        let outcome = store
            .accept_block(&block, Slot::from(0))
            .await
            .expect("accept");
        assert!(matches!(
            outcome,
            AcceptOutcome::Parked(BlockIngestError::HashMismatch { .. })
        ));
    }

    #[tokio::test]
    async fn second_break_bumps_orphan_count_and_keeps_first() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = open_default(dir.path());

        let first = valid_hash_block(2, HashType([0_u8; 32]));
        store
            .accept_block(&first, Slot::from(0))
            .await
            .expect("accept");
        let second = valid_hash_block(3, HashType([0_u8; 32]));
        store
            .accept_block(&second, Slot::from(0))
            .await
            .expect("accept");

        let stall = store.get_stall_reason().expect("get").expect("present");
        assert_eq!(stall.block_id, Some(2), "first stall preserved");
        assert_eq!(stall.orphans_since, 1, "second break counted as orphan");
    }

    #[tokio::test]
    async fn deserialize_break_records_stall_without_header() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = open_default(dir.path());

        store
            .record_stall(
                None,
                Slot::from(0),
                BlockIngestError::Deserialize("bad bytes".to_owned()),
            )
            .expect("record");

        let stall = store.get_stall_reason().expect("get").expect("present");
        assert_eq!(stall.block_id, None);
        assert!(matches!(stall.error, BlockIngestError::Deserialize(_)));
    }

    #[tokio::test]
    async fn parks_then_recovers_on_valid_continuation() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = open_default(dir.path());

        // Genesis (block 1, clock-only) applies and advances the tip.
        let genesis = produce_dummy_block(1, None, vec![]);
        assert!(matches!(
            store.accept_block(&genesis, Slot::from(0)).await.unwrap(),
            AcceptOutcome::Applied(_)
        ));

        // A block that skips ahead (id 3 while the tip is 1) parks the indexer.
        let bad = produce_dummy_block(3, Some(genesis.header.hash), vec![]);
        assert!(matches!(
            store.accept_block(&bad, Slot::from(0)).await.unwrap(),
            AcceptOutcome::Parked(BlockIngestError::UnexpectedBlockId {
                expected: 2,
                got: 3
            })
        ));
        assert!(
            store.get_stall_reason().unwrap().is_some(),
            "indexer should be parked after the bad block"
        );
        assert_eq!(
            store.get_last_block_id().unwrap(),
            Some(1),
            "validated tip must stay frozen at genesis while parked"
        );

        // The valid continuation (block 2 chaining on genesis) recovers the chain.
        let next = produce_dummy_block(2, Some(genesis.header.hash), vec![]);
        assert!(matches!(
            store.accept_block(&next, Slot::from(0)).await.unwrap(),
            AcceptOutcome::Applied(_)
        ));
        assert!(
            store.get_stall_reason().unwrap().is_none(),
            "stall reason must clear on recovery"
        );
        assert_eq!(
            store.get_last_block_id().unwrap(),
            Some(2),
            "tip must advance to the recovered block"
        );
    }

    #[tokio::test]
    async fn accept_block_records_tip_inscription_slot() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = open_default(dir.path());

        assert_eq!(store.get_tip_slot().expect("get"), None);

        let genesis = produce_dummy_block(1, None, vec![]);
        store
            .accept_block(&genesis, Slot::from(1_000))
            .await
            .expect("accept");
        assert_eq!(store.get_tip_slot().expect("get"), Some(Slot::from(1_000)));

        let block2 = produce_dummy_block(2, Some(genesis.header.hash), vec![]);
        store
            .accept_block(&block2, Slot::from(1_005))
            .await
            .expect("accept");
        assert_eq!(store.get_tip_slot().expect("get"), Some(Slot::from(1_005)));

        // A parked block freezes the tip, so its slot must not advance either.
        let bad = produce_dummy_block(4, Some(block2.header.hash), vec![]);
        assert!(matches!(
            store.accept_block(&bad, Slot::from(1_010)).await.unwrap(),
            AcceptOutcome::Parked(_)
        ));
        assert_eq!(store.get_tip_slot().expect("get"), Some(Slot::from(1_005)));

        // Neither must a re-delivered old block move it.
        assert!(matches!(
            store
                .accept_block(&genesis, Slot::from(1_015))
                .await
                .unwrap(),
            AcceptOutcome::AlreadyApplied
        ));
        assert_eq!(store.get_tip_slot().expect("get"), Some(Slot::from(1_005)));
    }

    #[tokio::test]
    async fn redelivered_tip_block_is_idempotent_not_parked() {
        use testnet_initial_state::initial_pub_accounts_private_keys;

        let dir = tempfile::tempdir().expect("tempdir");
        let store = open_default(dir.path());

        let accounts = initial_pub_accounts_private_keys();
        let from = accounts[0].account_id;
        let to = accounts[1].account_id;
        let signer = TestSigner::from(&accounts[0].secret);

        let mut build_state = claimed_build_state();
        let genesis = produce_dummy_block(1, None, vec![]);
        chain_state::apply::apply_block_to_state(&genesis, &mut build_state)
            .expect("genesis applies");
        store
            .accept_block(&genesis, Slot::from(0))
            .await
            .expect("accept genesis");

        // Block 2: a single transfer of 10.
        let tx = common::test_utils::create_transaction_native_token_transfer_in(
            &build_state.zone(),
            from,
            0,
            to,
            10,
            &signer,
        );
        let block = crate::block_store::settled_test_block(
            &mut build_state,
            2,
            Some(genesis.header.hash),
            vec![tx],
        );
        assert!(matches!(
            store.accept_block(&block, Slot::from(0)).await.unwrap(),
            AcceptOutcome::Applied(_)
        ));
        let balance_after = store
            .account_current_state(&from)
            .await
            .unwrap()
            .unwrap()
            .data
            .native_balance()
            .unwrap();

        // Re-deliver the exact same block: idempotent skip, no state change, no park.
        assert!(matches!(
            store.accept_block(&block, Slot::from(0)).await.unwrap(),
            AcceptOutcome::AlreadyApplied
        ));
        assert_eq!(
            store
                .account_current_state(&from)
                .await
                .unwrap()
                .unwrap()
                .data
                .native_balance()
                .unwrap(),
            balance_after,
            "re-delivered block must not be applied twice"
        );
        assert_eq!(
            store.get_last_block_id().unwrap(),
            Some(2),
            "tip must stay at the already-applied block"
        );
        assert!(
            store.get_stall_reason().unwrap().is_none(),
            "a benign duplicate must not park the indexer"
        );
    }

    #[tokio::test]
    async fn redelivered_block_below_tip_is_idempotent_not_parked() {
        use testnet_initial_state::initial_pub_accounts_private_keys;

        let dir = tempfile::tempdir().expect("tempdir");
        let store = open_default(dir.path());

        let accounts = initial_pub_accounts_private_keys();
        let from = accounts[0].account_id;
        let to = accounts[1].account_id;
        let signer = TestSigner::from(&accounts[0].secret);

        // Build a short chain: genesis (1) -> block 2 -> block 3, so the tip is 3.
        let mut build_state = claimed_build_state();
        let genesis = produce_dummy_block(1, None, vec![]);
        chain_state::apply::apply_block_to_state(&genesis, &mut build_state)
            .expect("genesis applies");
        store
            .accept_block(&genesis, Slot::from(0))
            .await
            .expect("accept genesis");

        let tx2 = common::test_utils::create_transaction_native_token_transfer_in(
            &build_state.zone(),
            from,
            0,
            to,
            10,
            &signer,
        );
        let block2 = crate::block_store::settled_test_block(
            &mut build_state,
            2,
            Some(genesis.header.hash),
            vec![tx2],
        );
        assert!(matches!(
            store.accept_block(&block2, Slot::from(0)).await.unwrap(),
            AcceptOutcome::Applied(_)
        ));

        let tx3 = common::test_utils::create_transaction_native_token_transfer_in(
            &build_state.zone(),
            from,
            1,
            to,
            10,
            &signer,
        );
        let block3 = crate::block_store::settled_test_block(
            &mut build_state,
            3,
            Some(block2.header.hash),
            vec![tx3],
        );
        assert!(matches!(
            store.accept_block(&block3, Slot::from(0)).await.unwrap(),
            AcceptOutcome::Applied(_)
        ));

        let balance_after = store
            .account_current_state(&from)
            .await
            .unwrap()
            .unwrap()
            .data
            .native_balance()
            .unwrap();

        // Re-deliver block 2 (id below the tip): a re-delivery, not a divergence.
        assert!(matches!(
            store.accept_block(&block2, Slot::from(0)).await.unwrap(),
            AcceptOutcome::AlreadyApplied
        ));
        assert_eq!(
            store
                .account_current_state(&from)
                .await
                .unwrap()
                .unwrap()
                .data
                .native_balance()
                .unwrap(),
            balance_after,
            "re-delivered block below the tip must not be applied again"
        );
        assert_eq!(
            store.get_last_block_id().unwrap(),
            Some(3),
            "tip must stay at the current head"
        );
        assert!(
            store.get_stall_reason().unwrap().is_none(),
            "a benign re-delivery must not park the indexer"
        );
    }

    #[tokio::test]
    async fn accept_block_snapshots_state_at_breakpoint_interval() {
        use testnet_initial_state::initial_pub_accounts_private_keys;

        let dir = tempfile::tempdir().expect("tempdir");
        let store = open_default(dir.path());

        let accounts = initial_pub_accounts_private_keys();
        let from = accounts[0].account_id;
        let to = accounts[1].account_id;
        let signer = TestSigner::from(&accounts[0].secret);

        let mut build_state = claimed_build_state();
        let initial_from = build_state
            .get_account_by_id(from)
            .data
            .native_balance()
            .unwrap();
        let genesis = produce_dummy_block(1, None, vec![]);
        chain_state::apply::apply_block_to_state(&genesis, &mut build_state)
            .expect("genesis applies");
        assert!(matches!(
            store.accept_block(&genesis, Slot::from(0)).await.unwrap(),
            AcceptOutcome::Applied(_)
        ));
        let mut prev_hash = genesis.header.hash;

        // Blocks 2..=101: one charged transfer of 1 each; block 100 crosses the
        // interval.
        for i in 0..100_u64 {
            let tx = common::test_utils::create_transaction_native_token_transfer_in(
                &build_state.zone(),
                from,
                i.into(),
                to,
                1,
                &signer,
            );
            let block = crate::block_store::settled_test_block(
                &mut build_state,
                i + 2,
                Some(prev_hash),
                vec![tx],
            );
            prev_hash = block.header.hash;
            assert!(matches!(
                store.accept_block(&block, Slot::from(0)).await.unwrap(),
                AcceptOutcome::Applied(_)
            ));
        }

        // Snapshot at block 100 = genesis + 99 transfers (plus their fees),
        // written with the block.
        let bp1 = store.dbio.get_breakpoint(1).expect("breakpoint 1 present");
        assert!(bp1.get_account_by_id(from).data.native_balance().unwrap() < initial_from - 99);

        // The #605 restart: reopening past the boundary must work.
        drop(store);
        let reopened = open_default(dir.path());
        assert_eq!(reopened.last_block().unwrap(), Some(101));
    }

    #[tokio::test]
    async fn an_unbacked_deposit_parks_and_a_recorded_one_survives_a_reopen() {
        let dir = tempfile::tempdir().expect("tempdir");
        let receipt = Actor::new(
            lee::AccountId::new([1_u8; 32]),
            programs::bridge_account_id(),
        );
        let mint = common::transaction::LeeTransaction::Public(lee::PublicTransaction::new(
            lee::public_transaction::Message::try_new(
                receipt,
                vec![(receipt, lee::Authority::None)],
                std::collections::BTreeMap::new(),
                bridge_core::Message::Deposit {
                    l1_deposit_op_id: [7_u8; 32],
                    recipient_id: lee::AccountId::new([3_u8; 32]),
                    amount: 5,
                },
            )
            .expect("valid message"),
            lee::public_transaction::WitnessSet::from_raw_parts(vec![]),
        ));
        let genesis = produce_dummy_block(1, None, vec![]);
        let block = produce_dummy_block(2, Some(genesis.header.hash), vec![mint.clone()]);
        {
            let store = open_default(dir.path());
            store.accept_block(&genesis, Slot::from(0)).await.unwrap();
            let outcome = store.accept_block(&block, Slot::from(0)).await.unwrap();
            assert!(matches!(
                outcome,
                AcceptOutcome::Parked(BlockIngestError::UnbackedDeposit { tx_index: 0, .. })
            ));
            store
                .record_l1_deposit([7_u8; 32], mint.hash(), None)
                .await
                .unwrap();
        }

        // Reopened, the deposit still backs the mint, which now reaches execution.
        let store = open_default(dir.path());
        let outcome = store.accept_block(&block, Slot::from(0)).await.unwrap();
        assert!(matches!(
            outcome,
            AcceptOutcome::RetryableFailure(BlockIngestError::StateTransition { .. })
        ));
    }

    #[tokio::test]
    async fn a_deposit_backs_a_mint_only_from_before_its_block_in_the_slot() {
        let receipt = Actor::new(
            lee::AccountId::new([1_u8; 32]),
            programs::bridge_account_id(),
        );
        let mint = common::transaction::LeeTransaction::Public(lee::PublicTransaction::new(
            lee::public_transaction::Message::try_new(
                receipt,
                vec![(receipt, lee::Authority::None)],
                std::collections::BTreeMap::new(),
                bridge_core::Message::Deposit {
                    l1_deposit_op_id: [7_u8; 32],
                    recipient_id: lee::AccountId::new([3_u8; 32]),
                    amount: 5,
                },
            )
            .expect("valid message"),
            lee::public_transaction::WitnessSet::from_raw_parts(vec![]),
        ));
        let genesis = produce_dummy_block(1, None, vec![]);
        let block = produce_dummy_block(2, Some(genesis.header.hash), vec![mint.clone()]);
        let block_at = L1Order { slot: 5, index: 1 };
        for (deposit_index, backed) in [(0, true), (2, false)] {
            let dir = tempfile::tempdir().expect("tempdir");
            let store = open_default(dir.path());
            store.accept_block(&genesis, Slot::from(0)).await.unwrap();
            let deposit_at = L1Order {
                slot: 5,
                index: deposit_index,
            };
            store
                .record_l1_deposit([7_u8; 32], mint.hash(), Some(deposit_at))
                .await
                .unwrap();
            // The same slot read again judges the same way.
            for _ in 0..2 {
                let outcome = store
                    .accept_block_at(&block, Slot::from(5), Some(block_at))
                    .await
                    .unwrap();
                let unbacked = matches!(
                    outcome,
                    AcceptOutcome::Parked(BlockIngestError::UnbackedDeposit { .. })
                );
                assert_eq!(unbacked, !backed, "deposit at {deposit_at:?}");
            }
        }
    }

    #[tokio::test]
    async fn transient_apply_failure_returns_retryable_failure_without_stall() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = open_default(dir.path());

        let genesis = produce_dummy_block(1, None, vec![]);
        store
            .accept_block(&genesis, Slot::from(0))
            .await
            .expect("accept genesis");

        // A system-shaped bridge deposit (empty witness set, so fee-exempt by
        // classification) whose execution fails: the guest rejects the bogus
        // accounts → StateTransition → retryable. A charged overdraft no
        // longer works here: it reverts-with-fee inside a valid block.
        let bogus_deposit = {
            let to = Actor::new(
                lee::AccountId::new([1_u8; 32]),
                programs::bridge_account_id(),
            );
            let message = lee::public_transaction::Message::try_new(
                to,
                vec![(to, lee::Authority::None)],
                std::collections::BTreeMap::new(),
                bridge_core::Message::Deposit {
                    l1_deposit_op_id: [7_u8; 32],
                    recipient_id: lee::AccountId::new([3_u8; 32]),
                    amount: 5,
                },
            )
            .expect("valid message");
            common::transaction::LeeTransaction::Public(lee::PublicTransaction::new(
                message,
                lee::public_transaction::WitnessSet::from_raw_parts(vec![]),
            ))
        };
        // Backed on L1, so it reaches execution.
        store
            .record_l1_deposit([7_u8; 32], bogus_deposit.hash(), None)
            .await
            .unwrap();
        let block = produce_dummy_block(2, Some(genesis.header.hash), vec![bogus_deposit]);
        let outcome = store.accept_block(&block, Slot::from(0)).await.unwrap();

        assert!(matches!(
            outcome,
            AcceptOutcome::RetryableFailure(BlockIngestError::StateTransition { .. })
        ));
        assert!(
            store.get_stall_reason().unwrap().is_none(),
            "retryable failure must not persist a stall"
        );
        assert_eq!(store.get_last_block_id().unwrap(), Some(1), "tip frozen");
    }
}
