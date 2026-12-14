use std::{num::NonZero, path::Path, sync::Arc};

use common::block::Block;
use lee::V03State;
use rocksdb::{
    BoundColumnFamily, ColumnFamilyDescriptor, DBWithThreadMode, MultiThreaded, Options, WriteBatch,
};
use tracing::warn;

use crate::{
    CF_BLOCK_NAME, CF_META_NAME, DBIO, DEFAULT_BREAKPOINT_INTERVAL, DbResult,
    error::DbError,
    indexer::indexer_cells::{BreakpointCellRef, BreakpointIntervalCell},
};

pub mod indexer_cells;
pub mod read_multiple;
pub mod read_once;
pub mod write_atomic;
pub mod write_non_atomic;

/// Key base for storing metainformation about id of last observed L1 lib header in db.
pub const DB_META_LAST_OBSERVED_L1_LIB_HEADER_ID_IN_DB_KEY: &str =
    "last_observed_l1_lib_header_in_db";
/// Key base for storing the zone-sdk indexer cursor (opaque bytes).
pub const DB_META_ZONE_SDK_INDEXER_CURSOR_KEY: &str = "zone_sdk_indexer_cursor";
/// Key base for storing the persisted `Option<StallReason>` diagnostic record (opaque JSON bytes).
pub const DB_META_STALL_REASON_KEY: &str = "stall_reason";
/// Key base for storing the L1 deposits not yet minted (opaque borsh bytes).
pub const DB_META_L1_DEPOSITS_KEY: &str = "l1_deposits";
/// Key base for storing the L1 inscription slot of the tip block.
pub const DB_META_TIP_SLOT_KEY: &str = "tip_slot";
/// Key base for storing the applied event-filter segments (opaque borsh bytes).
pub const DB_META_EVENT_FILTER_SEGMENTS_KEY: &str = "event_filter_segments";
/// Key base for storing the number of blocks between two state breakpoints.
pub const DB_META_BREAKPOINT_INTERVAL_KEY: &str = "breakpoint_interval";

/// Cell name for a breakpoint.
pub const BREAKPOINT_CELL_NAME: &str = "breakpoint";
/// Cell name for a block hash to block id map.
pub const BLOCK_HASH_CELL_NAME: &str = "block hash";
/// Cell name for a tx hash to block id map.
pub const TX_HASH_CELL_NAME: &str = "tx hash";
/// Cell name for a account number of transactions.
pub const ACC_NUM_CELL_NAME: &str = "acc id";
/// Cell name for the events emitted by a block's transactions.
pub const BLOCK_EVENTS_CELL_NAME: &str = "block events";

/// Name of breakpoint column family.
pub const CF_BREAKPOINT_NAME: &str = "cf_breakpoint";
/// Name of hash to id map column family.
pub const CF_HASH_TO_ID: &str = "cf_hash_to_id";
/// Name of tx hash to id map column family.
pub const CF_TX_TO_ID: &str = "cf_tx_to_id";
/// Name of account meta column family.
pub const CF_ACC_META: &str = "cf_acc_meta";
/// Name of account id to tx hash map column family.
pub const CF_ACC_TO_TX: &str = "cf_acc_to_tx";
/// Name of per-block events column family.
pub const CF_EVENTS: &str = "cf_events";

#[expect(
    clippy::partial_pub_fields,
    reason = "The interval is fixed when the store is opened; `db` stays public for its callers"
)]
pub struct RocksDBIO {
    pub db: DBWithThreadMode<MultiThreaded>,
    /// Blocks between two state breakpoints; fixed when the store is created.
    breakpoint_interval: NonZero<u64>,
}

impl DBIO for RocksDBIO {
    fn db(&self) -> &DBWithThreadMode<MultiThreaded> {
        &self.db
    }
}

impl RocksDBIO {
    /// Opens the store at `path`, creating it if needed.
    ///
    /// A new store snapshots the state every `breakpoint_interval` blocks and
    /// records that interval. Breakpoint ids are block ids divided by the
    /// interval, so an existing store opens only with the interval it was
    /// created with; a store created before the interval was recorded was
    /// created with [`DEFAULT_BREAKPOINT_INTERVAL`].
    // TODO: Remove initial state when it will be included in genesis block
    pub fn open_or_create(
        path: &Path,
        initial_state: &V03State,
        breakpoint_interval: NonZero<u64>,
    ) -> DbResult<Self> {
        let mut cf_opts = Options::default();
        cf_opts.set_max_write_buffer_number(16);
        // ToDo: Add more column families for different data
        let cfb = ColumnFamilyDescriptor::new(CF_BLOCK_NAME, cf_opts.clone());
        let cfmeta = ColumnFamilyDescriptor::new(CF_META_NAME, cf_opts.clone());
        let cfbreakpoint = ColumnFamilyDescriptor::new(CF_BREAKPOINT_NAME, cf_opts.clone());
        let cfhti = ColumnFamilyDescriptor::new(CF_HASH_TO_ID, cf_opts.clone());
        let cftti = ColumnFamilyDescriptor::new(CF_TX_TO_ID, cf_opts.clone());
        let cfameta = ColumnFamilyDescriptor::new(CF_ACC_META, cf_opts.clone());
        let cfatt = ColumnFamilyDescriptor::new(CF_ACC_TO_TX, cf_opts.clone());
        let cfevents = ColumnFamilyDescriptor::new(CF_EVENTS, cf_opts.clone());

        let mut db_opts = Options::default();
        db_opts.create_missing_column_families(true);
        db_opts.create_if_missing(true);
        let db = DBWithThreadMode::<MultiThreaded>::open_cf_descriptors(
            &db_opts,
            path,
            vec![
                cfb,
                cfmeta,
                cfbreakpoint,
                cfhti,
                cftti,
                cfameta,
                cfatt,
                cfevents,
            ],
        )
        .map_err(|err| DbError::RocksDbError {
            error: err,
            additional_info: Some("Failed to open or create DB".to_owned()),
        })?;

        let dbio = Self {
            db,
            breakpoint_interval,
        };

        let stored_interval = dbio.get_meta_breakpoint_interval()?;
        let seeded = dbio.get_breakpoint_opt(0)?.is_some();
        match (stored_interval, seeded) {
            (Some(stored), _) => dbio.check_breakpoint_interval(stored)?,
            // Created before the interval was recorded, so with the default one.
            (None, true) => {
                dbio.check_breakpoint_interval(DEFAULT_BREAKPOINT_INTERVAL.get())?;
                dbio.put(
                    &BreakpointIntervalCell(DEFAULT_BREAKPOINT_INTERVAL.get()),
                    (),
                )?;
            }
            (None, false) => {}
        }

        // Seed the genesis snapshot once; reopening must not clobber it. The
        // interval is written with it, so no store has one without the other.
        if !seeded {
            let mut write_batch = WriteBatch::default();
            dbio.put_batch(
                &BreakpointIntervalCell(breakpoint_interval.get()),
                (),
                &mut write_batch,
            )?;
            dbio.put_batch(&BreakpointCellRef(initial_state), 0, &mut write_batch)?;
            dbio.db.write(write_batch).map_err(|rerr| {
                DbError::rocksdb_cast_message(
                    rerr,
                    Some("Failed to seed the genesis breakpoint".to_owned()),
                )
            })?;
        }

        Ok(dbio)
    }

    /// Blocks between two state breakpoints of this store.
    #[must_use]
    pub const fn breakpoint_interval(&self) -> NonZero<u64> {
        self.breakpoint_interval
    }

    fn check_breakpoint_interval(&self, stored: u64) -> DbResult<()> {
        if stored == self.breakpoint_interval.get() {
            return Ok(());
        }
        Err(DbError::db_interaction_error(format!(
            "The store was created with a breakpoint interval of {stored} blocks, not {}; \
             open it with {stored}, or rebuild it from an empty directory",
            self.breakpoint_interval
        )))
    }

    pub fn destroy(path: &Path) -> DbResult<()> {
        let db_opts = Options::default();
        DBWithThreadMode::<MultiThreaded>::destroy(&db_opts, path)
            .map_err(|rerr| DbError::rocksdb_cast_message(rerr, None))
    }

    // Columns

    pub fn meta_column(&self) -> Arc<BoundColumnFamily<'_>> {
        self.db
            .cf_handle(CF_META_NAME)
            .expect("Meta column should exist")
    }

    pub fn block_column(&self) -> Arc<BoundColumnFamily<'_>> {
        self.db
            .cf_handle(CF_BLOCK_NAME)
            .expect("Block column should exist")
    }

    pub fn breakpoint_column(&self) -> Arc<BoundColumnFamily<'_>> {
        self.db
            .cf_handle(CF_BREAKPOINT_NAME)
            .expect("Breakpoint column should exist")
    }

    pub fn hash_to_id_column(&self) -> Arc<BoundColumnFamily<'_>> {
        self.db
            .cf_handle(CF_HASH_TO_ID)
            .expect("Hash to id map column should exist")
    }

    pub fn tx_hash_to_id_column(&self) -> Arc<BoundColumnFamily<'_>> {
        self.db
            .cf_handle(CF_TX_TO_ID)
            .expect("Tx hash to id map column should exist")
    }

    pub fn events_column(&self) -> Arc<BoundColumnFamily<'_>> {
        self.db
            .cf_handle(CF_EVENTS)
            .expect("Events column should exist")
    }

    pub fn account_id_to_tx_hash_column(&self) -> Arc<BoundColumnFamily<'_>> {
        self.db
            .cf_handle(CF_ACC_TO_TX)
            .expect("Account id to tx map column should exist")
    }

    pub fn account_meta_column(&self) -> Arc<BoundColumnFamily<'_>> {
        self.db
            .cf_handle(CF_ACC_META)
            .expect("Account meta column should exist")
    }

    // State

    pub fn calculate_state_for_id(&self, block_id: u64) -> DbResult<V03State> {
        let last_block_id = self.get_meta_last_block_id_in_db()?.unwrap_or(0);

        if block_id > last_block_id {
            return Err(DbError::db_interaction_error(
                "Block on this id not found".to_owned(),
            ));
        }

        // walk down to the nearest snapshot that exists
        let target = self.closest_breakpoint_id(block_id);
        let mut br_id = target;
        let mut state = loop {
            match self.get_breakpoint_opt(br_id)? {
                Some(state) => break state,
                None if br_id == 0 => {
                    return Err(DbError::db_interaction_error(
                        "Breakpoint 0 is missing".to_owned(),
                    ));
                }
                None => {
                    br_id = br_id
                        .checked_sub(1)
                        .expect("breakpoint_id > 0 checked above");
                }
            }
        };
        if br_id < target {
            warn!(
                missing_breakpoint = target,
                replay_breakpoint = br_id,
                block_id,
                "Breakpoint missing, replaying from an earlier one"
            );
        }

        let start = self
            .breakpoint_interval
            .get()
            .checked_mul(br_id)
            .expect("Reached maximum breakpoint id");

        for block in self.get_block_batch_seq(
            start.checked_add(1).expect("Will be lesser that u64::MAX")..=block_id,
        )? {
            apply_block_transactions(&block, &mut state)?;
        }

        Ok(state)
    }

    pub fn final_state(&self) -> DbResult<V03State> {
        let last_block_id = self.get_meta_last_block_id_in_db()?.unwrap_or(0);
        self.calculate_state_for_id(last_block_id)
    }

    /// The breakpoint that `block_id` is replayed from.
    const fn closest_breakpoint_id(&self, block_id: u64) -> u64 {
        block_id
            .saturating_sub(1)
            .checked_div(self.breakpoint_interval.get())
            .expect("Breakpoint interval is not zero")
    }

    /// The breakpoint id that `block_id` writes, if it closes an interval.
    pub(crate) fn breakpoint_id_at(&self, block_id: u64) -> Option<u64> {
        let interval = self.breakpoint_interval.get();
        block_id.is_multiple_of(interval).then(|| {
            block_id
                .checked_div(interval)
                .expect("Breakpoint interval is not zero")
        })
    }
}

fn apply_block_transactions(block: &Block, state: &mut V03State) -> DbResult<()> {
    // The indexer replays through the same transition the sequencer and
    // validators use, so the fee settlement arithmetic exists exactly once.
    chain_state::apply::apply_block_to_state(block, state)
        .map(drop)
        .map_err(|err| DbError::db_interaction_error(format!("block replay failed: {err}")))
}

#[expect(clippy::shadow_unrelated, reason = "Fine for tests")]
#[cfg(test)]
mod tests;
