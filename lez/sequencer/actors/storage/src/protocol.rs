use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

use common::{
    HashType,
    block::{Block, BlockMeta},
    transaction::{LeeTransaction, TxEvents},
};
use lee::{AccountId, V03State};
use lee_core::BlockId;

/// Most transactions one [`GetAccountTransactions`] returns; each can cost a whole block read.
pub const MAX_ACCOUNT_TRANSACTIONS_PAGE: u64 = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GetBlock {
    pub block_id: BlockId,
}

pub struct GetAllBlocks;

pub struct GetTransactionByHash {
    pub hash: HashType,
}

/// `None` also for a block's trailing fee and clock transactions, which have no receipt.
pub struct GetTransactionReceiptByHash {
    pub hash: HashType,
}

pub struct DeleteBlock {
    pub block_id: BlockId,
}

#[cfg(feature = "test-utils")]
pub struct ResetAllBlocksToPending;

pub struct GetFirstBlockId;

pub struct GetLastBlockId;

pub struct GetLatestBlockMeta;

pub struct GetLeeState;

pub struct GetZoneCheckpoint;

/// Stores the zone checkpoint `bytes`, replacing the stored one.
pub struct UpdateZoneCheckpoint {
    // TODO: Consider `bytes` crate for all `Vec<u8>` in protocol.
    pub bytes: Vec<u8>,
}

pub struct DeleteZoneCheckpoint;

pub struct GetSlashRecordBytes;

pub struct PutSlashRecordBytes {
    pub bytes: Vec<u8>,
}

pub struct GetSystemApprovalsBytes;

pub struct PutSystemApprovalsBytes {
    pub bytes: Vec<u8>,
}

pub struct GetFinalConfigsBytes;

pub struct PutFinalConfigsBytes {
    pub bytes: Vec<u8>,
}

pub struct GetZoneAnchor;

pub struct SetZoneAnchor {
    pub anchor: ZoneAnchorRecord,
}

/// The serialized unfinalized channel view.
pub struct GetChannelViewBytes;

pub struct GetPendingDepositEvents;

pub struct GetFinalSnapshot;

pub struct GetBlockByHash {
    pub block_hash: HashType,
}

pub struct GetTxHashToBlockIdMapItem {
    pub tx_hash: HashType,
}

pub struct GetAccountTransactions {
    pub account_id: AccountId,
    /// Where the page starts, as a previous page's `next_cursor` of the same direction; [`None`]
    /// for the first page.
    pub cursor: Option<AccountTransactionsCursor>,
    pub limit: u64,
    /// Whether the pages go from the account's latest transaction back rather than from its
    /// first on.
    pub newest_first: bool,
}

/// A place in an account's transactions: an entry of its block index and how many of that
/// block's transactions were already read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountTransactionsCursor {
    pub entry: u64,
    pub tx: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountTransactionsPage {
    pub transactions: Vec<LeeTransaction>,
    /// [`None`] once the page reached the end of the account's transactions.
    pub next_cursor: Option<AccountTransactionsCursor>,
}

pub struct GetBlockEvents {
    pub block_id: u64,
}

pub struct GetEventFilter;

/// Which program events the store keeps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventFilter {
    /// Every event.
    Archival,
    /// Only events of the listed programs. Empty keeps nothing.
    Sources(HashMap<AccountId, SelectorFilter>),
}

/// Which events of one program the store keeps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SelectorFilter {
    /// Every event of the program.
    All,
    /// Only events with one of these selectors.
    Only(HashSet<[u8; 8]>),
}

pub struct DumpDb;

/// Update everything in the store at once, atomically.
// TODO: Process orphaned blocks
// TODO: Experiment with per-actor data types and agnostic storage.
pub struct AtomicUpdate {
    /// Block payloads to write.
    pub blocks: Vec<Block>,

    /// Serialized unfinalized channel view; `None` leaves the stored one untouched.
    pub channel_view: Option<Vec<u8>>,

    /// Head tip to pin the stored chain to; `None` only for an empty chain.
    pub head_tip: Option<BlockMeta>,
    /// State after the last applied block.
    pub head_state: Arc<V03State>,

    /// `(state, meta)` of the final tier, when it advanced.
    pub final_snapshot: Option<(Arc<V03State>, BlockMeta)>,

    /// Highest block id this event made irreversible: stored blocks at or below
    /// it become finalized.
    pub finalized_up_to: Option<BlockId>,

    /// Deposit events observed on L1, recorded unless already pending.
    pub new_deposit_events: Vec<PendingDepositEventRecord>,
    /// Deposit op ids whose mint finalized: their pending records are dropped.
    pub finalized_deposit_records: HashSet<HashType>,
    /// L1 withdraw events to reconcile against the intents held locally.
    pub consumed_withdrawals: HashSet<WithdrawalReconciliationKey>,
    /// L2 withdraw intents this update raises, awaiting their L1 event.
    pub new_withdraw_intents: HashSet<WithdrawalReconciliationKey>,

    /// Advance the channel-read anchor.
    pub zone_anchor: Option<ZoneAnchorRecord>,

    /// Events emitted by transactions in blocks.
    pub events: Vec<(BlockId, Vec<TxEvents>)>,
}

impl AtomicUpdate {
    /// Create [`ApplyStoreUpdate`] from a single non-finalized block and state.
    ///
    /// Leaves all other fields empty or [`None`].
    #[must_use]
    pub fn from_block(
        block: Block,
        state: Arc<V03State>,
        events: Vec<(BlockId, Vec<TxEvents>)>,
    ) -> Self {
        Self {
            head_tip: Some(BlockMeta::from(&block)),
            blocks: vec![block],
            channel_view: None,
            head_state: state,
            final_snapshot: None,
            finalized_up_to: None,
            new_deposit_events: Vec::new(),
            finalized_deposit_records: HashSet::new(),
            consumed_withdrawals: HashSet::new(),
            new_withdraw_intents: HashSet::new(),
            zone_anchor: None,
            events,
        }
    }
}

/// Identity of one withdrawal: the id of the channel note it releases.
///
/// Shared by the intent recorded when the sequencer publishes a withdrawal and
/// the Bedrock event that later reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WithdrawalReconciliationKey {
    pub released_note_id: [u8; 32],
}

/// The last channel block read back and verified from Bedrock: the anchor for
/// the startup consistency check and the resume point for reconstruction.
///
/// `slot` is the raw L1 inscription slot; the caller converts to and from the
/// zone-sdk `Slot`, which does not derive borsh and so cannot be stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZoneAnchorRecord {
    pub slot: u64,
    pub block_id: u64,
    pub hash: HashType,
}

/// An L1 deposit event observed but not yet seen finalized.
///
/// Purely a liveness queue: whether to emit a mint is decided against chain
/// state, and the record is dropped once its mint finalizes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingDepositEventRecord {
    pub deposit_op_id: HashType,
    pub source_tx_hash: HashType,
    pub amount: u64,
    pub metadata: Vec<u8>,
}

/// What [`ApplyStoreUpdate`] observed while staging, for the caller to act on
/// *after* the write committed.
#[derive(Debug, Default)]
pub struct StoreUpdateOutcome {
    /// How many deposit events were newly recorded; the rest were already
    /// pending, and so already owed.
    pub accepted_deposits: usize,
    /// The `consumed_withdrawals` this node holds no intent for: a released
    /// note it never published, and so cannot account for.
    pub unmatched_withdrawals: Vec<WithdrawalReconciliationKey>,
}

/// Schema-agnostic snapshot of a whole store, opaque by design.
pub struct DbDump {
    pub bytes: Vec<u8>,
}
