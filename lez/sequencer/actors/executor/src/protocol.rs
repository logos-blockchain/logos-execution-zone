use std::{collections::BTreeMap, ops::RangeInclusive};

use common::{
    Finality, HashType, PageLimit,
    event_filter::{MAX_EVENT_QUERY_BLOCK_SPAN, Selector},
    transaction::LeeTransaction,
};
use kameo::Reply;
use lee::PublicationsPage;
use lee_core::{
    BlockId, Commitment, CommitmentPosition, CommitmentSetDigest, MembershipProof,
    account::{AccountId, Actor, Balance, Nonce},
};
pub use sequencer_bedrock_actor::protocol::{ChannelId, MsgId, Slot};

/// The widest range a [`GetBlockRange`] may span.
pub const MAX_BLOCK_RANGE_LEN: usize = 1024;

/// Most transactions one [`GetAccountTransactions`] returns; each can cost a whole block read.
pub const MAX_ACCOUNT_TRANSACTIONS_PAGE: u64 = 100;

#[derive(Copy, Clone)]
pub struct ProduceBlock;

/// The origin of a transaction.
#[derive(Clone, Copy)]
pub enum TransactionOrigin {
    /// Basic transactions submitted by users via RPC.
    User,
    /// Transactions received via p2p gossip from a peer sequencer.
    Gossip,
}

pub struct Transaction {
    pub transaction: LeeTransaction,
    pub origin: TransactionOrigin,
}

pub struct GetFeeQuote;

/// The fee market priced off the head state, for wallets sizing `max_fee`.
#[derive(Reply)]
pub struct FeeStateQuote {
    /// The block height the quoted state settled at, for staleness checks.
    pub height: u64,
    pub base_fee_exec: u64,
    pub base_fee_stor: u64,
    pub next_base_fee_exec_floor: u64,
    pub next_base_fee_exec_ceiling: u64,
    pub next_base_fee_stor_floor: u64,
    pub next_base_fee_stor_ceiling: u64,
    pub max_gas_exec: u64,
    pub max_gas_stor: u64,
}

pub struct GetBlock {
    pub block_id: BlockId,
}

pub struct GetBlockRange {
    pub range: BoundedRangeInclusive<{ MAX_BLOCK_RANGE_LEN }, BlockId>,
}

pub struct BoundedRangeInclusive<const N: usize, T>(RangeInclusive<T>);

#[derive(Debug, thiserror::Error)]
pub enum BoundedRangeInclusiveError<const N: usize, T> {
    #[error("Range goes backwards: start {start:?}, end {end:?}")]
    RangeGoesBackwards { start: T, end: T },

    #[error("Range is too large: max length is {N}")]
    RangeTooLarge,
}

impl<const N: usize, T> BoundedRangeInclusive<N, T> {
    pub fn into_inner(self) -> RangeInclusive<T> {
        self.0
    }
}

impl<const N: usize, T: Copy + num_traits::CheckedSub + TryInto<usize>> TryFrom<RangeInclusive<T>>
    for BoundedRangeInclusive<N, T>
{
    type Error = BoundedRangeInclusiveError<N, T>;

    fn try_from(range: RangeInclusive<T>) -> Result<Self, Self::Error> {
        let (start, end) = range.into_inner();

        let len = end
            .checked_sub(&start)
            .ok_or(BoundedRangeInclusiveError::RangeGoesBackwards { start, end })?
            .try_into()
            .map_err(|_err| BoundedRangeInclusiveError::RangeTooLarge)?;

        if len > N.saturating_sub(1) {
            return Err(BoundedRangeInclusiveError::RangeTooLarge);
        }

        Ok(Self(RangeInclusive::new(start, end)))
    }
}

pub struct GetLastBlockId;

pub struct GetLastFinalizedBlockId;

/// `finality`: `None` means data at head state.
pub struct GetAccountBalance {
    pub account_id: AccountId,
    pub finality: Option<Finality>,
}

pub struct GetTransaction {
    pub tx_hash: HashType,
}

/// `None` also for a block's trailing fee and clock transactions, which have no receipt.
pub struct GetTransactionReceipt {
    pub tx_hash: HashType,
}

/// `finality`: `None` means data at head state.
pub struct GetAccountNonces {
    pub account_ids: Vec<AccountId>,
    pub finality: Option<Finality>,
}

/// `finality`: `None` means data at head state.
pub struct GetProofsAndRoot {
    pub commitments: Vec<Commitment>,
    pub message_positions: Vec<CommitmentPosition>,
    pub finality: Option<Finality>,
}

#[derive(Reply)]
pub struct GetProofsAndRootReply {
    /// Proof for each of [`GetProofsAndRoot::commitments`] in the same order, [`None`] for an
    /// unknown commitment.
    pub proofs: Vec<Option<MembershipProof>>,
    /// Proof for each of [`GetProofsAndRoot::message_positions`] in the same order, [`None`] for
    /// an unknown position.
    pub message_paths: Vec<Option<MembershipProof>>,
    pub root: CommitmentSetDigest,
}

/// `finality`: `None` means data at head state.
pub struct GetAccount {
    pub account_id: AccountId,
    pub finality: Option<Finality>,
}

/// `finality`: `None` means data at head state.
pub struct GetAccountView {
    pub actor_state_selector: Actor,
    pub finality: Option<Finality>,
}

/// `finality`: `None` means data at head state.
pub struct GetAccountSummary {
    pub account_id: AccountId,
    pub finality: Option<Finality>,
}

/// An account by the size of its actor states rather than their content.
pub struct AccountSummary {
    pub nonce: Nonce,
    /// [`None`] if the native token actor state is not a canonical balance.
    pub balance: Option<Balance>,
    /// Byte length of each actor state, by its program.
    pub actor_state_lens: BTreeMap<AccountId, u64>,
}

/// `finality`: `None` means data at head state.
pub struct GetPublications {
    pub from_position: CommitmentPosition,
    pub limit: PageLimit,
    pub finality: Option<Finality>,
}

#[derive(Reply)]
pub struct GetPublicationsReply {
    pub page: PublicationsPage,
}

/// `finality`: `None` means data at head state.
pub struct GetMessagePath {
    pub position: CommitmentPosition,
    pub finality: Option<Finality>,
}

/// `finality`: `None` means data at head state.
pub struct GetRecoveryBinding {
    pub address: AccountId,
    pub finality: Option<Finality>,
}

pub struct GetChannelId;

pub struct GetZoneId;

pub struct GetStatus;

/// What the executor is doing.
#[derive(Debug, Clone, Reply)]
pub enum ExecutorStatus {
    /// Replaying the channel's finalized history up to the last slot the node has finalized.
    Bootstrapping {
        /// The slot bootstrapping completes at: the last one the node had finalized when
        /// following the channel started. [`None`] if it could not be read.
        target: Option<Slot>,
        /// The slot the finalized history is replayed up to, [`None`] before the first update.
        replayed_up_to: Option<Slot>,
        /// Height of the chain replayed so far, [`None`] while it is empty.
        height: Option<BlockId>,
    },
    /// Following the channel and producing blocks on its turns.
    Online { height: BlockId, is_our_turn: bool },
}

/// The `system_upgrader` changes the approval pool holds approvals of.
pub struct GetSystemProposals;

#[derive(Reply)]
pub struct GetSystemProposalsReply {
    /// Approvals the head's committee must reach for a change.
    pub threshold: usize,
    /// Approvals the head's committee must reach for a `Cancel`.
    pub cancel_threshold: usize,
    pub proposals: Vec<common::system_upgrades::ProposalApprovals>,
}

/// A committee member's approval of a `system_upgrader` change, for the producer's pool.
pub struct SubmitSystemApproval {
    pub approval: system_upgrader_core::SignedApproval,
}

pub struct GetBlockByHash {
    pub block_hash: HashType,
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

/// A place in an account's transactions: the id of a block affecting the account, and how many of
/// the block's transactions affecting it were already read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountTransactionsCursor {
    pub entry: BlockId,
    pub tx: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountTransactionsPage {
    pub transactions: Vec<LeeTransaction>,
    /// [`None`] once the page reached the end of the account's transactions.
    pub next_cursor: Option<AccountTransactionsCursor>,
}

pub struct GetEventsAtBlock {
    pub block_id: BlockId,
    pub program_account_id: Option<AccountId>,
    pub selector: Option<Selector>,
}

pub struct GetEventsRange {
    pub range: BoundedRangeInclusive<{ MAX_EVENT_QUERY_BLOCK_SPAN }, BlockId>,
    pub program_account_id: Option<AccountId>,
    pub selector: Option<Selector>,
}
