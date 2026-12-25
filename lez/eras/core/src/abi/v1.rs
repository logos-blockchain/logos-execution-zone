//! ABI version 1.
//!
//! Calls take their input as a [`Slice`] and write their output to a [`Buf`], which is the failure
//! message when the call does not return [`OK`]. Payloads are borsh.

use std::ffi::c_void;

use borsh::{BorshDeserialize, BorshSerialize};

use super::stable::{Buf, Slice};

#[cfg(test)]
mod tests;

pub const VERSION: u32 = 1;

pub const OK: Status = 0;
/// The call failed; retrying gives the same result.
pub const FAILED: Status = 1;
/// Applying a block failed in a way that may be transient.
pub const RETRYABLE: Status = 2;

pub const OPEN_PRE_GENESIS_SYMBOL: &[u8] = b"era_open_pre_genesis";
pub const IMPORT_STATE_SYMBOL: &[u8] = b"era_import_state";
pub const MIGRATE_FROM_PREVIOUS_SYMBOL: &[u8] = b"era_migrate_from_previous";
pub const STATE_CLONE_SYMBOL: &[u8] = b"era_state_clone";
pub const STATE_FREE_SYMBOL: &[u8] = b"era_state_free";
pub const STATE_SUMMARY_SYMBOL: &[u8] = b"era_state_summary";
pub const BLOCK_SUMMARY_SYMBOL: &[u8] = b"era_block_summary";
pub const APPLY_BLOCK_SYMBOL: &[u8] = b"era_apply_block";
pub const EXPORT_STATE_SYMBOL: &[u8] = b"era_export_state";

/// An era state the library owns, freed by its `era_state_free`.
///
/// Any thread may use it. Calls that only read it (clone, summary, export) may run at once;
/// applying a block and freeing it run alone.
pub type State = *mut c_void;

/// The result of a call: [`OK`], or a failure with its message in the call's output buffer.
pub type Status = i32;

/// `(channel id, state out, failure message out)`: the state before genesis on that channel.
pub type OpenPreGenesisFn =
    unsafe extern "C" fn(channel_id: *const [u8; 32], state: *mut State, out: *mut Buf) -> Status;
/// `(state bytes, state out, failure message out)`: a state from this era's own export.
pub type ImportStateFn =
    unsafe extern "C" fn(bytes: Slice<'_>, state: *mut State, out: *mut Buf) -> Status;
/// `(previous era's export, state out, failure message out)`: the state the previous era's last
/// state becomes in this era.
pub type MigrateFromPreviousFn =
    unsafe extern "C" fn(bytes: Slice<'_>, state: *mut State, out: *mut Buf) -> Status;
/// A copy of `state`; null when copying failed.
pub type StateCloneFn = unsafe extern "C" fn(state: State) -> State;
pub type StateFreeFn = unsafe extern "C" fn(state: State);
/// `(state, out)`: the borsh [`StateSummary`] of `state`.
pub type StateSummaryFn = unsafe extern "C" fn(state: State, out: *mut Buf) -> Status;
/// `(block, out)`: the borsh [`BlockSummary`] of an encoded block of this era.
pub type BlockSummaryFn = unsafe extern "C" fn(block: Slice<'_>, out: *mut Buf) -> Status;
/// `(state, input, failure message out)`, the input a borsh [`ApplyInput`]: applies the block to
/// `state`, which stays as it was on failure.
pub type ApplyBlockFn =
    unsafe extern "C" fn(state: State, input: Slice<'_>, out: *mut Buf) -> Status;
/// `(state, out)`: the state's bytes, for [`ImportStateFn`] or the next era's
/// [`MigrateFromPreviousFn`].
pub type ExportStateFn = unsafe extern "C" fn(state: State, out: *mut Buf) -> Status;

/// The block the state is at.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Tip {
    pub block_id: u64,
    pub hash: [u8; 32],
}

/// What a node needs to know of a state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct StateSummary {
    /// L1 blocks on top of the config removing a key before its whole stake can be released;
    /// `None` before genesis.
    pub finality_depth: Option<u64>,
}

/// What a node needs to know of a block before applying it.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct BlockSummary {
    pub block_id: u64,
    pub hash: [u8; 32],
    pub prev_block_hash: [u8; 32],
    /// The L1 op ids of the deposits it mints.
    pub deposit_op_ids: Vec<[u8; 32]>,
    /// The only sequencer keys it can release in full.
    pub release_keys: Vec<[u8; 32]>,
}

/// A deposit on L1.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Deposit {
    pub op_id: [u8; 32],
    pub source_tx_hash: [u8; 32],
    pub amount: u64,
    pub metadata: Vec<u8>,
}

/// A block to apply on `tip`, `None` before genesis.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct ApplyInput {
    pub tip: Option<Tip>,
    /// The encoded block, era id first.
    pub block: Vec<u8>,
    /// The deposits the block may mint; one that mints another is refused.
    pub deposits: Vec<Deposit>,
    /// Sequencer keys the block may release in full; `None` to not judge releases.
    pub finally_absent_keys: Option<Vec<[u8; 32]>>,
}
