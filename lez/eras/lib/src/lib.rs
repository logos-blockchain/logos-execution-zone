//! This commit's era behind the C ABI of [`era_core::abi`], for nodes of later eras to replay it.
//!
//! Every call catches panics and reports them as failures, so none unwinds into the node.

use std::{
    any::Any,
    collections::{BTreeMap, BTreeSet},
    fmt::Display,
    panic::{AssertUnwindSafe, catch_unwind},
};

use block_execution::{
    Tip, apply_judged_block_to_state, check_injected_deposits, full_stake_releases,
    validate_against_tip,
};
use borsh::BorshDeserialize as _;
use common::{
    HashType,
    block::Block,
    transaction::{LeeTransaction, injected_deposit_op_id},
};
use era_core::{
    CURRENT_ERA,
    abi::{
        ABI_VERSION,
        stable::{self, Buf, EraInfo, Slice},
        v1::{self, State, Status},
    },
};
use lee::V03State;
use sequencer_stake_core::SequencerKey;

#[cfg(test)]
mod tests;

const _: stable::EraInfoFn = era_info;
const _: v1::OpenPreGenesisFn = era_open_pre_genesis;
const _: v1::ImportStateFn = era_import_state;
const _: v1::MigrateFromPreviousFn = era_migrate_from_previous;
const _: v1::StateCloneFn = era_state_clone;
const _: v1::StateFreeFn = era_state_free;
const _: v1::StateSummaryFn = era_state_summary;
const _: v1::BlockSummaryFn = era_block_summary;
const _: v1::ApplyBlockFn = era_apply_block;
const _: v1::ExportStateFn = era_export_state;

/// What [`v1::State`] promises about threads.
const _: () = {
    const fn moves_and_is_read_across_threads<T: Send + Sync>() {}
    moves_and_is_read_across_threads::<V03State>();
};

/// Why a call failed.
enum Failure {
    Failed(String),
    Retryable(String),
}

impl Failure {
    fn failed(err: impl Display) -> Self {
        Self::Failed(err.to_string())
    }
}

#[unsafe(no_mangle)]
pub const extern "C" fn era_info() -> EraInfo {
    EraInfo {
        abi_version: ABI_VERSION,
        era_id: CURRENT_ERA.0,
    }
}

/// See [`v1::OpenPreGenesisFn`].
///
/// # Safety
/// `channel_id` is valid for reads, `state` and `out` for writes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn era_open_pre_genesis(
    channel_id: *const [u8; 32],
    state: *mut State,
    out: *mut Buf,
) -> Status {
    // SAFETY: the caller guarantees `channel_id` is valid for reads.
    let channel_id = unsafe { channel_id.read() };
    let made = respond_with_state(|| Ok(sequencer_genesis::build_initial_state(channel_id)));
    // SAFETY: the caller guarantees `state` and `out` are valid for writes.
    unsafe { finish_with_state(state, out, made) }
}

/// See [`v1::ImportStateFn`].
///
/// # Safety
/// `state` and `out` are valid for writes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn era_import_state(
    bytes: Slice<'_>,
    state: *mut State,
    out: *mut Buf,
) -> Status {
    let made =
        respond_with_state(|| V03State::try_from_slice(bytes.as_slice()).map_err(Failure::failed));
    // SAFETY: the caller guarantees `state` and `out` are valid for writes.
    unsafe { finish_with_state(state, out, made) }
}

/// See [`v1::MigrateFromPreviousFn`].
///
/// # Safety
/// `state` and `out` are valid for writes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn era_migrate_from_previous(
    bytes: Slice<'_>,
    state: *mut State,
    out: *mut Buf,
) -> Status {
    let made = respond_with_state(|| {
        block_execution::state_from_previous_era(bytes.as_slice()).map_err(Failure::failed)
    });
    // SAFETY: the caller guarantees `state` and `out` are valid for writes.
    unsafe { finish_with_state(state, out, made) }
}

/// See [`v1::StateCloneFn`].
///
/// # Safety
/// `state` comes from this library and is not freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn era_state_clone(state: State) -> State {
    // SAFETY: the caller guarantees `state` is a live state of this library.
    let state = unsafe { state_ref(state) };
    catch_unwind(AssertUnwindSafe(|| into_state(state.clone()))).unwrap_or(std::ptr::null_mut())
}

/// See [`v1::StateFreeFn`].
///
/// # Safety
/// `state` comes from this library, or is null, and is not used again.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn era_state_free(state: State) {
    if state.is_null() {
        return;
    }
    // SAFETY: the caller guarantees `state` is a live state of this library, used no more.
    let state = unsafe { Box::from_raw(state.cast::<V03State>()) };
    drop(catch_unwind(AssertUnwindSafe(move || drop(state))));
}

/// See [`v1::StateSummaryFn`].
///
/// # Safety
/// `state` comes from this library and is not freed, and `out` is valid for writes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn era_state_summary(state: State, out: *mut Buf) -> Status {
    // SAFETY: the caller guarantees `state` is a live state of this library.
    let state = unsafe { state_ref(state) };
    let response = respond(|| {
        encode(&v1::StateSummary {
            finality_depth: full_stake_releases::finality_depth(state),
        })
    });
    // SAFETY: the caller guarantees `out` is valid for writes.
    unsafe { finish(out, response) }
}

/// See [`v1::BlockSummaryFn`].
///
/// # Safety
/// `out` is valid for writes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn era_block_summary(block: Slice<'_>, out: *mut Buf) -> Status {
    let response = respond(|| {
        let block = decode_block(block.as_slice())?;
        encode(&v1::BlockSummary {
            block_id: block.header.block_id,
            hash: block.header.hash.0,
            prev_block_hash: block.header.prev_block_hash.0,
            deposit_op_ids: block
                .body
                .transactions
                .iter()
                .filter_map(injected_deposit_op_id)
                .collect(),
            release_keys: full_stake_releases::finalize_unstake_keys(&block)
                .into_iter()
                .map(SequencerKey::to_bytes)
                .collect(),
        })
    });
    // SAFETY: the caller guarantees `out` is valid for writes.
    unsafe { finish(out, response) }
}

/// See [`v1::ApplyBlockFn`].
///
/// # Safety
/// `state` comes from this library and is not freed, and `out` is valid for writes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn era_apply_block(state: State, input: Slice<'_>, out: *mut Buf) -> Status {
    // SAFETY: the caller guarantees `state` is a live state of this library.
    let state = unsafe { state_mut(state) };
    let response = respond(|| apply_block(state, input.as_slice()));
    // SAFETY: the caller guarantees `out` is valid for writes.
    unsafe { finish(out, response) }
}

/// See [`v1::ExportStateFn`].
///
/// # Safety
/// `state` comes from this library and is not freed, and `out` is valid for writes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn era_export_state(state: State, out: *mut Buf) -> Status {
    // SAFETY: the caller guarantees `state` is a live state of this library.
    let state = unsafe { state_ref(state) };
    let response = respond(|| encode(state));
    // SAFETY: the caller guarantees `out` is valid for writes.
    unsafe { finish(out, response) }
}

/// Applies the [`v1::ApplyInput`] in `input` to `state`, which stays as it was on failure.
fn apply_block(state: &mut V03State, input: &[u8]) -> Result<Vec<u8>, Failure> {
    let input = v1::ApplyInput::try_from_slice(input).map_err(Failure::failed)?;
    let block = decode_block(&input.block)?;
    let tip = input.tip.map(|tip| Tip {
        block_id: tip.block_id,
        hash: HashType(tip.hash),
    });
    let finally_absent_keys = input
        .finally_absent_keys
        .map(|keys| {
            keys.into_iter()
                .map(|key| {
                    SequencerKey::new(key).ok_or_else(|| Failure::failed("not a sequencer key"))
                })
                .collect::<Result<BTreeSet<_>, _>>()
        })
        .transpose()?;

    let mints = mints(&input.deposits);

    let mut next = state.clone();
    validate_against_tip(tip.as_ref(), &block)
        .and_then(|()| check_injected_deposits(&block, |op_id| mints.get(op_id).copied()))
        .and_then(|()| apply_judged_block_to_state(&block, &mut next, finally_absent_keys.as_ref()))
        .map_err(|err| {
            if err.is_retryable() {
                Failure::Retryable(err.to_string())
            } else {
                Failure::Failed(err.to_string())
            }
        })?;
    *state = next;
    Ok(Vec::new())
}

/// The hash of the one transaction that mints each of `deposits`, by op id. A deposit nothing can
/// mint is left out.
fn mints(deposits: &[v1::Deposit]) -> BTreeMap<[u8; 32], HashType> {
    deposits
        .iter()
        .filter_map(|deposit| {
            let mint =
                sequencer_bridge::deposit_mint(deposit.op_id, deposit.amount, &deposit.metadata)
                    .ok()?;
            Some((deposit.op_id, LeeTransaction::Public(mint).hash()))
        })
        .collect()
}

/// Runs `call`: its status, and its output or failure message.
fn respond(call: impl FnOnce() -> Result<Vec<u8>, Failure>) -> (Status, Buf) {
    let (status, bytes) = match catch_unwind(AssertUnwindSafe(call)) {
        Ok(Ok(bytes)) => (v1::OK, bytes),
        Ok(Err(Failure::Failed(message))) => (v1::FAILED, message.into_bytes()),
        Ok(Err(Failure::Retryable(message))) => (v1::RETRYABLE, message.into_bytes()),
        Err(panic) => (v1::FAILED, panic_message(&*panic).into_bytes()),
    };
    (status, Buf::from_vec(bytes))
}

/// [`respond`] for a call that makes a state, with the state when it succeeded.
fn respond_with_state(
    call: impl FnOnce() -> Result<V03State, Failure>,
) -> (Status, Buf, Option<State>) {
    let mut made = None;
    let (status, buf) = respond(|| {
        made = Some(into_state(call()?));
        Ok(Vec::new())
    });
    (status, buf, made)
}

/// Writes the output of `response` to `out` and returns its status.
///
/// # Safety
/// `out` is valid for writes.
unsafe fn finish(out: *mut Buf, (status, buf): (Status, Buf)) -> Status {
    // SAFETY: the caller guarantees `out` is valid for writes.
    unsafe {
        out.write(buf);
    }
    status
}

/// [`finish`], also writing the state made, if any, to `state`.
///
/// # Safety
/// `state` and `out` are valid for writes.
unsafe fn finish_with_state(
    state: *mut State,
    out: *mut Buf,
    (status, buf, made): (Status, Buf, Option<State>),
) -> Status {
    if let Some(made) = made {
        // SAFETY: the caller guarantees `state` is valid for writes.
        unsafe {
            state.write(made);
        }
    }
    // SAFETY: the caller guarantees `out` is valid for writes.
    unsafe { finish(out, (status, buf)) }
}

fn panic_message(panic: &(dyn Any + Send)) -> String {
    let message = panic
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| panic.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("unknown panic");
    format!("panicked: {message}")
}

fn decode_block(bytes: &[u8]) -> Result<Block, Failure> {
    borsh::from_slice(bytes).map_err(Failure::failed)
}

fn encode(value: &impl borsh::BorshSerialize) -> Result<Vec<u8>, Failure> {
    borsh::to_vec(value).map_err(Failure::failed)
}

fn into_state(state: V03State) -> State {
    Box::into_raw(Box::new(state)).cast()
}

/// # Safety
/// `state` comes from this library and is not freed, with no mutable reference to it alive.
const unsafe fn state_ref<'state>(state: State) -> &'state V03State {
    // SAFETY: the caller guarantees `state` is a live state of this library, not being changed.
    unsafe { &*state.cast::<V03State>() }
}

/// # Safety
/// `state` comes from this library and is not freed, with no other reference to it alive.
const unsafe fn state_mut<'state>(state: State) -> &'state mut V03State {
    // SAFETY: the caller guarantees `state` is a live, unaliased state of this library.
    unsafe { &mut *state.cast::<V03State>() }
}
