use sequencer_executor_actor::protocol::{
    AccountTransactionsCursor, ExecutorStatus, GetAccountTransactions, GetBlockByHash, GetStatus,
    MAX_BLOCK_RANGE_LEN, Slot,
};
use sequencer_storage_actor::{
    actor::event_filter::{EventRecord, MAX_EVENT_QUERY_RESPONSE_BYTES, Selector, record_charge},
    protocol::{
        GetBlockEvents, GetEventFilter, GetTxHashToBlockIdMapItem, MAX_ACCOUNT_TRANSACTIONS_PAGE,
    },
};
use wallet::WalletSequencerClient as _;

use crate::{
    error::FfiOperationError,
    primitives::{
        result::PointerResult,
        types::{
            FfiAccountId, FfiBlockId, FfiHashType, FfiOption, FfiSelector, FfiVec,
            account::FfiAccount,
            block::{FfiBlock, FfiBlockOpt},
            event::FfiEventRecord,
            transaction::FfiTransaction,
        },
    },
    sequencer::SequencerServiceFFI,
    sequencer_ffi_client::SequencerServiceFFIWrapper,
};

/// Result of [`query_last_block`], returned **inline** (no heap allocation, so
/// there is no corresponding `free_*` to call).
///
/// `block_id` is only meaningful when `error` is `Ok` *and* `is_some` is
/// `true`. An `Ok` result with `is_some == false` means the sequencer has no
/// finalized block yet (an empty chain) — which is distinct from an error.
#[repr(C)]
pub struct LastBlockIdResult {
    pub block_id: u64,
    pub is_some: bool,
    pub error: FfiOperationError,
}

impl LastBlockIdResult {
    const fn error(error: FfiOperationError) -> Self {
        Self {
            block_id: 0,
            is_some: false,
            error,
        }
    }

    const fn none() -> Self {
        Self {
            block_id: 0,
            is_some: false,
            error: FfiOperationError::Success,
        }
    }

    const fn some(block_id: u64) -> Self {
        Self {
            block_id,
            is_some: true,
            error: FfiOperationError::Success,
        }
    }
}

/// The state the executor is in.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FfiExecutorState {
    /// Replaying the channel's finalized history up to the last slot the Bedrock node has
    /// finalized. State queries fail until it is done.
    Bootstrapping = 0x0,
    /// Following the channel and producing blocks on its turns.
    Online,
}

/// A place in an account's transactions, passed and returned **inline**.
///
/// `entry` and `tx` are only meaningful when `is_some` is `true`. Without it the cursor is the
/// start of the transactions when passed, and their end when returned.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FfiAccountTransactionsCursor {
    pub entry: u64,
    pub tx: u64,
    pub is_some: bool,
}

/// Result of [`sequencer_ffi_query_executor_status`], returned **inline** (no
/// heap allocation, so there is no corresponding `free_*` to call).
///
/// The other fields are only meaningful when `error` is `Ok`.
#[repr(C)]
pub struct ExecutorStatusResult {
    pub state: FfiExecutorState,
    /// Height of the chain so far. Only meaningful when `has_height` is `true`,
    /// which it always is when `Online`.
    pub height: FfiBlockId,
    pub has_height: bool,
    /// `Bootstrapping` only: the Bedrock slot bootstrapping completes at, the last one the
    /// node had finalized when following the channel started. Only meaningful when
    /// `has_target_slot` is `true`.
    pub target_slot: u64,
    pub has_target_slot: bool,
    /// `Bootstrapping` only: the Bedrock slot the finalized history is replayed
    /// up to. Only meaningful when `has_replayed_up_to_slot` is `true`.
    pub replayed_up_to_slot: u64,
    pub has_replayed_up_to_slot: bool,
    /// `Online` only: whether it is this sequencer's turn to produce blocks.
    pub is_our_turn: bool,
    pub error: FfiOperationError,
}

impl ExecutorStatusResult {
    const fn error(error: FfiOperationError) -> Self {
        Self {
            state: FfiExecutorState::Bootstrapping,
            height: 0,
            has_height: false,
            target_slot: 0,
            has_target_slot: false,
            replayed_up_to_slot: 0,
            has_replayed_up_to_slot: false,
            is_our_turn: false,
            error,
        }
    }
}

impl From<ExecutorStatus> for ExecutorStatusResult {
    fn from(status: ExecutorStatus) -> Self {
        match status {
            ExecutorStatus::Bootstrapping {
                target,
                replayed_up_to,
                height,
            } => Self {
                state: FfiExecutorState::Bootstrapping,
                height: height.unwrap_or_default(),
                has_height: height.is_some(),
                target_slot: target.map(Slot::into_inner).unwrap_or_default(),
                has_target_slot: target.is_some(),
                replayed_up_to_slot: replayed_up_to.map(Slot::into_inner).unwrap_or_default(),
                has_replayed_up_to_slot: replayed_up_to.is_some(),
                is_our_turn: false,
                error: FfiOperationError::Success,
            },
            ExecutorStatus::Online {
                height,
                is_our_turn,
            } => Self {
                state: FfiExecutorState::Online,
                height,
                has_height: true,
                target_slot: 0,
                has_target_slot: false,
                replayed_up_to_slot: 0,
                has_replayed_up_to_slot: false,
                is_our_turn,
                error: FfiOperationError::Success,
            },
        }
    }
}

/// Query the last block id from sequencer.
///
/// # Arguments
///
/// - `sequencer`: A pointer to the [`SequencerServiceFFI`] instance to be queried.
///
/// # Returns
///
/// A [`LastBlockIdResult`] indicating success or failure. The block id is
/// returned inline; nothing needs to be freed.
///
/// # Safety
///
/// The caller must ensure that:
/// - `sequencer` is a valid pointer to a [`SequencerServiceFFI`] instance.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sequencer_ffi_query_last_block(
    sequencer: *const SequencerServiceFFI,
) -> LastBlockIdResult {
    if sequencer.is_null() {
        tracing::error!("Attempted to query a null sequencer pointer. This is a bug. Aborting.");
        return LastBlockIdResult::error(FfiOperationError::NullPointer);
    }

    let sequencer = unsafe { &*sequencer };
    let sequencer_wrap = SequencerServiceFFIWrapper::wrap(sequencer);

    let last_block_id_resp = sequencer
        .runtime()
        .block_on(sequencer_wrap.get_last_block_id());

    last_block_id_resp.map_or_else(
        |e| {
            tracing::error!(
                error = format_args!("{e:#}"),
                "Failed to query last block id"
            );
            LastBlockIdResult::error(FfiOperationError::QueryError)
        },
        |val| {
            if val == 0 {
                LastBlockIdResult::none()
            } else {
                LastBlockIdResult::some(val)
            }
        },
    )
}

/// Query the state the executor is in: bootstrapping from the channel or online.
///
/// # Arguments
///
/// - `sequencer`: A pointer to the [`SequencerServiceFFI`] instance to be queried.
///
/// # Returns
///
/// An [`ExecutorStatusResult`] indicating success or failure. It is returned
/// inline; nothing needs to be freed.
///
/// # Safety
///
/// The caller must ensure that:
/// - `sequencer` is a valid pointer to a [`SequencerServiceFFI`] instance.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sequencer_ffi_query_executor_status(
    sequencer: *const SequencerServiceFFI,
) -> ExecutorStatusResult {
    if sequencer.is_null() {
        tracing::error!("Attempted to query a null sequencer pointer. This is a bug. Aborting.");
        return ExecutorStatusResult::error(FfiOperationError::NullPointer);
    }

    let sequencer = unsafe { &*sequencer };

    sequencer
        .runtime()
        .block_on(sequencer.executor_ref().ask(GetStatus).send())
        .map_or_else(
            |e| {
                tracing::error!(
                    error = format_args!("{e:#}"),
                    "Failed to query executor status"
                );
                ExecutorStatusResult::error(FfiOperationError::QueryError)
            },
            ExecutorStatusResult::from,
        )
}

/// Query the block by id from sequencer.
///
/// # Arguments
///
/// - `sequencer`: A pointer to the [`SequencerServiceFFI`] instance to be queried.
/// - `block_id`: `u64` number of block id
///
/// # Returns
///
/// A `PointerResult<FfiBlockOpt, FfiOperationError>` indicating success or failure.
///
/// # Safety
///
/// The caller must ensure that:
/// - `sequencer` is a valid pointer to a [`SequencerServiceFFI`] instance.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sequencer_ffi_query_block(
    sequencer: *const SequencerServiceFFI,
    block_id: FfiBlockId,
) -> PointerResult<FfiBlockOpt, FfiOperationError> {
    if sequencer.is_null() {
        tracing::error!("Attempted to query a null sequencer pointer. This is a bug. Aborting.");
        return PointerResult::from_error(FfiOperationError::NullPointer);
    }

    let sequencer = unsafe { &*sequencer };
    let sequencer_wrap = SequencerServiceFFIWrapper::wrap(sequencer);

    let block_resp = sequencer
        .runtime()
        .block_on(sequencer_wrap.get_block(block_id));

    block_resp.map_or_else(
        |e| {
            tracing::error!(error = format_args!("{e:#}"), "Failed to query block by id");
            PointerResult::from_error(FfiOperationError::QueryError)
        },
        |block_opt| {
            let block_ffi = block_opt.map_or_else(FfiBlockOpt::from_none, |block| {
                FfiBlockOpt::from_value(block.into())
            });

            PointerResult::from_value(block_ffi)
        },
    )
}

/// Query the block by hash from sequencer.
///
/// # Arguments
///
/// - `sequencer`: A pointer to the [`SequencerServiceFFI`] instance to be queried.
/// - `hash`: `FfiHashType` - hash of block
///
/// # Returns
///
/// A `PointerResult<FfiBlockOpt, FfiOperationError>` indicating success or failure.
///
/// # Safety
///
/// The caller must ensure that:
/// - `sequencer` is a valid pointer to a [`SequencerServiceFFI`] instance.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sequencer_ffi_query_block_by_hash(
    sequencer: *const SequencerServiceFFI,
    hash: FfiHashType,
) -> PointerResult<FfiBlockOpt, FfiOperationError> {
    if sequencer.is_null() {
        tracing::error!("Attempted to query a null sequencer pointer. This is a bug. Aborting.");
        return PointerResult::from_error(FfiOperationError::NullPointer);
    }

    let sequencer = unsafe { &*sequencer };

    let map_resp = sequencer
        .runtime()
        .block_on(
            sequencer
                .executor_ref()
                .ask(GetBlockByHash {
                    block_hash: hash.into(),
                })
                .send(),
        )
        .inspect_err(|e| {
            tracing::error!(error = format_args!("{e:#}"), "Failed to query block by id");
        });

    let block_id = if let Ok(map_opt) = map_resp {
        if let Some(block_id) = map_opt {
            block_id
        } else {
            return PointerResult::from_value(FfiBlockOpt::from_none());
        }
    } else {
        return PointerResult::from_error(FfiOperationError::QueryError);
    };

    unsafe { sequencer_ffi_query_block(sequencer, block_id) }
}

/// Query the account by id from sequencer.
///
/// # Arguments
///
/// - `sequencer`: A pointer to the [`SequencerServiceFFI`] instance to be queried.
/// - `account_id`: `FfiAccountId` - id of queried account
///
/// # Returns
///
/// A `PointerResult<FfiOption<FfiAccount>, OperationStatus>` indicating success or failure.
///
/// # Safety
///
/// The caller must ensure that:
/// - `sequencer` is a valid pointer to a [`SequencerServiceFFI`] instance.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sequencer_ffi_query_account(
    sequencer: *const SequencerServiceFFI,
    account_id: FfiAccountId,
) -> PointerResult<FfiOption<FfiAccount>, FfiOperationError> {
    if sequencer.is_null() {
        tracing::error!("Attempted to query a null sequencer pointer. This is a bug. Aborting.");
        return PointerResult::from_error(FfiOperationError::NullPointer);
    }

    let sequencer = unsafe { &*sequencer };
    let sequencer_wrap = SequencerServiceFFIWrapper::wrap(sequencer);

    let acc_resp = sequencer
        .runtime()
        .block_on(sequencer_wrap.get_account(account_id.into()));

    acc_resp.map_or_else(
        |e| {
            tracing::error!(error = format_args!("{e:#}"), "Failed to query account");
            PointerResult::from_error(FfiOperationError::QueryError)
        },
        |account| {
            let opt_ffi_acc: Option<FfiAccount> = account.map(Into::into);
            PointerResult::from_value(opt_ffi_acc.into())
        },
    )
}

/// Send transaction into sequencer.
///
/// # Arguments
///
/// - `sequencer`: A pointer to the [`SequencerServiceFFI`] instance to be queried.
/// - `tx`: `FfiTransaction` object
///
/// # Returns
///
/// A `PointerResult<u8, FfiOperationError>` indicating success or failure.
///
/// # Safety
///
/// The caller must ensure that:
/// - `sequencer` is a valid pointer to a [`SequencerServiceFFI`] instance.
/// - `transaction` is initialized throughout, inactive payloads included: a private body's
///   `public_root` without `has_public_root`, and the `delivery` of an `EndPrivateSubtree` or
///   `EndPublicSubtree` step, are converted and freed too, so they must be empty, not
///   uninitialized.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sequencer_ffi_send_transaction(
    sequencer: *const SequencerServiceFFI,
    transaction: FfiTransaction,
) -> PointerResult<FfiHashType, FfiOperationError> {
    if sequencer.is_null() {
        tracing::error!("Attempted to query a null sequencer pointer. This is a bug. Aborting.");
        return PointerResult::from_error(FfiOperationError::NullPointer);
    }

    let sequencer = unsafe { &*sequencer };
    let sequencer_wrap = SequencerServiceFFIWrapper::wrap(sequencer);

    let lee_tx_res = transaction.try_into().map_err(Into::into);
    if lee_tx_res.is_err() {
        return PointerResult::from_error(lee_tx_res.err().unwrap());
    }
    let lee_tx = lee_tx_res.unwrap();

    let tx_resp = sequencer
        .runtime()
        .block_on(sequencer_wrap.send_transaction(lee_tx));

    tx_resp.map_or_else(
        |e| {
            tracing::error!(error = format_args!("{e:#}"), "Failed to query transaction");
            PointerResult::from_error(FfiOperationError::QueryError)
        },
        |tx_hash| PointerResult::from_value(tx_hash.into()),
    )
}

/// Query the transaction by hash from sequencer.
///
/// # Arguments
///
/// - `sequencer`: A pointer to the [`SequencerServiceFFI`] instance to be queried.
/// - `hash`: `FfiHashType` - hash of transaction
///
/// # Returns
///
/// A `PointerResult<FfiOption<FfiTransaction>, FfiOperationError>` indicating success or failure.
///
/// # Safety
///
/// The caller must ensure that:
/// - `sequencer` is a valid pointer to a [`SequencerServiceFFI`] instance.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sequencer_ffi_query_transaction(
    sequencer: *const SequencerServiceFFI,
    hash: FfiHashType,
) -> PointerResult<FfiOption<FfiTransaction>, FfiOperationError> {
    if sequencer.is_null() {
        tracing::error!("Attempted to query a null sequencer pointer. This is a bug. Aborting.");
        return PointerResult::from_error(FfiOperationError::NullPointer);
    }

    let sequencer = unsafe { &*sequencer };
    let sequencer_wrap = SequencerServiceFFIWrapper::wrap(sequencer);

    let tx_resp = sequencer
        .runtime()
        .block_on(sequencer_wrap.get_transaction(hash.into()));

    tx_resp.map_or_else(
        |e| {
            tracing::error!(error = format_args!("{e:#}"), "Failed to query transaction");
            PointerResult::from_error(FfiOperationError::QueryError)
        },
        |tx_opt| {
            let tx_ffi = tx_opt.map_or_else(FfiOption::<FfiTransaction>::from_none, |(tx, _)| {
                FfiOption::<FfiTransaction>::from_value(tx.into())
            });

            PointerResult::from_value(tx_ffi)
        },
    )
}

/// Query the blocks by block range from sequencer.
///
/// # Arguments
///
/// - `sequencer`: A pointer to the [`SequencerServiceFFI`] instance to be queried.
/// - `before`: `FfiOption<u64>` - end block of query
/// - `limit`: `u64` - number of blocks to query before `before`
///
/// # Returns
///
/// A `PointerResult<FfiVec<FfiBlock>, FfiOperationError>` indicating success or failure.
///
/// # Safety
///
/// The caller must ensure that:
/// - `sequencer` is a valid pointer to a [`SequencerServiceFFI`] instance.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sequencer_ffi_query_block_vec(
    sequencer: *const SequencerServiceFFI,
    before: FfiOption<u64>,
    limit: u64,
) -> PointerResult<FfiVec<FfiBlock>, FfiOperationError> {
    if sequencer.is_null() {
        tracing::error!("Attempted to query a null sequencer pointer. This is a bug. Aborting.");
        return PointerResult::from_error(FfiOperationError::NullPointer);
    }

    let sequencer = unsafe { &*sequencer };
    let sequencer_wrap = SequencerServiceFFIWrapper::wrap(sequencer);

    let before_opt = before.is_some.then(|| unsafe { before.value.read() });

    let before_limit = if let Some(before_val) = before_opt {
        before_val
    } else {
        let last_block_res = unsafe { sequencer_ffi_query_last_block(sequencer) };
        if last_block_res.error.is_ok() && last_block_res.is_some {
            last_block_res.block_id
        } else {
            tracing::error!("Failed to get last block in block_vec query. Aborting");
            return PointerResult::from_error(FfiOperationError::QueryError);
        }
    };

    if limit > u64::try_from(MAX_BLOCK_RANGE_LEN).expect("1024 must fit into u64") {
        tracing::error!("Limit is too big in block_vec query. Aborting");
        return PointerResult::from_error(FfiOperationError::QueryError);
    }

    let left_bound = if before_limit.saturating_sub(limit) != 0 {
        before_limit.saturating_sub(limit)
    } else {
        1
    };

    let block_range_resp = sequencer
        .runtime()
        .block_on(sequencer_wrap.get_block_range(left_bound, before_limit));

    block_range_resp.map_or_else(
        |e| {
            tracing::error!(error = format_args!("{e:#}"), "Failed to query block batch");
            PointerResult::from_error(FfiOperationError::QueryError)
        },
        |block_vec| {
            PointerResult::from_value(
                block_vec
                    .into_iter()
                    .map(Into::into)
                    .collect::<Vec<FfiBlock>>()
                    .into(),
            )
        },
    )
}

/// Query the transactions range by account id from sequencer.
///
/// # Arguments
///
/// - `sequencer`: A pointer to the [`SequencerServiceFFI`] instance to be queried.
/// - `account_id`: `FfiAccountId` - id of queried account
/// - `cursor`: `FfiAccountTransactionsCursor` - where the page starts: the `next_cursor` of the
///   page before, queried with the same `newest_first`, or one with `is_some == false` for the
///   first page
/// - `limit`: `u64` - number of transactions to query, at most 100; more returns `InvalidArgument`
/// - `newest_first`: `bool` - whether the pages go from the account's latest transaction back
///   rather than from its first on
/// - `next_cursor`: where to write the cursor of the next page, with `is_some == false` if there is
///   none or the query failed; may be null
///
/// # Returns
///
/// A `PointerResult<FfiVec<FfiTransaction>, FfiOperationError>` indicating success or failure.
///
/// # Safety
///
/// The caller must ensure that:
/// - `sequencer` is a valid pointer to a [`SequencerServiceFFI`] instance.
/// - `next_cursor` is null or valid to write a [`FfiAccountTransactionsCursor`] to.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sequencer_ffi_query_transactions_by_account(
    sequencer: *const SequencerServiceFFI,
    account_id: FfiAccountId,
    cursor: FfiAccountTransactionsCursor,
    limit: u64,
    newest_first: bool,
    next_cursor: *mut FfiAccountTransactionsCursor,
) -> PointerResult<FfiVec<FfiTransaction>, FfiOperationError> {
    if !next_cursor.is_null() {
        // SAFETY: the caller guarantees a non-null `next_cursor` is valid to write.
        unsafe {
            next_cursor.write(FfiAccountTransactionsCursor {
                entry: 0,
                tx: 0,
                is_some: false,
            });
        }
    }

    if limit > MAX_ACCOUNT_TRANSACTIONS_PAGE {
        tracing::error!(
            limit,
            "sequencer_ffi_query_transactions_by_account: limit exceeds {MAX_ACCOUNT_TRANSACTIONS_PAGE}"
        );
        return PointerResult::from_error(FfiOperationError::InvalidArgument);
    }
    if sequencer.is_null() {
        tracing::error!("Attempted to query a null sequencer pointer. This is a bug. Aborting.");
        return PointerResult::from_error(FfiOperationError::NullPointer);
    }

    let sequencer = unsafe { &*sequencer };

    let tx_range_resp = sequencer.runtime().block_on(
        sequencer
            .executor_ref()
            .ask(GetAccountTransactions {
                account_id: account_id.into(),
                cursor: cursor.is_some.then_some(AccountTransactionsCursor {
                    entry: cursor.entry,
                    tx: cursor.tx,
                }),
                limit,
                newest_first,
            })
            .send(),
    );

    match tx_range_resp {
        Ok(tx_range_opt) => tx_range_opt.map_or_else(
            || {
                tracing::error!("Account not found for account to block id map");
                PointerResult::from_error(FfiOperationError::QueryError)
            },
            |page| {
                if !next_cursor.is_null() {
                    let next = page.next_cursor.map_or(
                        FfiAccountTransactionsCursor {
                            entry: 0,
                            tx: 0,
                            is_some: false,
                        },
                        |following| FfiAccountTransactionsCursor {
                            entry: following.entry,
                            tx: following.tx,
                            is_some: true,
                        },
                    );
                    // SAFETY: the caller guarantees a non-null `next_cursor` is valid to write.
                    unsafe {
                        next_cursor.write(next);
                    }
                }
                PointerResult::from_value(
                    page.transactions
                        .into_iter()
                        .map(Into::into)
                        .collect::<Vec<_>>()
                        .into(),
                )
            },
        ),
        Err(err) => {
            tracing::error!(
                error = format_args!("{err:#}"),
                "Failed to query account to block map"
            );
            PointerResult::from_error(FfiOperationError::QueryError)
        }
    }
}

/// Query the block id by transaction hash from sequencer.
///
/// # Arguments
///
/// - `sequencer`: A pointer to the [`SequencerServiceFFI`] instance to be queried.
/// - `hash`: `FfiHashType` - hash of a transaction
///
/// # Returns
///
/// A `PointerResult<u64, FfiOperationError>` indicating success or failure.
///
/// # Safety
///
/// The caller must ensure that:
/// - `sequencer` is a valid pointer to a [`SequencerServiceFFI`] instance.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sequencer_ffi_query_block_by_tx_hash(
    sequencer: *const SequencerServiceFFI,
    tx_hash: FfiHashType,
) -> PointerResult<u64, FfiOperationError> {
    if sequencer.is_null() {
        tracing::error!("Attempted to query a null sequencer pointer. This is a bug. Aborting.");
        return PointerResult::from_error(FfiOperationError::NullPointer);
    }

    let sequencer = unsafe { &*sequencer };

    let map_resp = sequencer
        .runtime()
        .block_on(
            sequencer
                .storage_ref()
                .ask(GetTxHashToBlockIdMapItem {
                    tx_hash: tx_hash.into(),
                })
                .send(),
        )
        .inspect_err(|e| {
            tracing::error!(error = format_args!("{e:#}"), "Failed to query block by id");
        });

    map_resp.map_or_else(
        |_| {
            tracing::error!("query_block_by_tx_hash: db failure");
            PointerResult::from_error(FfiOperationError::QueryError)
        },
        |map_opt| {
            map_opt.map_or_else(
                || {
                    tracing::error!(
                        "query_block_by_tx_hash: block for this block id does not exist"
                    );
                    PointerResult::from_error(FfiOperationError::InvalidArgument)
                },
                PointerResult::from_value,
            )
        },
    )
}

/// Frees the resources associated with the query for block id by transaction hash.
///
/// # Arguments
///
/// - `val`: Valid pointer into `u64`, received from `sequencer_ffi_query_block_by_tx_hash` as a
///   `PointerResult.value`
///
/// # Returns
///
/// void.
///
/// # Safety
///
/// The caller must ensure that:
/// - `val` is a valid pointer into `u64`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sequencer_ffi_free_query_block_id_by_transaction(val: *mut u64) {
    if val.is_null() {
        tracing::error!("Attempted to free a null pointer. This is a bug. Aborting.");
        return;
    }

    let boxed_val = unsafe { Box::from_raw(val) };
    drop(boxed_val);
}

/// Query events emitted by programs, optionally filtered.
///
/// Resolution mirrors the `getEvents` RPC: a non-null `tx_hash` makes this a point
/// lookup and the block range is ignored; otherwise the range from `from_block` to
/// `to_block` (defaulting to the current tip when none) is read, capped at
/// `MAX_EVENT_QUERY_BLOCK_SPAN` blocks, returning `InvalidArgument` when the span is
/// exceeded or a bound is past the sequencer's tip.
/// `program_account_id` and `selector` are exact-match filters applied to the result.
///
/// # Arguments
///
/// - `sequencer`: A pointer to the [`SequencerServiceFFI`] instance to be queried.
/// - `from_block`: Inclusive range start, ignored when `tx_hash` is non-null.
/// - `to_block`: `FfiOption<u64>` - inclusive range end; none means the current tip. Ignored when
///   `tx_hash` is non-null.
/// - `tx_hash`: Optional transaction hash; null means absent.
/// - `program_account_id`: Optional emitting-program filter; null means absent.
/// - `selector`: Optional event-selector filter; null means absent.
///
/// # Returns
///
/// A [`PointerResult`] holding an `FfiVec<FfiEventRecord>` that the caller MUST free
/// with `free_ffi_event_record_vec`, or an error status.
///
/// # Safety
///
/// The caller must ensure that:
/// - `sequencer` is a valid pointer to a [`SequencerServiceFFI`] instance.
/// - if `to_block.is_some`, its `value` points to a valid `u64`.
/// - each of `tx_hash`, `program_account_id` and `selector` is either null or a valid pointer to
///   its respective type.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sequencer_ffi_query_events(
    sequencer: *const SequencerServiceFFI,
    from_block: u64,
    to_block: FfiOption<u64>,
    tx_hash: *const FfiHashType,
    program_account_id: *const FfiAccountId,
    selector: *const FfiSelector,
) -> PointerResult<FfiVec<FfiEventRecord>, FfiOperationError> {
    if sequencer.is_null() {
        tracing::error!("Attempted to query a null sequencer pointer. This is a bug. Aborting.");
        return PointerResult::from_error(FfiOperationError::NullPointer);
    }

    let sequencer = unsafe { &*sequencer };
    let program_account_id = unsafe { program_account_id.as_ref() }.map(|id| id.data);
    let selector = unsafe { selector.as_ref() }.map(|s| Selector(s.data));

    let event_filter_res = sequencer
        .runtime()
        .block_on(sequencer.storage_ref().ask(GetEventFilter).send())
        .inspect_err(|e| {
            tracing::error!(error = format_args!("{e:#}"), "Failed to query block by id");
        });

    let Ok(event_filter) = event_filter_res else {
        tracing::error!("GetEventFilter: query failed");
        return PointerResult::from_error(FfiOperationError::QueryError);
    };

    let records = if let Some(tx_hash) = unsafe { tx_hash.as_ref() } {
        // Coverage is judged at the transaction's height, resolved BEFORE the events
        // read: a filtered-out tx has no events row, and gating on the row's presence
        // would serve an empty result for exactly the dropped domains.
        let block_id_res = unsafe { sequencer_ffi_query_block_by_tx_hash(sequencer, *tx_hash) };
        if block_id_res.error.is_error() {
            tracing::error!("query_events: no indexed transaction has the requested hash");
            return PointerResult::from_error(FfiOperationError::QueryError);
        }
        let block_id = unsafe { block_id_res.value.read() };

        if !sequencer_storage_actor::actor::event_filter::covered_over_range(
            &[(event_filter, block_id)],
            block_id,
            block_id,
            program_account_id.map(lee::AccountId::new),
            selector.map(|s| s.0),
        ) {
            tracing::error!(
                block_id,
                "query_events: the requested events are outside this sequencer's event-filter \
                 history"
            );
            return PointerResult::from_error(FfiOperationError::InvalidArgument);
        }

        if let Ok(block_events) = sequencer
            .runtime()
            .block_on(
                sequencer
                    .storage_ref()
                    .ask(GetBlockEvents { block_id })
                    .send(),
            )
            .inspect_err(|e| {
                tracing::error!(error = format_args!("{e:#}"), "Failed to query block by id");
            })
            .map(|row| {
                row.and_then(|groups| {
                    groups
                        .into_iter()
                        .find(|group| group.tx_hash.0 == tx_hash.data)
                })
                .map(|group| EventRecord::from_tx_events(block_id, group))
                .unwrap_or_default()
            })
        {
            block_events
        } else {
            return PointerResult::from_error(FfiOperationError::QueryError);
        }
    } else {
        let tip_res = unsafe { sequencer_ffi_query_last_block(sequencer) };

        let tip = if tip_res.is_some && tip_res.error.is_ok() {
            tip_res.block_id
        } else {
            tracing::error!("Failed to read the indexed tip for query_events");
            return PointerResult::from_error(FfiOperationError::QueryError);
        };

        if to_block.is_some && to_block.value.is_null() {
            tracing::error!(
                "query_events to_block is flagged present but its value pointer is null"
            );
            return PointerResult::from_error(FfiOperationError::InvalidArgument);
        }
        let to_block = to_block.is_some.then(|| unsafe { *to_block.value });
        let (from_block, to_block) =
            match sequencer_storage_actor::actor::event_filter::resolve_event_block_range(
                from_block, to_block, tip,
            ) {
                Ok(range) => range,
                Err(err) => {
                    tracing::error!(error = ?err, "query_events");
                    return PointerResult::from_error(FfiOperationError::InvalidArgument);
                }
            };
        if !sequencer_storage_actor::actor::event_filter::covered_over_range(
            (from_block..=to_block)
                .map(|block_id| (event_filter.clone(), block_id))
                .collect::<Vec<_>>()
                .as_slice(),
            from_block,
            to_block,
            program_account_id.map(lee::AccountId::new),
            selector.map(|s| s.0),
        ) {
            tracing::error!(
                from_block,
                to_block,
                "query_events: the requested events are outside this sequencer's event-filter \
                 history"
            );
            return PointerResult::from_error(FfiOperationError::InvalidArgument);
        }

        let mut events_range = vec![];
        let mut cumulative_events_size: usize = 0;

        for block_id in from_block..=to_block {
            let Ok(block_events) = sequencer
                .runtime()
                .block_on(
                    sequencer
                        .storage_ref()
                        .ask(GetBlockEvents { block_id })
                        .send(),
                )
                .inspect_err(|e| {
                    tracing::error!(
                        error = format_args!("{e:#}"),
                        "Failed to query events by block id"
                    );
                })
                .map(|row| {
                    row.unwrap_or_default()
                        .into_iter()
                        .flat_map(|group_events| {
                            EventRecord::from_tx_events(block_id, group_events)
                        })
                        .collect::<Vec<_>>()
                })
            else {
                return PointerResult::from_error(FfiOperationError::QueryError);
            };

            cumulative_events_size = cumulative_events_size.saturating_add(
                block_events
                    .iter()
                    .fold(0, |acc, x| acc.saturating_add(record_charge(x))),
            );

            if cumulative_events_size > MAX_EVENT_QUERY_RESPONSE_BYTES {
                return PointerResult::from_error(FfiOperationError::ResponseTooBig);
            }

            events_range.extend(block_events);
        }

        events_range
    };

    PointerResult::from_value(
        records
            .into_iter()
            .filter(|record| {
                record.matches_fields(program_account_id.map(lee::AccountId::new), selector)
            })
            .map(Into::into)
            .collect::<Vec<FfiEventRecord>>()
            .into(),
    )
}
