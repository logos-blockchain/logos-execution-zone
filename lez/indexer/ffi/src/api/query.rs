use std::ffi::{CString, c_char};

use indexer_core::block_store::MAX_PAGE_LIMIT;
use indexer_service_protocol::{AccountId, EventRecord};

use crate::{
    IndexerServiceFFI,
    api::{
        PointerResult,
        types::{
            FfiAccountId, FfiBlockId, FfiHashType, FfiOption, FfiSelector, FfiVec,
            account::FfiAccount,
            block::{FfiBlock, FfiBlockOpt, FfiTransactionReceipt},
            event::FfiEventRecord,
            transaction::FfiTransaction,
        },
    },
    errors::OperationStatus,
};

/// Result of [`query_last_block`], returned **inline** (no heap allocation, so
/// there is no corresponding `free_*` to call).
///
/// `block_id` is only meaningful when `error` is `Ok` *and* `is_some` is
/// `true`. An `Ok` result with `is_some == false` means the indexer has no
/// finalized block yet (an empty chain) — which is distinct from an error.
#[repr(C)]
pub struct LastBlockIdResult {
    pub block_id: u64,
    pub is_some: bool,
    pub error: OperationStatus,
}

impl LastBlockIdResult {
    const fn error(error: OperationStatus) -> Self {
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
            error: OperationStatus::Ok,
        }
    }

    const fn some(block_id: u64) -> Self {
        Self {
            block_id,
            is_some: true,
            error: OperationStatus::Ok,
        }
    }
}

/// Query the last block id from indexer.
///
/// # Arguments
///
/// - `indexer`: A pointer to the [`IndexerServiceFFI`] instance to be queried.
///
/// # Returns
///
/// A [`LastBlockIdResult`] indicating success or failure. The block id is
/// returned inline; nothing needs to be freed.
///
/// # Safety
///
/// The caller must ensure that:
/// - `indexer` is a valid pointer to a [`IndexerServiceFFI`] instance.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn query_last_block(indexer: *const IndexerServiceFFI) -> LastBlockIdResult {
    if indexer.is_null() {
        tracing::error!("Attempted to query a null indexer pointer. This is a bug. Aborting.");
        return LastBlockIdResult::error(OperationStatus::NullPointer);
    }

    let indexer = unsafe { &*indexer };

    indexer.core().store.get_last_block_id().map_or_else(
        |e| {
            tracing::error!(
                error = format_args!("{e:#}"),
                "Failed to query last block id"
            );
            LastBlockIdResult::error(OperationStatus::ClientError)
        },
        |opt| opt.map_or_else(LastBlockIdResult::none, LastBlockIdResult::some),
    )
}

/// Query the indexer's current sync status as a JSON C-string.
///
/// The JSON schema is owned by `indexer_core` (`IndexerStatus`): an object with
/// `state` (`Starting`/`Syncing`/`CaughtUp`/`Error`/`Stalled`),
/// `indexed_block_id`, `last_error` and `stall_reason`. Lets a client
/// distinguish "still catching up" from "something went wrong".
///
/// # Arguments
///
/// - `indexer`: A pointer to the [`IndexerServiceFFI`] instance to be queried.
///
/// # Returns
///
/// A heap-allocated, null-terminated JSON string that the caller MUST free with
/// `free_cstring`. Returns null on error (null `indexer` pointer or a
/// serialization failure).
///
/// # Safety
///
/// The caller must ensure that:
/// - `indexer` is a valid pointer to a [`IndexerServiceFFI`] instance.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn query_status(indexer: *const IndexerServiceFFI) -> *mut c_char {
    if indexer.is_null() {
        tracing::error!(
            "Attempted to query status on a null indexer pointer. This is a bug. Aborting."
        );
        return std::ptr::null_mut();
    }

    let indexer = unsafe { &*indexer };
    let status = indexer.core().status();

    let json = match serde_json::to_string(&status) {
        Ok(json) => json,
        Err(e) => {
            tracing::error!(error = %e, "Failed to serialize indexer status");
            return std::ptr::null_mut();
        }
    };

    CString::new(json).map_or_else(
        |e| {
            tracing::error!(error = %e, "Indexer status JSON contained an interior nul byte");
            std::ptr::null_mut()
        },
        CString::into_raw,
    )
}

/// Query the block by id from indexer.
///
/// # Arguments
///
/// - `indexer`: A pointer to the [`IndexerServiceFFI`] instance to be queried.
/// - `block_id`: `u64` number of block id
///
/// # Returns
///
/// A `PointerResult<FfiBlockOpt, OperationStatus>` indicating success or failure.
///
/// # Safety
///
/// The caller must ensure that:
/// - `indexer` is a valid pointer to a [`IndexerServiceFFI`] instance.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn query_block(
    indexer: *const IndexerServiceFFI,
    block_id: FfiBlockId,
) -> PointerResult<FfiBlockOpt, OperationStatus> {
    if indexer.is_null() {
        tracing::error!("Attempted to query a null indexer pointer. This is a bug. Aborting.");
        return PointerResult::from_error(OperationStatus::NullPointer);
    }

    let indexer = unsafe { &*indexer };

    indexer.core().store.get_block_at_id(block_id).map_or_else(
        |e| {
            tracing::error!(error = format_args!("{e:#}"), "Failed to query block by id");
            PointerResult::from_error(OperationStatus::ClientError)
        },
        |block_opt| {
            let block_ffi = block_opt.map_or_else(FfiBlockOpt::from_none, |block| {
                let block: indexer_service_protocol::Block = block.into();
                FfiBlockOpt::from_value(block.into())
            });

            PointerResult::from_value(block_ffi)
        },
    )
}

/// Query the block by hash from indexer.
///
/// # Arguments
///
/// - `indexer`: A pointer to the [`IndexerServiceFFI`] instance to be queried.
/// - `hash`: `FfiHashType` - hash of block
///
/// # Returns
///
/// A `PointerResult<FfiBlockOpt, OperationStatus>` indicating success or failure.
///
/// # Safety
///
/// The caller must ensure that:
/// - `indexer` is a valid pointer to a [`IndexerServiceFFI`] instance.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn query_block_by_hash(
    indexer: *const IndexerServiceFFI,
    hash: FfiHashType,
) -> PointerResult<FfiBlockOpt, OperationStatus> {
    if indexer.is_null() {
        tracing::error!("Attempted to query a null indexer pointer. This is a bug. Aborting.");
        return PointerResult::from_error(OperationStatus::NullPointer);
    }

    let indexer = unsafe { &*indexer };

    indexer
        .core()
        .store
        .get_block_by_hash(hash.data)
        .map_or_else(
            |e| {
                tracing::error!(
                    error = format_args!("{e:#}"),
                    "Failed to query block by hash"
                );
                PointerResult::from_error(OperationStatus::ClientError)
            },
            |block_opt| {
                let block_ffi = block_opt.map_or_else(FfiBlockOpt::from_none, |block| {
                    let block: indexer_service_protocol::Block = block.into();
                    FfiBlockOpt::from_value(block.into())
                });

                PointerResult::from_value(block_ffi)
            },
        )
}

/// Query the account by id from indexer.
///
/// # Arguments
///
/// - `indexer`: A pointer to the [`IndexerServiceFFI`] instance to be queried.
/// - `account_id`: `FfiAccountId` - id of queried account
///
/// # Returns
///
/// A `PointerResult<FfiOption<FfiAccount>, OperationStatus>` indicating success or failure.
///
/// # Safety
///
/// The caller must ensure that:
/// - `indexer` is a valid pointer to a [`IndexerServiceFFI`] instance.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn query_account(
    indexer: *const IndexerServiceFFI,
    account_id: FfiAccountId,
) -> PointerResult<FfiOption<FfiAccount>, OperationStatus> {
    if indexer.is_null() {
        tracing::error!("Attempted to query a null indexer pointer. This is a bug. Aborting.");
        return PointerResult::from_error(OperationStatus::NullPointer);
    }

    let indexer = unsafe { &*indexer };

    // `account_current_state` is the only async store call; drive it on the
    // runtime the indexer was started on.
    let account_id = AccountId {
        value: account_id.data,
    };
    indexer
        .runtime()
        .block_on(
            indexer
                .core()
                .store
                .account_current_state(&account_id.into()),
        )
        .map_or_else(
            |e| {
                tracing::error!(error = format_args!("{e:#}"), "Failed to query account");
                PointerResult::from_error(OperationStatus::ClientError)
            },
            |account| {
                PointerResult::from_value(account.map_or_else(FfiOption::from_none, |account| {
                    FfiOption::from_value(FfiAccount::from(account))
                }))
            },
        )
}

/// Query the transaction by hash from indexer.
///
/// # Arguments
///
/// - `indexer`: A pointer to the [`IndexerServiceFFI`] instance to be queried.
/// - `hash`: `FfiHashType` - hash of transaction
///
/// # Returns
///
/// A `PointerResult<FfiOption<FfiTransaction>, OperationStatus>` indicating success or failure.
///
/// # Safety
///
/// The caller must ensure that:
/// - `indexer` is a valid pointer to a [`IndexerServiceFFI`] instance.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn query_transaction(
    indexer: *const IndexerServiceFFI,
    hash: FfiHashType,
) -> PointerResult<FfiOption<FfiTransaction>, OperationStatus> {
    if indexer.is_null() {
        tracing::error!("Attempted to query a null indexer pointer. This is a bug. Aborting.");
        return PointerResult::from_error(OperationStatus::NullPointer);
    }

    let indexer = unsafe { &*indexer };

    indexer
        .core()
        .store
        .get_transaction_by_hash(hash.data)
        .map_or_else(
            |e| {
                tracing::error!(error = format_args!("{e:#}"), "Failed to query transaction");
                PointerResult::from_error(OperationStatus::ClientError)
            },
            |tx_opt| {
                let tx_ffi = tx_opt.map_or_else(FfiOption::<FfiTransaction>::from_none, |tx| {
                    let tx: indexer_service_protocol::Transaction = tx.into();
                    FfiOption::<FfiTransaction>::from_value(tx.into())
                });

                PointerResult::from_value(tx_ffi)
            },
        )
}

/// Query a transaction's receipt by its hash from indexer.
///
/// # Arguments
///
/// - `indexer`: A pointer to the [`IndexerServiceFFI`] instance to be queried.
/// - `hash`: `FfiHashType` - hash of transaction
///
/// # Returns
///
/// A `PointerResult<FfiOption<FfiTransactionReceipt>, OperationStatus>` indicating success or
/// failure. The option is empty for an unknown transaction, and for a block's trailing fee and
/// clock transactions. Free it with `free_ffi_transaction_receipt_opt`.
///
/// # Safety
///
/// The caller must ensure that:
/// - `indexer` is a valid pointer to a [`IndexerServiceFFI`] instance.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn query_transaction_receipt(
    indexer: *const IndexerServiceFFI,
    hash: FfiHashType,
) -> PointerResult<FfiOption<FfiTransactionReceipt>, OperationStatus> {
    if indexer.is_null() {
        tracing::error!("Attempted to query a null indexer pointer. This is a bug. Aborting.");
        return PointerResult::from_error(OperationStatus::NullPointer);
    }

    let indexer = unsafe { &*indexer };

    indexer
        .core()
        .store
        .get_transaction_receipt_by_hash(hash.data)
        .map_or_else(
            |e| {
                tracing::error!(
                    error = format_args!("{e:#}"),
                    "Failed to query transaction receipt"
                );
                PointerResult::from_error(OperationStatus::ClientError)
            },
            |receipt| {
                PointerResult::from_value(receipt.map_or_else(FfiOption::from_none, |receipt| {
                    let receipt: indexer_service_protocol::TransactionReceipt = receipt.into();
                    FfiOption::from_value(FfiTransactionReceipt::from(receipt))
                }))
            },
        )
}

/// Query the blocks by block range from indexer.
///
/// # Arguments
///
/// - `indexer`: A pointer to the [`IndexerServiceFFI`] instance to be queried.
/// - `before`: `FfiOption<u64>` - end block of query
/// - `limit`: `u64` - number of blocks to query before `before`, at most 100; more returns
///   `InvalidArgument`
///
/// # Returns
///
/// A `PointerResult<FfiVec<FfiBlock>, OperationStatus>` indicating success or failure.
///
/// # Safety
///
/// The caller must ensure that:
/// - `indexer` is a valid pointer to a [`IndexerServiceFFI`] instance.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn query_block_vec(
    indexer: *const IndexerServiceFFI,
    before: FfiOption<u64>,
    limit: u64,
) -> PointerResult<FfiVec<FfiBlock>, OperationStatus> {
    if limit > MAX_PAGE_LIMIT {
        tracing::error!(limit, "query_block_vec: limit exceeds {MAX_PAGE_LIMIT}");
        return PointerResult::from_error(OperationStatus::InvalidArgument);
    }
    if indexer.is_null() {
        tracing::error!("Attempted to query a null indexer pointer. This is a bug. Aborting.");
        return PointerResult::from_error(OperationStatus::NullPointer);
    }

    let indexer = unsafe { &*indexer };

    let before_std = before.is_some.then(|| unsafe { *before.value });

    indexer
        .core()
        .store
        .get_block_batch(before_std, limit)
        .map_or_else(
            |e| {
                tracing::error!(error = format_args!("{e:#}"), "Failed to query block batch");
                PointerResult::from_error(OperationStatus::ClientError)
            },
            |block_vec| {
                PointerResult::from_value(
                    block_vec
                        .into_iter()
                        .map(|block| {
                            let block: indexer_service_protocol::Block = block.into();
                            block.into()
                        })
                        .collect::<Vec<FfiBlock>>()
                        .into(),
                )
            },
        )
}

/// Query the transactions range by account id from indexer.
///
/// # Arguments
///
/// - `indexer`: A pointer to the [`IndexerServiceFFI`] instance to be queried.
/// - `account_id`: `FfiAccountId` - id of queried account
/// - `offset`: `u64` - first tx id of query
/// - `limit`: `u64` - number of tx ids to query after `offset`, at most 100; more returns
///   `InvalidArgument`
///
/// # Returns
///
/// A `PointerResult<FfiVec<FfiTransaction>, OperationStatus>` indicating success or failure.
///
/// # Safety
///
/// The caller must ensure that:
/// - `indexer` is a valid pointer to a [`IndexerServiceFFI`] instance.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn query_transactions_by_account(
    indexer: *const IndexerServiceFFI,
    account_id: FfiAccountId,
    offset: u64,
    limit: u64,
) -> PointerResult<FfiVec<FfiTransaction>, OperationStatus> {
    if limit > MAX_PAGE_LIMIT {
        tracing::error!(
            limit,
            "query_transactions_by_account: limit exceeds {MAX_PAGE_LIMIT}"
        );
        return PointerResult::from_error(OperationStatus::InvalidArgument);
    }
    if indexer.is_null() {
        tracing::error!("Attempted to query a null indexer pointer. This is a bug. Aborting.");
        return PointerResult::from_error(OperationStatus::NullPointer);
    }

    let indexer = unsafe { &*indexer };

    indexer
        .core()
        .store
        .get_transactions_by_account(account_id.data, offset, limit)
        .map_or_else(
            |e| {
                tracing::error!(
                    error = format_args!("{e:#}"),
                    "Failed to query transactions by account"
                );
                PointerResult::from_error(OperationStatus::ClientError)
            },
            |tx_vec| {
                PointerResult::from_value(
                    tx_vec
                        .into_iter()
                        .map(|tx| {
                            let tx: indexer_service_protocol::Transaction = tx.into();
                            tx.into()
                        })
                        .collect::<Vec<FfiTransaction>>()
                        .into(),
                )
            },
        )
}

/// Query events emitted by programs, optionally filtered.
///
/// Resolution mirrors the `getEvents` RPC: a non-null `tx_hash` makes this a point
/// lookup and the block range is ignored; otherwise the range from `from_block` to
/// `to_block` (defaulting to the current tip when none) is read, capped at
/// `MAX_EVENT_QUERY_BLOCK_SPAN` blocks — `InvalidArgument` when exceeded, as are bounds
/// past the indexed tip and queries outside the indexer's event-filter history.
/// `program_account_id` and `selector` are exact-match filters applied to the result.
///
/// # Arguments
///
/// - `indexer`: A pointer to the [`IndexerServiceFFI`] instance to be queried.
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
/// - `indexer` is a valid pointer to a [`IndexerServiceFFI`] instance.
/// - if `to_block.is_some`, its `value` points to a valid `u64`.
/// - each of `tx_hash`, `program_account_id` and `selector` is either null or a valid pointer to
///   its respective type.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn query_events(
    indexer: *const IndexerServiceFFI,
    from_block: u64,
    to_block: FfiOption<u64>,
    tx_hash: *const FfiHashType,
    program_account_id: *const FfiAccountId,
    selector: *const FfiSelector,
) -> PointerResult<FfiVec<FfiEventRecord>, OperationStatus> {
    if indexer.is_null() {
        tracing::error!("Attempted to query a null indexer pointer. This is a bug. Aborting.");
        return PointerResult::from_error(OperationStatus::NullPointer);
    }

    let indexer = unsafe { &*indexer };
    let program_account_id = unsafe { program_account_id.as_ref() }.map(|id| id.data);
    let selector = unsafe { selector.as_ref() }.map(|s| indexer_service_protocol::Selector(s.data));

    let records = if let Some(tx_hash) = unsafe { tx_hash.as_ref() } {
        // Coverage is judged at the transaction's height, resolved BEFORE the events
        // read: a filtered-out tx has no events row, and gating on the row's presence
        // would serve an empty result for exactly the dropped domains.
        match indexer.core().store.block_id_by_tx_hash(tx_hash.data) {
            Err(e) => Err(e),
            Ok(None) => {
                tracing::error!("query_events: no indexed transaction has the requested hash");
                return PointerResult::from_error(OperationStatus::InvalidArgument);
            }
            Ok(Some(block_id)) => {
                if !indexer_core::event_filter::covered_over_range(
                    indexer.core().store.filter_segments(),
                    block_id,
                    block_id,
                    program_account_id.map(lee::AccountId::new),
                    selector.map(|s| s.0),
                ) {
                    tracing::error!(
                        block_id,
                        "query_events: the requested events are outside this indexer's \
                         event-filter history"
                    );
                    return PointerResult::from_error(OperationStatus::InvalidArgument);
                }
                indexer
                    .core()
                    .store
                    .get_events_for_block(block_id)
                    .map(|row| {
                        row.and_then(|groups| {
                            groups
                                .into_iter()
                                .find(|group| group.tx_hash.0 == tx_hash.data)
                        })
                        .map(|group| EventRecord::from_tx_events(block_id, group))
                        .unwrap_or_default()
                    })
            }
        }
    } else {
        let tip = match indexer.core().store.get_last_block_id() {
            Ok(tip) => tip.unwrap_or(0),
            Err(e) => {
                tracing::error!(
                    error = format_args!("{e:#}"),
                    "Failed to read the indexed tip for query_events"
                );
                return PointerResult::from_error(OperationStatus::ClientError);
            }
        };
        if to_block.is_some && to_block.value.is_null() {
            tracing::error!(
                "query_events to_block is flagged present but its value pointer is null"
            );
            return PointerResult::from_error(OperationStatus::InvalidArgument);
        }
        let to_block = to_block.is_some.then(|| unsafe { *to_block.value });
        let (from_block, to_block) =
            match indexer_service_protocol::resolve_event_block_range(from_block, to_block, tip) {
                Ok(range) => range,
                Err(err) => {
                    tracing::error!(error = %err, "query_events");
                    return PointerResult::from_error(OperationStatus::InvalidArgument);
                }
            };
        if !indexer_core::event_filter::covered_over_range(
            indexer.core().store.filter_segments(),
            from_block,
            to_block,
            program_account_id.map(lee::AccountId::new),
            selector.map(|s| s.0),
        ) {
            tracing::error!(
                from_block,
                to_block,
                "query_events: the requested events are outside this indexer's event-filter \
                 history"
            );
            return PointerResult::from_error(OperationStatus::InvalidArgument);
        }
        indexer
            .core()
            .store
            .get_events_range(from_block, to_block)
            .map(|groups| {
                groups
                    .into_iter()
                    .flat_map(|(block_id, groups)| {
                        groups
                            .into_iter()
                            .flat_map(move |group| EventRecord::from_tx_events(block_id, group))
                    })
                    .collect::<Vec<_>>()
            })
    };

    records.map_or_else(
        |e| {
            tracing::error!(error = format_args!("{e:#}"), "Failed to query events");
            PointerResult::from_error(OperationStatus::ClientError)
        },
        |records| {
            let program_account_id =
                program_account_id.map(|value| indexer_service_protocol::AccountId { value });
            PointerResult::from_value(
                records
                    .into_iter()
                    .filter(|record| record.matches_fields(program_account_id, selector))
                    .map(Into::into)
                    .collect::<Vec<FfiEventRecord>>()
                    .into(),
            )
        },
    )
}
