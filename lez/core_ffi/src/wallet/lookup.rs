//! Read-only lookup of one transaction, and of its receipt, by hash at the connected sequencer.
//!
//! Both are plain queries: they sign nothing, read no keys and touch no wallet storage, and they
//! disclose to the sequencer only the hash being asked about, as
//! `wallet_ffi_poll_transaction_status` already does.
//!
//! A receipt is the outcome the connected sequencer reports for a transaction it included. It is
//! not a proof of finality: the block holding it may still be reorganised away, and the reply is
//! only as trustworthy as that sequencer.
//!
//! Each call tells apart three results: a record (`Success`, found), no record (`Success`, not
//! found) and a failed query (any other code). Among failures, `NetworkError` means the sequencer
//! could not be reached or did not answer, `SerializationError` that its reply could not be
//! decoded, `SequencerNotReady` that it is still bootstrapping, `QueryError` that it answered with
//! an error, and `InconsistentResponse` that it answered with a record for another hash.

use common::{
    HashType,
    block::{FeeReceipt, TransactionReceipt},
    transaction::LeeTransaction,
};
use lee_core::BlockId;
use sequencer_service_rpc::{ClientError, SEQUENCER_IS_NOT_ONLINE_ERROR_CODE};
use wallet::WalletSequencerClient;

use crate::{
    error::{FfiOperationError, print_error},
    primitives::types::{
        FfiBlockId, FfiBytes32,
        block::FfiTransactionReceipt,
        transaction::{FfiTransaction, primitives_ffi_free_ffi_transaction},
    },
    sequencer_ffi_client::FfiSequencerClientError,
    wallet::{
        WalletHandle, block_on,
        client::{WalletClient, WalletClientError},
        lifecycle::get_wallet,
    },
};

/// What the sequencer reported for a transaction hash.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FfiReceiptStatus {
    /// No receipt: the sequencer does not know the hash, or it names a block's trailing fee or
    /// clock transaction, which carry none. `wallet_ffi_get_transaction` tells the two apart.
    Unknown = 0,
    /// Included, and its action applied.
    Applied = 1,
    /// Included, but its action reverted. Its fee was still charged.
    Reverted = 2,
}

/// The receipt the sequencer reported for one transaction hash. Holds no heap memory.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FfiTransactionReceiptLookup {
    pub status: FfiReceiptStatus,
    /// Set when every fee field is zero: a fee-exempt transaction (genesis or system-injected),
    /// which paid nothing. Always `false` when `status` is `Unknown`.
    pub fee_exempt: bool,
    /// The receipt as reported, fees as exact little-endian `u128`s. All zeros when `status` is
    /// `Unknown`. Charged amount: `fee_base + tip`; `refund` went back to the payer.
    pub receipt: FfiTransactionReceipt,
}

impl FfiTransactionReceiptLookup {
    #[must_use]
    pub fn unknown() -> Self {
        Self {
            status: FfiReceiptStatus::Unknown,
            fee_exempt: false,
            receipt: TransactionReceipt {
                success: false,
                fee: TransactionReceipt::EXEMPT.fee,
            }
            .into(),
        }
    }
}

impl From<Option<TransactionReceipt>> for FfiTransactionReceiptLookup {
    fn from(value: Option<TransactionReceipt>) -> Self {
        let Some(receipt) = value else {
            return Self::unknown();
        };
        Self {
            status: if receipt.success {
                FfiReceiptStatus::Applied
            } else {
                FfiReceiptStatus::Reverted
            },
            fee_exempt: is_fee_exempt(&receipt.fee),
            receipt: receipt.into(),
        }
    }
}

/// One transaction as the sequencer reported it.
///
/// Owns `transaction` when it is non-null; release with `wallet_ffi_free_transaction_lookup`.
#[repr(C)]
pub struct FfiTransactionLookup {
    /// `false`: the sequencer has no transaction with this hash.
    pub found: bool,
    /// The block the sequencer reports the transaction in; 0 when not found.
    pub block_id: FfiBlockId,
    /// The transaction, or null when not found.
    pub transaction: *mut FfiTransaction,
}

impl FfiTransactionLookup {
    #[must_use]
    pub const fn not_found() -> Self {
        Self {
            found: false,
            block_id: 0,
            transaction: std::ptr::null_mut(),
        }
    }
}

impl From<Option<(LeeTransaction, BlockId)>> for FfiTransactionLookup {
    fn from(value: Option<(LeeTransaction, BlockId)>) -> Self {
        match value {
            None => Self::not_found(),
            Some((transaction, block_id)) => Self {
                found: true,
                block_id,
                transaction: Box::into_raw(Box::new(transaction.into())),
            },
        }
    }
}

/// Which `FfiOperationError` a failed lookup reports.
pub(crate) trait LookupFailure: std::fmt::Display {
    fn lookup_error_code(&self) -> FfiOperationError;
}

impl LookupFailure for ClientError {
    #[expect(
        clippy::wildcard_enum_match_arm,
        reason = "Any other client failure is neither a transport nor a decoding one"
    )]
    fn lookup_error_code(&self) -> FfiOperationError {
        match self {
            Self::Transport(_)
            | Self::RestartNeeded(_)
            | Self::RequestTimeout
            | Self::ServiceDisconnect => FfiOperationError::NetworkError,
            Self::ParseError(_) | Self::InvalidRequestId(_) => {
                FfiOperationError::SerializationError
            }
            Self::Call(error) if error.code() == SEQUENCER_IS_NOT_ONLINE_ERROR_CODE => {
                FfiOperationError::SequencerNotReady
            }
            _ => FfiOperationError::QueryError,
        }
    }
}

impl LookupFailure for FfiSequencerClientError {
    fn lookup_error_code(&self) -> FfiOperationError {
        match self {
            Self::ActorSendError(_) => FfiOperationError::NetworkError,
            Self::SequencerExecutorError(sequencer_executor_actor::error::Error::NotOnline) => {
                FfiOperationError::SequencerNotReady
            }
            Self::SequencerExecutorError(_) | Self::ArgumentError(_) => {
                FfiOperationError::QueryError
            }
        }
    }
}

impl LookupFailure for WalletClientError {
    fn lookup_error_code(&self) -> FfiOperationError {
        match self {
            Self::Embedded(e) => e.lookup_error_code(),
            Self::Http(e) => e.lookup_error_code(),
        }
    }
}

fn is_fee_exempt(fee: &FeeReceipt) -> bool {
    *fee == TransactionReceipt::EXEMPT.fee
}

pub(crate) fn report<E: LookupFailure>(what: &str, error: &E) -> FfiOperationError {
    let code = error.lookup_error_code();
    print_error(format!("{what} failed ({code:?})"));
    code
}

/// The receipt `client` reports for `tx_hash`.
pub(crate) async fn lookup_receipt<C>(
    client: &C,
    tx_hash: HashType,
) -> Result<FfiTransactionReceiptLookup, FfiOperationError>
where
    C: WalletSequencerClient,
    C::Error: LookupFailure,
{
    client
        .get_transaction_receipt(tx_hash)
        .await
        .map(Into::into)
        .map_err(|e| report("Transaction receipt lookup", &e))
}

/// The transaction `client` reports for `tx_hash`, refusing one whose hash differs.
pub(crate) async fn lookup_transaction<C>(
    client: &C,
    tx_hash: HashType,
) -> Result<Option<(LeeTransaction, BlockId)>, FfiOperationError>
where
    C: WalletSequencerClient,
    C::Error: LookupFailure,
{
    let found = client
        .get_transaction(tx_hash)
        .await
        .map_err(|e| report("Transaction lookup", &e))?;
    if let Some((transaction, _)) = &found
        && transaction.hash() != tx_hash
    {
        print_error("Transaction lookup failed: the sequencer returned a different transaction");
        return Err(FfiOperationError::InconsistentResponse);
    }
    Ok(found)
}

/// The wallet's sequencer client, cloned so the wallet lock is not held over the network call.
fn wallet_client(handle: *mut WalletHandle) -> Result<WalletClient, FfiOperationError> {
    let wrapper = get_wallet(handle)?;
    let wallet = wrapper.core.lock().map_err(|e| {
        print_error(format!("Failed to lock wallet: {e}"));
        FfiOperationError::InternalError
    })?;
    Ok(wallet.client_owned())
}

/// Look up the receipt the wallet's sequencer reports for a transaction hash.
///
/// A receipt is the sequencer's report of an included transaction's outcome, not a proof of
/// finality. `Unknown` is not a failure: it means the sequencer has no receipt for the hash.
///
/// # Parameters
/// - `handle`: Valid wallet handle.
/// - `tx_hash`: The 32 hash bytes.
/// - `out_lookup`: Written on every call that returns a code other than `NullPointer` for it; it
///   holds the `Unknown` value unless the call returns `Success`. It owns no memory.
///
/// # Returns
/// - `Success`: `out_lookup` holds the result, `Unknown` included.
/// - `NullPointer`: `handle` or `out_lookup` is null.
/// - `NetworkError`: the sequencer could not be reached or did not answer.
/// - `SerializationError`: its reply could not be decoded.
/// - `SequencerNotReady`: it is still bootstrapping; retry later.
/// - `QueryError`: it answered with an error.
///
/// # Safety
/// - `handle` must be null or a valid wallet handle.
/// - `out_lookup` must be null or valid for writes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wallet_ffi_get_transaction_receipt(
    handle: *mut WalletHandle,
    tx_hash: FfiBytes32,
    out_lookup: *mut FfiTransactionReceiptLookup,
) -> FfiOperationError {
    if out_lookup.is_null() {
        print_error("Null output pointer for transaction receipt lookup");
        return FfiOperationError::NullPointer;
    }
    unsafe {
        out_lookup.write(FfiTransactionReceiptLookup::unknown());
    }

    let client = match wallet_client(handle) {
        Ok(client) => client,
        Err(e) => return e,
    };
    match block_on(lookup_receipt(&client, HashType(tx_hash.data))) {
        Ok(lookup) => {
            unsafe {
                out_lookup.write(lookup);
            }
            FfiOperationError::Success
        }
        Err(e) => e,
    }
}

/// Look up a transaction by hash at the wallet's sequencer.
///
/// # Parameters
/// - `handle`: Valid wallet handle.
/// - `tx_hash`: The 32 hash bytes.
/// - `out_lookup`: Overwritten without being freed, so it must not hold an unreleased result.
///   Written on every call that returns a code other than `NullPointer` for it; it holds the
///   not-found value unless the call returns `Success`.
///
/// # Returns
/// - `Success`: `out_lookup` holds the result; `found == false` means the sequencer has no such
///   transaction.
/// - `NullPointer`, `NetworkError`, `SerializationError`, `SequencerNotReady`: as for
///   `wallet_ffi_get_transaction_receipt`.
/// - `QueryError`: the sequencer answered with an error.
/// - `InconsistentResponse`: it answered with a transaction whose hash is not `tx_hash`.
///
/// # Memory
/// Release a `Success` result with `wallet_ffi_free_transaction_lookup`, found or not.
///
/// # Safety
/// - `handle` must be null or a valid wallet handle.
/// - `out_lookup` must be null or valid for writes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wallet_ffi_get_transaction(
    handle: *mut WalletHandle,
    tx_hash: FfiBytes32,
    out_lookup: *mut FfiTransactionLookup,
) -> FfiOperationError {
    if out_lookup.is_null() {
        print_error("Null output pointer for transaction lookup");
        return FfiOperationError::NullPointer;
    }
    unsafe {
        out_lookup.write(FfiTransactionLookup::not_found());
    }

    let client = match wallet_client(handle) {
        Ok(client) => client,
        Err(e) => return e,
    };
    match block_on(lookup_transaction(&client, HashType(tx_hash.data))) {
        Ok(found) => {
            unsafe {
                out_lookup.write(found.into());
            }
            FfiOperationError::Success
        }
        Err(e) => e,
    }
}

/// Release what a `wallet_ffi_get_transaction` result owns, and reset it to not-found.
///
/// Null-safe, and safe to call again on a result it has already released.
///
/// # Safety
/// `lookup` must be null, or point to a result written by `wallet_ffi_get_transaction` (or one
/// already released by this function) that nothing else frees.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wallet_ffi_free_transaction_lookup(lookup: *mut FfiTransactionLookup) {
    if lookup.is_null() {
        return;
    }
    let lookup = unsafe { &mut *lookup };
    let transaction = std::mem::replace(&mut lookup.transaction, std::ptr::null_mut());
    lookup.found = false;
    lookup.block_id = 0;
    if !transaction.is_null() {
        let transaction = unsafe { Box::from_raw(transaction) };
        unsafe {
            primitives_ffi_free_ffi_transaction(*transaction);
        }
    }
}

#[cfg(test)]
#[path = "lookup_tests.rs"]
mod tests;
