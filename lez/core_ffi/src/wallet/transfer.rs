//! Token transfer functions.

use std::{
    ffi::{CStr, CString, c_char},
    ptr,
};

use lee::AccountId;
use lee_core::PrivateAccountKind;
use wallet::{
    AccountIdentity,
    account::AccountIdWithPrivacy,
    cli::CliAccountMention,
    program_facades::{CreditDelivery, native_token_transfer::NativeTokenTransfer},
};

use crate::{
    error::{FfiOperationError, print_error},
    primitives::types::{FfiBytes32, FfiPrivateAccountKeys, FfiSigningKeyState},
    wallet::{
        block_on, c_string_or_null,
        fees::SendResult as _,
        lifecycle::get_wallet,
        map_execution_error,
        types::{FfiAccountIdentity, FfiAccountIdentityKind, FfiTransferResult, WalletHandle},
    },
};

fn optional_c_str(ptr: *const c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    let c_str = unsafe { CStr::from_ptr(ptr) };
    c_str.to_str().ok().map(str::to_owned)
}

/// Send a public token transfer.
///
/// Transfers tokens from one public account to another on the network.
///
/// Program actor states are unchanged. If the wallet holds `to`'s key, it also signs for that
/// account.
///
/// # Parameters
/// - `handle`: Valid wallet handle
/// - `from`: Source account ID (must be owned by this wallet)
/// - `to`: Destination account ID
/// - `amount`: Amount to transfer as little-endian [u8; 16]
/// - `out_result`: Output pointer for transfer result
///
/// # Returns
/// - `Success` if the transfer was submitted successfully
/// - `InsufficientFunds` if the source account doesn't have enough balance
/// - `KeyNotFound` if the source account's signing key is not in this wallet
/// - Error code on other failures
///
/// # Memory
/// The result must be freed with `wallet_ffi_free_transfer_result()`.
///
/// # Safety
/// - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
/// - `from` must be a valid pointer to a `FfiBytes32` struct
/// - `to` must be a valid pointer to a `FfiBytes32` struct
/// - `amount` must be a valid pointer to a `[u8; 16]` array
/// - `out_result` must be a valid pointer to a `FfiTransferResult` struct
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wallet_ffi_transfer_public(
    handle: *mut WalletHandle,
    from: *const FfiBytes32,
    to: *const FfiBytes32,
    amount: *const [u8; 16],
    out_result: *mut FfiTransferResult,
) -> FfiOperationError {
    unsafe {
        transfer_public(handle, from, to, amount, out_result, |to| {
            Ok(AccountIdentity::PublicNoSign(AccountId::new(to.data)))
        })
    }
}

/// Send a public token transfer to a recipient identified by its initial key.
///
/// This supports the first credit of a public account whose signing key is not held
/// by the sending wallet, using the same admission logic as the wallet CLI.
/// Already-admitted recipients are also supported; their admission evidence
/// is not needed and is discarded.
///
/// # Parameters
/// - `handle`: Valid wallet handle
/// - `from`: Source account ID (must be owned by this wallet)
/// - `to_initial_key`: Recipient's initial signing key state
/// - `amount`: Amount to transfer as little-endian [u8; 16]
/// - `out_result`: Output pointer for transfer result
///
/// # Returns
/// - `Success` if the transfer was submitted successfully
/// - `InsufficientFunds` if the source account doesn't have enough balance
/// - `KeyNotFound` if the source account's signing key is not in this wallet
/// - `InvalidKeyValue` if the recipient's initial key is invalid
/// - `NullPointer` if a required pointer argument is null
/// - Error code on other failures
///
/// # Memory
/// The result must be freed with `wallet_ffi_free_transfer_result()`.
///
/// # Safety
/// - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
/// - `from` must be a valid pointer to a `FfiBytes32` struct
/// - `to_initial_key` must be a valid pointer to a `FfiSigningKeyState` struct
/// - `amount` must be a valid pointer to a `[u8; 16]` array
/// - `out_result` must be a valid pointer to a `FfiTransferResult` struct
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wallet_ffi_transfer_public_with_initial_key(
    handle: *mut WalletHandle,
    from: *const FfiBytes32,
    to_initial_key: *const FfiSigningKeyState,
    amount: *const [u8; 16],
    out_result: *mut FfiTransferResult,
) -> FfiOperationError {
    unsafe {
        transfer_public(handle, from, to_initial_key, amount, out_result, |key| {
            AccountIdentity::public_foreign((*key).into()).ok_or_else(|| {
                print_error("Invalid recipient initial key");
                FfiOperationError::InvalidKeyValue
            })
        })
    }
}

unsafe fn transfer_public<T>(
    handle: *mut WalletHandle,
    from: *const FfiBytes32,
    to: *const T,
    amount: *const [u8; 16],
    out_result: *mut FfiTransferResult,
    resolve_recipient: impl FnOnce(&T) -> Result<AccountIdentity, FfiOperationError>,
) -> FfiOperationError {
    unsafe {
        transfer(
            handle,
            from,
            to,
            amount,
            out_result,
            AccountIdentity::Public,
            resolve_recipient,
        )
    }
}

/// Send a shielded token transfer.
///
/// Transfers tokens from a public account to a private account.
///
/// # Parameters
/// - `handle`: Valid wallet handle
/// - `from`: Source account ID (must be owned by this wallet)
/// - `to_keys`: Destination account keys, naming a regular (single-owner) private account
/// - `amount`: Amount to transfer as little-endian [u8; 16]
/// - `out_result`: Output pointer for transfer result
///
/// # Returns
/// - `Success` if the transfer was submitted successfully
/// - `InsufficientFunds` if the source account doesn't have enough balance
/// - `KeyNotFound` if the source account's signing key is not in this wallet
/// - Error code on other failures
///
/// # Memory
/// The result must be freed with `wallet_ffi_free_transfer_result()`.
///
/// # Safety
/// - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
/// - `from` must be a valid pointer to a `FfiBytes32` struct
/// - `to_keys` must be a valid pointer to a `FfiPrivateAccountKeys` struct
/// - `amount` must be a valid pointer to a `[u8; 16]` array
/// - `out_result` must be a valid pointer to a `FfiTransferResult` struct
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wallet_ffi_transfer_shielded(
    handle: *mut WalletHandle,
    from: *const FfiBytes32,
    to_keys: *const FfiPrivateAccountKeys,
    amount: *const [u8; 16],
    key_path: *const c_char,
    out_result: *mut FfiTransferResult,
) -> FfiOperationError {
    unsafe {
        transfer_shielded(
            handle,
            from,
            to_keys,
            amount,
            key_path,
            out_result,
            regular_destination,
        )
    }
}

/// Send a shielded token transfer to a private account identity.
///
/// Like `wallet_ffi_transfer_shielded`, but the destination is an identity, so it can name a
/// shared account (`PrivateSharedForeign`).
///
/// # Parameters
/// - `handle`: Valid wallet handle
/// - `from`: Source account ID (must be owned by this wallet)
/// - `to`: Destination identity: `PrivateOwned`, `PrivateForeign` or `PrivateSharedForeign`
/// - `amount`: Amount to transfer as little-endian [u8; 16]
/// - `out_result`: Output pointer for transfer result
///
/// # Returns
/// - `Success` if the transfer was submitted successfully
/// - `InvalidArgument` if `to` is of another kind
/// - `InsufficientFunds` if the source account doesn't have enough balance
/// - `KeyNotFound` if the source account's signing key is not in this wallet
/// - Error code on other failures
///
/// # Memory
/// The result must be freed with `wallet_ffi_free_transfer_result()`.
///
/// # Safety
/// - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
/// - `from` must be a valid pointer to a `FfiBytes32` struct
/// - `to` must be a valid pointer to a `FfiAccountIdentity` struct
/// - `amount` must be a valid pointer to a `[u8; 16]` array
/// - `out_result` must be a valid pointer to a `FfiTransferResult` struct
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wallet_ffi_transfer_shielded_to(
    handle: *mut WalletHandle,
    from: *const FfiBytes32,
    to: *const FfiAccountIdentity,
    amount: *const [u8; 16],
    key_path: *const c_char,
    out_result: *mut FfiTransferResult,
) -> FfiOperationError {
    unsafe {
        transfer_shielded(
            handle,
            from,
            to,
            amount,
            key_path,
            out_result,
            private_destination,
        )
    }
}

unsafe fn transfer_shielded<T>(
    handle: *mut WalletHandle,
    from: *const FfiBytes32,
    to: *const T,
    amount: *const [u8; 16],
    key_path: *const c_char,
    out_result: *mut FfiTransferResult,
    resolve_recipient: impl FnOnce(&T) -> Result<AccountIdentity, FfiOperationError>,
) -> FfiOperationError {
    let from_mention = |from_id| {
        optional_c_str(key_path)
            .map_or_else(
                || CliAccountMention::Id(AccountIdWithPrivacy::Public(from_id)),
                CliAccountMention::KeyPath,
            )
            .into_public_identity(from_id, true)
    };
    unsafe {
        transfer(
            handle,
            from,
            to,
            amount,
            out_result,
            from_mention,
            resolve_recipient,
        )
    }
}

/// Send a deshielded token transfer.
///
/// Transfers tokens from a private account to a public account.
///
/// # Parameters
/// - `handle`: Valid wallet handle
/// - `from`: Source account ID (must be owned by this wallet)
/// - `to`: Destination account ID
/// - `amount`: Amount to transfer as little-endian [u8; 16]
/// - `out_result`: Output pointer for transfer result
///
/// # Returns
/// - `Success` if the transfer was submitted successfully
/// - `InsufficientFunds` if the source account doesn't have enough balance
/// - `KeyNotFound` if the source account's signing key is not in this wallet
/// - Error code on other failures
///
/// # Memory
/// The result must be freed with `wallet_ffi_free_transfer_result()`.
///
/// # Safety
/// - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
/// - `from` must be a valid pointer to a `FfiBytes32` struct
/// - `to` must be a valid pointer to a `FfiBytes32` struct
/// - `amount` must be a valid pointer to a `[u8; 16]` array
/// - `out_result` must be a valid pointer to a `FfiTransferResult` struct
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wallet_ffi_transfer_deshielded(
    handle: *mut WalletHandle,
    from: *const FfiBytes32,
    to: *const FfiBytes32,
    amount: *const [u8; 16],
    out_result: *mut FfiTransferResult,
) -> FfiOperationError {
    let wrapper = match get_wallet(handle) {
        Ok(w) => w,
        Err(e) => return e,
    };

    if from.is_null() || to.is_null() || amount.is_null() || out_result.is_null() {
        print_error("Null pointer argument");
        return FfiOperationError::NullPointer;
    }

    let wallet = match wrapper.core.lock() {
        Ok(w) => w,
        Err(e) => {
            print_error(format!("Failed to lock wallet: {e}"));
            return FfiOperationError::InternalError;
        }
    };

    let from_id = AccountId::new(unsafe { (*from).data });
    let to_id = AccountId::new(unsafe { (*to).data });
    let amount = u128::from_le_bytes(unsafe { *amount });
    let transfer = NativeTokenTransfer(&wallet);

    let sent = block_on(transfer.transfer(
        AccountIdentity::PrivateOwned(from_id),
        AccountIdentity::PublicNoSign(to_id),
        amount,
        CreditDelivery::Automatic,
    ))
    .map(|(tx_hash, _)| tx_hash);
    match unsafe { (*out_result).record(&wallet, sent) } {
        Ok(tx_hash) => {
            let tx_hash = c_string_or_null(tx_hash);

            unsafe {
                (*out_result).tx_hash = tx_hash;
                (*out_result).success = true;
            }
            FfiOperationError::Success
        }
        Err(e) => {
            print_error(format!("Transfer failed: {e:?}"));
            unsafe {
                (*out_result).tx_hash = ptr::null_mut();
                (*out_result).success = false;
            }
            map_execution_error(e)
        }
    }
}

/// Send a private token transfer.
///
/// Transfers tokens from a private account to another private account.
///
/// # Parameters
/// - `handle`: Valid wallet handle
/// - `from`: Source account ID (must be owned by this wallet)
/// - `to_keys`: Destination account keys, naming a regular (single-owner) private account
/// - `amount`: Amount to transfer as little-endian [u8; 16]
/// - `out_result`: Output pointer for transfer result
///
/// # Returns
/// - `Success` if the transfer was submitted successfully
/// - `InsufficientFunds` if the source account doesn't have enough balance
/// - `KeyNotFound` if the source account's signing key is not in this wallet
/// - Error code on other failures
///
/// # Memory
/// The result must be freed with `wallet_ffi_free_transfer_result()`.
///
/// # Safety
/// - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
/// - `from` must be a valid pointer to a `FfiBytes32` struct
/// - `to_keys` must be a valid pointer to a `FfiPrivateAccountKeys` struct
/// - `amount` must be a valid pointer to a `[u8; 16]` array
/// - `out_result` must be a valid pointer to a `FfiTransferResult` struct
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wallet_ffi_transfer_private(
    handle: *mut WalletHandle,
    from: *const FfiBytes32,
    to_keys: *const FfiPrivateAccountKeys,
    amount: *const [u8; 16],
    out_result: *mut FfiTransferResult,
) -> FfiOperationError {
    unsafe {
        transfer(
            handle,
            from,
            to_keys,
            amount,
            out_result,
            AccountIdentity::PrivateOwned,
            regular_destination,
        )
    }
}

/// Send a private token transfer to a private account identity.
///
/// Like `wallet_ffi_transfer_private`, but the destination is an identity, so it can name a
/// shared account (`PrivateSharedForeign`).
///
/// # Parameters
/// - `handle`: Valid wallet handle
/// - `from`: Source account ID (must be owned by this wallet)
/// - `to`: Destination identity: `PrivateOwned`, `PrivateForeign` or `PrivateSharedForeign`
/// - `amount`: Amount to transfer as little-endian [u8; 16]
/// - `out_result`: Output pointer for transfer result
///
/// # Returns
/// - `Success` if the transfer was submitted successfully
/// - `InvalidArgument` if `to` is of another kind
/// - `InsufficientFunds` if the source account doesn't have enough balance
/// - `KeyNotFound` if the source account's signing key is not in this wallet
/// - Error code on other failures
///
/// # Memory
/// The result must be freed with `wallet_ffi_free_transfer_result()`.
///
/// # Safety
/// - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
/// - `from` must be a valid pointer to a `FfiBytes32` struct
/// - `to` must be a valid pointer to a `FfiAccountIdentity` struct
/// - `amount` must be a valid pointer to a `[u8; 16]` array
/// - `out_result` must be a valid pointer to a `FfiTransferResult` struct
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wallet_ffi_transfer_private_to(
    handle: *mut WalletHandle,
    from: *const FfiBytes32,
    to: *const FfiAccountIdentity,
    amount: *const [u8; 16],
    out_result: *mut FfiTransferResult,
) -> FfiOperationError {
    unsafe {
        transfer(
            handle,
            from,
            to,
            amount,
            out_result,
            AccountIdentity::PrivateOwned,
            private_destination,
        )
    }
}

fn regular_destination(keys: &FfiPrivateAccountKeys) -> Result<AccountIdentity, FfiOperationError> {
    let vpk = keys.vpk().map_err(|e| {
        print_error("Invalid viewing key");
        FfiOperationError::from(e)
    })?;
    Ok(AccountIdentity::PrivateForeign {
        npk: keys.npk(),
        vpk,
        kind: PrivateAccountKind::Regular,
    })
}

fn private_destination(
    identity: &FfiAccountIdentity,
) -> Result<AccountIdentity, FfiOperationError> {
    if matches!(
        identity.kind,
        FfiAccountIdentityKind::PrivateOwned
            | FfiAccountIdentityKind::PrivateForeign
            | FfiAccountIdentityKind::PrivateSharedForeign
    ) {
        AccountIdentity::try_from(identity)
            .inspect_err(|_| print_error("Invalid destination identity"))
    } else {
        print_error("Destination must be a private account identity");
        Err(FfiOperationError::InvalidArgument)
    }
}

unsafe fn transfer<T>(
    handle: *mut WalletHandle,
    from: *const FfiBytes32,
    to: *const T,
    amount: *const [u8; 16],
    out_result: *mut FfiTransferResult,
    sender: impl FnOnce(AccountId) -> AccountIdentity,
    resolve_recipient: impl FnOnce(&T) -> Result<AccountIdentity, FfiOperationError>,
) -> FfiOperationError {
    let wrapper = match get_wallet(handle) {
        Ok(w) => w,
        Err(e) => return e,
    };

    if from.is_null() || to.is_null() || amount.is_null() || out_result.is_null() {
        print_error("Null pointer argument");
        return FfiOperationError::NullPointer;
    }

    let wallet = match wrapper.core.lock() {
        Ok(w) => w,
        Err(e) => {
            print_error(format!("Failed to lock wallet: {e}"));
            return FfiOperationError::InternalError;
        }
    };

    let from_id = AccountId::new(unsafe { (*from).data });
    let amount = u128::from_le_bytes(unsafe { *amount });

    let recipient = match resolve_recipient(unsafe { &*to }) {
        Ok(recipient) => recipient,
        Err(e) => return e,
    };

    let transfer = NativeTokenTransfer(&wallet);

    let sent = block_on(transfer.transfer(
        sender(from_id),
        recipient,
        amount,
        CreditDelivery::Automatic,
    ))
    .map(|(tx_hash, _)| tx_hash);
    match unsafe { (*out_result).record(&wallet, sent) } {
        Ok(tx_hash) => {
            let tx_hash = c_string_or_null(tx_hash);

            unsafe {
                (*out_result).tx_hash = tx_hash;
                (*out_result).success = true;
            }
            FfiOperationError::Success
        }
        Err(e) => {
            print_error(format!("Transfer failed: {e:?}"));
            unsafe {
                (*out_result).tx_hash = ptr::null_mut();
                (*out_result).success = false;
            }
            map_execution_error(e)
        }
    }
}

/// Send a shielded token transfer to an owned private account.
///
/// Transfers tokens from a public account to a private account that is owned
/// by this wallet. Unlike `wallet_ffi_transfer_shielded` which sends to a
/// foreign account using NPK/VPK keys, this variant takes a destination
/// account ID that must belong to this wallet.
///
/// # Parameters
/// - `handle`: Valid wallet handle
/// - `from`: Source public account ID (must be owned by this wallet)
/// - `to`: Destination private account ID (must be owned by this wallet)
/// - `amount`: Amount to transfer as little-endian [u8; 16]
/// - `out_result`: Output pointer for transfer result
///
/// # Returns
/// - `Success` if the transfer was submitted successfully
/// - `InsufficientFunds` if the source account doesn't have enough balance
/// - `KeyNotFound` if either account's keys are not in this wallet
/// - Error code on other failures
///
/// # Memory
/// The result must be freed with `wallet_ffi_free_transfer_result()`.
///
/// # Safety
/// - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
/// - `from` must be a valid pointer to a `FfiBytes32` struct
/// - `to` must be a valid pointer to a `FfiBytes32` struct
/// - `amount` must be a valid pointer to a `[u8; 16]` array
/// - `out_result` must be a valid pointer to a `FfiTransferResult` struct
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wallet_ffi_transfer_shielded_owned(
    handle: *mut WalletHandle,
    from: *const FfiBytes32,
    to: *const FfiBytes32,
    amount: *const [u8; 16],
    key_path: *const c_char,
    out_result: *mut FfiTransferResult,
) -> FfiOperationError {
    let wrapper = match get_wallet(handle) {
        Ok(w) => w,
        Err(e) => return e,
    };

    if from.is_null() || to.is_null() || amount.is_null() || out_result.is_null() {
        print_error("Null pointer argument");
        return FfiOperationError::NullPointer;
    }

    let wallet = match wrapper.core.lock() {
        Ok(w) => w,
        Err(e) => {
            print_error(format!("Failed to lock wallet: {e}"));
            return FfiOperationError::InternalError;
        }
    };

    let from_id = AccountId::new(unsafe { (*from).data });
    let to_id = AccountId::new(unsafe { (*to).data });
    let amount = u128::from_le_bytes(unsafe { *amount });
    let from_mention = optional_c_str(key_path).map_or_else(
        || CliAccountMention::Id(AccountIdWithPrivacy::Public(from_id)),
        CliAccountMention::KeyPath,
    );

    let transfer = NativeTokenTransfer(&wallet);

    let sent = block_on(transfer.transfer(
        from_mention.into_public_identity(from_id, true),
        AccountIdentity::PrivateOwned(to_id),
        amount,
        CreditDelivery::Automatic,
    ))
    .map(|(tx_hash, _)| tx_hash);
    match unsafe { (*out_result).record(&wallet, sent) } {
        Ok(tx_hash) => {
            let tx_hash = c_string_or_null(tx_hash);

            unsafe {
                (*out_result).tx_hash = tx_hash;
                (*out_result).success = true;
            }
            FfiOperationError::Success
        }
        Err(e) => {
            print_error(format!("Transfer failed: {e:?}"));
            unsafe {
                (*out_result).tx_hash = ptr::null_mut();
                (*out_result).success = false;
            }
            map_execution_error(e)
        }
    }
}

/// Send a private token transfer to an owned private account.
///
/// Transfers tokens from a private account to another private account that is
/// owned by this wallet. Unlike `wallet_ffi_transfer_private` which sends to a
/// foreign account using NPK/VPK keys, this variant takes a destination
/// account ID that must belong to this wallet.
///
/// # Parameters
/// - `handle`: Valid wallet handle
/// - `from`: Source private account ID (must be owned by this wallet)
/// - `to`: Destination private account ID (must be owned by this wallet)
/// - `amount`: Amount to transfer as little-endian [u8; 16]
/// - `out_result`: Output pointer for transfer result
///
/// # Returns
/// - `Success` if the transfer was submitted successfully
/// - `InsufficientFunds` if the source account doesn't have enough balance
/// - `KeyNotFound` if either account's keys are not in this wallet
/// - Error code on other failures
///
/// # Memory
/// The result must be freed with `wallet_ffi_free_transfer_result()`.
///
/// # Safety
/// - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
/// - `from` must be a valid pointer to a `FfiBytes32` struct
/// - `to` must be a valid pointer to a `FfiBytes32` struct
/// - `amount` must be a valid pointer to a `[u8; 16]` array
/// - `out_result` must be a valid pointer to a `FfiTransferResult` struct
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wallet_ffi_transfer_private_owned(
    handle: *mut WalletHandle,
    from: *const FfiBytes32,
    to: *const FfiBytes32,
    amount: *const [u8; 16],
    out_result: *mut FfiTransferResult,
) -> FfiOperationError {
    let wrapper = match get_wallet(handle) {
        Ok(w) => w,
        Err(e) => return e,
    };

    if from.is_null() || to.is_null() || amount.is_null() || out_result.is_null() {
        print_error("Null pointer argument");
        return FfiOperationError::NullPointer;
    }

    let wallet = match wrapper.core.lock() {
        Ok(w) => w,
        Err(e) => {
            print_error(format!("Failed to lock wallet: {e}"));
            return FfiOperationError::InternalError;
        }
    };

    let from_id = AccountId::new(unsafe { (*from).data });
    let to_id = AccountId::new(unsafe { (*to).data });
    let amount = u128::from_le_bytes(unsafe { *amount });
    let transfer = NativeTokenTransfer(&wallet);

    let sent = block_on(transfer.transfer(
        AccountIdentity::PrivateOwned(from_id),
        AccountIdentity::PrivateOwned(to_id),
        amount,
        CreditDelivery::Automatic,
    ))
    .map(|(tx_hash, _)| tx_hash);
    match unsafe { (*out_result).record(&wallet, sent) } {
        Ok(tx_hash) => {
            let tx_hash = c_string_or_null(tx_hash);

            unsafe {
                (*out_result).tx_hash = tx_hash;
                (*out_result).success = true;
            }
            FfiOperationError::Success
        }
        Err(e) => {
            print_error(format!("Transfer failed: {e:?}"));
            unsafe {
                (*out_result).tx_hash = ptr::null_mut();
                (*out_result).success = false;
            }
            map_execution_error(e)
        }
    }
}

/// Free a transfer result returned by `wallet_ffi_transfer_public`.
///
/// # Safety
/// The result must be either null or a valid result from a transfer function.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wallet_ffi_free_transfer_result(result: *mut FfiTransferResult) {
    if result.is_null() {
        return;
    }

    unsafe {
        let result = &mut *result;
        if !result.tx_hash.is_null() {
            drop(CString::from_raw(result.tx_hash));
        }
        result.dry_run.free();
    }
}

#[cfg(test)]
mod tests {
    use lee::AccountId;
    use lee_core::{
        AuthorizationSecretKey, NullifierPublicKey, NullifierSecretKey, PrivateAccountKind,
        encryption::ViewingPublicKey,
    };
    use wallet::AccountIdentity;

    use super::private_destination;
    use crate::{error::FfiOperationError, wallet::FfiAccountIdentity};

    #[test]
    fn a_private_destination_names_a_shared_account_and_refuses_a_public_one() {
        let npk =
            NullifierPublicKey::from(&NullifierSecretKey::from(&AuthorizationSecretKey([43; 32])));
        let identity = AccountIdentity::PrivateForeign {
            npk,
            vpk: ViewingPublicKey::from_seed(&[44; 32], &[54; 32]),
            kind: PrivateAccountKind::Shared,
        };

        let shared: FfiAccountIdentity = identity.clone().into();
        assert_eq!(private_destination(&shared).unwrap(), identity);

        let public: FfiAccountIdentity = AccountIdentity::Public(AccountId::new([1; 32])).into();
        assert_eq!(
            private_destination(&public).unwrap_err(),
            FfiOperationError::InvalidArgument
        );
    }
}
