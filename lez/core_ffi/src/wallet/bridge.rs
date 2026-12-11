//! Bridge program functions (deposit/withdraw between L1 Bedrock and L2).

use std::{
    ffi::{CString, c_char},
    ptr,
};

use lee::AccountId;
use wallet::program_facades::bridge::{Bridge, encode_deposit_metadata};

use crate::{
    error::{FfiOperationError, print_error},
    primitives::types::FfiBytes32,
    wallet::{
        block_on, c_string_or_null,
        fees::SendResult as _,
        lifecycle::get_wallet,
        map_execution_error,
        types::{FfiTransferResult, WalletHandle},
    },
};

/// Withdraw native tokens from a public account to Bedrock (L1) through the bridge.
///
/// # Parameters
/// - `handle`: Valid wallet handle
/// - `from`: Source public account ID (must be owned by this wallet). Bridge withdrawals only
///   support public sender accounts.
/// - `amount`: Amount of native tokens to withdraw
/// - `bedrock_account_pk`: Recipient's Bedrock (L1) public key, 32 bytes
/// - `out_result`: Output pointer for the withdraw result
///
/// # Returns
/// - `Success` if the withdraw transaction was submitted successfully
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
/// - `bedrock_account_pk` must be a valid pointer to a `FfiBytes32` struct
/// - `out_result` must be a valid pointer to a `FfiTransferResult` struct
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wallet_ffi_bridge_withdraw(
    handle: *mut WalletHandle,
    from: *const FfiBytes32,
    amount: u64,
    bedrock_account_pk: *const FfiBytes32,
    out_result: *mut FfiTransferResult,
) -> FfiOperationError {
    let wrapper = match get_wallet(handle) {
        Ok(w) => w,
        Err(e) => return e,
    };

    if from.is_null() || bedrock_account_pk.is_null() || out_result.is_null() {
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
    let bedrock_account_pk = unsafe { (*bedrock_account_pk).data };

    let bridge = Bridge(&wallet);

    let sent = block_on(bridge.send_withdraw(from_id, amount, bedrock_account_pk));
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
            print_error(format!("Bridge withdraw failed: {e:?}"));
            unsafe {
                (*out_result).tx_hash = ptr::null_mut();
                (*out_result).success = false;
            }
            map_execution_error(e)
        }
    }
}

/// Build the metadata for an L1 channel deposit that credits a public account of this wallet.
///
/// Returns the metadata as base58, the form an L1 channel deposit carries.
///
/// # Parameters
/// - `handle`: Valid wallet handle
/// - `account_id`: The public account to credit (32 bytes)
/// - `out_metadata`: Output pointer for the base58 string
///
/// # Returns
/// - `Success` on success
/// - `KeyNotFound` if the wallet holds no initial key for the account
/// - Error code on other failures
///
/// # Memory
/// The string must be freed with `primitives_ffi_free_cstring()`.
///
/// # Safety
/// - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
/// - `account_id` must be a valid pointer to a `FfiBytes32` struct
/// - `out_metadata` must be a valid pointer to a C string pointer
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wallet_ffi_bridge_deposit_metadata(
    handle: *mut WalletHandle,
    account_id: *const FfiBytes32,
    out_metadata: *mut *mut c_char,
) -> FfiOperationError {
    let wrapper = match get_wallet(handle) {
        Ok(w) => w,
        Err(e) => return e,
    };

    if account_id.is_null() || out_metadata.is_null() {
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

    let account_id = AccountId::new(unsafe { (*account_id).data });

    let Some(metadata) = Bridge(&wallet).deposit_metadata(account_id) else {
        print_error("Public account key not found in wallet");
        return FfiOperationError::KeyNotFound;
    };

    let Ok(metadata) = CString::new(encode_deposit_metadata(&metadata)) else {
        print_error("Failed to create C string for the deposit metadata");
        return FfiOperationError::InternalError;
    };

    unsafe {
        *out_metadata = metadata.into_raw();
    }

    FfiOperationError::Success
}

#[cfg(test)]
mod tests {
    use std::ffi::CStr;

    use base58::FromBase58 as _;
    use borsh::BorshDeserialize as _;
    use bridge_core::DepositMetadata;
    use wallet::config::{SequencerConnectionData, WalletConfig};

    use super::*;
    use crate::{
        primitives::memory::primitives_ffi_free_cstring,
        wallet::{
            account::wallet_ffi_create_account_public,
            lifecycle::{wallet_ffi_create_new, wallet_ffi_destroy},
        },
    };

    #[test]
    fn deposit_metadata_credits_the_account_and_an_unknown_account_has_none() {
        let home = tempfile::tempdir().unwrap();
        let config_path = home.path().join("wallet_config.json");
        // An address nothing listens on, so the wallet never reaches a node.
        let config = WalletConfig {
            sequencer: SequencerConnectionData {
                sequencer_addr: "http://127.0.0.1:1".parse().unwrap(),
                basic_auth: None,
            },
            ..WalletConfig::default()
        };
        std::fs::write(&config_path, serde_json::to_vec(&config).unwrap()).unwrap();
        let config_path = CString::new(config_path.to_str().unwrap()).unwrap();
        let storage_path =
            CString::new(home.path().join("storage.json").to_str().unwrap()).unwrap();
        let password = CString::new("").unwrap();
        let created = unsafe {
            wallet_ffi_create_new(
                config_path.as_ptr(),
                storage_path.as_ptr(),
                password.as_ptr(),
                ptr::null(),
            )
        };
        assert!(!created.wallet.is_null());

        let mut account_id = FfiBytes32::default();
        assert_eq!(
            unsafe { wallet_ffi_create_account_public(created.wallet, &raw mut account_id) },
            FfiOperationError::Success
        );

        let mut out = ptr::null_mut();
        assert_eq!(
            unsafe {
                wallet_ffi_bridge_deposit_metadata(
                    created.wallet,
                    &raw const account_id,
                    &raw mut out,
                )
            },
            FfiOperationError::Success
        );
        let metadata = unsafe { CStr::from_ptr(out) }.to_str().unwrap().to_owned();
        unsafe {
            primitives_ffi_free_cstring(out);
        }

        let decoded = DepositMetadata::try_from_slice(&metadata.from_base58().unwrap()).unwrap();
        assert_eq!(
            decoded.recipient.account_id(),
            Some(AccountId::new(account_id.data))
        );

        let unknown = FfiBytes32 { data: [7; 32] };
        assert_eq!(
            unsafe {
                wallet_ffi_bridge_deposit_metadata(created.wallet, &raw const unknown, &raw mut out)
            },
            FfiOperationError::KeyNotFound
        );

        unsafe {
            primitives_ffi_free_cstring(created.mnemonic);
            wallet_ffi_destroy(created.wallet);
        }
    }
}
