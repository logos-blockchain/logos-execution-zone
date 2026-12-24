//! Account management functions.

use std::{ffi::c_char, ptr, str::FromStr as _};

use key_protocol::key_management::{KeyChain, key_tree::chain_index::ChainIndex};
use lee::{AccountId, Actor, signature::PublicAccountSecret};
use wallet::account::{AccountIdWithPrivacy, HumanReadableAccount};

use crate::{
    error::{FfiOperationError, print_error},
    primitives::types::{FfiBytes32, FfiPrivateAccountKeys, account::FfiAccount},
    wallet::{
        FfiActorState, block_on, c_str_to_string,
        lifecycle::get_wallet,
        types::{FfiAccountList, FfiAccountListEntry, WalletHandle},
    },
};

/// Create a new public account.
///
/// Public accounts use standard transaction signing and are suitable for
/// non-private operations.
///
/// # Parameters
/// - `handle`: Valid wallet handle
/// - `out_account_id`: Output pointer for the new account ID (32 bytes)
///
/// # Returns
/// - `Success` on successful creation
/// - Error code on failure
///
/// # Safety
/// - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
/// - `out_account_id` must be a valid pointer to a `FfiBytes32` struct
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wallet_ffi_create_account_public(
    handle: *mut WalletHandle,
    out_account_id: *mut FfiBytes32,
) -> FfiOperationError {
    let wrapper = match get_wallet(handle) {
        Ok(w) => w,
        Err(e) => return e,
    };

    if out_account_id.is_null() {
        print_error("Null output pointer for account_id");
        return FfiOperationError::NullPointer;
    }

    let mut wallet = match wrapper.core.lock() {
        Ok(w) => w,
        Err(e) => {
            print_error(format!("Failed to lock wallet: {e}"));
            return FfiOperationError::InternalError;
        }
    };

    let (account_id, _chain_index) = wallet.create_new_account_public(None);

    unsafe {
        (*out_account_id).data = *account_id.value();
    }

    FfiOperationError::Success
}

/// Create a new private account, storing a default account entry in local storage.
///
/// This is the private-account equivalent of `wallet_ffi_create_account_public`.
/// It generates a key node and inserts a default record for its account, whose ID the node's
/// keys alone determine, so the account can immediately be used.
///
/// # Parameters
/// - `handle`: Valid wallet handle
/// - `out_account_id`: Output pointer for the new account ID (32 bytes)
///
/// # Returns
/// - `Success` on successful creation
/// - Error code on failure
///
/// # Safety
/// - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
/// - `out_account_id` must be a valid pointer to a `FfiBytes32` struct
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wallet_ffi_create_account_private(
    handle: *mut WalletHandle,
    out_account_id: *mut FfiBytes32,
) -> FfiOperationError {
    let wrapper = match get_wallet(handle) {
        Ok(w) => w,
        Err(e) => return e,
    };

    if out_account_id.is_null() {
        print_error("Null output pointer for account_id");
        return FfiOperationError::NullPointer;
    }

    let mut wallet = match wrapper.core.lock() {
        Ok(w) => w,
        Err(e) => {
            print_error(format!("Failed to lock wallet: {e}"));
            return FfiOperationError::InternalError;
        }
    };

    let (account_id, _chain_index) = wallet.create_new_account_private(None);

    unsafe {
        (*out_account_id).data = *account_id.value();
    }

    FfiOperationError::Success
}

/// Create a new private key node.
///
/// Returns the nullifier public key (npk), viewing public key (vpk) and initial signing key to
/// share with senders, who address the node's account by them.
///
/// # Parameters
/// - `handle`: Valid wallet handle
/// - `out_keys`: Output pointer for the key data (npk, vpk and initial key)
///
/// # Returns
/// - `Success` on successful creation
/// - Error code on failure
///
/// # Memory
/// The keys structure must be freed with `wallet_ffi_free_private_account_keys()`.
///
/// # Safety
/// - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
/// - `out_keys` must be a valid pointer to a `FfiPrivateAccountKeys` struct
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wallet_ffi_create_private_accounts_key(
    handle: *mut WalletHandle,
    out_keys: *mut FfiPrivateAccountKeys,
) -> FfiOperationError {
    let wrapper = match get_wallet(handle) {
        Ok(w) => w,
        Err(e) => return e,
    };

    if out_keys.is_null() {
        print_error("Null output pointer for keys");
        return FfiOperationError::NullPointer;
    }

    let mut wallet = match wrapper.core.lock() {
        Ok(w) => w,
        Err(e) => {
            print_error(format!("Failed to lock wallet: {e}"));
            return FfiOperationError::InternalError;
        }
    };

    let chain_index = wallet.create_private_accounts_key(None);
    let key_chain = wallet
        .storage()
        .key_chain()
        .private_account_key_chain_by_index(&chain_index)
        .expect("Node was just inserted");

    let npk_bytes = key_chain.nullifier_public_key.0;
    let vpk_ffi_vec = key_chain.viewing_public_key.to_bytes().into();
    let initial_key = key_chain.initial_signing_key();

    unsafe {
        (*out_keys).nullifier_public_key.data = npk_bytes;
        (*out_keys).viewing_public_key = vpk_ffi_vec;
        (*out_keys).initial_key = initial_key.into();
    }

    FfiOperationError::Success
}

/// List all accounts in the wallet.
///
/// Returns both public and private accounts managed by this wallet.
///
/// # Parameters
/// - `handle`: Valid wallet handle
/// - `out_list`: Output pointer for the account list
///
/// # Returns
/// - `Success` on successful listing
/// - Error code on failure
///
/// # Memory
/// The returned list must be freed with `wallet_ffi_free_account_list()`.
///
/// # Safety
/// - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
/// - `out_list` must be a valid pointer to a `FfiAccountList` struct
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wallet_ffi_list_accounts(
    handle: *mut WalletHandle,
    out_list: *mut FfiAccountList,
) -> FfiOperationError {
    let wrapper = match get_wallet(handle) {
        Ok(w) => w,
        Err(e) => return e,
    };

    if out_list.is_null() {
        print_error("Null output pointer for account list");
        return FfiOperationError::NullPointer;
    }

    let wallet = match wrapper.core.lock() {
        Ok(w) => w,
        Err(e) => {
            print_error(format!("Failed to lock wallet: {e}"));
            return FfiOperationError::InternalError;
        }
    };

    let entries = wallet
        .storage()
        .key_chain()
        .account_ids()
        .map(|(account_id, _idx)| match account_id {
            AccountIdWithPrivacy::Public(account_id) => FfiAccountListEntry {
                account_id: FfiBytes32::from_account_id(&account_id),
                is_public: true,
            },
            AccountIdWithPrivacy::Private(account_id) => FfiAccountListEntry {
                account_id: FfiBytes32::from_account_id(&account_id),
                is_public: false,
            },
        })
        .collect::<Vec<_>>();

    let count = entries.len();

    if count == 0 {
        unsafe {
            (*out_list).entries = ptr::null_mut();
            (*out_list).count = 0;
        }
    } else {
        let entries_boxed = entries.into_boxed_slice();
        let entries_ptr = Box::into_raw(entries_boxed).cast::<FfiAccountListEntry>();

        unsafe {
            (*out_list).entries = entries_ptr;
            (*out_list).count = count;
        }
    }

    FfiOperationError::Success
}

/// Free an account list returned by `wallet_ffi_list_accounts`.
///
/// # Safety
/// The list must be either null or a valid list returned by `wallet_ffi_list_accounts`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wallet_ffi_free_account_list(list: *mut FfiAccountList) {
    if list.is_null() {
        return;
    }

    unsafe {
        let list = &*list;
        if !list.entries.is_null() && list.count > 0 {
            let slice = std::slice::from_raw_parts_mut(list.entries, list.count);
            drop(Box::from_raw(std::ptr::from_mut::<[FfiAccountListEntry]>(
                slice,
            )));
        }
    }
}

/// Get account balance.
///
/// For public accounts, this fetches the balance from the network.
/// For private accounts, this returns the locally cached balance.
///
/// # Parameters
/// - `handle`: Valid wallet handle
/// - `account_id`: The account ID (32 bytes)
/// - `is_public`: Whether this is a public account
/// - `out_balance`: Output for balance as little-endian [u8; 16]
///
/// # Returns
/// - `Success` on successful query
/// - Error code on failure
///
/// # Safety
/// - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
/// - `account_id` must be a valid pointer to a `FfiBytes32` struct
/// - `out_balance` must be a valid pointer to a `[u8; 16]` array
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wallet_ffi_get_balance(
    handle: *mut WalletHandle,
    account_id: *const FfiBytes32,
    is_public: bool,
    out_balance: *mut [u8; 16],
) -> FfiOperationError {
    let wrapper = match get_wallet(handle) {
        Ok(w) => w,
        Err(e) => return e,
    };

    if account_id.is_null() || out_balance.is_null() {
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

    let balance = if is_public {
        match block_on(wallet.get_account_balance(account_id)) {
            Ok(b) => b,
            Err(e) => {
                print_error(format!("Failed to get balance: {e}"));
                return FfiOperationError::NetworkError;
            }
        }
    } else if let Some(account) = wallet.get_account_private(account_id) {
        match account.data.native_balance() {
            Ok(balance) => balance,
            Err(error) => {
                print_error(format!("Private account balance is malformed: {error}"));
                return FfiOperationError::SerializationError;
            }
        }
    } else {
        print_error("Private account not found");
        return FfiOperationError::AccountNotFound;
    };

    unsafe {
        *out_balance = balance.to_le_bytes();
    }

    FfiOperationError::Success
}

/// Get full public account data from the network.
///
/// # Parameters
/// - `handle`: Valid wallet handle
/// - `account_id`: The account ID (32 bytes)
/// - `out_account`: Output pointer for account data
///
/// # Returns
/// - `Success` on successful query
/// - Error code on failure
///
/// # Memory
/// The account data must be freed with `wallet_ffi_free_account_data()`.
///
/// # Safety
/// - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
/// - `account_id` must be a valid pointer to a `FfiBytes32` struct
/// - `out_account` must be a valid pointer to a `FfiAccount` struct
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wallet_ffi_get_account_public(
    handle: *mut WalletHandle,
    account_id: *const FfiBytes32,
    out_account: *mut FfiAccount,
) -> FfiOperationError {
    let wrapper = match get_wallet(handle) {
        Ok(w) => w,
        Err(e) => return e,
    };

    if account_id.is_null() || out_account.is_null() {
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

    let account = match block_on(wallet.get_account_public(account_id)) {
        Ok(Some(a)) => a,
        Ok(None) => return FfiOperationError::AccountNotFound,
        Err(e) => {
            print_error(format!("Failed to get account: {e}"));
            return FfiOperationError::NetworkError;
        }
    };

    unsafe {
        *out_account = account.into();
    }

    FfiOperationError::Success
}

/// Get full private account data from the local storage.
///
/// # Parameters
/// - `handle`: Valid wallet handle
/// - `account_id`: The account ID (32 bytes)
/// - `out_account`: Output pointer for account data
///
/// # Returns
/// - `Success` on successful query
/// - Error code on failure
///
/// # Memory
/// The account data must be freed with `wallet_ffi_free_account_data()`.
///
/// # Safety
/// - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
/// - `account_id` must be a valid pointer to a `FfiBytes32` struct
/// - `out_account` must be a valid pointer to a `FfiAccount` struct
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wallet_ffi_get_account_private(
    handle: *mut WalletHandle,
    account_id: *const FfiBytes32,
    out_account: *mut FfiAccount,
) -> FfiOperationError {
    let wrapper = match get_wallet(handle) {
        Ok(w) => w,
        Err(e) => return e,
    };

    if account_id.is_null() || out_account.is_null() {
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

    let Some(account) = wallet.get_account_private(account_id) else {
        return FfiOperationError::AccountNotFound;
    };

    unsafe {
        *out_account = account.into();
    }

    FfiOperationError::Success
}

#[unsafe(no_mangle)]
#[expect(
    clippy::missing_safety_doc,
    reason = "mirrors the safety contract of wallet_ffi_get_account_public/private above"
)]
pub unsafe extern "C" fn wallet_ffi_get_account_view(
    handle: *mut WalletHandle,
    account_id: *const FfiBytes32,
    program_account_id: *const FfiBytes32,
    out_account: *mut FfiAccount,
) -> FfiOperationError {
    let wrapper = match get_wallet(handle) {
        Ok(w) => w,
        Err(e) => return e,
    };

    if account_id.is_null() || out_account.is_null() {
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

    if program_account_id.is_null() {
        print_error(
            "An actor state selector must name a program account id; pass the native token program's \
             id for the balance actor state"
                .to_owned(),
        );
        return FfiOperationError::NullPointer;
    }
    let actor_state_selector = Actor::new(
        account_id,
        AccountId::new(unsafe { (*program_account_id).data }),
    );

    let account = match block_on(wallet.get_account_view(actor_state_selector)) {
        Ok(Some(a)) => a,
        Ok(None) => return FfiOperationError::AccountNotFound,
        Err(e) => {
            print_error(format!("Failed to get account: {e}"));
            return FfiOperationError::NetworkError;
        }
    };

    unsafe {
        *out_account = account.into();
    }

    FfiOperationError::Success
}

/// Free account data returned by any account query (`wallet_ffi_get_account_public`,
/// `wallet_ffi_get_account_private`, or `wallet_ffi_get_account_view`).
///
/// # Safety
/// The account must be either null or a valid account returned by one of those
/// functions.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wallet_ffi_free_account_data(account: *mut FfiAccount) {
    if account.is_null() {
        return;
    }

    unsafe {
        let account = &*account;
        if account.actor_states.is_null() || account.actor_states_len == 0 {
            return;
        }
        let actor_states = std::slice::from_raw_parts_mut(
            account.actor_states.cast_mut(),
            account.actor_states_len,
        );
        for actor_state in actor_states.iter() {
            if !actor_state.data.is_null() && actor_state.data_len > 0 {
                let slice = std::slice::from_raw_parts_mut(
                    actor_state.data.cast_mut(),
                    actor_state.data_len,
                );
                drop(Box::from_raw(std::ptr::from_mut::<[u8]>(slice)));
            }
        }
        drop(Box::from_raw(std::ptr::from_mut::<[FfiActorState]>(
            actor_states,
        )));
    }
}

/// Import a public account secret into wallet storage.
///
/// # Parameters
/// - `handle`: Valid wallet handle
/// - `secret_hex`: Hex-encoded public account secret
///
/// # Returns
/// - `Success` on successful import
/// - Error code on failure
///
/// # Safety
/// - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
/// - `secret_hex` must be a valid pointer to a null-terminated C string
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wallet_ffi_import_public_account(
    handle: *mut WalletHandle,
    secret_hex: *const c_char,
) -> FfiOperationError {
    let wrapper = match get_wallet(handle) {
        Ok(w) => w,
        Err(e) => return e,
    };

    let secret_hex = match c_str_to_string(secret_hex, "secret_hex") {
        Ok(value) => value,
        Err(e) => return e,
    };

    let secret = match PublicAccountSecret::from_str(&secret_hex) {
        Ok(value) => value,
        Err(e) => {
            print_error(format!("Invalid public account secret: {e}"));
            return FfiOperationError::InvalidKeyValue;
        }
    };

    let mut wallet = match wrapper.core.lock() {
        Ok(w) => w,
        Err(e) => {
            print_error(format!("Failed to lock wallet: {e}"));
            return FfiOperationError::InternalError;
        }
    };

    let account_id = lee::signature::public_account_id(&secret);
    wallet
        .storage_mut()
        .key_chain_mut()
        .add_imported_public_account(secret);
    if let Err(e) = block_on(wallet.mark_foreign_account(account_id)) {
        print_error(format!(
            "Failed to save leaf records after public import: {e}"
        ));
        return FfiOperationError::StorageError;
    }

    match wallet.store_persistent_data() {
        Ok(()) => FfiOperationError::Success,
        Err(e) => {
            print_error(format!("Failed to save wallet after public import: {e}"));
            FfiOperationError::StorageError
        }
    }
}

/// Import a private account keychain and account state into wallet storage.
///
/// # Parameters
/// - `handle`: Valid wallet handle
/// - `key_chain_json`: JSON-encoded `key_protocol::key_management::KeyChain`
/// - `chain_index`: Optional chain index string (for example `/0/1`, `NULL` if unknown)
/// - `account_state_json`: JSON-encoded `wallet::account::HumanReadableAccount`
///
/// # Returns
/// - `Success` on successful import
/// - Error code on failure
///
/// # Safety
/// - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
/// - `key_chain_json` must be a valid pointer to a null-terminated C string
/// - `account_state_json` must be a valid pointer to a null-terminated C string
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wallet_ffi_import_private_account(
    handle: *mut WalletHandle,
    key_chain_json: *const c_char,
    chain_index: *const c_char,
    account_state_json: *const c_char,
) -> FfiOperationError {
    let wrapper = match get_wallet(handle) {
        Ok(w) => w,
        Err(e) => return e,
    };

    let key_chain_json = match c_str_to_string(key_chain_json, "key_chain_json") {
        Ok(value) => value,
        Err(e) => return e,
    };

    let account_state_json = match c_str_to_string(account_state_json, "account_state_json") {
        Ok(value) => value,
        Err(e) => return e,
    };

    let key_chain: KeyChain = match serde_json::from_str(&key_chain_json) {
        Ok(value) => value,
        Err(e) => {
            print_error(format!("Invalid key chain JSON: {e}"));
            return FfiOperationError::SerializationError;
        }
    };

    let account_state: HumanReadableAccount = match serde_json::from_str(&account_state_json) {
        Ok(value) => value,
        Err(e) => {
            print_error(format!("Invalid account state JSON: {e}"));
            return FfiOperationError::SerializationError;
        }
    };

    let account = lee::Account::from(account_state);

    let mut wallet = match wrapper.core.lock() {
        Ok(w) => w,
        Err(e) => {
            print_error(format!("Failed to lock wallet: {e}"));
            return FfiOperationError::InternalError;
        }
    };

    let chain_index = if chain_index.is_null() {
        None
    } else {
        let chain_index_path = match c_str_to_string(chain_index, "chain_index") {
            Ok(value) => value,
            Err(e) => return e,
        };

        let parsed_chain_index = match ChainIndex::from_str(&chain_index_path) {
            Ok(value) => value,
            Err(e) => {
                print_error(format!("Invalid chain index string: {e}"));
                return FfiOperationError::InvalidTypeConversion;
            }
        };

        Some(parsed_chain_index)
    };

    let account_id = key_chain.regular_account_id();
    wallet
        .storage_mut()
        .key_chain_mut()
        .add_imported_private_account(key_chain, chain_index, account);
    wallet.storage_mut().rewind_skipped_history();
    if let Err(e) = wallet.mark_foreign_private_account(account_id) {
        print_error(format!(
            "Failed to save leaf records after private import: {e}"
        ));
        return FfiOperationError::StorageError;
    }

    match wallet.store_persistent_data() {
        Ok(()) => FfiOperationError::Success,
        Err(e) => {
            print_error(format!("Failed to save wallet after private import: {e}"));
            FfiOperationError::StorageError
        }
    }
}
