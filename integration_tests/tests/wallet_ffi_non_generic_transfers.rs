#![expect(
    clippy::redundant_test_prefix,
    reason = "Otherwise names interfere with ffi bindings"
)]
#![expect(
    clippy::tests_outside_test_module,
    clippy::undocumented_unsafe_blocks,
    clippy::multiple_unsafe_ops_per_block,
    clippy::arithmetic_side_effects,
    reason = "We don't care about these in tests"
)]

use std::time::Duration;

use anyhow::Result;
use core_ffi::{
    error,
    primitives::types::{
        FfiBytes32, FfiPrivateAccountKeys, FfiSigningKeyState, account::FfiAccount,
    },
    wallet::{
        FfiTransferResult,
        fees::{FfiFeeKind, FfiFeeParams, FfiFeeState},
        lifecycle::FfiCreateWalletOutput,
    },
};
use integration_tests::{
    TIME_TO_WAIT_FOR_BLOCK_SECONDS,
    config::{INITIAL_PRIVATE_BALANCES_FOR_WALLET, private_fee},
    ffi_helpers::{sequencer as sequencer_ffi_helpers, wallet::*},
};
use lee::Account;
use wallet::DEFAULT_GAS_LIMIT;

#[test]
fn wallet_ffi_public_credit_creates_only_the_native_actor_state() -> Result<()> {
    let sequencer_ffi_helpers::JoiningSetup {
        ctx,
        node: _,
        ownership_id: _,
        sequencer_ffi: sequencer_ffi_res,
        sequencer_home,
    } = sequencer_ffi_helpers::joining_setup(true)?;

    tracing::info!(?sequencer_home, "Joining sequencer home");

    let home = tempfile::tempdir()?;
    let FfiCreateWalletOutput {
        wallet: wallet_ffi_handle,
        mnemonic: _,
    } = new_wallet_ffi_with_test_context_config(&ctx, home.path(), sequencer_ffi_res.value)?;

    // Create a new uninitialized public account
    let mut out_account_id = FfiBytes32::from_bytes([0; 32]);
    unsafe {
        wallet_ffi_create_account_public(wallet_ffi_handle, &raw mut out_account_id).unwrap();
    }

    let mut out_absent = FfiAccount::default();
    unsafe {
        assert_eq!(
            wallet_ffi_get_account_public(
                wallet_ffi_handle,
                &raw const out_account_id,
                &raw mut out_absent,
            ),
            error::FfiOperationError::AccountNotFound
        );
    }

    let from: FfiBytes32 = ctx.ctx().existing_public_accounts()[0].into();
    let amount: [u8; 16] = 100_u128.to_le_bytes();
    let mut credit_result = FfiTransferResult::default();
    unsafe {
        wallet_ffi_transfer_public(
            wallet_ffi_handle,
            &raw const from,
            &raw const out_account_id,
            &raw const amount,
            &raw mut credit_result,
        )
        .unwrap();
    }

    wait_for_inclusion(wallet_ffi_handle, &credit_result);

    let account: Account = unsafe {
        let mut out_account = FfiAccount::default();
        wallet_ffi_get_account_public(
            wallet_ffi_handle,
            &raw const out_account_id,
            &raw mut out_account,
        )
        .unwrap();
        (&out_account).try_into().unwrap()
    };
    assert_eq!(account.data, Account::funded(100).data);

    unsafe {
        wallet_ffi_free_transfer_result(&raw mut credit_result);
        wallet_ffi_destroy(wallet_ffi_handle);
    }

    // SAFETY: sequencer_ffi created by FFI, it is valid.
    unsafe {
        sequencer_ffi_helpers::sequencer_ffi_stop_sequencer(sequencer_ffi_res.value);
    }

    Ok(())
}

#[test]
fn wallet_ffi_public_transfer_to_an_account_the_wallet_does_not_own() -> Result<()> {
    let sequencer_ffi_helpers::JoiningSetup {
        ctx,
        node: _,
        ownership_id: _,
        sequencer_ffi: sequencer_ffi_res,
        sequencer_home,
    } = sequencer_ffi_helpers::joining_setup(true)?;

    tracing::info!(?sequencer_home, "Joining sequencer home");

    let from: FfiBytes32 = ctx.ctx().existing_public_accounts()[0].into();
    let read_account = |handle, account_id: &FfiBytes32| -> Account {
        let mut out_account = FfiAccount::default();
        unsafe {
            wallet_ffi_get_account_public(handle, account_id, &raw mut out_account).unwrap();
            (&out_account).try_into().unwrap()
        }
    };

    // The owner creates the recipient and funds it, so it exists on chain.
    let owner_home = tempfile::tempdir()?;
    let FfiCreateWalletOutput {
        wallet: owner,
        mnemonic: _,
    } = new_wallet_ffi_with_test_context_config(&ctx, owner_home.path(), sequencer_ffi_res.value)?;
    let mut to = FfiBytes32::from_bytes([0; 32]);
    let funded: [u8; 16] = 100_u128.to_le_bytes();
    let mut funding = FfiTransferResult::default();
    unsafe {
        wallet_ffi_create_account_public(owner, &raw mut to).unwrap();
        wallet_ffi_transfer_public(
            owner,
            &raw const from,
            &raw const to,
            &raw const funded,
            &raw mut funding,
        )
        .unwrap();
    }
    wait_for_inclusion(owner, &funding);

    // Another wallet, which holds no key for the recipient, sends to it.
    let sender_home = tempfile::tempdir()?;
    let FfiCreateWalletOutput {
        wallet: sender,
        mnemonic: _,
    } = new_wallet_ffi_with_test_context_config(&ctx, sender_home.path(), sequencer_ffi_res.value)?;
    let before = read_account(sender, &to);
    let amount: [u8; 16] = 50_u128.to_le_bytes();
    let mut transfer = FfiTransferResult::default();
    unsafe {
        wallet_ffi_transfer_public(
            sender,
            &raw const from,
            &raw const to,
            &raw const amount,
            &raw mut transfer,
        )
        .unwrap();
    }
    wait_for_inclusion(sender, &transfer);

    let after = read_account(sender, &to);
    assert_eq!(after.data, Account::funded(150).data);
    assert_eq!(after.nonce, before.nonce, "the recipient does not sign");

    unsafe {
        wallet_ffi_free_transfer_result(&raw mut funding);
        wallet_ffi_free_transfer_result(&raw mut transfer);
        wallet_ffi_destroy(owner);
        wallet_ffi_destroy(sender);
    }

    // SAFETY: sequencer_ffi created by FFI, it is valid.
    unsafe {
        sequencer_ffi_helpers::sequencer_ffi_stop_sequencer(sequencer_ffi_res.value);
    }

    Ok(())
}

#[test]
fn wallet_ffi_public_transfer_to_a_foreign_initial_key() -> Result<()> {
    let sequencer_ffi_helpers::JoiningSetup {
        ctx,
        node: _,
        ownership_id: _,
        sequencer_ffi: sequencer_ffi_res,
        sequencer_home,
    } = sequencer_ffi_helpers::joining_setup(true)?;

    tracing::info!(?sequencer_home, "Joining sequencer home");

    let owner_home = tempfile::tempdir()?;
    let FfiCreateWalletOutput {
        wallet: owner,
        mnemonic: _,
    } = new_wallet_ffi_with_test_context_config(&ctx, owner_home.path(), sequencer_ffi_res.value)?;

    let mut to = FfiBytes32::from_bytes([0; 32]);
    let mut initial_key = FfiSigningKeyState::default();
    unsafe {
        wallet_ffi_create_account_public(owner, &raw mut to).unwrap();
        wallet_ffi_get_public_account_initial_key(owner, &raw const to, &raw mut initial_key)
            .unwrap();
    }

    // The sender has no signing key for the newly created recipient.
    let sender_home = tempfile::tempdir()?;
    let FfiCreateWalletOutput {
        wallet: sender,
        mnemonic: _,
    } = new_wallet_ffi_with_test_context_config(&ctx, sender_home.path(), sequencer_ffi_res.value)?;

    let from: FfiBytes32 = ctx.ctx().existing_public_accounts()[0].into();
    let amount = 100_u128.to_le_bytes();
    let mut absent = FfiAccount::default();

    unsafe {
        assert_eq!(
            wallet_ffi_get_account_public(sender, &raw const to, &raw mut absent),
            error::FfiOperationError::AccountNotFound
        );
    }

    let before = ffi_balance(sender, &from, true);
    let mut preview = FfiTransferResult::default();

    unsafe {
        assert_eq!(
            wallet_ffi_transfer_public_with_initial_key(
                sender,
                &raw const from,
                std::ptr::null(),
                &raw const amount,
                &raw mut preview,
            ),
            error::FfiOperationError::NullPointer
        );

        assert_eq!(
            wallet_ffi_transfer_public(
                sender,
                &raw const from,
                std::ptr::null(),
                &raw const amount,
                &raw mut preview,
            ),
            error::FfiOperationError::NullPointer
        );

        wallet_ffi_set_dry_run(sender, true).unwrap();
        wallet_ffi_transfer_public_with_initial_key(
            sender,
            &raw const from,
            &raw const initial_key,
            &raw const amount,
            &raw mut preview,
        )
        .unwrap();
    }

    assert!(preview.success && preview.is_dry_run);
    assert!(preview.tx_hash.is_null());
    assert!(preview.dry_run.revert_reason.is_null());
    assert_eq!(preview.fee.kind, FfiFeeKind::Public);
    assert_eq!(preview.fee.public_fee.payer, from);
    assert_eq!(ffi_balance(sender, &from, true), before);

    unsafe {
        assert_eq!(
            wallet_ffi_get_account_public(sender, &raw const to, &raw mut absent),
            error::FfiOperationError::AccountNotFound
        );
        wallet_ffi_free_transfer_result(&raw mut preview);
        wallet_ffi_set_dry_run(sender, false).unwrap();
    }

    let mut transfer = FfiTransferResult::default();
    unsafe {
        wallet_ffi_transfer_public_with_initial_key(
            sender,
            &raw const from,
            &raw const initial_key,
            &raw const amount,
            &raw mut transfer,
        )
        .unwrap();
    }

    assert!(transfer.success && !transfer.is_dry_run);
    assert!(!transfer.tx_hash.is_null());
    wait_for_inclusion(sender, &transfer);

    let account: Account = unsafe {
        let mut out_account = FfiAccount::default();
        wallet_ffi_get_account_public(sender, &raw const to, &raw mut out_account).unwrap();
        let account = (&out_account).try_into().unwrap();
        wallet_ffi_free_account_data(&raw mut out_account);
        account
    };

    assert_eq!(account.data, Account::funded(100).data);

    // The same initial key remains usable after recipient admission.
    let mut second_transfer = FfiTransferResult::default();
    unsafe {
        wallet_ffi_transfer_public_with_initial_key(
            sender,
            &raw const from,
            &raw const initial_key,
            &raw const amount,
            &raw mut second_transfer,
        )
        .unwrap();
    }

    assert!(second_transfer.success && !second_transfer.is_dry_run);
    assert!(!second_transfer.tx_hash.is_null());
    wait_for_inclusion(sender, &second_transfer);

    let after: Account = unsafe {
        let mut out_account = FfiAccount::default();
        wallet_ffi_get_account_public(sender, &raw const to, &raw mut out_account).unwrap();
        let decoded_account = (&out_account).try_into().unwrap();
        wallet_ffi_free_account_data(&raw mut out_account);
        decoded_account
    };
    assert_eq!(after.data, Account::funded(200).data);
    assert_eq!(after.nonce, account.nonce, "the recipient does not sign");

    unsafe {
        wallet_ffi_free_transfer_result(&raw mut second_transfer);
        wallet_ffi_free_transfer_result(&raw mut transfer);
        wallet_ffi_destroy(owner);
        wallet_ffi_destroy(sender);
    }

    // SAFETY: sequencer_ffi created by FFI, it is valid.
    unsafe {
        sequencer_ffi_helpers::sequencer_ffi_stop_sequencer(sequencer_ffi_res.value);
    }

    Ok(())
}

#[test]
fn test_wallet_ffi_transfer_public() -> Result<()> {
    let sequencer_ffi_helpers::JoiningSetup {
        ctx,
        node: _,
        ownership_id: _,
        sequencer_ffi: sequencer_ffi_res,
        sequencer_home,
    } = sequencer_ffi_helpers::joining_setup(true)?;

    tracing::info!(?sequencer_home, "Joining sequencer home");

    let home = tempfile::tempdir()?;
    let FfiCreateWalletOutput {
        wallet: wallet_ffi_handle,
        mnemonic: _,
    } = new_wallet_ffi_with_test_context_config(&ctx, home.path(), sequencer_ffi_res.value)?;
    let from: FfiBytes32 = ctx.ctx().existing_public_accounts()[0].into();
    let to: FfiBytes32 = ctx.ctx().existing_public_accounts()[1].into();
    let amount: [u8; 16] = 100_u128.to_le_bytes();

    let from_before = ffi_balance(wallet_ffi_handle, &from, true);
    let to_before = ffi_balance(wallet_ffi_handle, &to, true);

    let mut transfer_result = FfiTransferResult::default();
    unsafe {
        wallet_ffi_transfer_public(
            wallet_ffi_handle,
            &raw const from,
            &raw const to,
            &raw const amount,
            &raw mut transfer_result,
        )
        .unwrap();
    }

    tracing::info!("Waiting for next block creation");
    std::thread::sleep(Duration::from_secs(TIME_TO_WAIT_FOR_BLOCK_SECONDS));

    let declared = transfer_result.fee;
    assert!(!transfer_result.is_dry_run);
    assert_eq!(declared.kind, FfiFeeKind::Public);
    assert_eq!(declared.public_fee.payer, from);
    // The gas limit is measured, well below the configured ceiling.
    assert!(declared.public_fee.gas_limit < DEFAULT_GAS_LIMIT);
    let declared_max_fee = u128::from(declared.public_fee.max_fee);

    // The sleep is barely longer than one block period, so on a loaded machine the
    // transfer may still be unconfirmed. Balances only move once the transaction is
    // in a block, so wait for it rather than reading a pre-transfer state.
    let hash_bytes = unsafe { transfer_result.tx_hash_bytes() };
    let mut is_included = false;

    unsafe {
        wallet_ffi_poll_transaction_status(wallet_ffi_handle, hash_bytes, &raw mut is_included)
            .unwrap();
    }

    assert!(is_included);

    let from_balance = ffi_balance(wallet_ffi_handle, &from, true);

    let to_balance = ffi_balance(wallet_ffi_handle, &to, true);

    // Charged public transfer: the recipient gains exactly the amount; the
    // sender pays the amount plus a fee bounded by the protocol ceiling.
    assert_eq!(
        to_balance,
        to_before + 100,
        "recipient gains exactly the transferred amount"
    );
    let fee = from_before
        .checked_sub(100)
        .and_then(|rest| rest.checked_sub(from_balance))
        .expect("sender must be debited at least the transferred amount");
    assert!(
        fee > 0 && fee <= declared_max_fee,
        "a charged transfer pays a positive fee within its cap {declared_max_fee}, got {fee}"
    );

    unsafe {
        wallet_ffi_destroy(wallet_ffi_handle);
    }

    // SAFETY: sequencer_ffi created by FFI, it is valid.
    unsafe {
        sequencer_ffi_helpers::sequencer_ffi_stop_sequencer(sequencer_ffi_res.value);
    }

    Ok(())
}

#[test]
fn test_wallet_ffi_transfer_shielded() -> Result<()> {
    let sequencer_ffi_helpers::JoiningSetup {
        ctx,
        node: _,
        ownership_id: _,
        sequencer_ffi: sequencer_ffi_res,
        sequencer_home,
    } = sequencer_ffi_helpers::joining_setup(true)?;

    tracing::info!(?sequencer_home, "Joining sequencer home");

    let home = tempfile::tempdir()?;
    let FfiCreateWalletOutput {
        wallet: wallet_ffi_handle,
        mnemonic: _,
    } = new_wallet_ffi_with_test_context_config(&ctx, home.path(), sequencer_ffi_res.value)?;
    let from: FfiBytes32 = ctx.ctx().existing_public_accounts()[0].into();
    let (to, to_keys) = unsafe {
        let mut out_keys = FfiPrivateAccountKeys::default();
        wallet_ffi_create_private_accounts_key(wallet_ffi_handle, &raw mut out_keys).unwrap();
        let account_id =
            lee::AccountId::for_regular_private_account(&out_keys.npk(), &out_keys.vpk().unwrap());
        let to: FfiBytes32 = account_id.into();
        (to, out_keys)
    };
    let amount: [u8; 16] = 100_u128.to_le_bytes();

    let from_before = ffi_balance(wallet_ffi_handle, &from, true);

    let mut transfer_result = FfiTransferResult::default();
    unsafe {
        wallet_ffi_transfer_shielded(
            wallet_ffi_handle,
            &raw const from,
            &raw const to_keys,
            &raw const amount,
            std::ptr::null(),
            &raw mut transfer_result,
        )
        .unwrap();
    }

    wait_for_inclusion(wallet_ffi_handle, &transfer_result);

    // Sync private account local storage with onchain encrypted state
    unsafe {
        let mut current_height = 0;
        wallet_ffi_get_current_block_height(wallet_ffi_handle, &raw mut current_height).unwrap();
        wallet_ffi_sync_to_block(wallet_ffi_handle, current_height).unwrap();
    };
    // Sent by keys, the credit is pending until the owner receives it.
    receive_pending(wallet_ffi_handle);

    let from_balance = ffi_balance(wallet_ffi_handle, &from, true);

    let to_balance = unsafe {
        let mut out_balance: [u8; 16] = [0; 16];
        let _result = wallet_ffi_get_balance(
            wallet_ffi_handle,
            &raw const to,
            false,
            &raw mut out_balance,
        );
        u128::from_le_bytes(out_balance)
    };

    // The fresh private recipient holds nothing, so a funded private account of the wallet pays
    // the in-proof fee and the public sender pays exactly the amount.
    assert_eq!(from_balance, from_before - 100);
    assert_eq!(to_balance, 100);

    unsafe {
        wallet_ffi_free_transfer_result(&raw mut transfer_result);
        wallet_ffi_destroy(wallet_ffi_handle);
    }

    // SAFETY: sequencer_ffi created by FFI, it is valid.
    unsafe {
        sequencer_ffi_helpers::sequencer_ffi_stop_sequencer(sequencer_ffi_res.value);
    }

    Ok(())
}

#[test]
fn test_wallet_ffi_transfer_deshielded() -> Result<()> {
    let sequencer_ffi_helpers::JoiningSetup {
        ctx,
        node: _,
        ownership_id: _,
        sequencer_ffi: sequencer_ffi_res,
        sequencer_home,
    } = sequencer_ffi_helpers::joining_setup(true)?;

    tracing::info!(?sequencer_home, "Joining sequencer home");

    let home = tempfile::tempdir()?;
    let FfiCreateWalletOutput {
        wallet: wallet_ffi_handle,
        mnemonic: _,
    } = new_wallet_ffi_with_test_context_config(&ctx, home.path(), sequencer_ffi_res.value)?;
    let from: FfiBytes32 = ctx.ctx().existing_private_accounts()[0].into();
    let to: FfiBytes32 = ctx.ctx().existing_public_accounts()[0].into();
    let amount: [u8; 16] = 100_u128.to_le_bytes();

    let to_before = ffi_balance(wallet_ffi_handle, &to, true);

    let mut transfer_result = FfiTransferResult::default();
    unsafe {
        wallet_ffi_transfer_deshielded(
            wallet_ffi_handle,
            &raw const from,
            &raw const to,
            &raw const amount,
            &raw mut transfer_result,
        )
    }
    .unwrap();

    // The sender pays the in-proof fee out of a reserve of at least the fee it is charged.
    let declared = transfer_result.fee;
    assert_eq!(declared.kind, FfiFeeKind::Private);
    assert_eq!(declared.private_fee.payer, from);
    let fee = u128::from(declared.private_fee.reserve);
    assert!(!declared.private_fee.has_refund_to);

    wait_for_inclusion(wallet_ffi_handle, &transfer_result);

    // Sync private account local storage with onchain encrypted state
    unsafe {
        let mut current_height = 0;
        wallet_ffi_get_current_block_height(wallet_ffi_handle, &raw mut current_height).unwrap();
        wallet_ffi_sync_to_block(wallet_ffi_handle, current_height).unwrap();
    }

    let from_balance = unsafe {
        let mut out_balance: [u8; 16] = [0; 16];
        let _result = wallet_ffi_get_balance(
            wallet_ffi_handle,
            &raw const from,
            false,
            &raw mut out_balance,
        );
        u128::from_le_bytes(out_balance)
    };

    let to_balance = unsafe {
        let mut out_balance: [u8; 16] = [0; 16];
        let _result =
            wallet_ffi_get_balance(wallet_ffi_handle, &raw const to, true, &raw mut out_balance);
        u128::from_le_bytes(out_balance)
    };

    // The private sender pays the amount and the in-proof fee; the public recipient gains the
    // amount.
    assert_eq!(
        from_balance,
        INITIAL_PRIVATE_BALANCES_FOR_WALLET[0] - 100 - fee
    );
    assert_eq!(to_balance, to_before + 100);

    unsafe {
        wallet_ffi_free_transfer_result(&raw mut transfer_result);
        wallet_ffi_destroy(wallet_ffi_handle);
    }

    // SAFETY: sequencer_ffi created by FFI, it is valid.
    unsafe {
        sequencer_ffi_helpers::sequencer_ffi_stop_sequencer(sequencer_ffi_res.value);
    }

    Ok(())
}

#[test]
fn test_wallet_ffi_transfer_private() -> Result<()> {
    let sequencer_ffi_helpers::JoiningSetup {
        ctx,
        node: _,
        ownership_id: _,
        sequencer_ffi: sequencer_ffi_res,
        sequencer_home,
    } = sequencer_ffi_helpers::joining_setup(true)?;

    tracing::info!(?sequencer_home, "Joining sequencer home");

    let home = tempfile::tempdir()?;
    let FfiCreateWalletOutput {
        wallet: wallet_ffi_handle,
        mnemonic: _,
    } = new_wallet_ffi_with_test_context_config(&ctx, home.path(), sequencer_ffi_res.value)?;

    let from: FfiBytes32 = ctx.ctx().existing_private_accounts()[0].into();
    let (to, to_keys) = unsafe {
        let mut out_keys = FfiPrivateAccountKeys::default();
        wallet_ffi_create_private_accounts_key(wallet_ffi_handle, &raw mut out_keys).unwrap();
        let account_id =
            lee::AccountId::for_regular_private_account(&out_keys.npk(), &out_keys.vpk().unwrap());
        let to: FfiBytes32 = account_id.into();
        (to, out_keys)
    };

    let amount: [u8; 16] = 100_u128.to_le_bytes();

    let mut transfer_result = FfiTransferResult::default();
    unsafe {
        wallet_ffi_transfer_private(
            wallet_ffi_handle,
            &raw const from,
            &raw const to_keys,
            &raw const amount,
            &raw mut transfer_result,
        )
        .unwrap();
    }

    wait_for_inclusion(wallet_ffi_handle, &transfer_result);

    // Sync private account local storage with onchain encrypted state
    unsafe {
        let mut current_height = 0;
        wallet_ffi_get_current_block_height(wallet_ffi_handle, &raw mut current_height).unwrap();
        wallet_ffi_sync_to_block(wallet_ffi_handle, current_height).unwrap();
    };
    // Sent by keys, the credit is pending until the owner receives it.
    let fee = u128::from(transfer_result.fee.private_fee.reserve);
    let receipt_fee = receive_pending(wallet_ffi_handle);

    let from_balance = unsafe {
        let mut out_balance: [u8; 16] = [0; 16];
        let _result = wallet_ffi_get_balance(
            wallet_ffi_handle,
            &raw const from,
            false,
            &raw mut out_balance,
        );
        u128::from_le_bytes(out_balance)
    };

    let to_balance = unsafe {
        let mut out_balance: [u8; 16] = [0; 16];
        let _result = wallet_ffi_get_balance(
            wallet_ffi_handle,
            &raw const to,
            false,
            &raw mut out_balance,
        );
        u128::from_le_bytes(out_balance)
    };

    // The recipient holds 100, below the fee, so the wallet pays its receipt from `from` too.
    assert_eq!(
        from_balance,
        INITIAL_PRIVATE_BALANCES_FOR_WALLET[0] - 100 - fee - receipt_fee
    );
    assert_eq!(to_balance, 100);

    unsafe {
        wallet_ffi_free_transfer_result(&raw mut transfer_result);
        wallet_ffi_destroy(wallet_ffi_handle);
    }

    // SAFETY: sequencer_ffi created by FFI, it is valid.
    unsafe {
        sequencer_ffi_helpers::sequencer_ffi_stop_sequencer(sequencer_ffi_res.value);
    }

    Ok(())
}

#[test]
fn test_wallet_ffi_deshielding_insufficient_fee_reserve() -> Result<()> {
    let sequencer_ffi_helpers::JoiningSetup {
        ctx,
        node: _,
        ownership_id: _,
        sequencer_ffi: sequencer_ffi_res,
        sequencer_home,
    } = sequencer_ffi_helpers::joining_setup(true)?;

    tracing::info!(?sequencer_home, "Joining sequencer home");
    let home = tempfile::tempdir()?;
    let FfiCreateWalletOutput {
        wallet: handle,
        mnemonic: _,
    } = new_wallet_ffi_with_test_context_config(&ctx, home.path(), sequencer_ffi_res.value)?;

    let from: FfiBytes32 = ctx.ctx().existing_private_accounts()[0].into();
    let to: FfiBytes32 = ctx.ctx().existing_public_accounts()[0].into();
    let amount = 100_u128.to_le_bytes();

    let from_before = ffi_balance(handle, &from, false);
    let to_before = ffi_balance(handle, &to, true);
    assert!(from_before > 100);

    unsafe {
        wallet_ffi_set_dry_run(handle, true).unwrap();
    }

    // Control: the same transfer succeeds in dry-run mode
    // with the default fee parameters.
    let mut control = FfiTransferResult::default();
    unsafe {
        wallet_ffi_transfer_deshielded(
            handle,
            &raw const from,
            &raw const to,
            &raw const amount,
            &raw mut control,
        )
        .unwrap();
    }
    assert!(control.success);
    assert!(control.is_dry_run);
    assert!(control.tx_hash.is_null());
    assert_eq!(control.fee.kind, FfiFeeKind::Private);

    unsafe {
        wallet_ffi_free_transfer_result(&raw mut control);
    }

    // The transfer itself is affordable, but no fixture
    // private account can cover this fee.
    let tip = u64::try_from(*INITIAL_PRIVATE_BALANCES_FOR_WALLET.iter().max().unwrap())? + 1;

    let params = FfiFeeParams {
        tip,
        ..FfiFeeParams::default()
    };

    let mut rejected = FfiTransferResult::default();

    let error_code = unsafe {
        wallet_ffi_set_fee_params(handle, &raw const params).unwrap();

        wallet_ffi_transfer_deshielded(
            handle,
            &raw const from,
            &raw const to,
            &raw const amount,
            &raw mut rejected,
        )
    };

    assert!(!rejected.success);
    assert!(rejected.tx_hash.is_null());

    unsafe {
        wallet_ffi_free_transfer_result(&raw mut rejected);
    }

    // Neither simulation should produce a balance change.
    std::thread::sleep(Duration::from_secs(TIME_TO_WAIT_FOR_BLOCK_SECONDS));

    unsafe {
        let mut height = 0;
        wallet_ffi_get_current_block_height(handle, &raw mut height).unwrap();
        wallet_ffi_sync_to_block(handle, height).unwrap();
    }

    assert_eq!(ffi_balance(handle, &from, false), from_before);
    assert_eq!(ffi_balance(handle, &to, true), to_before);

    unsafe {
        wallet_ffi_destroy(handle);
        sequencer_ffi_helpers::sequencer_ffi_stop_sequencer(sequencer_ffi_res.value);
    }

    assert_eq!(error_code, error::FfiOperationError::PayerCannotFund);

    Ok(())
}

#[test]
fn test_wallet_ffi_dry_runs_report_without_sending() -> Result<()> {
    let sequencer_ffi_helpers::JoiningSetup {
        ctx,
        node: _,
        ownership_id: _,
        sequencer_ffi: sequencer_ffi_res,
        sequencer_home,
    } = sequencer_ffi_helpers::joining_setup(true)?;

    tracing::info!(home = ?sequencer_home, "Joining sequencer home");

    let home = tempfile::tempdir()?;
    let FfiCreateWalletOutput {
        wallet: wallet_ffi_handle,
        mnemonic: _,
    } = new_wallet_ffi_with_test_context_config(&ctx, home.path(), sequencer_ffi_res.value)?;
    let public: FfiBytes32 = ctx.ctx().existing_public_accounts()[0].into();
    let other_public: FfiBytes32 = ctx.ctx().existing_public_accounts()[1].into();
    let private: FfiBytes32 = ctx.ctx().existing_private_accounts()[0].into();
    let amount: [u8; 16] = 100_u128.to_le_bytes();

    let mut fee_state = FfiFeeState::default();
    unsafe {
        wallet_ffi_get_fee_state(wallet_ffi_handle, &raw mut fee_state).unwrap();
        wallet_ffi_set_dry_run(wallet_ffi_handle, true).unwrap();
    }
    assert!(fee_state.base_fee_exec > 0 && fee_state.base_fee_stor > 0);

    let mut public_result = FfiTransferResult::default();
    unsafe {
        wallet_ffi_transfer_public(
            wallet_ffi_handle,
            &raw const public,
            &raw const other_public,
            &raw const amount,
            &raw mut public_result,
        )
        .unwrap();
    }
    assert!(public_result.success && public_result.tx_hash.is_null());
    let public_send = &public_result;
    assert!(public_send.is_dry_run);
    assert_eq!(public_send.fee.kind, FfiFeeKind::Public);
    assert_eq!(public_send.fee.public_fee.payer, public);
    // The test wallet prices no headroom, so the default cap is the reserve at head, and the
    // gas limit is the measured cycles plus the 25% margin.
    assert_eq!(
        public_send.fee.public_fee.gas_limit,
        (public_send.dry_run.cycles * 125).div_ceil(100)
    );
    assert_eq!(
        u128::from(public_send.fee.public_fee.max_fee),
        u128::from(public_send.dry_run.reserve_at_head)
    );
    assert!(public_send.dry_run.wire_bytes > 0);
    assert!(
        public_send.dry_run.revert_reason.is_null(),
        "a funded transfer applies"
    );
    assert_eq!(
        u128::from(public_send.dry_run.fee_at_head),
        u128::from(public_send.dry_run.cycles)
            * u128::from(public_send.dry_run.fee_state.base_fee_exec)
            + u128::from(public_send.dry_run.wire_bytes)
                * u128::from(public_send.dry_run.fee_state.base_fee_stor)
    );

    let mut private_result = FfiTransferResult::default();
    unsafe {
        wallet_ffi_transfer_deshielded(
            wallet_ffi_handle,
            &raw const private,
            &raw const public,
            &raw const amount,
            &raw mut private_result,
        )
        .unwrap();
    }
    assert!(private_result.success && private_result.tx_hash.is_null());
    let private_send = &private_result;
    assert!(private_send.is_dry_run);
    assert_eq!(private_send.fee.kind, FfiFeeKind::Private);
    assert_eq!(private_send.fee.private_fee.payer, private);
    // The test wallet prices no headroom, so the reserve is the fee at head.
    assert_eq!(private_send.dry_run.headroom_blocks, 0);
    assert_eq!(
        u128::from(private_send.fee.private_fee.reserve),
        u128::from(private_send.dry_run.fee_at_head)
    );
    assert!(
        u128::from(private_send.dry_run.fee_at_head) >= private_fee(fee_core::market::PROOF_BYTES)
    );

    // Fee params replace the defaults a send declares.
    let params = FfiFeeParams {
        has_gas_limit: true,
        gas_limit: 500_000,
        tip: 7,
        has_headroom_blocks: true,
        headroom_blocks: 2,
        ..FfiFeeParams::default()
    };
    let mut tuned_public_result = FfiTransferResult::default();
    let mut tuned_private_result = FfiTransferResult::default();
    unsafe {
        wallet_ffi_set_fee_params(wallet_ffi_handle, &raw const params).unwrap();
        wallet_ffi_transfer_public(
            wallet_ffi_handle,
            &raw const public,
            &raw const other_public,
            &raw const amount,
            &raw mut tuned_public_result,
        )
        .unwrap();
        wallet_ffi_transfer_deshielded(
            wallet_ffi_handle,
            &raw const private,
            &raw const public,
            &raw const amount,
            &raw mut tuned_private_result,
        )
        .unwrap();
    }
    let tuned_public = &tuned_public_result;
    let declared = tuned_public.fee.public_fee;
    assert_eq!(declared.gas_limit, 500_000);
    assert_eq!(declared.tip, 7);
    // The cap is the reserve at the base fees after the 2 headroom blocks of the steepest climb.
    let state = tuned_public.dry_run.fee_state;
    let climb = |base, max_gas, target, damping, lo, hi| {
        (0..2).fold(base, |fee, _| {
            fee_core::market::next_base_fee(fee, max_gas, target, damping, lo, hi)
        })
    };
    let exec_ceiling = climb(
        state.base_fee_exec,
        fee_core::market::MAX_GAS_EXEC,
        fee_core::market::TARGET_GAS_EXEC,
        fee_core::market::D_EXEC,
        fee_core::market::BASE_FEE_EXEC_MIN,
        fee_core::market::BASE_FEE_EXEC_MAX,
    );
    let stor_ceiling = climb(
        state.base_fee_stor,
        fee_core::market::MAX_GAS_STOR,
        fee_core::market::TARGET_GAS_STOR,
        fee_core::market::D_STOR,
        fee_core::market::BASE_FEE_STOR_MIN,
        fee_core::market::BASE_FEE_STOR_MAX,
    );
    assert_eq!(
        u128::from(declared.max_fee),
        500_000 * u128::from(exec_ceiling)
            + u128::from(tuned_public.dry_run.wire_bytes) * u128::from(stor_ceiling)
            + 7
    );
    // The sequencer admits a cap of at least the reserve, priced at the gas limit.
    assert_eq!(
        u128::from(tuned_public.dry_run.reserve_at_head),
        500_000 * u128::from(tuned_public.dry_run.fee_state.base_fee_exec)
            + u128::from(tuned_public.dry_run.wire_bytes)
                * u128::from(tuned_public.dry_run.fee_state.base_fee_stor)
            + 7
    );
    let tuned_private = &tuned_private_result.dry_run;
    assert_eq!(tuned_private.headroom_blocks, 2);
    assert!(u128::from(tuned_private.headroom_reserve) >= u128::from(tuned_private.fee_at_head));

    unsafe {
        wallet_ffi_free_transfer_result(&raw mut tuned_public_result);
        wallet_ffi_free_transfer_result(&raw mut tuned_private_result);
        wallet_ffi_free_transfer_result(&raw mut public_result);
        wallet_ffi_free_transfer_result(&raw mut private_result);
        wallet_ffi_destroy(wallet_ffi_handle);
    }

    // SAFETY: sequencer_ffi created by FFI, it is valid.
    unsafe {
        sequencer_ffi_helpers::sequencer_ffi_stop_sequencer(sequencer_ffi_res.value);
    }

    Ok(())
}

#[test]
fn test_wallet_ffi_refuses_a_public_send_whose_simulation_reverts() -> Result<()> {
    let sequencer_ffi_helpers::JoiningSetup {
        ctx,
        node: _,
        ownership_id: _,
        sequencer_ffi: sequencer_ffi_res,
        sequencer_home,
    } = sequencer_ffi_helpers::joining_setup(true)?;

    tracing::info!(home = ?sequencer_home, "Joining sequencer home");

    let home = tempfile::tempdir()?;
    let FfiCreateWalletOutput {
        wallet: wallet_ffi_handle,
        mnemonic: _,
    } = new_wallet_ffi_with_test_context_config(&ctx, home.path(), sequencer_ffi_res.value)?;
    let from: FfiBytes32 = ctx.ctx().existing_public_accounts()[0].into();
    let bedrock_account_pk = FfiBytes32::from_bytes([1; 32]);

    // A guest program call runs out of a 1000-cycle limit, and a failed action is charged its
    // whole limit.
    let params = FfiFeeParams {
        has_gas_limit: true,
        gas_limit: 1000,
        ..FfiFeeParams::default()
    };
    let mut result = FfiTransferResult::default();
    unsafe {
        wallet_ffi_set_fee_params(wallet_ffi_handle, &raw const params).unwrap();
        assert_eq!(
            wallet_ffi_bridge_withdraw(
                wallet_ffi_handle,
                &raw const from,
                100,
                &raw const bedrock_account_pk,
                &raw mut result,
            ),
            error::FfiOperationError::WouldRevert
        );
    }
    assert!(!result.success && result.tx_hash.is_null());

    unsafe {
        wallet_ffi_free_transfer_result(&raw mut result);
        wallet_ffi_destroy(wallet_ffi_handle);
    }

    // SAFETY: sequencer_ffi created by FFI, it is valid.
    unsafe {
        sequencer_ffi_helpers::sequencer_ffi_stop_sequencer(sequencer_ffi_res.value);
    }

    Ok(())
}
