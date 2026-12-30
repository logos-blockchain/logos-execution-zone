//! Signing a public transaction message the caller built.

use lee::{
    AccountId,
    public_transaction::{Message, WitnessEntry, WitnessSet},
    signature::{PublicAccountSecret, Signer},
};
use lee_core::signing_key::KeyType;

use crate::{
    error::{FfiOperationError, print_error},
    primitives::types::{FfiBytes32, actor::FfiWitnessEntry},
    wallet::{block_on, lifecycle::get_wallet, types::WalletHandle},
};

/// Why a message is not signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    /// The bytes are not exactly the borsh encoding of a public transaction message.
    NotAMessage,
    /// The account is not the message's only signer.
    NotTheOnlySigner,
}

/// The witness entry `secret` writes for the public transaction message `bytes`.
///
/// `bytes` must be the canonical borsh encoding of a [`Message`] whose only signer is
/// `account_id`. The entry signs with the account's key of type `key_type` at the nonce the
/// message names, rotates to a Schnorr key, as the wallet's own transactions do, and binds the
/// signature to `zone`.
fn witness_entry(
    secret: &PublicAccountSecret,
    account_id: AccountId,
    key_type: KeyType,
    zone: &[u8; 32],
    bytes: &[u8],
) -> Result<WitnessEntry, Refusal> {
    let message: Message = borsh::from_slice(bytes).map_err(|_err| Refusal::NotAMessage)?;
    if message.to_bytes() != bytes {
        return Err(Refusal::NotAMessage);
    }
    let mut nonces = message.nonces.iter();
    let (Some((&signer_id, &nonce)), None) = (nonces.next(), nonces.next()) else {
        return Err(Refusal::NotTheOnlySigner);
    };
    if signer_id != account_id {
        return Err(Refusal::NotTheOnlySigner);
    }
    let signer = Signer::new(secret, nonce, key_type, KeyType::Schnorr);
    if signer.account_id() != account_id {
        return Err(Refusal::NotTheOnlySigner);
    }
    WitnessSet::sign(&message, zone, &[signer])
        .into_raw_parts()
        .pop()
        .ok_or(Refusal::NotTheOnlySigner)
}

/// Sign a public transaction message with a public account this wallet holds.
///
/// For a caller that builds its own public transaction and keeps the account's secret in this
/// wallet. `message` is the borsh encoding of a `lee::public_transaction::Message` whose only
/// signer is `account_id`. The wallet decodes it, signs with the account's key at the nonce the
/// message names, rotates to the next key, and binds the signature to the zone it signs its own
/// transactions for (its configured `zone_id`, else the sequencer's). It writes the account's
/// witness entry; it does not build, submit or record a transaction.
///
/// The caller assembles the transaction from the same message bytes and the entry:
/// `PublicTransaction::new(message, WitnessSet::from_raw_parts(vec![entry]))`.
///
/// # Parameters
/// - `handle`: Valid wallet handle
/// - `account_id`: The public account that signs
/// - `message`: Pointer to the message's borsh bytes
/// - `message_len`: Their length
/// - `out_entry`: Output pointer for the witness entry
///
/// # Returns
/// - `Success` on successful signing
/// - `KeyNotFound` if the account's key is not in this wallet
/// - `SerializationError` if the bytes are not exactly a public transaction message
/// - `InvalidArgument` if the account is not the message's only signer
/// - `NetworkError` if the wallet cannot learn its zone or the account's key type
/// - Error code on other failures
///
/// # Memory
/// The entry's `auth_data` must be freed with `wallet_ffi_free_witness_entry`.
///
/// # Safety
/// - `handle` must be a valid wallet handle from `wallet_ffi_create_new` or `wallet_ffi_open`
/// - `account_id` must be a valid pointer to a `FfiBytes32` struct
/// - `message` must point to `message_len` readable bytes
/// - `out_entry` must be a valid pointer to a `FfiWitnessEntry` struct
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wallet_ffi_sign_public_transaction_message(
    handle: *mut WalletHandle,
    account_id: *const FfiBytes32,
    message: *const u8,
    message_len: usize,
    out_entry: *mut FfiWitnessEntry,
) -> FfiOperationError {
    let wrapper = match get_wallet(handle) {
        Ok(w) => w,
        Err(e) => return e,
    };

    if account_id.is_null() || message.is_null() || out_entry.is_null() {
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
    let Some(secret) = wallet.storage().key_chain().pub_account_secret(account_id) else {
        print_error("Public account key not found in wallet");
        return FfiOperationError::KeyNotFound;
    };

    let zone = match block_on(wallet.zone()) {
        Ok(zone) => zone,
        Err(e) => {
            print_error(format!("Failed to get the zone: {e}"));
            return FfiOperationError::NetworkError;
        }
    };
    let key_type = match block_on(wallet.current_key_type(account_id)) {
        Ok(key_type) => key_type,
        Err(e) => {
            print_error(format!("Failed to get the account's key type: {e}"));
            return FfiOperationError::NetworkError;
        }
    };

    let bytes = unsafe { std::slice::from_raw_parts(message, message_len) };
    match witness_entry(secret, account_id, key_type, &zone, bytes) {
        Ok(entry) => {
            unsafe {
                out_entry.write(entry.into());
            }
            FfiOperationError::Success
        }
        Err(Refusal::NotAMessage) => {
            print_error("The bytes are not a public transaction message");
            FfiOperationError::SerializationError
        }
        Err(Refusal::NotTheOnlySigner) => {
            print_error("The account is not the message's only signer");
            FfiOperationError::InvalidArgument
        }
    }
}

/// Free the authentication data of a witness entry written by
/// `wallet_ffi_sign_public_transaction_message`.
///
/// # Safety
/// The entry must be either null or a valid entry written by that function, freed once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wallet_ffi_free_witness_entry(entry: *mut FfiWitnessEntry) {
    if entry.is_null() {
        return;
    }

    let auth_data = std::mem::take(unsafe { &mut (*entry).auth_data });
    drop(Vec::<u8>::from(auth_data));
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use lee::{
        Account, FeeDeclaration, PublicTransaction, V03State, ValidatedStateDiff,
        signature::{authenticate, key_state, public_account_id},
    };
    use lee_core::{
        account::{Actor, Nonce},
        execution_state::Authority,
        native_token,
    };

    use super::*;

    const ZONE: [u8; 32] = [0x5A; 32];

    fn secret(tag: u8) -> PublicAccountSecret {
        PublicAccountSecret::new([tag; 32])
    }

    fn transfer(from: AccountId, nonce: u128, to: AccountId) -> Message {
        Message::try_new(
            Actor::native_balance(from),
            [
                (Actor::native_balance(from), Authority::Signer),
                (Actor::native_balance(to), Authority::None),
            ],
            BTreeMap::from([(from, Nonce(nonce))]),
            native_token::Message::Transfer { to, amount: 7 },
        )
        .unwrap()
    }

    fn state(zone: [u8; 32], accounts: [AccountId; 2]) -> V03State {
        V03State::new()
            .with_zone(zone)
            .with_public_accounts(accounts.map(|id| (id, Account::funded(100))))
    }

    fn sign(
        secret: &PublicAccountSecret,
        account_id: AccountId,
        bytes: &[u8],
    ) -> Result<WitnessEntry, Refusal> {
        witness_entry(secret, account_id, KeyType::Schnorr, &ZONE, bytes)
    }

    #[test]
    fn the_entry_authorizes_the_message_at_successive_nonces() {
        let (alice, bob) = (secret(1), secret(2));
        let (alice_id, bob_id) = (public_account_id(&alice), public_account_id(&bob));
        let mut state = state(ZONE, [alice_id, bob_id]);

        // At nonce 0 the entry also carries the initial key; at nonce 1 it signs with the key
        // the first transaction rotated to.
        for nonce in [0, 1] {
            let message = transfer(alice_id, nonce, bob_id);
            let entry = sign(&alice, alice_id, &message.to_bytes()).unwrap();
            assert_eq!(
                entry.next,
                Signer::new(&alice, Nonce(nonce), KeyType::Schnorr, KeyType::Schnorr).next()
            );

            let tx = PublicTransaction::new(message, WitnessSet::from_raw_parts(vec![entry]));
            state.transition_from_public_transaction(&tx, 1, 0).unwrap();
        }
        assert_eq!(
            state.get_account_by_id(bob_id).data.native_balance(),
            Ok(114)
        );
    }

    #[test]
    fn the_entry_signs_with_the_key_at_the_messages_nonce() {
        let alice = secret(1);
        let alice_id = public_account_id(&alice);
        let message = transfer(alice_id, 3, AccountId::new([9; 32]));
        let entry = sign(&alice, alice_id, &message.to_bytes()).unwrap();

        assert_eq!(entry.next, key_state(&alice, KeyType::Schnorr, Nonce(4)));
        assert_eq!(
            authenticate(
                &key_state(&alice, KeyType::Schnorr, Nonce(3)),
                &message.message_with_keys(&ZONE, &[entry.next]),
                &entry.auth_data,
                &entry.next,
            ),
            Ok(entry.next)
        );
    }

    #[test]
    fn bytes_that_are_not_exactly_a_message_are_refused() {
        let alice = secret(1);
        let alice_id = public_account_id(&alice);
        let bytes = transfer(alice_id, 0, AccountId::new([9; 32])).to_bytes();
        let mut trailing = bytes.clone();
        trailing.push(0);

        for refused in [&[0_u8; 32][..], &bytes[..bytes.len() - 1], &trailing] {
            assert_eq!(sign(&alice, alice_id, refused), Err(Refusal::NotAMessage));
        }
    }

    #[test]
    fn a_message_with_another_or_a_second_signer_is_refused() {
        let (alice, bob) = (secret(1), secret(2));
        let (alice_id, bob_id) = (public_account_id(&alice), public_account_id(&bob));

        // Bob's message, asked of Alice's key.
        let bobs = transfer(bob_id, 0, alice_id).to_bytes();
        assert_eq!(
            sign(&alice, alice_id, &bobs),
            Err(Refusal::NotTheOnlySigner)
        );
        // Alice's secret, asked for an account it does not hold.
        assert_eq!(sign(&alice, bob_id, &bobs), Err(Refusal::NotTheOnlySigner));
        // Two signers: the signed value would cover a next key this wallet does not know.
        let mut both = transfer(alice_id, 0, bob_id);
        both.nonces.insert(bob_id, Nonce(0));
        both.public_context.authorized_accounts.insert(bob_id);
        assert_eq!(
            sign(&alice, alice_id, &both.to_bytes()),
            Err(Refusal::NotTheOnlySigner)
        );
    }

    #[test]
    fn the_fee_declaration_is_signed() {
        let alice = secret(1);
        let alice_id = public_account_id(&alice);
        let mut message = transfer(alice_id, 1, AccountId::new([9; 32]));
        let unpaid = sign(&alice, alice_id, &message.to_bytes()).unwrap();
        message.fee = Some(FeeDeclaration::new(alice_id, 1_000, 0, 10_000));

        // The entry for the message without a fee does not authenticate it with one.
        assert!(
            authenticate(
                &key_state(&alice, KeyType::Schnorr, Nonce(1)),
                &message.message_with_keys(&ZONE, &[unpaid.next]),
                &unpaid.auth_data,
                &unpaid.next,
            )
            .is_err()
        );
    }

    #[test]
    fn the_entry_is_bound_to_its_zone() {
        let (alice, bob) = (secret(1), secret(2));
        let (alice_id, bob_id) = (public_account_id(&alice), public_account_id(&bob));
        let message = transfer(alice_id, 0, bob_id);
        let entry = sign(&alice, alice_id, &message.to_bytes()).unwrap();
        let tx = PublicTransaction::new(message, WitnessSet::from_raw_parts(vec![entry]));

        assert!(
            ValidatedStateDiff::from_public_transaction(
                &tx,
                &state([0xA5; 32], [alice_id, bob_id]),
                1,
                0
            )
            .is_err()
        );
    }

    #[test]
    fn freeing_an_entry_releases_its_auth_data() {
        let alice = secret(1);
        let alice_id = public_account_id(&alice);
        let entry = sign(
            &alice,
            alice_id,
            &transfer(alice_id, 0, AccountId::new([9; 32])).to_bytes(),
        )
        .unwrap();
        let mut entry = FfiWitnessEntry::from(entry);

        unsafe {
            wallet_ffi_free_witness_entry(&raw mut entry);
            wallet_ffi_free_witness_entry(std::ptr::null_mut());
        }
        assert_eq!(entry.auth_data.len, 0);
    }
}
