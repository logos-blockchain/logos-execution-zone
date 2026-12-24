use lee_core::{
    account::AccountId,
    signing_key::{KeyCommitment, SigningKeyState},
};
use signature_schemes::{AuthError, KeyType};
use thiserror::Error;

/// Length of the initial key state that prefixes a nonce-0 entry's authentication data.
const INITIAL_KEY_LEN: usize = 33;

#[derive(Error, Debug, Clone, Copy, PartialEq, Eq)]
#[error("invalid signature")]
pub struct SignatureError;

/// A signature scheme: keys, signing and verification.
pub trait SignatureScheme {
    type PublicKey;
    type SecretKey;
    type Signature;

    /// Deterministic key generation from a 32-byte seed. Used only on the signer's side
    /// (wallet, tests), so keys are re-derived rather than stored.
    fn keygen(seed: &[u8; 32]) -> (Self::SecretKey, Self::PublicKey);

    fn sign(sk: &Self::SecretKey, message: &[u8; 32]) -> Self::Signature;

    fn verify(
        pk: &Self::PublicKey,
        message: &[u8; 32],
        sig: &Self::Signature,
    ) -> Result<(), SignatureError>;
}

/// LEE's commitment policy for a signature scheme.
pub trait KeyScheme: SignatureScheme {
    const TYPE: KeyType;
    /// This scheme's authentication data: a fixed-size byte array.
    type AuthData: AsRef<[u8]> + for<'bytes> TryFrom<&'bytes [u8]>;

    /// The key's 32-byte commitment, as stored in the account and covered by signatures.
    fn commit(pk: &Self::PublicKey) -> KeyCommitment;

    /// The `SigningKeyState` for `pk`: what an account stores as its key, and what a witness
    /// commits as a signer's next key.
    fn key_state(pk: &Self::PublicKey) -> SigningKeyState {
        SigningKeyState {
            key_type: Self::TYPE.into(),
            key_commitment: Self::commit(pk),
        }
    }

    /// The witness bytes for a signature.
    fn auth_data(pk: &Self::PublicKey, sig: &Self::Signature) -> Self::AuthData;
}

/// The account's current key, and the authentication data to check against it: its stored key
/// or, at nonce 0, the initial key prefixing `auth_data`, which must give the account id.
pub fn current_key(
    stored: Option<SigningKeyState>,
    account_id: AccountId,
    auth_data: &[u8],
) -> Result<(SigningKeyState, &[u8]), AuthError> {
    if let Some(stored) = stored {
        return Ok((stored, auth_data));
    }
    let (prefix, rest) = auth_data
        .split_at_checked(INITIAL_KEY_LEN)
        .ok_or(AuthError::Malformed)?;
    let initial: SigningKeyState =
        borsh::from_slice(prefix).map_err(|_err| AuthError::Malformed)?;
    if AccountId::for_initial_key(&initial) != account_id {
        return Err(AuthError::AccountIdMismatch);
    }
    Ok((initial, rest))
}

/// Whether `auth_data` could authenticate `account_id` on some head: as a key type's
/// authentication data, or after an initial key giving the account id.
#[must_use]
pub fn is_well_formed(account_id: AccountId, auth_data: &[u8]) -> bool {
    [KeyType::Schnorr, KeyType::Wots]
        .into_iter()
        .any(|key_type| signature_schemes::is_auth_data(key_type.into(), auth_data))
        || current_key(None, account_id, auth_data)
            .is_ok_and(|(initial, rest)| signature_schemes::is_auth_data(initial.key_type, rest))
}

/// Authenticates one signer against its current key; returns the signer's next key.
pub fn authenticate(
    current: &SigningKeyState,
    message_with_keys: &[u8; 32],
    auth_data: &[u8],
    next: &SigningKeyState,
) -> Result<SigningKeyState, AuthError> {
    // As in `program::handle_message`: the policy is a parameter for tests.
    authenticate_with(
        current,
        message_with_keys,
        auth_data,
        next,
        KeyType::is_allowed_rotation_target,
    )
}

fn authenticate_with(
    current: &SigningKeyState,
    message_with_keys: &[u8; 32],
    auth_data: &[u8],
    next: &SigningKeyState,
    is_allowed: impl Fn(KeyType) -> bool,
) -> Result<SigningKeyState, AuthError> {
    if !KeyType::try_from(next.key_type).is_ok_and(is_allowed) {
        return Err(AuthError::DisallowedRotation);
    }
    signature_schemes::verify(current, message_with_keys, auth_data)?;
    Ok(*next)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        PublicKey,
        signature::{Schnorr, SchnorrAuthData, Wots},
    };

    fn signed(seed: u8, message: &[u8; 32]) -> (PublicKey, SchnorrAuthData) {
        let (sk, pk) = Schnorr::keygen(&[seed; 32]);
        let auth = Schnorr::auth_data(&pk, &Schnorr::sign(&sk, message));
        (pk, auth)
    }

    /// A Schnorr initial key, and a nonce-0 entry's authentication data: the key, then the
    /// scheme's authentication data.
    fn initial(seed: u8, message: &[u8; 32]) -> (SigningKeyState, Vec<u8>) {
        let (pk, auth) = signed(seed, message);
        let key = Schnorr::key_state(&pk);
        let auth_data = [borsh::to_vec(&key).unwrap(), auth.to_vec()].concat();
        (key, auth_data)
    }

    #[test]
    fn current_key_returns_stored_key() {
        let stored = SigningKeyState {
            key_type: KeyType::Schnorr.into(),
            key_commitment: [0; 32],
        };
        assert_eq!(
            current_key(Some(stored), AccountId::new([1; 32]), &[7]),
            Ok((stored, &[7][..]))
        );
    }

    #[test]
    fn current_key_takes_the_initial_key_giving_the_account_id_at_nonce_zero() {
        let (key, auth_data) = initial(0, &[1; 32]);
        let account_id = AccountId::for_initial_key(&key);
        assert_eq!(
            current_key(None, account_id, &auth_data),
            Ok((key, &auth_data[INITIAL_KEY_LEN..]))
        );
    }

    #[test]
    fn current_key_rejects_an_initial_key_not_giving_the_account_id() {
        let (_key, auth_data) = initial(0, &[1; 32]);
        assert_eq!(
            current_key(None, AccountId::new([2; 32]), &auth_data),
            Err(AuthError::AccountIdMismatch)
        );
    }

    #[test]
    fn current_key_rejects_a_missing_initial_key() {
        let (key, auth_data) = initial(0, &[1; 32]);
        let account_id = AccountId::for_initial_key(&key);
        for malformed in [&auth_data[..INITIAL_KEY_LEN - 1], &[][..]] {
            assert_eq!(
                current_key(None, account_id, malformed),
                Err(AuthError::Malformed)
            );
        }
    }

    #[test]
    fn current_key_rejects_an_initial_key_of_another_type() {
        let (key, auth_data) = initial(0, &[1; 32]);
        let account_id = AccountId::for_initial_key(&key);
        let mut other_type = auth_data;
        other_type[0] = 2;
        assert_eq!(
            current_key(None, account_id, &other_type),
            Err(AuthError::AccountIdMismatch)
        );
    }

    #[test]
    fn authenticate_returns_next_key() {
        let message = [1; 32];
        let (pk, auth) = signed(0, &message);
        let next = Schnorr::key_state(&Schnorr::keygen(&[2; 32]).1);
        assert_eq!(
            authenticate(&Schnorr::key_state(&pk), &message, &auth, &next),
            Ok(next)
        );
    }

    #[test]
    fn authenticate_checks_an_initial_key_against_the_rest_of_its_auth_data() {
        let message = [1; 32];
        let (key, auth_data) = initial(0, &message);
        let rest = &auth_data[INITIAL_KEY_LEN..];
        assert_eq!(authenticate(&key, &message, rest, &key), Ok(key));
        assert_eq!(
            authenticate(&key, &[2; 32], rest, &key),
            Err(AuthError::InvalidSignature)
        );
    }

    #[test]
    fn authenticate_rejects_witness_of_wrong_length_before_verification() {
        let message = [1; 32];
        let (pk, auth) = signed(0, &message);
        let current = Schnorr::key_state(&pk);
        let longer = [&auth[..], &[0]].concat();
        for witness in [&auth[..95], longer.as_slice()] {
            assert_eq!(
                authenticate(&current, &message, witness, &current),
                Err(AuthError::Malformed)
            );
        }
        let (key, auth_data) = initial(0, &message);
        assert_eq!(
            authenticate(&key, &message, &auth_data, &key),
            Err(AuthError::Malformed),
            "authentication data with the initial-key prefix still attached"
        );
    }

    #[test]
    fn a_witness_rotation_to_a_disallowed_type_is_refused() {
        let message = [1; 32];
        let (sk, pk) = Schnorr::keygen(&[3; 32]);
        let current = Schnorr::key_state(&pk);
        let auth = Schnorr::auth_data(&pk, &Schnorr::sign(&sk, &message));
        let next = SigningKeyState {
            key_type: KeyType::Schnorr.into(),
            key_commitment: [9; 32],
        };
        assert_eq!(
            authenticate_with(&current, &message, &auth, &next, |key_type| {
                key_type != KeyType::Schnorr
            }),
            Err(AuthError::DisallowedRotation)
        );
    }

    #[test]
    fn authenticate_dispatches_a_wots_key() {
        let message = [1; 32];
        let (sk, pk) = Wots::keygen(&[3; 32]);
        let current = Wots::key_state(&pk);
        let auth = Wots::sign(&sk, &message);
        let next = Schnorr::key_state(&Schnorr::keygen(&[2; 32]).1);
        assert_eq!(authenticate(&current, &message, &auth, &next), Ok(next));
        assert_eq!(
            authenticate(&current, &[2; 32], &auth, &next),
            Err(AuthError::InvalidSignature)
        );
        assert_eq!(
            authenticate(&current, &message, &auth[1..], &next),
            Err(AuthError::Malformed)
        );
        let (_pk, schnorr_auth) = signed(0, &message);
        assert_eq!(
            authenticate(&current, &message, &schnorr_auth, &next),
            Err(AuthError::Malformed),
            "Schnorr authentication data against a WOTS+ key"
        );
    }

    #[test]
    fn a_wots_initial_key_authenticates_at_nonce_zero() {
        let message = [1; 32];
        let (sk, pk) = Wots::keygen(&[3; 32]);
        let key = Wots::key_state(&pk);
        let account_id = AccountId::for_initial_key(&key);
        let auth_data = [
            borsh::to_vec(&key).unwrap(),
            Wots::sign(&sk, &message).to_vec(),
        ]
        .concat();
        assert!(is_well_formed(account_id, &auth_data));
        let (current, rest) = current_key(None, account_id, &auth_data).unwrap();
        assert_eq!(current, key);
        assert_eq!(authenticate(&current, &message, rest, &key), Ok(key));
    }

    #[test]
    fn wots_authentication_data_is_well_formed() {
        let (sk, _pk) = Wots::keygen(&[3; 32]);
        let auth = Wots::sign(&sk, &[1; 32]);
        assert!(is_well_formed(AccountId::new([1; 32]), &auth));
        assert!(!is_well_formed(AccountId::new([1; 32]), &auth[1..]));
    }
}
