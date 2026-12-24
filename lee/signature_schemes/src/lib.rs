//! LEE's signature schemes: key types, key derivation and verification.
//!
//! Built natively, where the sequencer verifies public signers, and in the signature program's
//! guest, so both verify with the same code.

use borsh::{BorshDeserialize, BorshSerialize};
use lee_core::signing_key::{RotationCount, SigningKeyState};
use sha2::{Digest as _, Sha256};
use thiserror::Error;
use zeroize::Zeroize as _;

pub mod schnorr;
pub mod wots;

const DS_KEY_SEED: &[u8; 32] =
    b"/LEE/v0.3/KeySeed/\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";
const DS_PRIVATE_KEY_SEED: &[u8; 32] = b"/LEE/v0.3/PrivateKeySeed/\x00\x00\x00\x00\x00\x00\x00";

pub const INITIAL_KEY_TYPE: KeyType = KeyType::Schnorr;

/// Append only.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, BorshSerialize, BorshDeserialize,
)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum KeyType {
    Schnorr = 0,
    Wots = 1,
}

impl KeyType {
    /// Whether an account may rotate to this type. Every type, until a scheme is blocked.
    #[must_use]
    pub const fn is_allowed_rotation_target(self) -> bool {
        true
    }
}

impl From<KeyType> for u8 {
    fn from(key_type: KeyType) -> Self {
        match key_type {
            KeyType::Schnorr => 0,
            KeyType::Wots => 1,
        }
    }
}

#[derive(Error, Debug, Clone, Copy, PartialEq, Eq)]
#[error("unknown key type {0}")]
pub struct UnknownKeyType(pub u8);

impl TryFrom<u8> for KeyType {
    type Error = UnknownKeyType;

    fn try_from(byte: u8) -> Result<Self, Self::Error> {
        match byte {
            0 => Ok(Self::Schnorr),
            1 => Ok(Self::Wots),
            other => Err(UnknownKeyType(other)),
        }
    }
}

#[derive(Error, Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthError {
    #[error("malformed authentication data")]
    Malformed,
    #[error("invalid signature")]
    InvalidSignature,
    #[error("revealed key does not give the account id")]
    AccountIdMismatch,
    #[error("the next key's type may not be rotated to")]
    DisallowedRotation,
    #[error("unknown key type")]
    UnknownKeyType,
}

/// The kind of account a secret derives keys for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecretDomain {
    Public,
    Private,
}

impl SecretDomain {
    const fn separator(self) -> &'static [u8; 32] {
        match self {
            Self::Public => DS_KEY_SEED,
            Self::Private => DS_PRIVATE_KEY_SEED,
        }
    }
}

/// Verifies `auth_data` against `current` over `digest`.
pub fn verify(
    current: &SigningKeyState,
    digest: &[u8; 32],
    auth_data: &[u8],
) -> Result<(), AuthError> {
    match KeyType::try_from(current.key_type).map_err(|_err| AuthError::UnknownKeyType)? {
        KeyType::Schnorr => {
            let auth =
                schnorr::AuthData::try_from(auth_data).map_err(|_err| AuthError::Malformed)?;
            schnorr::verify(&current.key_commitment, digest, &auth)
        }
        KeyType::Wots => wots::verify(&current.key_commitment, digest, auth_data),
    }
}

/// Whether `auth_data` is well-formed authentication data for `key_type`.
#[must_use]
pub fn is_auth_data(key_type: u8, auth_data: &[u8]) -> bool {
    match KeyType::try_from(key_type) {
        Ok(KeyType::Schnorr) => schnorr::is_auth_data(auth_data),
        Ok(KeyType::Wots) => wots::is_auth_data(auth_data),
        Err(_) => false,
    }
}

/// Whether an account may rotate to a key of type `key_type`.
#[must_use]
pub fn is_allowed_rotation_target(key_type: u8) -> bool {
    KeyType::try_from(key_type).is_ok_and(KeyType::is_allowed_rotation_target)
}

/// Per-count seed for one key type: `Sha256(domain separator || secret || key_type byte ||
/// rotation_count as u128 LE)`.
#[must_use]
pub fn key_seed(
    domain: SecretDomain,
    secret: &[u8; 32],
    key_type: KeyType,
    rotation_count: RotationCount,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(domain.separator());
    hasher.update(secret);
    hasher.update([u8::from(key_type)]);
    hasher.update(rotation_count.0.to_le_bytes());
    hasher.finalize().into()
}

/// The key state of the `key_type` key at `rotation_count`.
#[must_use]
pub fn key_state(
    domain: SecretDomain,
    secret: &[u8; 32],
    key_type: KeyType,
    rotation_count: RotationCount,
) -> SigningKeyState {
    let mut seed = key_seed(domain, secret, key_type, rotation_count);
    let state = match key_type {
        KeyType::Schnorr => schnorr::key_state(&schnorr::public_key(&schnorr::secret_key(&seed))),
        KeyType::Wots => wots::key_state(&wots::Tree::from_seed(&seed).public_key()),
    };
    seed.zeroize();
    state
}

/// The key an account starts with.
#[must_use]
pub fn initial_key(domain: SecretDomain, secret: &[u8; 32]) -> SigningKeyState {
    key_state(domain, secret, INITIAL_KEY_TYPE, RotationCount(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_type_round_trips_through_its_byte() {
        for (key_type, byte) in [(KeyType::Schnorr, 0), (KeyType::Wots, 1)] {
            assert_eq!(u8::from(key_type), byte);
            assert_eq!(KeyType::try_from(byte), Ok(key_type));
            assert_eq!(borsh::to_vec(&key_type).unwrap(), [byte]);
        }
        assert_eq!(KeyType::try_from(2), Err(UnknownKeyType(2)));
    }

    #[test]
    fn an_unknown_key_type_fails_verification() {
        let current = SigningKeyState {
            key_type: 7,
            key_commitment: [0; 32],
        };
        assert_eq!(
            verify(&current, &[1; 32], &[0; 96]),
            Err(AuthError::UnknownKeyType)
        );
        assert!(!is_auth_data(7, &[0; 96]));
        assert!(!is_allowed_rotation_target(7));
        assert!(is_allowed_rotation_target(KeyType::Schnorr.into()));
    }

    #[test]
    fn verify_dispatches_to_the_key_type() {
        let sk = schnorr::secret_key(&[3; 32]);
        let pk = schnorr::public_key(&sk);
        let digest = [1; 32];
        let auth = schnorr::auth_data(&pk, &schnorr::sign(&sk, &digest, [0; 32]));
        let current = schnorr::key_state(&pk);
        assert_eq!(verify(&current, &digest, &auth), Ok(()));
        assert_eq!(
            verify(&current, &digest, &auth[..95]),
            Err(AuthError::Malformed)
        );

        let tree = wots::Tree::from_seed(&[3; 32]);
        let wots_auth = tree.sign(0, &digest);
        let wots_current = wots::key_state(&tree.public_key());
        assert_eq!(verify(&wots_current, &digest, &wots_auth), Ok(()));
        assert!(is_auth_data(KeyType::Wots.into(), &wots_auth));
        assert!(!is_auth_data(KeyType::Schnorr.into(), &wots_auth));
    }

    #[test]
    fn key_state_derives_the_wots_tree_at_its_seed() {
        let seed = key_seed(
            SecretDomain::Private,
            &[5; 32],
            KeyType::Wots,
            RotationCount(1),
        );
        assert_eq!(
            key_state(
                SecretDomain::Private,
                &[5; 32],
                KeyType::Wots,
                RotationCount(1)
            ),
            wots::key_state(&wots::Tree::from_seed(&seed).public_key())
        );
    }

    #[test]
    fn key_state_derives_the_schnorr_key_at_its_seed() {
        let state = |count| key_state(SecretDomain::Public, &[5; 32], KeyType::Schnorr, count);
        let seed = key_seed(
            SecretDomain::Public,
            &[5; 32],
            KeyType::Schnorr,
            RotationCount(2),
        );
        assert_eq!(
            state(RotationCount(2)),
            schnorr::key_state(&schnorr::public_key(&schnorr::secret_key(&seed)))
        );
        assert_ne!(state(RotationCount(2)), state(RotationCount(3)));
    }

    #[test]
    fn private_and_public_seeds_differ_for_equal_bytes() {
        let seed = |domain| key_seed(domain, &[5; 32], KeyType::Schnorr, RotationCount(0));
        assert_ne!(seed(SecretDomain::Public), seed(SecretDomain::Private));
        assert_ne!(
            initial_key(SecretDomain::Public, &[5; 32]),
            initial_key(SecretDomain::Private, &[5; 32])
        );
    }
}
