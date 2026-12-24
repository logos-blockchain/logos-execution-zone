//! A tree of WOTS+ one-time keys in direct mode: the account stores the tree's public key
//! `PK.seed || root` as is, and the authentication data is the signature alone.

use lee_core::signing_key::{KeyCommitment, SigningKeyState};

pub use self::tree::{AUTH_LEN, LEAVES, PUBLIC_KEY_LEN, Tree};
use crate::{AuthError, KeyType};

mod tree;

pub type PublicKey = [u8; PUBLIC_KEY_LEN];

/// Leaf index, randomizer, chain values and authentication path.
pub type AuthData = [u8; AUTH_LEN];

#[must_use]
pub const fn commit(pk: &PublicKey) -> KeyCommitment {
    *pk
}

#[must_use]
pub fn key_state(pk: &PublicKey) -> SigningKeyState {
    SigningKeyState {
        key_type: KeyType::Wots.into(),
        key_commitment: commit(pk),
    }
}

#[must_use]
pub const fn is_auth_data(auth_data: &[u8]) -> bool {
    tree::precheck(auth_data).is_ok()
}

/// Verifies the signature over `digest` under the public key `commitment`.
pub fn verify(
    commitment: &KeyCommitment,
    digest: &[u8; 32],
    auth_data: &[u8],
) -> Result<(), AuthError> {
    tree::verify(commitment, digest, auth_data).map_err(|err| match err {
        tree::Error::Malformed => AuthError::Malformed,
        tree::Error::InvalidSignature => AuthError::InvalidSignature,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signed(leaf: u8, digest: &[u8; 32]) -> (PublicKey, AuthData) {
        let tree = Tree::from_seed(&[7; 32]);
        (tree.public_key(), tree.sign(leaf, digest))
    }

    #[test]
    fn wots_signs_and_verifies_with_every_leaf() {
        let digest = [1; 32];
        for leaf in 0..LEAVES {
            let (pk, auth) = signed(leaf, &digest);
            assert_eq!(auth[0], leaf);
            assert_eq!(verify(&commit(&pk), &digest, &auth), Ok(()));
        }
    }

    #[test]
    fn wots_rejects_another_digest() {
        let (pk, auth) = signed(0, &[1; 32]);
        assert_eq!(
            verify(&commit(&pk), &[2; 32], &auth),
            Err(AuthError::InvalidSignature)
        );
    }

    #[test]
    fn wots_rejects_a_flipped_chain_value() {
        let digest = [1; 32];
        let (pk, mut auth) = signed(1, &digest);
        auth[100] ^= 1;
        assert_eq!(
            verify(&commit(&pk), &digest, &auth),
            Err(AuthError::InvalidSignature)
        );
    }

    #[test]
    fn wots_rejects_a_leaf_index_out_of_range() {
        let digest = [1; 32];
        let (pk, mut auth) = signed(0, &digest);
        auth[0] = LEAVES;
        assert!(!is_auth_data(&auth));
        assert_eq!(
            verify(&commit(&pk), &digest, &auth),
            Err(AuthError::Malformed)
        );
    }

    #[test]
    fn wots_signing_is_deterministic() {
        assert_eq!(signed(2, &[1; 32]), signed(2, &[1; 32]));
    }

    #[test]
    fn key_state_stores_the_public_key() {
        let (pk, _) = signed(0, &[1; 32]);
        assert_eq!(
            key_state(&pk),
            SigningKeyState {
                key_type: 1,
                key_commitment: pk,
            }
        );
    }
}
