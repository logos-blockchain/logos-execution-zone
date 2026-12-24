use std::fmt;

use lee_core::signing_key::KeyCommitment;
use signature_schemes::{
    KeyType,
    wots::{self, Tree},
};

use super::{KeyScheme, SignatureError, SignatureScheme};

/// Leaves in each key's tree: the one-time keys an account may sign with under that key.
pub const WOTS_LEAVES: u8 = wots::LEAVES;

pub type WotsPublicKey = wots::PublicKey;

pub type WotsAuthData = wots::AuthData;

/// One leaf of one key's tree: a one-time signing key.
pub struct WotsSecretKey {
    tree: Tree,
    leaf: u8,
}

impl fmt::Debug for WotsSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WotsSecretKey")
            .field("leaf", &self.leaf)
            .finish_non_exhaustive()
    }
}

impl WotsSecretKey {
    /// The same tree's key at `leaf`.
    ///
    /// # Panics
    ///
    /// If `leaf` is not below [`WOTS_LEAVES`].
    #[must_use]
    pub fn with_leaf(mut self, leaf: u8) -> Self {
        assert!(leaf < WOTS_LEAVES, "leaf index out of range");
        self.leaf = leaf;
        self
    }
}

/// The host side of [`signature_schemes::wots`]: typed keys and leaf selection.
pub struct Wots;

impl SignatureScheme for Wots {
    type PublicKey = WotsPublicKey;
    type SecretKey = WotsSecretKey;
    type Signature = WotsAuthData;

    fn keygen(seed: &[u8; 32]) -> (WotsSecretKey, WotsPublicKey) {
        let tree = Tree::from_seed(seed);
        let public_key = tree.public_key();
        (WotsSecretKey { tree, leaf: 0 }, public_key)
    }

    fn sign(sk: &WotsSecretKey, message: &[u8; 32]) -> WotsAuthData {
        sk.tree.sign(sk.leaf, message)
    }

    fn verify(
        pk: &WotsPublicKey,
        message: &[u8; 32],
        sig: &WotsAuthData,
    ) -> Result<(), SignatureError> {
        wots::verify(pk, message, sig).map_err(|_err| SignatureError)
    }
}

impl KeyScheme for Wots {
    type AuthData = WotsAuthData;

    const TYPE: KeyType = KeyType::Wots;

    fn commit(pk: &WotsPublicKey) -> KeyCommitment {
        wots::commit(pk)
    }

    fn auth_data(_pk: &WotsPublicKey, sig: &WotsAuthData) -> WotsAuthData {
        *sig
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_leaf_signs_for_the_same_key() {
        let (sk, pk) = Wots::keygen(&[7; 32]);
        let message = [1; 32];
        let first = Wots::sign(&sk, &message);
        let last = Wots::sign(&sk.with_leaf(WOTS_LEAVES - 1), &message);
        assert_eq!(first[0], 0);
        assert_eq!(last[0], WOTS_LEAVES - 1);
        assert_eq!(Wots::verify(&pk, &message, &first), Ok(()));
        assert_eq!(Wots::verify(&pk, &message, &last), Ok(()));
    }

    #[test]
    #[should_panic(expected = "leaf index out of range")]
    fn a_leaf_out_of_range_panics() {
        let (sk, _pk) = Wots::keygen(&[7; 32]);
        drop(sk.with_leaf(WOTS_LEAVES));
    }
}
