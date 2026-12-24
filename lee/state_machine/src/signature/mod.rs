use std::str::FromStr;

use borsh::{BorshDeserialize, BorshSerialize};
pub use private_key::PrivateKey;
pub use public_key::PublicKey;
use rand::{RngCore as _, rngs::OsRng};
pub use scheme::{
    KeyScheme, SignatureError, SignatureScheme, authenticate, current_key, is_well_formed,
};
pub use schnorr::{Schnorr, SchnorrAuthData};
use serde_with::{DeserializeFromStr, SerializeDisplay};
pub use signature_schemes::{AuthError, INITIAL_KEY_TYPE, KeyType, UnknownKeyType};
pub use signing_keys::{
    PrivateSigner, PublicAccountSecret, Signer, initial_key, key_state, private_initial_key,
    private_key_state, public_account_id, signing_key,
};
pub use wots::{WOTS_LEAVES, Wots, WotsAuthData, WotsPublicKey, WotsSecretKey};

mod private_key;
pub mod program;
mod public_key;
mod scheme;
mod schnorr;
mod signing_keys;
mod wots;

#[derive(
    Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize, SerializeDisplay, DeserializeFromStr,
)]
pub struct Signature {
    pub value: [u8; 64],
}

impl std::fmt::Debug for Signature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

impl std::fmt::Display for Signature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", hex::encode(self.value))
    }
}

impl FromStr for Signature {
    type Err = hex::FromHexError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut bytes = [0_u8; 64];
        hex::decode_to_slice(s, &mut bytes)?;
        Ok(Self { value: bytes })
    }
}

impl Signature {
    /// This function expects the incoming message to be prehashed to be pre-2022 BIP-340/Keycard
    /// compatible.
    #[must_use]
    pub fn new(key: &PrivateKey, message: &[u8; 32]) -> Self {
        let mut aux_random = [0_u8; 32];
        OsRng.fill_bytes(&mut aux_random);
        Self::new_with_aux_random(key, message, aux_random)
    }

    pub(crate) fn new_with_aux_random(
        key: &PrivateKey,
        message: &[u8; 32],
        aux_random: [u8; 32],
    ) -> Self {
        let secret_key =
            k256::SecretKey::from_bytes(&(*key.value()).into()).expect("Expect valid signing key");
        Self {
            value: signature_schemes::schnorr::sign(&secret_key, message, aux_random),
        }
    }

    #[must_use]
    pub fn is_valid_for(&self, bytes: &[u8; 32], public_key: &PublicKey) -> bool {
        signature_schemes::schnorr::verify_signature(public_key.value(), bytes, &self.value).is_ok()
    }
}

#[cfg(test)]
mod bip340_test_vectors;

#[cfg(test)]
mod tests {

    use crate::{Signature, signature::bip340_test_vectors};

    #[test]
    fn signature_generation_from_bip340_test_vectors() {
        for (i, test_vector) in bip340_test_vectors::test_vectors().into_iter().enumerate() {
            let Some(private_key) = test_vector.seckey else {
                continue;
            };
            let Some(aux_random) = test_vector.aux_rand else {
                continue;
            };
            let message = test_vector.message;

            if !test_vector.verification_result {
                continue;
            }
            let expected_signature = &test_vector.signature;

            let signature = Signature::new_with_aux_random(&private_key, &message, aux_random);

            assert_eq!(&signature, expected_signature, "Failed test vector {i}");
        }
    }

    #[test]
    fn signature_verification_from_bip340_test_vectors() {
        for (i, test_vector) in bip340_test_vectors::test_vectors().into_iter().enumerate() {
            let message = test_vector.message;
            let expected_result = test_vector.verification_result;

            let result = test_vector
                .signature
                .is_valid_for(&message, &test_vector.pubkey);

            assert_eq!(result, expected_result, "Failed test vector {i}");
        }
    }
}
