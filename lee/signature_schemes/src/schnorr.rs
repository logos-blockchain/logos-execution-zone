//! BIP-340 Schnorr in bunker mode: the account stores `Sha256(DS_KEY || pk)`, and the
//! authentication data reveals pk alongside the signature.

use k256::{
    elliptic_curve::sec1::ToEncodedPoint as _,
    schnorr::{SigningKey, VerifyingKey, signature::hazmat::PrehashVerifier as _},
};
use lee_core::signing_key::{KeyCommitment, SigningKeyState};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroize as _;

use crate::{AuthError, KeyType};

const DS_KEY: &[u8; 32] = b"/LEE/v0.3/KeyCommitment/Schnorr/";
const DS_KEYGEN: &[u8; 32] = b"/LEE/v0.3/KeyGen/Schnorr/\x00\x00\x00\x00\x00\x00\x00";

/// 64 B signature || 32 B x-only pk.
pub type AuthData = [u8; 96];

#[must_use]
pub fn commit(pk: &[u8; 32]) -> KeyCommitment {
    let mut hasher = Sha256::new();
    hasher.update(DS_KEY);
    hasher.update(pk);
    hasher.finalize().into()
}

#[must_use]
pub fn key_state(pk: &[u8; 32]) -> SigningKeyState {
    SigningKeyState {
        key_type: KeyType::Schnorr.into(),
        key_commitment: commit(pk),
    }
}

/// Whether `pk` is a valid x-only public key.
#[must_use]
pub fn is_public_key(pk: &[u8; 32]) -> bool {
    VerifyingKey::from_bytes(pk).is_ok()
}

#[must_use]
pub fn is_auth_data(auth_data: &[u8]) -> bool {
    AuthData::try_from(auth_data).is_ok_and(|auth| is_public_key(public_key_of(&auth)))
}

#[must_use]
pub fn auth_data(pk: &[u8; 32], signature: &[u8; 64]) -> AuthData {
    let mut auth = [0; 96];
    auth[..64].copy_from_slice(signature);
    auth[64..].copy_from_slice(pk);
    auth
}

/// Checks the revealed key against `commitment`, then the signature over `digest`.
pub fn verify(
    commitment: &KeyCommitment,
    digest: &[u8; 32],
    auth: &AuthData,
) -> Result<(), AuthError> {
    let pk = public_key_of(auth);
    if !is_public_key(pk) {
        return Err(AuthError::Malformed);
    }
    if commit(pk) != *commitment {
        return Err(AuthError::InvalidSignature);
    }
    let signature = auth
        .first_chunk()
        .expect("auth data starts with the signature");
    verify_signature(pk, digest, signature)
}

/// BIP-340 verification of `signature` by `pk` over the prehashed `digest`.
pub fn verify_signature(
    pk: &[u8; 32],
    digest: &[u8; 32],
    signature: &[u8; 64],
) -> Result<(), AuthError> {
    let pk = VerifyingKey::from_bytes(pk).map_err(|_err| AuthError::InvalidSignature)?;
    let signature = k256::schnorr::Signature::try_from(signature.as_slice())
        .map_err(|_err| AuthError::InvalidSignature)?;
    pk.verify_prehash(digest, &signature)
        .map_err(|_err| AuthError::InvalidSignature)
}

/// The secret key of the first valid candidate `Sha256(DS_KEYGEN || seed || ctr)`.
#[must_use]
pub fn secret_key(seed: &[u8; 32]) -> k256::SecretKey {
    first_valid_key((0..=u8::MAX).map(|ctr| {
        let mut hasher = Sha256::new();
        hasher.update(DS_KEYGEN);
        hasher.update(seed);
        hasher.update([ctr]);
        hasher.finalize().into()
    }))
}

/// The x-only public key of `sk`.
#[must_use]
pub fn public_key(sk: &k256::SecretKey) -> [u8; 32] {
    let encoded = sk.public_key().to_encoded_point(false);
    *encoded
        .x()
        .expect("a public key has an x-coordinate")
        .first_chunk()
        .expect("an x-coordinate is 32 bytes")
}

/// BIP-340 signature of `digest` by `sk`, with the given auxiliary randomness.
#[must_use]
pub fn sign(sk: &k256::SecretKey, digest: &[u8; 32], aux_random: [u8; 32]) -> [u8; 64] {
    SigningKey::from_bytes(&sk.to_bytes())
        .expect("a secret key is a valid signing key")
        .sign_prehash_with_aux_rand(digest, &aux_random)
        .expect("a valid key signs a 32-byte digest")
        .to_bytes()
}

const fn public_key_of(auth: &AuthData) -> &[u8; 32] {
    auth.last_chunk().expect("auth data ends with the key")
}

fn first_valid_key(candidates: impl IntoIterator<Item = [u8; 32]>) -> k256::SecretKey {
    candidates
        .into_iter()
        .find_map(|mut candidate| {
            let key = k256::SecretKey::from_bytes(&candidate.into()).ok();
            candidate.zeroize();
            key
        })
        .expect("one of 256 candidates is a valid scalar")
}

#[cfg(test)]
mod tests {
    use hex_literal::hex;

    use super::*;

    fn signed(seed: u8, digest: &[u8; 32]) -> ([u8; 32], AuthData) {
        let sk = secret_key(&[seed; 32]);
        let pk = public_key(&sk);
        (pk, auth_data(&pk, &sign(&sk, digest, [0; 32])))
    }

    #[test]
    fn first_valid_key_skips_zero_and_out_of_range_candidates() {
        let key = first_valid_key([[0; 32], [0xFF; 32], [1; 32]]);
        assert_eq!(<[u8; 32]>::from(key.to_bytes()), [1; 32]);
    }

    #[test]
    fn keygen_known_answers() {
        for (seed, expected_sk, expected_pk) in [
            (
                [0; 32],
                hex!("554da361d5c4a3f0b746dac9126015694d84a058fb4e12ab4e4eea32810f96fa"),
                hex!("40a52dbcf274dacbf01dc90e67c03023c144ac68434acb28d6a87997a50c17f8"),
            ),
            (
                [1; 32],
                hex!("4741acf27ac4233ba083c7e28dbb9a6738134cd26a4f29dda68df53ce62db1f0"),
                hex!("8ca5e88efbcd3a65f175a58ea99d5ac84dce30286b373e6008e0fb3f442dcb85"),
            ),
        ] {
            let sk = secret_key(&seed);
            assert_eq!(<[u8; 32]>::from(sk.to_bytes()), expected_sk);
            assert_eq!(public_key(&sk), expected_pk);
        }
    }

    #[test]
    fn verify_accepts_a_signature_under_the_committed_key() {
        let digest = [1; 32];
        let (pk, auth) = signed(0, &digest);
        assert_eq!(verify(&commit(&pk), &digest, &auth), Ok(()));
    }

    #[test]
    fn verify_rejects_a_bad_signature_or_another_digest() {
        let digest = [1; 32];
        let (pk, auth) = signed(0, &digest);
        let mut bad = auth;
        bad[0] ^= 1;
        assert_eq!(
            verify(&commit(&pk), &digest, &bad),
            Err(AuthError::InvalidSignature)
        );
        assert_eq!(
            verify(&commit(&pk), &[2; 32], &auth),
            Err(AuthError::InvalidSignature)
        );
    }

    #[test]
    fn verify_rejects_a_key_not_matching_the_commitment() {
        let digest = [1; 32];
        let (pk_0, _) = signed(0, &digest);
        let (_, auth_1) = signed(1, &digest);
        assert_eq!(
            verify(&commit(&pk_0), &digest, &auth_1),
            Err(AuthError::InvalidSignature)
        );
    }

    #[test]
    fn verify_rejects_an_invalid_public_key_as_malformed() {
        let digest = [1; 32];
        let (_, mut auth) = signed(0, &digest);
        auth[64..].copy_from_slice(&[0xFF; 32]);
        assert!(!is_auth_data(&auth));
        assert_eq!(
            verify(&commit(&[0xFF; 32]), &digest, &auth),
            Err(AuthError::Malformed)
        );
    }

    #[test]
    fn key_state_commits_to_the_key() {
        let pk = public_key(&secret_key(&[0; 32]));
        let mut hasher = Sha256::new();
        hasher.update(DS_KEY);
        hasher.update(pk);
        assert_eq!(
            key_state(&pk),
            SigningKeyState {
                key_type: 0,
                key_commitment: hasher.finalize().into(),
            }
        );
    }
}
