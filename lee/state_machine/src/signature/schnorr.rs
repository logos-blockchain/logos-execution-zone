use lee_core::signing_key::KeyCommitment;
use signature_schemes::{KeyType, schnorr};

use super::{KeyScheme, SignatureError, SignatureScheme};
use crate::{PrivateKey, PublicKey, Signature};

/// The host side of [`signature_schemes::schnorr`]: typed keys, signing and authentication data.
pub struct Schnorr;

/// 64 B signature || 32 B pk.
pub type SchnorrAuthData = schnorr::AuthData;

impl SignatureScheme for Schnorr {
    type PublicKey = PublicKey;
    type SecretKey = PrivateKey;
    type Signature = Signature;

    fn keygen(seed: &[u8; 32]) -> (PrivateKey, PublicKey) {
        let sk = PrivateKey::try_new(schnorr::secret_key(seed).to_bytes().into())
            .expect("a derived secret key is valid");
        let pk = PublicKey::new_from_private_key(&sk);
        (sk, pk)
    }

    fn sign(sk: &PrivateKey, message: &[u8; 32]) -> Signature {
        Signature::new(sk, message)
    }

    fn verify(pk: &PublicKey, message: &[u8; 32], sig: &Signature) -> Result<(), SignatureError> {
        schnorr::verify_signature(pk.value(), message, &sig.value).map_err(|_err| SignatureError)
    }
}

impl KeyScheme for Schnorr {
    type AuthData = SchnorrAuthData;

    const TYPE: KeyType = KeyType::Schnorr;

    fn commit(pk: &PublicKey) -> KeyCommitment {
        schnorr::commit(pk.value())
    }

    fn auth_data(pk: &PublicKey, sig: &Signature) -> SchnorrAuthData {
        schnorr::auth_data(pk.value(), &sig.value)
    }
}

#[cfg(test)]
mod tests {
    use hex_literal::hex;

    use super::*;

    #[test]
    fn keygen_is_deterministic() {
        assert_eq!(Schnorr::keygen(&[0; 32]), Schnorr::keygen(&[0; 32]));
        let (sk_0, pk_0) = Schnorr::keygen(&[0; 32]);
        let (sk_1, pk_1) = Schnorr::keygen(&[1; 32]);
        assert_ne!(sk_0, sk_1);
        assert_ne!(pk_0, pk_1);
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
            (
                [2; 32],
                hex!("b3c82641c528e05d0f468cc8720dc8e602f9c8cbc692d7c842031ab647cf868a"),
                hex!("daa95922468f34c5c692e5b78f1309e56279d22849e7eb3d792578118b03040c"),
            ),
        ] {
            let (sk, pk) = Schnorr::keygen(&seed);
            assert_eq!(sk.value(), &expected_sk);
            assert_eq!(pk.value(), &expected_pk);
        }
    }

    #[test]
    fn sign_then_verify() {
        let (sk, pk) = Schnorr::keygen(&[0; 32]);
        let message = [1; 32];
        let sig = Schnorr::sign(&sk, &message);
        assert_eq!(Schnorr::verify(&pk, &message, &sig), Ok(()));
    }

    #[test]
    fn verify_rejects_bad_signature_and_wrong_message() {
        let (sk, pk) = Schnorr::keygen(&[0; 32]);
        let message = [1; 32];
        let sig = Schnorr::sign(&sk, &message);
        let mut bad = sig.clone();
        bad.value[0] ^= 1;
        assert_eq!(Schnorr::verify(&pk, &message, &bad), Err(SignatureError));
        assert_eq!(Schnorr::verify(&pk, &[2; 32], &sig), Err(SignatureError));
    }

    #[test]
    fn authenticate_accepts_valid_and_rejects_bad_signature() {
        let (sk, pk) = Schnorr::keygen(&[0; 32]);
        let commitment = Schnorr::commit(&pk);
        let message = [1; 32];
        let sig = Schnorr::sign(&sk, &message);
        assert_eq!(
            schnorr::verify(&commitment, &message, &Schnorr::auth_data(&pk, &sig)),
            Ok(())
        );
        let mut bad = sig;
        bad.value[0] ^= 1;
        assert_eq!(
            schnorr::verify(&commitment, &message, &Schnorr::auth_data(&pk, &bad)),
            Err(signature_schemes::AuthError::InvalidSignature)
        );
    }
}
