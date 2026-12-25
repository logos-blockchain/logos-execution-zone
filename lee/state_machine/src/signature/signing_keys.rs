use std::str::FromStr;

use lee_core::{
    account::AccountId,
    signing_key::{KeyType, RotationCount, SigningKeyState},
};
use rand::{Rng as _, rngs::OsRng};
use serde_with::{DeserializeFromStr, SerializeDisplay};
use sha2::{Digest as _, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::{KeyScheme, Schnorr, SignatureScheme as _};
use crate::{PrivateKey, PublicKey};

const DS_KEY_SEED: &[u8; 32] =
    b"/LEE/v0.3/KeySeed/\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";

/// The type every public account's initial key has.
pub const INITIAL_KEY_TYPE: KeyType = KeyType::Schnorr;

/// A public account's secret: the root its signing keys are derived from, one per rotation count.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop, SerializeDisplay, DeserializeFromStr)]
pub struct PublicAccountSecret([u8; 32]);

impl std::fmt::Debug for PublicAccountSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PublicAccountSecret(<redacted>)")
    }
}

impl std::fmt::Display for PublicAccountSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", hex::encode(self.0))
    }
}

impl FromStr for PublicAccountSecret {
    type Err = hex::FromHexError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut bytes = [0_u8; 32];
        hex::decode_to_slice(s, &mut bytes)?;
        Ok(Self(bytes))
    }
}

impl PublicAccountSecret {
    #[must_use]
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub fn new_os_random() -> Self {
        Self(OsRng.r#gen())
    }

    #[must_use]
    pub const fn value(&self) -> &[u8; 32] {
        &self.0
    }
}

enum SigningSecret {
    Schnorr(PrivateKey),
}

/// One signer of a transaction: its key at its account's rotation count, and the key it rotates to.
pub struct Signer {
    account_id: AccountId,
    secret: SigningSecret,
    initial: Option<SigningKeyState>,
    next: SigningKeyState,
}

impl SigningSecret {
    fn new(
        secret: &PublicAccountSecret,
        key_type: KeyType,
        rotation_count: RotationCount,
    ) -> (Self, SigningKeyState) {
        match key_type {
            KeyType::Schnorr => {
                let (sk, pk) = signing_key::<Schnorr>(secret, rotation_count);
                (Self::Schnorr(sk), Schnorr::key_state(&pk))
            }
        }
    }

    fn auth_data(&self, message_with_keys: &[u8; 32]) -> Vec<u8> {
        match self {
            Self::Schnorr(sk) => Schnorr::auth_data(
                &PublicKey::new_from_private_key(sk),
                &Schnorr::sign(sk, message_with_keys),
            )
            .to_vec(),
        }
    }
}

impl Signer {
    /// Signs with the key of type `current` at `rotation_count`, the count the account's signature
    /// state holds, and rotates to the key of type `next` at the next count; at count 0 the entry
    /// also carries the initial key.
    #[must_use]
    pub fn new(
        secret: &PublicAccountSecret,
        rotation_count: RotationCount,
        current: KeyType,
        next: KeyType,
    ) -> Self {
        let (signing_secret, current_key) = SigningSecret::new(secret, current, rotation_count);
        let initial = (rotation_count == RotationCount(0)).then_some(current_key);
        let mut next_count = rotation_count;
        next_count.increment();
        Self {
            account_id: initial
                .and_then(|key| AccountId::for_initial_key(&key))
                .unwrap_or_else(|| public_account_id(secret)),
            secret: signing_secret,
            initial,
            next: key_state(secret, next, next_count),
        }
    }

    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    #[must_use]
    pub const fn next(&self) -> SigningKeyState {
        self.next
    }

    /// The witness entry's authentication data over `message_with_keys`.
    #[must_use]
    pub fn auth_data(&self, message_with_keys: &[u8; 32]) -> Vec<u8> {
        let mut auth_data = self
            .initial
            .map(|key| borsh::to_vec(&key).expect("a signing key state encodes to 33 bytes"))
            .unwrap_or_default();
        auth_data.extend(self.secret.auth_data(message_with_keys));
        auth_data
    }
}

/// Seed for one key type at a rotation count: `Sha256(DS_KEY_SEED || secret || key_type byte ||
/// rotation_count as 16 bytes LE)`.
fn key_seed(
    secret: &PublicAccountSecret,
    key_type: KeyType,
    rotation_count: RotationCount,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(DS_KEY_SEED);
    hasher.update(secret.value());
    hasher.update(borsh::to_vec(&key_type).expect("a key type encodes to its discriminant byte"));
    hasher.update(rotation_count.0.to_le_bytes());
    hasher.finalize().into()
}

/// The account's key pair of scheme `K` at `rotation_count`.
#[must_use]
pub fn signing_key<K: KeyScheme>(
    secret: &PublicAccountSecret,
    rotation_count: RotationCount,
) -> (K::SecretKey, K::PublicKey) {
    let mut seed = key_seed(secret, K::TYPE, rotation_count);
    let keys = K::keygen(&seed);
    seed.zeroize();
    keys
}

/// The account's key state at rotation count 0.
#[must_use]
pub fn initial_key(secret: &PublicAccountSecret) -> SigningKeyState {
    key_state(secret, INITIAL_KEY_TYPE, RotationCount(0))
}

/// The id of the public account `secret` holds.
#[must_use]
pub fn public_account_id(secret: &PublicAccountSecret) -> AccountId {
    AccountId::for_initial_key(&initial_key(secret)).expect("the initial key type gives an id")
}

/// The account's key state of type `key_type` at `rotation_count`.
#[must_use]
pub fn key_state(
    secret: &PublicAccountSecret,
    key_type: KeyType,
    rotation_count: RotationCount,
) -> SigningKeyState {
    SigningSecret::new(secret, key_type, rotation_count).1
}

#[cfg(test)]
mod tests {
    use hex_literal::hex;

    use super::*;
    use crate::signature::{Schnorr, authenticate, current_key};

    #[test]
    fn signing_key_is_deterministic() {
        let secret = PublicAccountSecret::new([7; 32]);
        assert_eq!(
            signing_key::<Schnorr>(&secret, RotationCount(0)),
            signing_key::<Schnorr>(&secret, RotationCount(0))
        );
    }

    #[test]
    fn signing_keys_differ_per_rotation_count() {
        let secret = PublicAccountSecret::new([7; 32]);
        let (sk_0, pk_0) = signing_key::<Schnorr>(&secret, RotationCount(0));
        let (sk_1, pk_1) = signing_key::<Schnorr>(&secret, RotationCount(1));
        assert_ne!(sk_0, sk_1);
        assert_ne!(pk_0, pk_1);
    }

    #[test]
    fn key_seed_known_answers() {
        let secret = PublicAccountSecret::new([7; 32]);
        assert_eq!(
            key_seed(&secret, KeyType::Schnorr, RotationCount(0)),
            hex!("68256777fe99e612069c47cf884d5d3ca225b6caa113df93d847859c99cf5ab1")
        );
        assert_eq!(
            key_seed(&secret, KeyType::Schnorr, RotationCount(1)),
            hex!("5994302e299bf9e059ce56b00574b1224032a9aa669243a8e1a8ba100eca0c43")
        );
    }

    #[test]
    fn signing_key_known_answers() {
        let secret = PublicAccountSecret::new([7; 32]);
        for (rotation_count, expected_pk) in [
            (
                RotationCount(0),
                hex!("c633dbb2522dd340094b469d8a4b2acb067731140e2e4880978269116aa05d8c"),
            ),
            (
                RotationCount(1),
                hex!("c0ed4b72427094127108dc89df6134b26db2ff3646308e57e064de64d24db8aa"),
            ),
        ] {
            let (_sk, pk) = signing_key::<Schnorr>(&secret, rotation_count);
            assert_eq!(pk.value(), &expected_pk);
        }
    }

    #[test]
    fn derived_key_authenticates_against_its_key_state() {
        let (sk, pk) = signing_key::<Schnorr>(&PublicAccountSecret::new([7; 32]), RotationCount(0));
        let state = Schnorr::key_state(&pk);
        let message = [1; 32];
        let auth = Schnorr::auth_data(&pk, &Schnorr::sign(&sk, &message));
        assert_eq!(state.key_type, KeyType::Schnorr);
        assert_eq!(
            Schnorr::precheck(&state.key_commitment, &auth).map(|(revealed, _sig)| revealed),
            Ok(pk)
        );
        assert_eq!(
            Schnorr::authenticate(&state.key_commitment, &message, &auth),
            Ok(())
        );
    }

    #[test]
    fn a_signer_past_count_zero_authenticates_against_the_stored_key() {
        let secret = PublicAccountSecret::new([7; 32]);
        let message = [1; 32];
        let signer = Signer::new(
            &secret,
            RotationCount(4),
            KeyType::Schnorr,
            KeyType::Schnorr,
        );
        let stored = key_state(&secret, KeyType::Schnorr, RotationCount(4));
        let auth_data = signer.auth_data(&message);

        let (current, rest) = current_key(Some(stored), signer.account_id(), &auth_data).unwrap();
        assert_eq!(current, stored);
        assert_eq!(
            authenticate(&current, &message, rest, &signer.next()),
            Ok(signer.next())
        );
        assert_eq!(
            signer.next(),
            key_state(&secret, KeyType::Schnorr, RotationCount(5))
        );
        assert_eq!(signer.account_id(), public_account_id(&secret));
    }

    #[test]
    fn public_account_id_known_answer() {
        assert_eq!(
            public_account_id(&PublicAccountSecret::new(crate::test_utils::PINNED_SECRET)),
            crate::test_utils::PINNED_ACCOUNT_ID
        );
    }
}
