use std::str::FromStr;

use lee_core::{
    AuthorizationSecretKey,
    account::AccountId,
    signing_key::{RotationCount, SigningKeyState},
};
use rand::{Rng as _, rngs::OsRng};
use serde_with::{DeserializeFromStr, SerializeDisplay};
use signature_schemes::SecretDomain;
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::{
    INITIAL_KEY_TYPE, KeyScheme, KeyType, Schnorr, SignatureScheme as _, Wots, WotsSecretKey,
};
use crate::{PrivateKey, PublicKey};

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
    Wots(WotsSecretKey),
}

/// One signer of a transaction: its key at its account's rotation count, and the key it rotates to.
pub struct Signer {
    account_id: AccountId,
    rotation_count: RotationCount,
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
        Self::derive(
            SecretDomain::Public,
            secret.value(),
            key_type,
            rotation_count,
        )
    }

    fn derive(
        domain: SecretDomain,
        secret: &[u8; 32],
        key_type: KeyType,
        rotation_count: RotationCount,
    ) -> (Self, SigningKeyState) {
        match key_type {
            KeyType::Schnorr => {
                let (sk, pk) = keygen::<Schnorr>(domain, secret, rotation_count);
                (Self::Schnorr(sk), Schnorr::key_state(&pk))
            }
            KeyType::Wots => {
                let (sk, pk) = keygen::<Wots>(domain, secret, rotation_count);
                (Self::Wots(sk), Wots::key_state(&pk))
            }
        }
    }

    const fn auth_data_len(&self) -> usize {
        match self {
            Self::Schnorr(_) => size_of::<super::SchnorrAuthData>(),
            Self::Wots(_) => size_of::<super::WotsAuthData>(),
        }
    }

    fn auth_data(&self, message_with_keys: &[u8; 32]) -> Vec<u8> {
        match self {
            Self::Schnorr(sk) => Schnorr::auth_data(
                &PublicKey::new_from_private_key(sk),
                &Schnorr::sign(sk, message_with_keys),
            )
            .to_vec(),
            Self::Wots(sk) => Wots::sign(sk, message_with_keys).to_vec(),
        }
    }

    fn with_leaf(self, leaf: u8) -> Self {
        match self {
            Self::Wots(sk) => Self::Wots(sk.with_leaf(leaf)),
            Self::Schnorr(_) => self,
        }
    }

    const fn has_leaves(&self) -> bool {
        matches!(self, Self::Wots(_))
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
            account_id: initial.map_or_else(
                || public_account_id(secret),
                |key| AccountId::for_initial_key(&key),
            ),
            rotation_count,
            secret: signing_secret,
            initial,
            next: key_state(secret, next, next_count),
        }
    }

    /// Signs with leaf `leaf` of a WOTS+ key's tree; any other key has one key per rotation count.
    ///
    /// # Panics
    ///
    /// If the key is WOTS+ and `leaf` is not below [`super::WOTS_LEAVES`].
    #[must_use]
    pub fn with_leaf(mut self, leaf: u8) -> Self {
        self.secret = self.secret.with_leaf(leaf);
        self
    }

    /// Whether the key signs with one of a tree's leaves, see [`Self::with_leaf`].
    #[must_use]
    pub const fn has_leaves(&self) -> bool {
        self.secret.has_leaves()
    }

    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    /// The rotation count of the key it signs with.
    #[must_use]
    pub const fn rotation_count(&self) -> RotationCount {
        self.rotation_count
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

    /// The length of [`Self::auth_data`].
    #[must_use]
    pub const fn auth_data_len(&self) -> usize {
        let initial: usize = if self.initial.is_some() { 33 } else { 0 };
        initial.saturating_add(self.secret.auth_data_len())
    }
}

/// One private signer of a transaction: its key at its account's rotation count, and the key it
/// rotates to.
pub struct PrivateSigner {
    rotation_count: RotationCount,
    secret: SigningSecret,
    current: SigningKeyState,
    next: SigningKeyState,
}

impl PrivateSigner {
    /// Signs with the key of type `current` at `rotation_count` and rotates to the key of type
    /// `next` at the next count.
    #[must_use]
    pub fn new(
        ask: &AuthorizationSecretKey,
        rotation_count: RotationCount,
        current: KeyType,
        next: KeyType,
    ) -> Self {
        let (secret, current_key) =
            SigningSecret::derive(SecretDomain::Private, &ask.0, current, rotation_count);
        let mut next_count = rotation_count;
        next_count.increment();
        Self {
            rotation_count,
            secret,
            current: current_key,
            next: private_key_state(ask, next, next_count),
        }
    }

    /// Signs with leaf `leaf` of a WOTS+ key's tree, as [`Signer::with_leaf`].
    ///
    /// # Panics
    ///
    /// If the key is WOTS+ and `leaf` is not below [`super::WOTS_LEAVES`].
    #[must_use]
    pub fn with_leaf(mut self, leaf: u8) -> Self {
        self.secret = self.secret.with_leaf(leaf);
        self
    }

    /// Whether the key signs with one of a tree's leaves.
    #[must_use]
    pub const fn has_leaves(&self) -> bool {
        self.secret.has_leaves()
    }

    /// The rotation count of the key it signs with.
    #[must_use]
    pub const fn rotation_count(&self) -> RotationCount {
        self.rotation_count
    }

    #[must_use]
    pub const fn current(&self) -> SigningKeyState {
        self.current
    }

    #[must_use]
    pub const fn next(&self) -> SigningKeyState {
        self.next
    }

    /// The scheme's authentication data over `digest`.
    #[must_use]
    pub fn auth_data(&self, digest: &[u8; 32]) -> Vec<u8> {
        self.secret.auth_data(digest)
    }
}

/// Seed for one key type at a rotation count; see [`signature_schemes::key_seed`].
#[cfg(test)]
fn key_seed(
    secret: &PublicAccountSecret,
    key_type: KeyType,
    rotation_count: RotationCount,
) -> [u8; 32] {
    signature_schemes::key_seed(
        SecretDomain::Public,
        secret.value(),
        key_type,
        rotation_count,
    )
}

fn keygen<K: KeyScheme>(
    domain: SecretDomain,
    secret: &[u8; 32],
    rotation_count: RotationCount,
) -> (K::SecretKey, K::PublicKey) {
    let mut seed = signature_schemes::key_seed(domain, secret, K::TYPE, rotation_count);
    let keys = K::keygen(&seed);
    seed.zeroize();
    keys
}

/// The account's key pair of scheme `K` at `rotation_count`.
#[must_use]
pub fn signing_key<K: KeyScheme>(
    secret: &PublicAccountSecret,
    rotation_count: RotationCount,
) -> (K::SecretKey, K::PublicKey) {
    keygen::<K>(SecretDomain::Public, secret.value(), rotation_count)
}

/// The account's key state at rotation count 0.
#[must_use]
pub fn initial_key(secret: &PublicAccountSecret) -> SigningKeyState {
    key_state(secret, INITIAL_KEY_TYPE, RotationCount(0))
}

/// The id of the public account `secret` holds.
#[must_use]
pub fn public_account_id(secret: &PublicAccountSecret) -> AccountId {
    AccountId::for_initial_key(&initial_key(secret))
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

/// The private account's key state of type `key_type` at `rotation_count`.
#[must_use]
pub fn private_key_state(
    ask: &AuthorizationSecretKey,
    key_type: KeyType,
    rotation_count: RotationCount,
) -> SigningKeyState {
    SigningSecret::derive(SecretDomain::Private, &ask.0, key_type, rotation_count).1
}

/// The private account's key state at rotation count 0.
#[must_use]
pub fn private_initial_key(ask: &AuthorizationSecretKey) -> SigningKeyState {
    private_key_state(ask, INITIAL_KEY_TYPE, RotationCount(0))
}

#[cfg(test)]
mod tests {
    use hex_literal::hex;

    use super::*;
    use crate::signature::{Schnorr, WOTS_LEAVES, authenticate, current_key};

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
        assert_eq!(state.key_type, u8::from(KeyType::Schnorr));
        assert_eq!(signature_schemes::verify(&state, &message, &auth), Ok(()));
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
    fn key_state_matches_the_shared_derivation() {
        let secret = PublicAccountSecret::new([7; 32]);
        assert_eq!(
            key_state(&secret, KeyType::Schnorr, RotationCount(3)),
            signature_schemes::key_state(
                SecretDomain::Public,
                secret.value(),
                KeyType::Schnorr,
                RotationCount(3)
            )
        );
    }

    #[test]
    fn private_key_state_is_deterministic() {
        let ask = AuthorizationSecretKey([7; 32]);
        assert_eq!(
            private_key_state(&ask, KeyType::Schnorr, RotationCount(2)),
            private_key_state(&ask, KeyType::Schnorr, RotationCount(2))
        );
        assert_ne!(
            private_key_state(&ask, KeyType::Schnorr, RotationCount(2)),
            private_key_state(&ask, KeyType::Schnorr, RotationCount(3))
        );
        assert_eq!(
            private_initial_key(&ask),
            signature_schemes::initial_key(SecretDomain::Private, &ask.0)
        );
    }

    #[test]
    fn private_and_public_keys_differ_for_equal_bytes() {
        assert_ne!(
            private_initial_key(&AuthorizationSecretKey([7; 32])),
            initial_key(&PublicAccountSecret::new([7; 32]))
        );
    }

    #[test]
    fn a_private_signer_signs_under_its_key_state() {
        let ask = AuthorizationSecretKey([7; 32]);
        let digest = [1; 32];
        let signer = PrivateSigner::new(&ask, RotationCount(4), KeyType::Schnorr, KeyType::Schnorr);
        assert_eq!(
            signer.current(),
            private_key_state(&ask, KeyType::Schnorr, RotationCount(4))
        );
        assert_eq!(
            signer.next(),
            private_key_state(&ask, KeyType::Schnorr, RotationCount(5))
        );
        assert_eq!(
            signature_schemes::verify(&signer.current(), &digest, &signer.auth_data(&digest)),
            Ok(())
        );
    }

    #[test]
    fn auth_data_len_matches_auth_data() {
        let secret = PublicAccountSecret::new([7; 32]);
        for key_type in [KeyType::Schnorr, KeyType::Wots] {
            for rotation_count in [RotationCount(0), RotationCount(1)] {
                let signer = Signer::new(&secret, rotation_count, key_type, key_type);
                assert_eq!(signer.auth_data_len(), signer.auth_data(&[0; 32]).len());
            }
        }
    }

    #[test]
    fn a_wots_signer_signs_with_the_chosen_leaf() {
        let secret = PublicAccountSecret::new([7; 32]);
        let signer = || Signer::new(&secret, RotationCount(1), KeyType::Wots, KeyType::Wots);
        assert!(signer().has_leaves());
        let last = WOTS_LEAVES - 1;
        let auth_data = signer().with_leaf(last).auth_data(&[1; 32]);
        assert_eq!(auth_data[0], last);
        assert_ne!(auth_data, signer().auth_data(&[1; 32]));
        let current = key_state(&secret, KeyType::Wots, RotationCount(1));
        assert_eq!(
            authenticate(&current, &[1; 32], &auth_data, &signer().next()),
            Ok(signer().next())
        );
    }

    #[test]
    fn a_schnorr_signer_ignores_the_leaf() {
        let secret = PublicAccountSecret::new([7; 32]);
        let signer = || {
            Signer::new(
                &secret,
                RotationCount(1),
                KeyType::Schnorr,
                KeyType::Schnorr,
            )
        };
        assert!(!signer().has_leaves());
        let current = key_state(&secret, KeyType::Schnorr, RotationCount(1));
        let auth_data = signer().with_leaf(WOTS_LEAVES).auth_data(&[1; 32]);
        assert_eq!(
            authenticate(&current, &[1; 32], &auth_data, &signer().next()),
            Ok(signer().next())
        );
    }

    #[test]
    fn a_wots_private_signer_signs_with_the_chosen_leaf() {
        let ask = AuthorizationSecretKey([7; 32]);
        let digest = [1; 32];
        let signer = PrivateSigner::new(&ask, RotationCount(2), KeyType::Wots, KeyType::Wots)
            .with_leaf(WOTS_LEAVES - 1);
        assert!(signer.has_leaves());
        let auth_data = signer.auth_data(&digest);
        assert_eq!(auth_data[0], WOTS_LEAVES - 1);
        assert_eq!(
            signature_schemes::verify(&signer.current(), &digest, &auth_data),
            Ok(())
        );
    }

    #[test]
    fn public_account_id_known_answer() {
        assert_eq!(
            public_account_id(&PublicAccountSecret::new(crate::test_utils::PINNED_SECRET)),
            crate::test_utils::PINNED_ACCOUNT_ID
        );
    }
}
