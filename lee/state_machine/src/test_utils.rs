//! Test-only constructors for otherwise-opaque state types.
//!
//! A [`ValidatedStateDiff`] can normally only be produced by the transaction validation
//! functions, which guarantees it has been checked before any state mutation. These
//! helpers let downstream crates unit-test *post-execution* validation logic — e.g. the
//! system-account and bridge guards in `common` — against a hand-built diff, without
//! running a program in the zkVM.

#[cfg(feature = "test-utils")]
use std::collections::HashMap;
use std::collections::{BTreeMap, BTreeSet};

pub use lee_core::test_utils::TestPrivateAccount;
use lee_core::{
    PublicationMode,
    account::{ActorState, Nonce},
    program::MessageBody,
    signing_key::{KeyType, RotationCount, SignatureState, SigningKeyState},
};

#[cfg(feature = "test-utils")]
use crate::{
    Account,
    validated_state_diff::{StateDiff, ValidatedStateDiff},
};
use crate::{
    AccountId, Actor, Authority, PublicAccountEvidence,
    error::LeeError,
    privacy_preserving_transaction::{self, circuit::Proof},
    public_transaction::{self, WitnessEntry},
    signature::{
        INITIAL_KEY_TYPE, PublicAccountSecret, Signer, initial_key, key_state, public_account_id,
    },
};

/// A public account secret whose account id is pinned as [`PINNED_ACCOUNT_ID`]. `lee`, the wallet
/// and the signature guest each derive the id their own way and compare it with the pin.
pub const PINNED_SECRET: [u8; 32] = [7; 32];

/// The account id [`PINNED_SECRET`] owns.
pub const PINNED_ACCOUNT_ID: AccountId = AccountId::new([
    163, 181, 49, 165, 102, 63, 116, 130, 91, 42, 173, 232, 19, 197, 63, 225, 192, 66, 161, 167,
    193, 81, 46, 25, 102, 244, 189, 180, 62, 49, 170, 123,
]);

/// A public account's signing key material, as tests sign with it: its initial key type at
/// nonce 0, and any rotations to other types from given nonces on.
#[derive(Debug, Clone)]
pub struct TestSigner {
    secret: PublicAccountSecret,
    rotations: Vec<(Nonce, KeyType)>,
}

impl TestSigner {
    #[must_use]
    pub const fn new(seed: u8) -> Self {
        Self {
            secret: PublicAccountSecret::new([seed; 32]),
            rotations: Vec::new(),
        }
    }

    /// Signs with `key_type` from `from` on (until a later rotation).
    #[must_use]
    pub fn rotating_to(mut self, key_type: KeyType, from: Nonce) -> Self {
        assert!(from != Nonce(0), "nonce 0 always uses the initial key type");
        self.rotations.push((from, key_type));
        self.rotations.sort_by_key(|(nonce, _)| nonce.0);
        self
    }

    #[must_use]
    pub fn account_id(&self) -> AccountId {
        public_account_id(&self.secret)
    }

    #[must_use]
    pub fn evidence(&self) -> PublicAccountEvidence {
        PublicAccountEvidence::Key(initial_key(&self.secret))
    }

    /// The type of the account's key at `nonce`.
    #[must_use]
    pub fn key_type(&self, nonce: Nonce) -> KeyType {
        self.rotations
            .iter()
            .rev()
            .find(|(from, _)| from.0 <= nonce.0)
            .map_or(INITIAL_KEY_TYPE, |(_, key_type)| *key_type)
    }

    /// The key state of the account's key at `nonce`.
    #[must_use]
    pub fn key_state(&self, nonce: Nonce) -> SigningKeyState {
        key_state(&self.secret, self.key_type(nonce), count_at(nonce))
    }

    /// The signature actor state holding the account's key at `nonce`.
    #[must_use]
    pub fn signature_state(&self, nonce: Nonce) -> ActorState {
        SignatureState {
            key: self.key_state(nonce),
            rotation_count: count_at(nonce),
        }
        .encode()
    }

    /// The account as a signer at `nonce`, rotating to its key at the next nonce.
    #[must_use]
    pub fn signer(&self, nonce: Nonce) -> Signer {
        Signer::new(
            &self.secret,
            count_at(nonce),
            self.key_type(nonce),
            self.key_type(next_nonce(nonce)),
        )
    }

    /// One witness entry signing `message_with_keys` with the key at `nonce` and rotating to the
    /// key at the next nonce, whatever the message names: for witnesses that deliberately
    /// disagree with their message.
    #[must_use]
    pub fn entry(&self, nonce: Nonce, message_with_keys: &[u8; 32]) -> WitnessEntry {
        let signer = self.signer(nonce);
        WitnessEntry {
            auth_data: signer.auth_data(message_with_keys),
            next: signer.next(),
        }
    }
}

impl From<&PublicAccountSecret> for TestSigner {
    fn from(secret: &PublicAccountSecret) -> Self {
        Self {
            secret: secret.clone(),
            rotations: Vec::new(),
        }
    }
}

/// Each signer's nonce, given in signing order.
#[must_use]
pub fn signer_nonces(signers: &[&TestSigner], nonces: Vec<Nonce>) -> BTreeMap<AccountId, Nonce> {
    assert_eq!(signers.len(), nonces.len(), "one nonce per signer");
    signers
        .iter()
        .map(|signer| signer.account_id())
        .zip(nonces)
        .collect()
}

/// Declares `actors`, each [`Authority::Signer`] exactly when its account is one of `signers`.
#[must_use]
pub fn signed_by(
    actors: impl IntoIterator<Item = Actor>,
    signers: impl IntoIterator<Item = AccountId>,
) -> Vec<(Actor, Authority)> {
    let signers: BTreeSet<AccountId> = signers.into_iter().collect();
    actors
        .into_iter()
        .map(|actor| {
            let authority = if signers.contains(&actor.account_id) {
                Authority::Signer
            } else {
                Authority::None
            };
            (actor, authority)
        })
        .collect()
}

/// The witness of `signers` for `message`, each signing with its key at its nonce in
/// `message.nonces` and rotating to the next; each signer must be named in `message.nonces`.
#[must_use]
pub fn witness_for(
    message: &public_transaction::Message,
    signers: &[&TestSigner],
) -> public_transaction::WitnessSet {
    witness_for_zone(message, &[0; 32], signers)
}

/// [`witness_for`] signing for zone `zone`.
#[must_use]
pub fn witness_for_zone(
    message: &public_transaction::Message,
    zone: &[u8; 32],
    signers: &[&TestSigner],
) -> public_transaction::WitnessSet {
    public_transaction::WitnessSet::sign(message, zone, &signing_keys(&message.nonces, signers))
}

/// The witness of `signers` for `message`, each signing with its key at its nonce in
/// `message.nonces` and rotating to the next; each signer must be named in `message.nonces`.
#[must_use]
pub fn privacy_witness_for(
    message: &privacy_preserving_transaction::Message,
    proof: Proof,
    signers: &[&TestSigner],
) -> privacy_preserving_transaction::WitnessSet {
    privacy_witness_for_zone(message, proof, &[0; 32], signers)
}

/// [`privacy_witness_for`] signing for zone `zone`.
#[must_use]
pub fn privacy_witness_for_zone(
    message: &privacy_preserving_transaction::Message,
    proof: Proof,
    zone: &[u8; 32],
    signers: &[&TestSigner],
) -> privacy_preserving_transaction::WitnessSet {
    privacy_preserving_transaction::WitnessSet::sign(
        message,
        proof,
        zone,
        &signing_keys(&message.nonces, signers),
    )
}

fn signing_keys(nonces: &BTreeMap<AccountId, Nonce>, signers: &[&TestSigner]) -> Vec<Signer> {
    signers
        .iter()
        .map(|signer| {
            let account_id = signer.account_id();
            let nonce = *nonces
                .get(&account_id)
                .unwrap_or_else(|| panic!("signer {account_id} is not in the message's nonces"));
            signer.signer(nonce)
        })
        .collect()
}

/// A test signer is never rotated manually, so its rotation count is its nonce.
const fn count_at(nonce: Nonce) -> RotationCount {
    RotationCount(nonce.0)
}

const fn next_nonce(mut nonce: Nonce) -> Nonce {
    nonce.public_account_nonce_increment();
    nonce
}

/// Builds a [`ValidatedStateDiff`] carrying only the given public-account changes.
#[cfg(feature = "test-utils")]
#[must_use]
pub const fn validated_state_diff_from_public_diff(
    public_diff: HashMap<AccountId, Account>,
) -> ValidatedStateDiff {
    ValidatedStateDiff::new_unchecked(StateDiff {
        signers: Vec::new(),
        public_diff,
        new_commitments: Vec::new(),
        new_nullifiers: Vec::new(),
        events: Vec::new(),
        published: Vec::new(),
        recovery_bindings: Vec::new(),
    })
}

pub fn no_seal(bodies: &[MessageBody]) -> Result<Vec<PublicationMode>, LeeError> {
    bodies.first().map_or_else(
        || Ok(Vec::new()),
        |body| {
            Err(LeeError::InvalidInput(format!(
                "No seal for the durable async message to {:?}",
                body.to
            )))
        },
    )
}
