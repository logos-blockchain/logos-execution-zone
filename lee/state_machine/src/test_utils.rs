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

use lee_core::{
    AuthorizationSecretKey, DUMMY_COMMITMENT_HASH, MembershipProof, NullifierPublicKey,
    NullifierSecretKey, NullifierWitness, PrivateAccountKind, PrivateWitness, PublicationMode,
    RegularKey, WitnessKind,
    account::{ActorState, Nonce},
    encryption::ViewingPublicKey,
    program::MessageBody,
    signing_key::{RotationCount, SignatureState, SigningKeyState},
};

#[cfg(feature = "test-utils")]
use crate::validated_state_diff::{StateDiff, ValidatedStateDiff};
use crate::{
    Account, AccountId, Actor, Authority, PublicAccountEvidence,
    error::LeeError,
    privacy_preserving_transaction::{self, circuit::Proof},
    public_transaction::{self, WitnessEntry},
    signature::{
        INITIAL_KEY_TYPE, KeyType, PublicAccountSecret, Signer, initial_key, key_state,
        public_account_id,
    },
};

/// A public account secret whose account id is pinned as [`PINNED_ACCOUNT_ID`]. `lee`, the wallet
/// and the signature guest each derive the id their own way and compare it with the pin.
pub const PINNED_SECRET: [u8; 32] = [7; 32];

/// The account id [`PINNED_SECRET`] owns.
pub const PINNED_ACCOUNT_ID: AccountId = AccountId::new([
    21, 237, 185, 197, 118, 223, 2, 228, 12, 236, 55, 201, 161, 215, 39, 20, 24, 237, 173, 27, 40,
    147, 207, 139, 163, 30, 78, 88, 16, 239, 221, 40,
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

pub struct TestPrivateKeys {
    pub ask: AuthorizationSecretKey,
    pub d: [u8; 32],
    pub z: [u8; 32],
}

impl TestPrivateKeys {
    #[must_use]
    pub fn nsk(&self) -> NullifierSecretKey {
        (&self.ask).into()
    }

    #[must_use]
    pub fn npk(&self) -> NullifierPublicKey {
        NullifierPublicKey::from(&self.nsk())
    }

    #[must_use]
    pub fn vpk(&self) -> ViewingPublicKey {
        ViewingPublicKey::from_seed(&self.d, &self.z)
    }

    #[must_use]
    pub fn initial_key(&self) -> SigningKeyState {
        crate::signature::private_initial_key(&self.ask)
    }

    #[must_use]
    pub fn regular_kind(&self) -> PrivateAccountKind {
        PrivateAccountKind::Regular {
            initial_key: self.initial_key(),
        }
    }

    #[must_use]
    pub fn account_id(&self) -> AccountId {
        AccountId::for_regular_private_account(&self.npk(), &self.vpk(), &self.initial_key())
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

/// Asserts that `diff` writes its signers' signature states and nothing else.
#[cfg(test)]
pub fn assert_rotations_only(
    diff: &crate::ValidatedStateDiff,
    state: &crate::V03State,
    signers: &[AccountId],
) {
    use lee_core::signing_key::signature_program_id;

    let written: BTreeSet<AccountId> = diff.public_diff().keys().copied().collect();
    assert_eq!(written, signers.iter().copied().collect());
    for account_id in written {
        let post = &diff.public_diff()[&account_id];
        let pre = state.get_account_by_id(account_id);
        let unrotated = post.data.clone().with_actor_state(
            signature_program_id(),
            pre.data.actor_state(signature_program_id()).clone(),
        );
        assert_eq!(
            (post.nonce, &unrotated),
            (pre.nonce, &pre.data),
            "{account_id} changed beyond its signature state"
        );
        assert_ne!(
            post.data.actor_state(signature_program_id()),
            pre.data.actor_state(signature_program_id()),
            "{account_id} was not rotated"
        );
    }
}

#[must_use]
pub fn init_witness(keys: &TestPrivateKeys) -> PrivateWitness {
    PrivateWitness {
        vpk: keys.vpk(),
        random_seed: [0; 32],
        kind: WitnessKind::Regular {
            initial_key: keys.initial_key(),
            key: RegularKey::Authorized(keys.ask),
        },
        nullifier: NullifierWitness::Init {
            commitment_root: DUMMY_COMMITMENT_HASH,
        },
        address_openings: BTreeSet::new(),
        signer_programs: BTreeSet::from([lee_core::native_token::NATIVE_TOKEN_PROGRAM_ID]),
    }
}

#[must_use]
pub fn update_witness(
    keys: &TestPrivateKeys,
    account: Account,
    membership_proof: MembershipProof,
) -> PrivateWitness {
    PrivateWitness {
        vpk: keys.vpk(),
        random_seed: [0; 32],
        kind: WitnessKind::Regular {
            initial_key: keys.initial_key(),
            key: RegularKey::Authorized(keys.ask),
        },
        nullifier: NullifierWitness::Update {
            account,
            membership_proof,
        },
        address_openings: BTreeSet::new(),
        signer_programs: BTreeSet::from([lee_core::native_token::NATIVE_TOKEN_PROGRAM_ID]),
    }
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
