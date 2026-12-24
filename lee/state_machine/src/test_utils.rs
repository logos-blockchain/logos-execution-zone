//! Test-only constructors for otherwise-opaque state types.
//!
//! A [`ValidatedStateDiff`] can normally only be produced by the transaction validation
//! functions, which guarantees it has been checked before any state mutation. These
//! helpers let downstream crates unit-test *post-execution* validation logic — e.g. the
//! system-account and bridge guards in `common` — against a hand-built diff, without
//! running a program in the zkVM.

#[cfg(feature = "test-utils")]
use std::collections::HashMap;
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
};

use lee_core::{
    AuthorizationSecretKey, DUMMY_COMMITMENT_HASH, MembershipProof, NullifierPublicKey,
    NullifierSecretKey, NullifierWitness, PrivacyPreservingCircuitOutput, PrivateAccountKind,
    PrivateAuthorization, PrivateWitness, ProvingInput, PublicationMode, RegularKey, WitnessKind,
    account::{ActorState, Cycles, Nonce},
    encryption::ViewingPublicKey,
    execution_state::{Placement, PredictedCrossMessages},
    program::MessageBody,
    signing_key::{RotationCount, SignatureState, SigningKeyState, signature_program_id},
};

#[cfg(feature = "test-utils")]
use crate::validated_state_diff::{StateDiff, ValidatedStateDiff};
use crate::{
    Account, AccountId, Actor, Authority, PublicAccountEvidence,
    error::LeeError,
    privacy_preserving_transaction::{
        self,
        circuit::{Presenter, ProgramCatalog, Proof, Simulation},
    },
    program::Program,
    public_transaction::{self, WitnessEntry},
    signature::{
        INITIAL_KEY_TYPE, KeyType, PrivateSigner, PublicAccountSecret, Signer, initial_key,
        key_state, private_key_state, public_account_id,
    },
};

/// A public account secret whose account id is pinned as [`PINNED_ACCOUNT_ID`]. `lee`, the wallet
/// and the signature guest each derive the id their own way and compare it with the pin.
pub const PINNED_SECRET: [u8; 32] = [7; 32];

/// The account id [`PINNED_SECRET`] owns.
pub const PINNED_ACCOUNT_ID: AccountId = AccountId::new([
    93, 28, 201, 116, 160, 116, 181, 250, 94, 255, 21, 2, 181, 128, 246, 75, 113, 247, 148, 137,
    12, 229, 177, 194, 78, 66, 60, 246, 246, 159, 246, 112,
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

/// An unsigned witness initializing `keys`'s account, as a recipient's is.
#[must_use]
pub fn init_witness(keys: &TestPrivateKeys) -> PrivateWitness {
    private_witness(
        keys,
        RegularKey::Nullifying(keys.nsk()),
        NullifierWitness::Init {
            commitment_root: DUMMY_COMMITMENT_HASH,
        },
    )
}

/// An authorized witness updating `account`, unsigned until [`sign_private_witnesses`].
#[must_use]
pub fn update_witness(
    keys: &TestPrivateKeys,
    account: Account,
    membership_proof: MembershipProof,
) -> PrivateWitness {
    private_witness(
        keys,
        authorized_key(&keys.ask, &account),
        NullifierWitness::Update {
            account,
            membership_proof,
        },
    )
}

/// A witness for `keys`'s account holding `key`.
#[must_use]
pub fn private_witness(
    keys: &TestPrivateKeys,
    key: RegularKey,
    nullifier: NullifierWitness,
) -> PrivateWitness {
    PrivateWitness {
        vpk: keys.vpk(),
        random_seed: [0; 32],
        kind: WitnessKind::Regular {
            initial_key: keys.initial_key(),
            key,
        },
        nullifier,
        address_openings: BTreeSet::new(),
        signer_programs: BTreeSet::from([lee_core::native_token::NATIVE_TOKEN_PROGRAM_ID]),
    }
}

/// The key of a witness that authorizes spending `predecessor`, rotating to the key at the next
/// count; unsigned until [`sign_private_witnesses`], its `auth_data` holds `ask`.
#[must_use]
pub fn authorized_key(ask: &AuthorizationSecretKey, predecessor: &Account) -> RegularKey {
    let mut next_count = SignatureState::count_of(stored_signature_state(predecessor));
    next_count.increment();
    RegularKey::Authorized {
        nsk: ask.into(),
        auth: PrivateAuthorization {
            auth_data: ask.0.to_vec(),
            next: private_key_state(ask, INITIAL_KEY_TYPE, next_count),
        },
    }
}

/// `account` once `ask`'s signer has rotated to the key at `rotation_count`.
#[must_use]
pub fn rotated(account: Account, ask: &AuthorizationSecretKey, rotation_count: u128) -> Account {
    account.with_actor_state(
        signature_program_id(),
        SignatureState {
            key: private_key_state(ask, INITIAL_KEY_TYPE, RotationCount(rotation_count)),
            rotation_count: RotationCount(rotation_count),
        }
        .encode(),
    )
}

fn stored_signature_state(account: &Account) -> Option<SignatureState> {
    SignatureState::stored(account.data.actor_state(signature_program_id()))
        .expect("a stored signature state decodes")
}

/// Signs each signing witness of `input` holding an [`authorized_key`] over the input's digest,
/// with the key at its account's stored rotation count.
pub fn sign_private_witnesses(input: &mut ProvingInput) {
    let digest = input.private_authorization_digest();
    for witness in &mut input.private_witnesses {
        let stored = stored_signature_state(&witness.predecessor());
        let auth = match &mut witness.kind {
            WitnessKind::Regular {
                key: RegularKey::Authorized { auth, .. } | RegularKey::FeeOnly { auth, .. },
                ..
            } => auth,
            WitnessKind::Regular { .. } | WitnessKind::Pda { .. } => continue,
        };
        let Ok(ask) = <[u8; 32]>::try_from(auth.auth_data.as_slice()) else {
            continue;
        };
        let current = stored.map_or(INITIAL_KEY_TYPE, |state| {
            KeyType::try_from(state.key.key_type).expect("a test account's key type is known")
        });
        let next = KeyType::try_from(auth.next.key_type).expect("a test next key type is known");
        auth.auth_data = PrivateSigner::new(
            &AuthorizationSecretKey(ask),
            SignatureState::count_of(stored),
            current,
            next,
        )
        .auth_data(&digest);
    }
}

/// The signature program's guest, from the checked-in artifacts.
#[must_use]
pub const fn signature_program() -> Program {
    Program::new_unchecked(
        crate::lez_programs::SIGNATURE_ID,
        Cow::Borrowed(crate::lez_programs::SIGNATURE_ELF),
    )
}

/// `catalog` with the signature program, which runs each private signer's authorization, unless
/// it plants another program at the signature address.
#[must_use]
pub fn with_signature_program(mut catalog: ProgramCatalog) -> ProgramCatalog {
    if !catalog.programs.contains_key(&signature_program_id()) {
        catalog
            .programs
            .extend(ProgramCatalog::from([(signature_program_id(), signature_program())]).programs);
    }
    catalog
}

/// [`privacy_preserving_transaction::circuit::execute_and_prove`] after
/// [`sign_private_witnesses`], with the signature program in the catalog.
pub fn execute_and_prove(
    mut input: ProvingInput,
    simulation: &Simulation,
    programs: &ProgramCatalog,
    present_sender: impl Presenter,
    select_promotion: impl FnMut(Placement, &MessageBody) -> bool,
    choose_publications: impl FnMut(&[MessageBody]) -> Result<Vec<PublicationMode>, LeeError>,
) -> Result<(PrivacyPreservingCircuitOutput, Proof), LeeError> {
    sign_private_witnesses(&mut input);
    privacy_preserving_transaction::circuit::execute_and_prove(
        input,
        simulation,
        &with_signature_program(programs.clone()),
        present_sender,
        select_promotion,
        choose_publications,
    )
}

/// [`privacy_preserving_transaction::circuit::execute_and_prove_with_cross_messages`] after
/// [`sign_private_witnesses`], with the signature program in the catalog.
pub fn execute_and_prove_with_cross_messages(
    mut input: ProvingInput,
    predicted_cross_messages: PredictedCrossMessages,
    programs: &ProgramCatalog,
    present_sender: impl Presenter,
    select_promotion: impl FnMut(Placement, &MessageBody) -> bool,
    choose_publications: impl FnMut(&[MessageBody]) -> Result<Vec<PublicationMode>, LeeError>,
) -> Result<(PrivacyPreservingCircuitOutput, Proof), LeeError> {
    sign_private_witnesses(&mut input);
    privacy_preserving_transaction::circuit::execute_and_prove_with_cross_messages(
        input,
        predicted_cross_messages,
        &with_signature_program(programs.clone()),
        present_sender,
        select_promotion,
        choose_publications,
    )
}

/// [`privacy_preserving_transaction::circuit::simulate_privacy_preserving_transaction`] after
/// [`sign_private_witnesses`], with the signature program in the catalog.
pub fn simulate_privacy_preserving_transaction(
    input: &ProvingInput,
    simulation: &Simulation,
    programs: &ProgramCatalog,
    signers: impl IntoIterator<Item = AccountId>,
    present_sender: impl Presenter,
    select_promotion: impl FnMut(Placement, &MessageBody) -> bool,
) -> Result<Cycles, LeeError> {
    let mut input = input.clone();
    sign_private_witnesses(&mut input);
    privacy_preserving_transaction::circuit::simulate_privacy_preserving_transaction(
        &input,
        simulation,
        &with_signature_program(programs.clone()),
        signers,
        present_sender,
        select_promotion,
    )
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
