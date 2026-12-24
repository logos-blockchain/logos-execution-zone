use core::fmt;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    future::Future,
};

use anyhow::Result;
use lee::{
    AccountId, Authority, Presenter, Presenting, PublicAccountEvidence, Recipient,
    RecipientEncryption,
    signature::{
        INITIAL_KEY_TYPE, KeyType, PrivateSigner, PublicAccountSecret, Signer, initial_key,
        private_initial_key,
    },
};
use lee_core::{
    AuthorizationSecretKey, Commitment, CommitmentPosition, CommitmentSetDigest, DummyInput,
    DummyOutput, EphemeralSecretKey, MembershipProof, NullifierPublicKey, NullifierSecretKey,
    NullifierWitness, PrivateAccountKind, PrivateAuthorization, PrivateWitness, ProvingInput,
    RegularKey, SenderPresentation, SharedSecretKey, WitnessKind,
    account::{Account, Actor, ActorState, Nonce},
    compute_digest_for_path,
    encryption::{Ciphertext, EncryptedNote, MlKem768EncapsulationKey, ViewingPublicKey},
    native_token::NATIVE_TOKEN_PROGRAM_ID,
    program::PdaSeed,
    signing_key::{RotationCount, SignatureState, SigningKeyState, signature_program_id},
};
use rand::{RngCore as _, rngs::OsRng};

use crate::{
    ExecutionFailureKind, PendingMessage, WalletCore, WalletSequencerClient, keycard_support,
    storage::leaf_records::SignerCount,
};

/// Length every note ciphertext the wallet emits is padded up to.
///
/// Leaves 427 bytes for actor states, after the 65-byte kind header and the 20 bytes of nonce and
/// actor-state count every `Account` encodes.
/// Token definition and metadata notes carry unbounded strings and can outgrow it; those ship at
/// their own length, which [`WalletCore::send_privacy_preserving_tx_with_pre_check`] warns about.
/// Always on by choice: the only sender who opts out is the distinguishable one.
pub const CIPHERTEXT_PAD_SIZE: u32 = 512;

#[derive(Clone, PartialEq, Eq)]
pub enum AccountIdentity {
    Public(AccountId),
    /// A public account without signing. Would not try to sign, even if account is owned.
    PublicNoSign(AccountId),
    /// A public account this wallet does not hold, named by its initial key. Built with
    /// [`AccountIdentity::public_foreign`].
    PublicForeign {
        account_id: AccountId,
        initial_key: SigningKeyState,
    },
    PublicPda {
        program: AccountId,
        seed: PdaSeed,
    },
    /// A public account from keycard. Mandatory signing.
    PublicKeycard {
        account_id: AccountId,
        key_path: String,
    },
    /// A private account whose keys and kind are stored in the wallet.
    PrivateOwned(AccountId),
    /// A private account known only by its public keys and kind: a destination this wallet can
    /// send async messages to but cannot witness.
    PrivateForeign {
        npk: NullifierPublicKey,
        vpk: ViewingPublicKey,
        kind: PrivateAccountKind,
    },
    /// A shared regular private account with externally-provided keys (e.g. from GMS).
    /// Carries the authorization secret key: the `nsk`, `npk` and initial key behind its
    /// `AccountId` are derived from it.
    /// Works with all existing programs out of the box.
    PrivateShared {
        ask: AuthorizationSecretKey,
        vpk: ViewingPublicKey,
    },
    /// A shared private PDA with externally-provided keys (e.g. from GMS).
    PrivatePdaShared {
        authority: AccountId,
        seed: PdaSeed,
        nsk: NullifierSecretKey,
        vpk: ViewingPublicKey,
    },
}

impl fmt::Debug for AccountIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Public(id) => f.debug_tuple("Public").field(id).finish(),
            Self::PublicNoSign(id) => f.debug_tuple("PublicNoSign").field(id).finish(),
            Self::PublicForeign {
                account_id,
                initial_key,
            } => f
                .debug_struct("PublicForeign")
                .field("account_id", account_id)
                .field("initial_key", initial_key)
                .finish(),
            Self::PublicPda { program, seed } => f
                .debug_struct("PublicPda")
                .field("program", program)
                .field("seed", seed)
                .finish(),
            Self::PublicKeycard {
                account_id,
                key_path: _,
            } => f
                .debug_struct("PublicKeycard")
                .field("account_id", account_id)
                .field("key_path", &"<redacted>")
                .finish(),
            Self::PrivateOwned(id) => f.debug_tuple("PrivateOwned").field(id).finish(),
            Self::PrivateForeign { npk, vpk, kind } => f
                .debug_struct("PrivateForeign")
                .field("npk", npk)
                .field("vpk", vpk)
                .field("kind", kind)
                .finish(),
            Self::PrivateShared { vpk, .. } => f
                .debug_struct("PrivateShared")
                .field("ask", &"<redacted>")
                .field("vpk", vpk)
                .finish(),
            Self::PrivatePdaShared {
                authority,
                seed,
                vpk,
                ..
            } => f
                .debug_struct("PrivatePdaShared")
                .field("authority", authority)
                .field("seed", seed)
                .field("nsk", &"<redacted>")
                .field("vpk", vpk)
                .finish(),
        }
    }
}

impl AccountIdentity {
    /// A public account this wallet does not hold, named by its initial key; `None` for a key of
    /// a type this wallet does not know.
    #[must_use]
    pub fn public_foreign(initial_key: SigningKeyState) -> Option<Self> {
        KeyType::try_from(initial_key.key_type)
            .is_ok()
            .then(|| Self::PublicForeign {
                account_id: AccountId::for_initial_key(&initial_key),
                initial_key,
            })
    }

    #[must_use]
    /// Note: `PublicNoSign` still counts as public, the variant just suppresses the signing-key
    /// lookup.
    pub const fn is_public(&self) -> bool {
        matches!(
            &self,
            Self::Public(_)
                | Self::PublicNoSign(_)
                | Self::PublicForeign { .. }
                | Self::PublicPda { .. }
                | Self::PublicKeycard { .. }
        )
    }

    /// Returns the `AccountId` for public variants. Used by facades that need the raw ID
    /// for derived-address computation alongside the identity.
    #[must_use]
    pub fn public_account_id(&self) -> Option<lee::AccountId> {
        match self {
            Self::Public(id) | Self::PublicNoSign(id) => Some(*id),
            Self::PublicForeign { account_id, .. } | Self::PublicKeycard { account_id, .. } => {
                Some(*account_id)
            }
            Self::PublicPda { program, seed } => Some(AccountId::for_public_pda(program, seed)),
            Self::PrivateOwned(_)
            | Self::PrivateForeign { .. }
            | Self::PrivateShared { .. }
            | Self::PrivatePdaShared { .. } => None,
        }
    }

    #[must_use]
    pub fn without_signing(self) -> Self {
        match self {
            Self::Public(account_id) | Self::PublicKeycard { account_id, .. } => {
                Self::PublicNoSign(account_id)
            }
            Self::PublicNoSign(_)
            | Self::PublicForeign { .. }
            | Self::PublicPda { .. }
            | Self::PrivateOwned(_)
            | Self::PrivateForeign { .. }
            | Self::PrivateShared { .. }
            | Self::PrivatePdaShared { .. } => self,
        }
    }

    #[must_use]
    pub const fn is_private(&self) -> bool {
        matches!(
            &self,
            Self::PrivateOwned(_)
                | Self::PrivateForeign { .. }
                | Self::PrivateShared { .. }
                | Self::PrivatePdaShared { .. }
        )
    }

    #[must_use]
    pub fn account_id(&self) -> AccountId {
        match self {
            Self::Public(id) | Self::PublicNoSign(id) | Self::PrivateOwned(id) => *id,
            Self::PublicForeign { account_id, .. } | Self::PublicKeycard { account_id, .. } => {
                *account_id
            }
            Self::PublicPda { program, seed } => AccountId::for_public_pda(program, seed),
            Self::PrivateForeign { npk, vpk, kind } => {
                AccountId::for_private_account(npk, vpk, kind)
            }
            Self::PrivateShared { ask, vpk } => {
                let npk = NullifierPublicKey::from(&NullifierSecretKey::from(ask));
                AccountId::for_regular_private_account(&npk, vpk, &private_initial_key(ask))
            }
            Self::PrivatePdaShared {
                authority,
                seed,
                nsk,
                vpk,
            } => AccountId::for_private_account(
                &NullifierPublicKey::from(nsk),
                vpk,
                &PrivateAccountKind::Pda {
                    account_id: *authority,
                    seed: *seed,
                },
            ),
        }
    }

    /// Selects `program`'s actor state on this account.
    #[must_use]
    pub fn select_program_actor_state(self, program: AccountId) -> AccountMention {
        AccountMention {
            identity: self,
            program_account_id: program,
            authorizes: true,
            address_openings: BTreeSet::new(),
        }
        .normalized()
    }

    /// Selects this account's native balance actor state.
    #[must_use]
    pub fn balance(self) -> AccountMention {
        self.select_program_actor_state(NATIVE_TOKEN_PROGRAM_ID)
    }
}

/// An account identity with the program actor state it selects.
#[derive(Clone)]
pub struct AccountMention {
    pub identity: AccountIdentity,
    pub program_account_id: AccountId,
    pub authorizes: bool,
    pub address_openings: BTreeSet<[u8; 32]>,
}

impl AccountMention {
    #[must_use]
    pub fn actor(&self) -> Actor {
        Actor::new(self.identity.account_id(), self.program_account_id)
    }

    #[must_use]
    pub const fn without_authorization(mut self) -> Self {
        self.authorizes = false;
        self
    }

    fn normalized(mut self) -> Self {
        if let AccountIdentity::PublicNoSign(account_id) = self.identity {
            self.identity = AccountIdentity::Public(account_id);
            self.authorizes = false;
        }
        self
    }
}

/// An actor state the wallet read. Execution binds the account handle and applies against live
/// state, never this copy.
pub struct SelectedActorState {
    pub selector: Actor,
    pub is_authorized: bool,
    pub data: ActorState,
}

impl SelectedActorState {
    /// Returns the actor state data. Panics unless this row selects `program`'s actor state.
    #[must_use]
    pub fn actor_state_of(&self, program: AccountId) -> &ActorState {
        assert_eq!(
            self.selector.program_account_id, program,
            "SelectedActorState carries another program's actor state"
        );
        &self.data
    }
}

struct PreparedAccount {
    account_id: AccountId,
    account: Account,
}

struct Row {
    account: usize,
    program_account_id: AccountId,
    authorizes: bool,
}

/// An account's prepared state and credentials.
enum State {
    Public {
        account: PreparedAccount,
        secret: Option<PublicAccountSecret>,
        /// The type of the account's current key, which a signing account signs with.
        key_type: KeyType,
        /// The rotation count the account's key is derived at.
        rotation_count: RotationCount,
        admission: Admission,
    },
    PublicKeycard {
        account: PreparedAccount,
    },
    Private(Box<AccountPreparedData>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Admission {
    Present,
    Evidence(PublicAccountEvidence),
    Missing,
}

impl Admission {
    fn of(present: bool, evidence: Option<PublicAccountEvidence>) -> Self {
        if present {
            Self::Present
        } else {
            evidence.map_or(Self::Missing, Self::Evidence)
        }
    }
}

impl State {
    fn account(&self) -> &PreparedAccount {
        match self {
            Self::Public { account, .. } | Self::PublicKeycard { account, .. } => account,
            Self::Private(pre) => &pre.pre_state,
        }
    }

    fn account_id(&self) -> AccountId {
        self.account().account_id
    }

    fn is_authorized(&self) -> bool {
        match self {
            Self::Public { secret, .. } => secret.is_some(),
            Self::PublicKeycard { .. } => true,
            Self::Private(pre) => pre.kind.is_authorized(),
        }
    }

    fn selected(&self, selector: Actor, authorizes: bool) -> SelectedActorState {
        SelectedActorState {
            selector,
            is_authorized: authorizes && self.is_authorized(),
            data: self
                .account()
                .account
                .data
                .actor_state(selector.program_account_id)
                .clone(),
        }
    }
}

/// Presents a private account under a fresh random alias for each message or grant, except a grant
/// over a mentioned actor with openings, under the alias its mention names, and otherwise the fee
/// payer's native actor, under the alias its refund is bound to.
pub struct WalletPresenter {
    private: HashSet<AccountId>,
    fee_alias: Option<(AccountId, [u8; 32])>,
    mention_openings: HashMap<Actor, [u8; 32]>,
}

impl Presenter for WalletPresenter {
    fn present(&mut self, presenting: Presenting, actor: Actor) -> SenderPresentation {
        if presenting == Presenting::Grant
            && let Some(&opening) = self.mention_openings.get(&actor)
        {
            return SenderPresentation::Blinded(opening);
        }
        if let Some((payer, opening)) = self.fee_alias
            && actor == Actor::native_balance(payer)
        {
            return SenderPresentation::Blinded(opening);
        }
        if self.private.contains(&actor.account_id) {
            SenderPresentation::Blinded(random_bytes())
        } else {
            SenderPresentation::Canonical
        }
    }
}

pub struct AccountManager {
    states: Vec<State>,
    rows: Vec<Row>,
    /// A private account named to pay the fee; prepared like a mention but outside the root call.
    fee_payer: Option<AccountId>,
    dummy_commitment_root: CommitmentSetDigest,
    message_path: Option<MembershipProof>,
    /// The membership path of each received message the transaction claims before its root.
    claim_paths: Vec<MembershipProof>,
    /// Each private mention with openings under the alias its first opening gives it.
    mention_openings: HashMap<Actor, [u8; 32]>,
}

impl AccountManager {
    /// The private-action count, one per private account and one for a received message, that
    /// every privacy-preserving transaction is padded up to with dummy inputs via the default
    /// interface.
    ///
    /// The value is selected based on the largest account number per-tx currently supported.
    /// It is recommended to reassess this value per new actively supported
    /// application and that all users share the value for a larger anonymity set.
    pub(crate) const PADDED_PRIVATE_ACTIONS: usize = 7;

    /// `fee_payer` names an owned private account that pays the fee without joining the root
    /// call, for transactions whose own accounts cannot (a PDA spend, say). `claims` are the
    /// received messages the transaction spends before its root; each reaches one of its private
    /// accounts, whose witness takes the address opening the message was sent at.
    pub async fn new<C: WalletSequencerClient>(
        wallet: &WalletCore<C>,
        mentions: Vec<AccountMention>,
        message: Option<(CommitmentPosition, Commitment)>,
        fee_payer: Option<AccountId>,
        claims: &[PendingMessage],
    ) -> Result<Self, ExecutionFailureKind> {
        let mut states: Vec<State> = Vec::new();
        let mut rows = Vec::with_capacity(mentions.len());
        let mut prepared: HashMap<AccountId, (usize, AccountIdentity, bool)> = HashMap::new();
        let mut mention_openings = HashMap::new();
        // Whether the transaction itself authorizes the fee payer; if not, the payer's key
        // authorizes only the fee entry.
        let mut payer_authorized = false;
        let mentions: Vec<_> = mentions
            .into_iter()
            .map(AccountMention::normalized)
            .collect();
        // An account signs, or its witness authorizes, when any of its mentions authorizes.
        let signing: HashSet<AccountId> = mentions
            .iter()
            .filter(|mention| mention.authorizes)
            .map(|mention| mention.identity.account_id())
            .collect();

        for mention in mentions {
            let AccountMention {
                identity,
                program_account_id,
                authorizes,
                address_openings,
            } = mention;
            let account_id = identity.account_id();
            let is_payer = fee_payer == Some(account_id);
            let marks_signer = authorizes;
            payer_authorized |= is_payer && authorizes;
            // The payer's witness takes its authorization key however it is mentioned, scoped to
            // the fee entry below unless the transaction authorizes it; its rows authorize only as
            // mentioned.
            let account_authorizes =
                signing.contains(&account_id) || (is_payer && !identity.is_public());
            let actor_state_selector = Actor::new(account_id, program_account_id);

            let known =
                prepared
                    .get(&account_id)
                    .map(|(index, prepared_identity, prepared_authorizes)| {
                        (
                            *index,
                            *prepared_identity == identity
                                && *prepared_authorizes == account_authorizes,
                        )
                    });

            let index = match known {
                Some((_, false)) => {
                    return Err(ExecutionFailureKind::ConflictingAccountIdentity(account_id));
                }
                Some((index, true)) => {
                    if let State::Public { account, .. } | State::PublicKeycard { account, .. } =
                        &mut states[index]
                    {
                        let view = public_account_view(wallet, actor_state_selector)
                            .await?
                            .unwrap_or_default();
                        merge_public_view(account, &view)?;
                    }
                    index
                }
                None => {
                    let index = states.len();
                    states.push(
                        prepare_account(
                            wallet,
                            identity.clone(),
                            actor_state_selector,
                            account_authorizes,
                        )
                        .await?,
                    );
                    prepared.insert(account_id, (index, identity, account_authorizes));
                    index
                }
            };

            if let State::Private(pre) = &mut states[index] {
                if let Some(&opening) = address_openings.first() {
                    mention_openings
                        .entry(actor_state_selector)
                        .or_insert(opening);
                }
                if marks_signer {
                    pre.signer_programs.insert(program_account_id);
                }
                pre.address_openings.extend(address_openings);
            }
            rows.push(Row {
                account: index,
                program_account_id,
                authorizes,
            });
        }

        if let Some(payer) = fee_payer.filter(|payer| !prepared.contains_key(payer)) {
            states.push(
                prepare_account(
                    wallet,
                    AccountIdentity::PrivateOwned(payer),
                    Actor::native_balance(payer),
                    true,
                )
                .await?,
            );
        }

        if let Some(payer) = fee_payer.filter(|_| !payer_authorized)
            && let Some(State::Private(pre)) =
                states.iter_mut().find(|state| state.account_id() == payer)
            && let WitnessKind::Regular {
                initial_key,
                key: RegularKey::Authorized { nsk, auth },
            } = pre.kind.clone()
        {
            pre.kind = WitnessKind::Regular {
                initial_key,
                key: RegularKey::FeeOnly { nsk, auth },
            };
        }

        for claim in claims {
            let recipient = claim.recipient.account_id();
            let pre = states
                .iter_mut()
                .find_map(|state| match state {
                    State::Private(pre) if pre.pre_state.account_id == recipient => Some(pre),
                    State::Private(_) | State::Public { .. } | State::PublicKeycard { .. } => None,
                })
                .ok_or(ExecutionFailureKind::UnwitnessedClaim(recipient))?;
            pre.address_openings.extend(claim.recipient.opening);
        }

        let (dummy_commitment_root, message_path, claim_paths) =
            fetch_private_proofs_and_root(wallet, &mut states, message, claims).await?;

        Ok(Self {
            states,
            rows,
            fee_payer,
            dummy_commitment_root,
            message_path,
            claim_paths,
            mention_openings,
        })
    }

    fn row_selector(&self, row: &Row) -> Actor {
        Actor::new(
            self.states[row.account].account_id(),
            row.program_account_id,
        )
    }

    /// The selected actor states, in declaration order.
    pub fn selected_actor_states(&self) -> Vec<SelectedActorState> {
        self.rows
            .iter()
            .map(|row| self.states[row.account].selected(self.row_selector(row), row.authorizes))
            .collect()
    }

    // The declared public actors' states as read, from which the prover derives the boundary.
    pub fn public_actor_states(&self) -> HashMap<Actor, ActorState> {
        self.rows
            .iter()
            .filter(|row| !matches!(self.states[row.account], State::Private(_)))
            .map(|row| {
                let actor_state =
                    self.states[row.account].selected(self.row_selector(row), row.authorizes);
                (actor_state.selector, actor_state.data)
            })
            .collect()
    }

    /// The declared public actors in mention order, deduplicated, each `Signer` when a mention of
    /// it authorizes and its account signs.
    pub fn public_actor_authority(&self) -> Vec<(Actor, Authority)> {
        let mut actors: Vec<(Actor, Authority)> = Vec::new();
        for row in &self.rows {
            let state = &self.states[row.account];
            if matches!(state, State::Private(_)) {
                continue;
            }
            let actor = self.row_selector(row);
            let authority = if row.authorizes && state.is_authorized() {
                Authority::Signer
            } else {
                Authority::None
            };
            match actors.iter_mut().find(|(declared, _)| *declared == actor) {
                Some((_, declared)) if authority == Authority::Signer => *declared = authority,
                Some(_) => {}
                None => actors.push((actor, authority)),
            }
        }
        actors
    }

    /// The actors an authorized private witness marks, under the alias their mention names, which a
    /// public root holds grants over.
    pub fn private_signers(&self) -> BTreeSet<Actor> {
        self.private_states()
            .filter(|pre| pre.kind.is_authorized())
            .flat_map(|pre| {
                pre.signer_programs
                    .iter()
                    .map(|&program| Actor::new(pre.pre_state.account_id, program))
            })
            .filter_map(|actor| {
                self.mention_openings.get(&actor).map(|opening| {
                    Actor::new(actor.account_id.blinded(opening), actor.program_account_id)
                })
            })
            .collect()
    }

    pub fn signer_actors(&self) -> Vec<Actor> {
        self.public_actor_authority()
            .into_iter()
            .filter_map(|(actor, authority)| (authority == Authority::Signer).then_some(actor))
            .collect()
    }

    /// The public accounts whose signature this transaction carries.
    pub fn signers(&self) -> HashSet<AccountId> {
        self.states
            .iter()
            .filter_map(|state| match state {
                State::Public {
                    account,
                    secret: Some(_),
                    ..
                }
                | State::PublicKeycard { account, .. } => Some(account.account_id),
                State::Public { secret: None, .. } | State::Private(_) => None,
            })
            .collect()
    }

    /// Each signer's signature actor state, which its rotation reads.
    pub fn signer_signature_states(&self) -> impl Iterator<Item = (Actor, ActorState)> + '_ {
        self.states.iter().filter_map(|state| match state {
            State::Public {
                account,
                secret: Some(_),
                ..
            }
            | State::PublicKeycard { account, .. } => {
                let actor = Actor::new(account.account_id, signature_program_id());
                Some((
                    actor,
                    account
                        .account
                        .data
                        .actor_state(signature_program_id())
                        .clone(),
                ))
            }
            State::Public { secret: None, .. } | State::Private(_) => None,
        })
    }

    pub fn admission_evidence(&self) -> Vec<PublicAccountEvidence> {
        self.states
            .iter()
            .filter_map(|state| match state {
                State::Public {
                    secret: None,
                    admission: Admission::Evidence(evidence),
                    ..
                } => Some(evidence.clone()),
                State::Public { .. } | State::PublicKeycard { .. } | State::Private(_) => None,
            })
            .collect()
    }

    pub fn admitted_accounts(&self) -> BTreeSet<AccountId> {
        self.states
            .iter()
            .filter_map(|state| match state {
                State::Public {
                    secret: None,
                    admission: Admission::Missing,
                    ..
                }
                | State::Private(_) => None,
                State::Public { account, .. } | State::PublicKeycard { account, .. } => {
                    Some(account.account_id)
                }
            })
            .collect()
    }

    pub fn public_account_nonces(&self) -> BTreeMap<AccountId, Nonce> {
        self.states
            .iter()
            .filter_map(|state| match state {
                State::Public {
                    account,
                    secret: Some(_),
                    ..
                }
                | State::PublicKeycard { account, .. } => {
                    Some((account.account_id, account.account.nonce))
                }
                State::Public { secret: None, .. } | State::Private(_) => None,
            })
            .collect()
    }

    pub fn shared_secrets(&self) -> Vec<SharedSecretKey> {
        self.private_states()
            .map(|pre| SharedSecretKey::encapsulate_deterministic(&pre.vpk, &note_esk(pre)).0)
            .collect()
    }

    /// Given a count, generate that many dummy inputs with randomized seeds and notes.
    /// Uses the given commitment root from the account.
    pub fn dummy_inputs(&self, count: usize) -> Vec<DummyInput> {
        std::iter::repeat_with(|| DummyInput {
            nullifier_seed: random_bytes(),
            commitment_root: self.dummy_commitment_root,
            output: dummy_output(),
        })
        .take(count)
        .collect()
    }

    /// Generate the dummy inputs that pad this transaction's private-action count up to
    /// `PADDED_PRIVATE_ACTIONS`.
    pub fn dummy_inputs_default(&self) -> Vec<DummyInput> {
        let action_count = self
            .private_states()
            .count()
            .saturating_add(usize::from(self.message_path.is_some()))
            .saturating_add(self.claim_paths.len());
        if action_count > Self::PADDED_PRIVATE_ACTIONS {
            tracing::warn!(
                action_count,
                padded_private_actions = Self::PADDED_PRIVATE_ACTIONS,
                "Private action count exceeds PADDED_PRIVATE_ACTIONS; padding saturates and the \
                 private-action count is not hidden"
            );
        }
        self.dummy_inputs(Self::PADDED_PRIVATE_ACTIONS.saturating_sub(action_count))
    }

    /// The membership path of the message this transaction receives, from the snapshot that
    /// proves its accounts.
    pub const fn message_path(&self) -> Option<&MembershipProof> {
        self.message_path.as_ref()
    }

    /// The membership path of each claim, in the order given.
    pub fn claim_paths(&self) -> &[MembershipProof] {
        &self.claim_paths
    }

    /// Private accounts whose note already outgrows [`CIPHERTEXT_PAD_SIZE`], and so ship at their
    /// own length among uniformly sized ones.
    pub(crate) fn accounts_outgrowing_pad(&self) -> Vec<AccountId> {
        let pad = usize::try_from(CIPHERTEXT_PAD_SIZE).expect("pad size fits in usize");
        self.private_states()
            .filter_map(|pre| {
                (note_plaintext_len(&pre.pre_state.account) > pad)
                    .then_some(pre.pre_state.account_id)
            })
            .collect()
    }

    fn private_states(&self) -> impl Iterator<Item = &AccountPreparedData> {
        self.states.iter().filter_map(|state| match state {
            State::Private(pre) => Some(pre.as_ref()),
            State::Public { .. } | State::PublicKeycard { .. } => None,
        })
    }

    /// Builds a witness for each private account, including all its actor states.
    pub fn private_witnesses(&self) -> Result<Vec<PrivateWitness>, ExecutionFailureKind> {
        self.private_states()
            .map(|pre| {
                Ok(PrivateWitness {
                    vpk: pre.vpk.clone(),
                    random_seed: pre.random_seed,
                    kind: pre.kind.clone(),
                    nullifier: match pre.proof.clone() {
                        Some(membership_proof) => NullifierWitness::Update {
                            account: pre.pre_state.account.clone(),
                            membership_proof,
                        },
                        None if pre.pre_state.account != Account::default() => {
                            return Err(ExecutionFailureKind::MissingMembershipProof(
                                pre.pre_state.account_id,
                            ));
                        }
                        None => NullifierWitness::Init {
                            commitment_root: self.dummy_commitment_root,
                        },
                    },
                    address_openings: pre.address_openings.clone(),
                    signer_programs: pre.signer_programs.clone(),
                })
            })
            .collect()
    }

    /// Whether a private witness signs, so the proof runs the signature program.
    pub fn has_private_signer(&self) -> bool {
        self.private_states()
            .any(|pre| pre.kind.authorization().is_some())
    }

    /// Sets each private WOTS+ signer to the leaf `next_leaf` gives for its account and rotation
    /// count; returns the `(account, count)` pairs to spend once the transaction is sent.
    pub fn choose_private_leaves<E>(
        &mut self,
        next_leaf: impl Fn(AccountId, RotationCount) -> Result<u8, E>,
    ) -> Result<Vec<SignerCount>, E> {
        let mut spent = Vec::new();
        for state in &mut self.states {
            let State::Private(pre) = state else {
                continue;
            };
            let Some(signer) = pre.signer.take_if(|signer| signer.has_leaves()) else {
                continue;
            };
            let (account, count) = (pre.pre_state.account_id, signer.rotation_count());
            match next_leaf(account, count) {
                Ok(leaf) => pre.signer = Some(signer.with_leaf(leaf)),
                Err(error) => {
                    pre.signer = Some(signer);
                    return Err(error);
                }
            }
            spent.push((account, count));
        }
        Ok(spent)
    }

    /// Each signing account the wallet holds a secret for, public or private, with the rotation
    /// count of the key it signs with.
    pub fn signer_counts(&self) -> Vec<SignerCount> {
        self.states
            .iter()
            .filter_map(|state| match state {
                State::Public {
                    account,
                    secret: Some(_),
                    rotation_count,
                    ..
                } => Some((account.account_id, *rotation_count)),
                State::Private(pre) => pre
                    .signer
                    .as_ref()
                    .map(|signer| (pre.pre_state.account_id, signer.rotation_count())),
                State::Public { secret: None, .. } | State::PublicKeycard { .. } => None,
            })
            .collect()
    }

    /// Signs each signing witness of `input` over the input's digest, with the key at its
    /// account's stored rotation count.
    pub fn sign_private(&self, input: &mut ProvingInput) {
        let digest = input.private_authorization_digest();
        let signers: HashMap<AccountId, &PrivateSigner> = self
            .private_states()
            .filter_map(|pre| Some((pre.pre_state.account_id, pre.signer.as_ref()?)))
            .collect();
        for witness in &mut input.private_witnesses {
            let account_id = witness.account_id();
            if let WitnessKind::Regular {
                key: RegularKey::Authorized { auth, .. } | RegularKey::FeeOnly { auth, .. },
                ..
            } = &mut witness.kind
                && let Some(signer) = signers.get(&account_id)
            {
                auth.auth_data = signer.auth_data(&digest);
            }
        }
    }

    pub fn presenter(&self, fee_alias: Option<(AccountId, [u8; 32])>) -> WalletPresenter {
        WalletPresenter {
            private: self
                .private_states()
                .map(|pre| pre.pre_state.account_id)
                .collect(),
            fee_alias,
            mention_openings: self.mention_openings.clone(),
        }
    }

    /// The private account that pays `reserve`: the named fee payer as is, else the first
    /// authorized private account holding it, else the first authorized private account at all,
    /// whose balance after the root call may cover it. `None` when no private account is
    /// authorized. The proof's simulation reports a payer that cannot afford it.
    pub fn private_fee_payer_account_id(&self, reserve: u128) -> Option<AccountId> {
        if self.fee_payer.is_some() {
            return self.fee_payer;
        }
        let can_pay = |state: &State| {
            state
                .account()
                .account
                .data
                .native_balance()
                .is_ok_and(|balance| balance >= reserve)
        };
        let candidates: Vec<&State> = self
            .states
            .iter()
            .filter(|state| matches!(state, State::Private(_)) && state.is_authorized())
            .collect();
        candidates
            .iter()
            .find(|state| can_pay(state))
            .or_else(|| candidates.first())
            .map(|state| state.account_id())
    }

    /// `account_id`'s native balance before the root call; zero when it is not prepared or holds
    /// none.
    pub fn native_balance(&self, account_id: AccountId) -> u128 {
        self.states
            .iter()
            .find(|state| state.account_id() == account_id)
            .and_then(|state| state.account().account.data.native_balance().ok())
            .unwrap_or(0)
    }

    /// Recovery material binding `payer`'s alias under `opening`, so a refund published there is
    /// found by this wallet.
    pub fn fee_recovery(
        &self,
        payer: AccountId,
        opening: [u8; 32],
    ) -> Result<RecipientEncryption, ExecutionFailureKind> {
        let pre = self
            .private_states()
            .find(|pre| pre.pre_state.account_id == payer)
            .ok_or(ExecutionFailureKind::KeyNotFoundError)?;
        let npk = NullifierPublicKey::from(&pre.kind.nsk());
        let kind = pre.kind.account_kind();
        Ok(RecipientEncryption {
            recipient: Recipient {
                npk,
                vpk: pre.vpk.clone(),
                kind,
                opening: Some(opening),
            },
            // The payer's own note key: the circuit then makes one encapsulation for both.
            esk: note_esk(pre),
        })
    }

    /// The account that pays this transaction's fee: the best funded public signing
    /// account, the first of them on a tie. Its ordinary signature covers the message,
    /// so it is fee-authorized without a separate fee witness. Non-signing
    /// public accounts (`secret: None`) are skipped. `None` if no signing account
    /// is funded.
    pub async fn fee_payer_account_id<C: WalletSequencerClient>(
        &mut self,
        wallet: &WalletCore<C>,
    ) -> Result<Option<AccountId>, ExecutionFailureKind> {
        self.fee_payer_account_id_with(|selector| async move {
            public_account_view(wallet, selector)
                .await
                .map(Option::unwrap_or_default)
        })
        .await
    }

    /// [`Self::fee_payer_account_id`] over an injected balance read, so the selection policy is
    /// exercisable without a wallet. A candidate whose native actor state is already materialised
    /// is never fetched.
    async fn fee_payer_account_id_with<F, Fut>(
        &mut self,
        mut fetch_view: F,
    ) -> Result<Option<AccountId>, ExecutionFailureKind>
    where
        F: FnMut(Actor) -> Fut,
        Fut: Future<Output = Result<Account, ExecutionFailureKind>>,
    {
        let mut best = (None, 0);
        for index in 0..self.states.len() {
            let (State::Public {
                account,
                secret: Some(_),
                ..
            }
            | State::PublicKeycard { account, .. }) = &mut self.states[index]
            else {
                continue;
            };
            if !account
                .account
                .data
                .actor_states
                .contains_key(&NATIVE_TOKEN_PROGRAM_ID)
            {
                let view = fetch_view(Actor::native_balance(account.account_id)).await?;
                merge_public_view(account, &view)?;
            }
            let balance = account.account.data.native_balance().unwrap_or(0);
            if balance > best.1 {
                best = (Some(account.account_id), balance);
            }
        }

        Ok(best.0)
    }

    /// Whether `account_id` is a public account whose key [`Self::signing_keys`] produces.
    pub fn signs_for(&self, account_id: AccountId) -> bool {
        self.states.iter().any(|state| match state {
            State::Public {
                account,
                secret: Some(_),
                ..
            }
            | State::PublicKeycard { account, .. } => account.account_id == account_id,
            State::Public { secret: None, .. } | State::Private(_) => false,
        })
    }

    /// What `WitnessSet::sign` takes for each public account whose secret the wallet holds,
    /// rotating to a key of type `next`, or of its current type. A Keycard account gets none: it
    /// cannot rotate its key.
    pub fn signing_keys(&self, next: Option<KeyType>) -> Vec<Signer> {
        self.states
            .iter()
            .filter_map(|state| match state {
                State::Public {
                    secret: Some(secret),
                    key_type,
                    rotation_count,
                    ..
                } => Some(signer(secret, *rotation_count, *key_type, next)),
                State::Public { secret: None, .. }
                | State::PublicKeycard { .. }
                | State::Private(_) => None,
            })
            .collect()
    }
}

struct AccountPreparedData {
    kind: WitnessKind,
    vpk: ViewingPublicKey,
    pre_state: PreparedAccount,
    proof: Option<MembershipProof>,
    random_seed: [u8; 32],
    address_openings: BTreeSet<[u8; 32]>,
    /// Programs whose actor on this account the transaction's root may act on.
    signer_programs: BTreeSet<AccountId>,
    /// Signs for the account when its witness authorizes.
    signer: Option<PrivateSigner>,
}

/// The ephemeral key the circuit encrypts `pre`'s successor note under.
fn note_esk(pre: &AccountPreparedData) -> EphemeralSecretKey {
    let nonce = pre
        .pre_state
        .account
        .nonce
        .private_account_nonce_increment(&pre.kind.nsk());
    EphemeralSecretKey::new(&pre.pre_state.account_id, &pre.random_seed, &nonce)
}

/// Builds a witness kind from the account kind and the key holding the account.
/// PDAs use their authority and seed instead of an authorization key, and hold only its `nsk`.
fn witness_kind(kind: &PrivateAccountKind, key: RegularKey) -> WitnessKind {
    match kind {
        PrivateAccountKind::Regular { initial_key } => WitnessKind::Regular {
            initial_key: *initial_key,
            key,
        },
        PrivateAccountKind::Pda {
            account_id, seed, ..
        } => WitnessKind::Pda {
            nsk: key.nsk(),
            binding: (*account_id, *seed),
        },
    }
}

async fn public_account_view<C: WalletSequencerClient>(
    wallet: &WalletCore<C>,
    actor_state_selector: Actor,
) -> Result<Option<Account>, ExecutionFailureKind> {
    wallet
        .get_account_view(actor_state_selector)
        .await
        .map_err(ExecutionFailureKind::SequencerError)
}

fn merge_public_view(
    prepared: &mut PreparedAccount,
    view: &Account,
) -> Result<(), ExecutionFailureKind> {
    if prepared.account.nonce != view.nonce {
        return Err(ExecutionFailureKind::SequencerError(anyhow::anyhow!(
            "Account views of {} disagree on the nonce",
            prepared.account_id,
        )));
    }
    prepared.account.data.update(&view.data);
    Ok(())
}

async fn prepare_public_account<C: WalletSequencerClient>(
    wallet: &WalletCore<C>,
    actor_state_selector: Actor,
) -> Result<(PreparedAccount, bool), ExecutionFailureKind> {
    let view = public_account_view(wallet, actor_state_selector).await?;
    let present = view.is_some();
    Ok((
        PreparedAccount {
            account_id: actor_state_selector.account_id,
            account: view.unwrap_or_default(),
        },
        present,
    ))
}

async fn prepare_account<C: WalletSequencerClient>(
    wallet: &WalletCore<C>,
    identity: AccountIdentity,
    actor_state_selector: Actor,
    authorizes: bool,
) -> Result<State, ExecutionFailureKind> {
    let account_id = actor_state_selector.account_id;
    let owned_secret = wallet
        .storage
        .key_chain()
        .pub_account_secret(account_id)
        .cloned();
    let owned_evidence = owned_secret
        .as_ref()
        .map(|secret| PublicAccountEvidence::Key(initial_key(secret)));
    let (secret, evidence) = match identity {
        AccountIdentity::Public(_) => (owned_secret.filter(|_| authorizes), owned_evidence),
        AccountIdentity::PublicKeycard { .. } if authorizes => {
            keycard_support::ensure_available().map_err(ExecutionFailureKind::SignError)?;
            let (account, _) = prepare_public_account(wallet, actor_state_selector).await?;
            return Ok(State::PublicKeycard { account });
        }
        AccountIdentity::PublicNoSign(_) | AccountIdentity::PublicKeycard { .. } => {
            (None, owned_evidence)
        }
        AccountIdentity::PublicForeign { initial_key, .. } => {
            (None, Some(PublicAccountEvidence::Key(initial_key)))
        }
        AccountIdentity::PublicPda { program, seed } => {
            (None, Some(PublicAccountEvidence::Pda { program, seed }))
        }
        AccountIdentity::PrivateOwned(_) => {
            let managed = wallet
                .storage
                .key_chain()
                .managed_private_account(account_id)
                .ok_or(ExecutionFailureKind::KeyNotFoundError)?;
            let account = managed.account.clone();
            let (key, signer) = regular_key(
                &managed.keys.authorization_secret_key,
                &account,
                authorizes,
                wallet.next_key_type,
            );
            return Ok(State::Private(Box::new(AccountPreparedData {
                signer,
                ..prepared_data(
                    account_id,
                    account,
                    witness_kind(managed.kind, key),
                    managed.vpk,
                )
            })));
        }
        AccountIdentity::PrivateForeign { .. } => {
            return Err(ExecutionFailureKind::ForeignPrivateAccount(account_id));
        }
        AccountIdentity::PrivateShared { ask, vpk } => {
            let account = shared_account_state(wallet, account_id);
            let (key, signer) = regular_key(&ask, &account, authorizes, wallet.next_key_type);
            let kind = WitnessKind::Regular {
                initial_key: private_initial_key(&ask),
                key,
            };
            return Ok(State::Private(Box::new(AccountPreparedData {
                signer,
                ..prepared_data(account_id, account, kind, vpk)
            })));
        }
        AccountIdentity::PrivatePdaShared {
            authority,
            seed,
            nsk,
            vpk,
        } => {
            let kind = PrivateAccountKind::Pda {
                account_id: authority,
                seed,
            };
            return Ok(State::Private(Box::new(prepared_data(
                account_id,
                shared_account_state(wallet, account_id),
                witness_kind(&kind, RegularKey::Nullifying(nsk)),
                vpk,
            ))));
        }
    };
    let (key_type, rotation_count) = match &secret {
        Some(_) => wallet
            .current_signing_key(account_id)
            .await
            .map_err(ExecutionFailureKind::SequencerError)?,
        None => (INITIAL_KEY_TYPE, RotationCount(0)),
    };
    let (account, present) = prepare_public_account(wallet, actor_state_selector).await?;
    Ok(State::Public {
        account,
        secret,
        key_type,
        rotation_count,
        admission: Admission::of(present, evidence),
    })
}

/// The key a regular account's witness holds and, when it authorizes, its signer: unsigned until
/// [`AccountManager::sign_private`].
fn regular_key(
    ask: &AuthorizationSecretKey,
    account: &Account,
    authorizes: bool,
    next: Option<KeyType>,
) -> (RegularKey, Option<PrivateSigner>) {
    let nsk = NullifierSecretKey::from(ask);
    if !authorizes {
        return (RegularKey::Nullifying(nsk), None);
    }
    let signer = private_signer(ask, account, next);
    let auth = PrivateAuthorization {
        auth_data: Vec::new(),
        next: signer.next(),
    };
    (RegularKey::Authorized { nsk, auth }, Some(signer))
}

/// Signs with the key at `account`'s stored rotation count and rotates to the next, of type
/// `next` or of the current key's type.
fn private_signer(
    ask: &AuthorizationSecretKey,
    account: &Account,
    next: Option<KeyType>,
) -> PrivateSigner {
    let stored = SignatureState::stored(account.data.actor_state(signature_program_id()))
        .ok()
        .flatten();
    let current = stored
        .and_then(|state| KeyType::try_from(state.key.key_type).ok())
        .unwrap_or(INITIAL_KEY_TYPE);
    PrivateSigner::new(
        ask,
        SignatureState::count_of(stored),
        current,
        next.unwrap_or(current),
    )
}

fn shared_account_state<C: WalletSequencerClient>(
    wallet: &WalletCore<C>,
    account_id: AccountId,
) -> Account {
    wallet
        .private_account_state(account_id)
        .cloned()
        .unwrap_or_default()
}

fn prepared_data(
    account_id: AccountId,
    account: Account,
    kind: WitnessKind,
    vpk: ViewingPublicKey,
) -> AccountPreparedData {
    AccountPreparedData {
        kind,
        vpk,
        pre_state: PreparedAccount {
            account_id,
            account,
        },
        proof: None,
        random_seed: random_bytes(),
        address_openings: BTreeSet::new(),
        signer_programs: BTreeSet::new(),
        signer: None,
    }
}

async fn fetch_private_proofs_and_root<C: WalletSequencerClient>(
    wallet: &WalletCore<C>,
    states: &mut [State],
    message: Option<(CommitmentPosition, Commitment)>,
    claims: &[PendingMessage],
) -> Result<
    (
        CommitmentSetDigest,
        Option<MembershipProof>,
        Vec<MembershipProof>,
    ),
    ExecutionFailureKind,
> {
    let (mut private, commitments): (Vec<&mut AccountPreparedData>, Vec<Commitment>) = states
        .iter_mut()
        .filter_map(|state| match state {
            State::Private(pre) => {
                let commitment = wallet.get_private_account_commitment(pre.pre_state.account_id)?;
                Some((pre.as_mut(), commitment))
            }
            State::Public { .. } | State::PublicKeycard { .. } => None,
        })
        .unzip();
    // Message leaves are found by position alone; the received root's comes first, then the
    // claims', all under the one root the accounts are proven at.
    let messages: Vec<(CommitmentPosition, Commitment)> = message
        .into_iter()
        .chain(
            claims
                .iter()
                .map(|claim| (claim.position, claim.publication.commitment())),
        )
        .collect();
    let (proofs, message_paths, root) = wallet
        .get_proofs_and_root(
            &commitments,
            messages.iter().map(|(position, _)| *position).collect(),
        )
        .await
        .map_err(ExecutionFailureKind::SequencerError)?;

    validate_proofs_against_root(&commitments, &proofs, root)?;
    if message_paths.len() != messages.len() {
        return Err(ExecutionFailureKind::SequencerError(anyhow::anyhow!(
            "{} message paths served for {} messages.",
            message_paths.len(),
            messages.len()
        )));
    }
    let mut message_paths = messages
        .into_iter()
        .zip(message_paths)
        .map(|(message, path)| message_path_at(message, path, root));
    let message_path = message
        .map(|_| {
            message_paths
                .next()
                .expect("the root message's path comes first")
        })
        .transpose()?;
    let claim_paths = message_paths.collect::<Result<_, _>>()?;

    for (pre, proof) in private.iter_mut().zip(proofs) {
        pre.proof = proof;
    }

    Ok((root, message_path, claim_paths))
}

// The received message's path, if it sits at the requested position and reproduces `root`.
fn message_path_at(
    (position, commitment): (CommitmentPosition, Commitment),
    path: Option<MembershipProof>,
    root: CommitmentSetDigest,
) -> Result<MembershipProof, ExecutionFailureKind> {
    path.filter(|(path_position, path)| {
        *path_position == position
            && compute_digest_for_path(&commitment, position, path) == Ok(root)
    })
    .ok_or_else(|| {
        ExecutionFailureKind::SequencerError(anyhow::anyhow!(
            "No membership proof of the message at {position} reproduces the root {root:?}."
        ))
    })
}

fn validate_proofs_against_root(
    commitments: &[Commitment],
    proofs: &[Option<MembershipProof>],
    root: CommitmentSetDigest,
) -> Result<(), ExecutionFailureKind> {
    if proofs.len() != commitments.len() {
        return Err(ExecutionFailureKind::SequencerError(anyhow::anyhow!(
            "Sequencer returned {} proofs for {} commitments.",
            proofs.len(),
            commitments.len(),
        )));
    }

    for (commitment, proof) in commitments.iter().zip(proofs) {
        if let Some((position, path)) = proof
            && compute_digest_for_path(commitment, *position, path) != Ok(root)
        {
            return Err(ExecutionFailureKind::SequencerError(anyhow::anyhow!(
                "Membership proof for {commitment:?} does not reproduce the appropriate root {root:?}.",
            )));
        }
    }

    Ok(())
}

// The derivation a recovery binding proves for a private identity, at its canonical address.
pub fn recipient<C: WalletSequencerClient>(
    wallet: &WalletCore<C>,
    identity: &AccountIdentity,
) -> Option<Recipient> {
    let (npk, vpk, kind) = match identity {
        AccountIdentity::PrivateOwned(account_id) => {
            let managed = wallet
                .storage
                .key_chain()
                .managed_private_account(*account_id)?;
            (
                managed.keys.generate_nullifier_public_key(),
                managed.vpk,
                managed.kind.clone(),
            )
        }
        AccountIdentity::PrivateForeign { npk, vpk, kind } => (*npk, vpk.clone(), kind.clone()),
        AccountIdentity::PrivateShared { ask, vpk } => (
            NullifierPublicKey::from(&NullifierSecretKey::from(ask)),
            vpk.clone(),
            PrivateAccountKind::Regular {
                initial_key: private_initial_key(ask),
            },
        ),
        AccountIdentity::PrivatePdaShared {
            authority,
            seed,
            nsk,
            vpk,
        } => (
            NullifierPublicKey::from(nsk),
            vpk.clone(),
            PrivateAccountKind::Pda {
                account_id: *authority,
                seed: *seed,
            },
        ),
        AccountIdentity::Public(_)
        | AccountIdentity::PublicNoSign(_)
        | AccountIdentity::PublicForeign { .. }
        | AccountIdentity::PublicPda { .. }
        | AccountIdentity::PublicKeycard { .. } => return None,
    };
    Some(Recipient {
        npk,
        vpk,
        kind,
        opening: None,
    })
}

/// What `WitnessSet::sign` takes for an account whose key of type `current` is at
/// `rotation_count`, rotating to a key of type `next`, or of type `current`.
pub fn signer(
    secret: &PublicAccountSecret,
    rotation_count: RotationCount,
    current: KeyType,
    next: Option<KeyType>,
) -> Signer {
    Signer::new(secret, rotation_count, current, next.unwrap_or(current))
}

pub fn random_bytes() -> [u8; 32] {
    let mut bytes = [0; 32];
    OsRng.fill_bytes(&mut bytes);
    bytes
}

/// Plaintext length of the note a private account encrypts to.
fn note_plaintext_len(account: &Account) -> usize {
    PrivateAccountKind::HEADER_LEN
        .checked_add(account.to_bytes().len())
        .expect("note plaintext length fits in usize")
}

fn random_vec(len: usize) -> Vec<u8> {
    let mut bytes = vec![0; len];
    OsRng.fill_bytes(&mut bytes);
    bytes
}

/// Generates the output of an action that creates no account state: a fresh commitment seed and
/// a dummy note.
pub fn dummy_output() -> DummyOutput {
    DummyOutput {
        commitment_seed: random_bytes(),
        note: random_dummy_note(),
    }
}

/// Generates a dummy note: random bytes sized to [`CIPHERTEXT_PAD_SIZE`] and a real ML-KEM
/// ciphertext epk toward a throwaway key.
fn random_dummy_note() -> EncryptedNote {
    let ciphertext_len = usize::try_from(CIPHERTEXT_PAD_SIZE).expect("pad size fits in usize");
    let throwaway_ek = MlKem768EncapsulationKey::from_seed(&random_bytes(), &random_bytes());
    let (_, epk) = SharedSecretKey::encapsulate(&throwaway_ek);
    EncryptedNote {
        ciphertext: Ciphertext::from_inner(random_vec(ciphertext_len)),
        epk,
    }
}

#[cfg(test)]
mod tests {

    use std::future::{Ready, ready};

    use futures::executor::block_on;
    use lee_core::signing_key::TEST_INITIAL_KEY;

    use super::*;

    #[test]
    fn private_shared_is_private() {
        let acc = AccountIdentity::PrivateShared {
            ask: AuthorizationSecretKey([0; 32]),
            vpk: ViewingPublicKey::from_seed(&[2_u8; 32], &[3_u8; 32]),
        };
        assert!(acc.is_private());
        assert!(!acc.is_public());
    }

    fn private_state() -> State {
        let npk = NullifierPublicKey([0; 32]);
        let vpk = ViewingPublicKey::from_seed(&[0; 32], &[0; 32]);
        let account_id = lee::AccountId::for_regular_private_account(&npk, &vpk, &TEST_INITIAL_KEY);
        let pre_state = PreparedAccount {
            account_id,
            account: Account::default(),
        };
        State::Private(Box::new(AccountPreparedData {
            kind: WitnessKind::Regular {
                initial_key: TEST_INITIAL_KEY,
                key: RegularKey::Nullifying([0; 32]),
            },
            vpk,
            pre_state,
            proof: None,
            random_seed: [0; 32],
            address_openings: BTreeSet::new(),
            signer_programs: BTreeSet::new(),
            signer: None,
        }))
    }

    fn public_state() -> State {
        let npk = NullifierPublicKey([0; 32]);
        let vpk = ViewingPublicKey::from_seed(&[0; 32], &[0; 32]);
        let account_id = lee::AccountId::for_regular_private_account(&npk, &vpk, &TEST_INITIAL_KEY);
        let account = PreparedAccount {
            account_id,
            account: Account::default(),
        };
        State::Public {
            account,
            secret: None,
            key_type: KeyType::Schnorr,
            rotation_count: RotationCount(0),
            admission: Admission::Present,
        }
    }

    fn public_signing_state(seed: u8, balance: u128) -> State {
        public_signing_state_with(seed, Account::funded(balance))
    }

    fn public_signing_state_with(seed: u8, account: Account) -> State {
        let secret = PublicAccountSecret::new([seed; 32]);
        let account_id = lee::signature::public_account_id(&secret);
        State::Public {
            account: PreparedAccount {
                account_id,
                account,
            },
            secret: Some(secret),
            key_type: KeyType::Schnorr,
            rotation_count: RotationCount(0),
            admission: Admission::Present,
        }
    }

    /// A balance read that fails the test if the walk reaches it.
    fn never_fetches(selector: Actor) -> Ready<Result<Account, ExecutionFailureKind>> {
        panic!(
            "the payer walk must not read a balance it already holds, got {}",
            selector.account_id
        )
    }

    fn answers(
        account: &Account,
    ) -> impl FnMut(Actor) -> Ready<Result<Account, ExecutionFailureKind>> {
        let account = account.clone();
        move |_| ready(Ok(account.clone()))
    }

    fn payer(
        manager: &mut AccountManager,
        fetch: impl FnMut(Actor) -> Ready<Result<Account, ExecutionFailureKind>>,
    ) -> Option<AccountId> {
        block_on(manager.fee_payer_account_id_with(fetch)).expect("the walk succeeds")
    }

    fn manager(states: Vec<State>) -> AccountManager {
        let rows = (0..states.len())
            .map(|account| Row {
                account,
                program_account_id: NATIVE_TOKEN_PROGRAM_ID,
                authorizes: true,
            })
            .collect();
        AccountManager {
            states,
            rows,
            fee_payer: None,
            dummy_commitment_root: [0; 32],
            message_path: None,
            claim_paths: Vec::new(),
            mention_openings: HashMap::new(),
        }
    }

    fn private_signing_state(seed: u8, balance: u128) -> State {
        let ask = AuthorizationSecretKey([seed; 32]);
        let npk = NullifierPublicKey::from(&NullifierSecretKey::from(&ask));
        let vpk = ViewingPublicKey::from_seed(&[seed; 32], &[seed; 32]);
        let (key, signer) = regular_key(&ask, &Account::funded(balance), true, None);
        State::Private(Box::new(AccountPreparedData {
            kind: WitnessKind::Regular {
                initial_key: TEST_INITIAL_KEY,
                key,
            },
            vpk: vpk.clone(),
            pre_state: PreparedAccount {
                account_id: lee::AccountId::for_regular_private_account(
                    &npk,
                    &vpk,
                    &TEST_INITIAL_KEY,
                ),
                account: Account::funded(balance),
            },
            proof: None,
            random_seed: [0; 32],
            address_openings: BTreeSet::new(),
            signer_programs: BTreeSet::new(),
            signer,
        }))
    }

    // Each witness marks `PROGRAM` and holds two openings; only the authorized one whose actor was
    // mentioned with an opening is declared, once, under that mention's opening.
    #[test]
    fn private_signers_declare_one_alias_per_actor_an_authorized_witness_marks() {
        const PROGRAM: AccountId = AccountId::new([5; 32]);
        let marked = |seed: u8, kind: Option<WitnessKind>| {
            let State::Private(mut pre) = private_signing_state(seed, 0) else {
                unreachable!("a signing state is private");
            };
            if let Some(kind) = kind {
                pre.kind = kind;
            }
            pre.signer_programs.insert(PROGRAM);
            pre.address_openings
                .extend([[seed; 32], [seed.wrapping_add(100); 32]]);
            State::Private(pre)
        };
        let states = vec![
            marked(1, None),
            marked(
                2,
                Some(WitnessKind::Pda {
                    nsk: NullifierSecretKey::from(&AuthorizationSecretKey([2; 32])),
                    binding: (AccountId::new([7; 32]), PdaSeed::new([8; 32])),
                }),
            ),
            marked(
                3,
                Some(WitnessKind::Regular {
                    initial_key: TEST_INITIAL_KEY,
                    key: RegularKey::FeeOnly {
                        nsk: NullifierSecretKey::from(&AuthorizationSecretKey([3; 32])),
                        auth: PrivateAuthorization {
                            auth_data: Vec::new(),
                            next: TEST_INITIAL_KEY,
                        },
                    },
                }),
            ),
            marked(4, None),
        ];
        let ids: Vec<AccountId> = states.iter().map(State::account_id).collect();
        let manager = AccountManager {
            // The fourth is marked but its mention carried no opening.
            mention_openings: HashMap::from([
                (Actor::new(ids[0], PROGRAM), [1; 32]),
                (Actor::new(ids[1], PROGRAM), [2; 32]),
                (Actor::new(ids[2], PROGRAM), [3; 32]),
            ]),
            ..manager(states)
        };

        assert_eq!(
            manager.private_signers(),
            BTreeSet::from([Actor::new(ids[0].blinded(&[1; 32]), PROGRAM)])
        );
    }

    fn signing_witness_input(manager: &AccountManager) -> ProvingInput {
        ProvingInput {
            root: lee_core::execution_state::TransactionEntry::Sync(lee_core::RootCall {
                to: Actor::native_balance(AccountId::new([9; 32])),
                message: vec![1, 2, 3],
            }),
            claims: Vec::new(),
            fee: None,
            public_context: lee_core::execution_state::PublicExecutionContext::default(),
            private_witnesses: manager.private_witnesses().unwrap(),
            dummy_inputs: Vec::new(),
            ciphertext_padding: None,
            recoveries: Vec::new(),
            private_promotions: BTreeSet::new(),
        }
    }

    #[test]
    fn sign_private_signs_every_authorizing_witness_over_one_digest() {
        // Empty accounts, which need no membership proof.
        let empty = |seed| {
            let State::Private(mut pre) = private_signing_state(seed, 0) else {
                unreachable!("a signing state is private");
            };
            pre.pre_state.account = Account::default();
            State::Private(pre)
        };
        let manager = manager(vec![empty(1), private_state(), empty(2)]);
        let mut input = signing_witness_input(&manager);

        manager.sign_private(&mut input);

        let digest = input.private_authorization_digest();
        let signers: Vec<_> = manager
            .private_states()
            .map(|pre| pre.signer.as_ref().map(PrivateSigner::current))
            .collect();
        for (witness, current) in input.private_witnesses.iter().zip(signers) {
            match (witness.kind.authorization(), current) {
                (Some((_, auth)), Some(current)) => {
                    signature_schemes::verify(&current, &digest, &auth.auth_data).unwrap();
                }
                (None, None) => {}
                _ => panic!("a witness signs exactly when its account has a signer"),
            }
        }
    }

    #[test]
    fn choose_private_leaves_signs_each_wots_signer_with_its_leaf() {
        let ask = AuthorizationSecretKey([6; 32]);
        let stored = lee::signature::private_key_state(&ask, KeyType::Wots, RotationCount(2));
        let account = Account::default().with_actor_state(
            signature_program_id(),
            SignatureState {
                key: stored,
                rotation_count: RotationCount(2),
            }
            .encode(),
        );
        let State::Private(mut on_wots) = private_signing_state(6, 0) else {
            unreachable!("a signing state is private");
        };
        let (key, signer) = regular_key(&ask, &account, true, None);
        on_wots.kind = WitnessKind::Regular {
            initial_key: TEST_INITIAL_KEY,
            key,
        };
        on_wots.pre_state.account = account;
        on_wots.signer = signer;
        let wots_id = on_wots.pre_state.account_id;
        let fresh = private_signing_state(7, 0);
        let fresh_id = fresh.account_id();
        let mut manager = manager(vec![State::Private(on_wots), fresh]);

        let spent = manager
            .choose_private_leaves(|_, _| Ok::<_, ()>(3))
            .unwrap();

        assert_eq!(
            spent,
            vec![(wots_id, RotationCount(2)), (fresh_id, RotationCount(0))]
        );
        let signer = manager
            .private_states()
            .next()
            .and_then(|pre| pre.signer.as_ref())
            .unwrap();
        let auth_data = signer.auth_data(&[1; 32]);
        assert_eq!(auth_data[0], 3);
        signature_schemes::verify(&stored, &[1; 32], &auth_data).unwrap();
    }

    #[test]
    fn the_next_key_is_derived_at_one_past_the_stored_count() {
        let ask = AuthorizationSecretKey([6; 32]);
        let stored = lee::signature::private_key_state(&ask, INITIAL_KEY_TYPE, RotationCount(3));
        let account = Account::default().with_actor_state(
            signature_program_id(),
            SignatureState {
                key: stored,
                rotation_count: RotationCount(3),
            }
            .encode(),
        );

        let (key, signer) = regular_key(&ask, &account, true, None);

        let signer = signer.expect("an authorizing key has a signer");
        let next = lee::signature::private_key_state(&ask, INITIAL_KEY_TYPE, RotationCount(4));
        assert_eq!(signer.current(), stored);
        assert_eq!(signer.next(), next);
        let RegularKey::Authorized { auth, .. } = key else {
            panic!("an authorizing key");
        };
        assert_eq!(auth.next, next);
    }

    #[test]
    fn only_a_signing_private_witness_runs_the_signature_program() {
        assert!(!manager(vec![private_state(), public_state()]).has_private_signer());
        assert!(manager(vec![private_state(), private_signing_state(1, 0)]).has_private_signer());
    }

    #[test]
    fn the_private_fee_payer_is_the_first_authorized_account_that_can_pay_else_the_first() {
        let poor = private_signing_state(1, 99);
        let rich = private_signing_state(2, 100);
        let (poor_id, rich_id) = (poor.account_id(), rich.account_id());
        let with_payers = manager(vec![private_state(), poor, rich]);
        assert_eq!(with_payers.private_fee_payer_account_id(100), Some(rich_id));
        // Nobody holds it up front: the first authorized account pays out of what the root
        // call leaves it.
        assert_eq!(with_payers.private_fee_payer_account_id(101), Some(poor_id));
        assert_eq!(
            manager(vec![private_state()]).private_fee_payer_account_id(1),
            None
        );
    }

    #[test]
    fn a_named_private_fee_payer_is_taken_as_is() {
        let payer = private_signing_state(1, 100);
        let payer_id = payer.account_id();
        let mut manager = manager(vec![private_signing_state(2, 1_000), payer]);
        manager.fee_payer = Some(payer_id);
        assert_eq!(manager.private_fee_payer_account_id(101), Some(payer_id));
    }

    #[test]
    fn the_fee_recovery_binds_the_payers_alias() {
        let payer = private_signing_state(3, 1);
        let payer_id = payer.account_id();
        let manager = manager(vec![payer]);
        let recovery = manager.fee_recovery(payer_id, [7; 32]).unwrap();
        assert_eq!(recovery.recipient.account_id(), payer_id);
        assert_eq!(recovery.recipient.address(), payer_id.blinded(&[7; 32]));
        // Under the key the circuit derives for the payer's note, so it encapsulates once for both.
        let nsk = NullifierSecretKey::from(&AuthorizationSecretKey([3; 32]));
        let nonce = Account::funded(1)
            .nonce
            .private_account_nonce_increment(&nsk);
        assert_eq!(
            recovery.esk.0,
            EphemeralSecretKey::new(&payer_id, &[0; 32], &nonce).0
        );
    }

    #[test]
    fn fee_payer_is_the_first_of_equally_funded_public_signing_accounts() {
        let first_signing = public_signing_state(1, 1_000);
        let expected = first_signing.account().account_id;
        let mut manager = manager(vec![
            private_state(),
            first_signing,
            public_signing_state(2, 1_000),
        ]);
        assert_eq!(payer(&mut manager, never_fetches), Some(expected));
    }

    #[test]
    fn fee_payer_is_the_best_funded_public_signing_account() {
        let best = public_signing_state(2, 1_000);
        let best_id = best.account().account_id;
        let mut manager = manager(vec![public_signing_state(1, 10), best]);
        assert_eq!(payer(&mut manager, never_fetches), Some(best_id));
    }

    #[test]
    fn fee_payer_skips_a_non_signing_public_account() {
        // A tracked but unsignable public account (secret: None, e.g.
        // definition PDA passed as a non-signing input) must not be
        // designated payer -- the funded signing account is chosen instead.
        let signing = public_signing_state(3, 1_000);
        let signing_id = signing.account().account_id;
        let mut manager = manager(vec![public_state(), signing]);
        assert_eq!(payer(&mut manager, never_fetches), Some(signing_id));
    }

    #[test]
    fn fee_payer_skips_an_unfunded_signing_account_for_a_funded_one() {
        let funded = public_signing_state(5, 1_000);
        let funded_id = funded.account().account_id;
        let mut manager = manager(vec![public_signing_state(4, 0), funded]);
        // The unfunded candidate carries no native actor state, so it is read; the read
        // confirms it is empty and the walk moves on.
        assert_eq!(
            payer(&mut manager, answers(&Account::default())),
            Some(funded_id)
        );
    }

    #[test]
    fn no_public_account_means_no_fee_payer() {
        let mut manager = manager(vec![private_state()]);
        assert_eq!(payer(&mut manager, never_fetches), None);
    }

    #[test]
    fn an_all_unfunded_wallet_has_no_fee_payer() {
        let mut manager = manager(vec![public_signing_state(7, 0), public_signing_state(8, 0)]);
        assert_eq!(payer(&mut manager, answers(&Account::default())), None);
    }

    #[test]
    fn a_non_signing_public_account_alone_has_no_fee_payer() {
        let mut manager = manager(vec![public_state()]);
        assert_eq!(payer(&mut manager, never_fetches), None);
    }

    #[test]
    fn an_application_scoped_candidate_is_funded_by_the_balance_read() {
        // Prepared for an application actor state alone, so its balance is absent until read.
        let program_id = AccountId::new([9; 32]);
        let scoped = Account::default().with_actor_state(program_id, vec![1_u8; 4].into());
        let candidate = public_signing_state_with(6, scoped);
        let candidate_id = candidate.account().account_id;
        let mut manager = manager(vec![candidate]);

        assert_eq!(
            payer(&mut manager, answers(&Account::funded(500))),
            Some(candidate_id)
        );
        let merged = &manager.states[0].account().account;
        assert_eq!(
            merged.data.native_balance(),
            Ok(500),
            "the read balance is merged in"
        );
        assert_eq!(
            merged.data.actor_state(program_id).as_ref(),
            vec![1_u8; 4],
            "merging a balance read must not drop the application actor state"
        );
    }

    #[test]
    fn a_failed_balance_read_fails_the_walk() {
        let mut manager = manager(vec![public_signing_state(11, 0)]);
        let result = block_on(manager.fee_payer_account_id_with(|_| {
            ready(Err(ExecutionFailureKind::SequencerError(anyhow::anyhow!(
                "sequencer unreachable"
            ))))
        }));
        assert!(
            matches!(result, Err(ExecutionFailureKind::SequencerError(_))),
            "a failed balance read must not be silently treated as unfunded, got {result:?}"
        );
    }

    #[test]
    fn a_balance_read_at_a_different_nonce_fails_the_walk() {
        let mut manager = manager(vec![public_signing_state(12, 0)]);
        let stale = Account {
            nonce: Nonce(7),
            ..Account::funded(1_000)
        };
        let result = block_on(manager.fee_payer_account_id_with(answers(&stale)));
        assert!(
            result.is_err_and(|error| error.to_string().contains("Failed to get data")),
            "a view from a different nonce must not be merged in"
        );
    }

    #[test]
    fn signs_for_only_signing_public_accounts() {
        let signing = public_signing_state(9, 0);
        let State::Public { account, .. } = &signing else {
            unreachable!("public_signing_state builds a public account");
        };
        let signing_id = account.account_id;
        let non_signing = public_state();
        let non_signing_id = non_signing.account_id();
        let manager = manager(vec![non_signing, signing]);
        assert!(manager.signs_for(signing_id));
        assert!(!manager.signs_for(non_signing_id));
    }

    #[test]
    fn an_owned_pdas_credential_never_becomes_a_regular_one() {
        let ask = AuthorizationSecretKey([5; 32]);
        let authority = AccountId::new([6; 32]);
        let seed = PdaSeed::new([7; 32]);

        let pda = witness_kind(
            &PrivateAccountKind::Pda {
                account_id: authority,
                seed,
            },
            regular_key(&ask, &Account::default(), true, None).0,
        );
        let regular = witness_kind(
            &PrivateAccountKind::Regular {
                initial_key: TEST_INITIAL_KEY,
            },
            regular_key(&ask, &Account::default(), true, None).0,
        );

        assert!(matches!(
            pda,
            WitnessKind::Pda { nsk, binding }
                if nsk == NullifierSecretKey::from(&ask) && binding == (authority, seed)
        ));
        assert!(matches!(
            regular,
            WitnessKind::Regular {
                key: RegularKey::Authorized { .. },
                ..
            }
        ));
    }

    #[test]
    fn a_keyed_pda_is_derived_from_its_binding_and_stays_unauthorized() {
        let nsk = [1; 32];
        let npk = NullifierPublicKey::from(&nsk);
        let vpk = ViewingPublicKey::from_seed(&[2; 32], &[3; 32]);
        let authority = AccountId::new([4; 32]);
        let seed = PdaSeed::new([5; 32]);
        let kind = PrivateAccountKind::Pda {
            account_id: authority,
            seed,
        };

        let account_id = AccountId::for_private_account(&npk, &vpk, &kind);
        assert_ne!(
            account_id,
            AccountId::for_private_account(
                &npk,
                &vpk,
                &PrivateAccountKind::Regular {
                    initial_key: TEST_INITIAL_KEY,
                }
            ),
            "the binding is part of the address, not decoration",
        );

        let pre = AccountPreparedData {
            kind: witness_kind(&kind, RegularKey::Nullifying(nsk)),
            vpk,
            pre_state: PreparedAccount {
                account_id,
                account: Account::default(),
            },
            proof: None,
            random_seed: [0; 32],
            address_openings: BTreeSet::new(),
            signer_programs: BTreeSet::new(),
            signer: None,
        };

        let manager = manager(vec![State::Private(Box::new(pre))]);
        assert!(!manager.selected_actor_states()[0].is_authorized);
        let witnesses = manager.private_witnesses().unwrap();
        assert!(matches!(
            &witnesses[0].kind,
            WitnessKind::Pda { nsk: held, binding } if *held == nsk && *binding == (authority, seed)
        ));
        assert!(matches!(
            &witnesses[0].nullifier,
            NullifierWitness::Init { .. }
        ));
    }

    #[test]
    fn an_owned_account_without_authorization_keeps_only_its_nullifier_key() {
        let ask = AuthorizationSecretKey([5; 32]);
        let nsk = NullifierSecretKey::from(&ask);
        let npk = NullifierPublicKey::from(&nsk);
        let vpk = ViewingPublicKey::from_seed(&[2; 32], &[3; 32]);
        let account_id = lee::AccountId::for_regular_private_account(&npk, &vpk, &TEST_INITIAL_KEY);
        let owned = State::Private(Box::new(AccountPreparedData {
            kind: witness_kind(
                &PrivateAccountKind::Regular {
                    initial_key: TEST_INITIAL_KEY,
                },
                regular_key(&ask, &Account::funded(5), false, None).0,
            ),
            vpk,
            pre_state: PreparedAccount {
                account_id,
                account: Account::funded(5),
            },
            proof: Some((0, Vec::new())),
            random_seed: [0; 32],
            address_openings: BTreeSet::new(),
            signer_programs: BTreeSet::new(),
            signer: None,
        }));

        let manager = manager(vec![owned]);
        assert!(!manager.selected_actor_states()[0].is_authorized);
        let witnesses = manager.private_witnesses().unwrap();
        assert!(matches!(
            witnesses[0].kind,
            WitnessKind::Regular { key: RegularKey::Nullifying(kept), .. } if kept == nsk
        ));
        assert!(matches!(
            &witnesses[0].nullifier,
            NullifierWitness::Update { .. }
        ));
    }

    #[test]
    fn a_keycard_account_without_authorization_neither_signs_nor_advances_its_nonce() {
        let account_id = lee::AccountId::new([7; 32]);
        let account = || PreparedAccount {
            account_id,
            account: Account {
                nonce: Nonce(3),
                ..Account::default()
            },
        };

        let signing = manager(vec![State::PublicKeycard { account: account() }]);
        assert!(signing.selected_actor_states()[0].is_authorized);
        assert_eq!(signing.signers(), HashSet::from([account_id]));
        assert_eq!(
            signing.public_account_nonces(),
            BTreeMap::from([(account_id, Nonce(3))])
        );

        let unsigned = manager(vec![State::Public {
            account: account(),
            secret: None,
            key_type: KeyType::Schnorr,
            rotation_count: RotationCount(0),
            admission: Admission::Present,
        }]);
        assert!(!unsigned.selected_actor_states()[0].is_authorized);
        assert!(unsigned.signers().is_empty());
        assert!(unsigned.public_account_nonces().is_empty());
    }

    #[test]
    fn only_an_absent_non_signing_public_account_carries_admission_evidence() {
        let key_evidence =
            PublicAccountEvidence::Key(initial_key(&PublicAccountSecret::new([9; 32])));
        assert_eq!(
            Admission::of(false, Some(key_evidence.clone())),
            Admission::Evidence(key_evidence.clone())
        );
        assert_eq!(
            Admission::of(true, Some(key_evidence.clone())),
            Admission::Present
        );
        assert_eq!(Admission::of(false, None), Admission::Missing);

        let signer = PublicAccountSecret::new([8; 32]);
        let signer_evidence = PublicAccountEvidence::Key(initial_key(&signer));
        let pda = PublicAccountEvidence::Pda {
            program: AccountId::new([4; 32]),
            seed: PdaSeed::new([5; 32]),
        };
        let public = |secret, admission| State::Public {
            account: PreparedAccount {
                account_id: AccountId::new([1; 32]),
                account: Account::default(),
            },
            secret,
            key_type: KeyType::Schnorr,
            rotation_count: RotationCount(0),
            admission,
        };
        let manager = manager(vec![
            public(None, Admission::Evidence(key_evidence.clone())),
            public(None, Admission::Evidence(pda.clone())),
            public(None, Admission::Present),
            public(Some(signer), Admission::Evidence(signer_evidence.clone())),
            public(None, Admission::Evidence(signer_evidence.clone())),
            private_state(),
        ]);

        assert_eq!(
            manager.admission_evidence(),
            vec![key_evidence, pda, signer_evidence]
        );
    }

    #[test]
    fn admitted_accounts_are_signers_and_accounts_present_or_carrying_evidence() {
        let signer = PublicAccountSecret::new([8; 32]);
        let signer_evidence = PublicAccountEvidence::Key(initial_key(&signer));
        let public = |tag, secret, admission| State::Public {
            account: PreparedAccount {
                account_id: AccountId::new([tag; 32]),
                account: Account::default(),
            },
            secret,
            key_type: KeyType::Schnorr,
            rotation_count: RotationCount(0),
            admission,
        };
        let pda = PublicAccountEvidence::Pda {
            program: AccountId::new([4; 32]),
            seed: PdaSeed::new([5; 32]),
        };

        let manager = manager(vec![
            public(1, Some(signer), Admission::Evidence(signer_evidence)),
            public(2, None, Admission::Present),
            public(3, None, Admission::Evidence(pda)),
            public(4, None, Admission::Missing),
            State::PublicKeycard {
                account: PreparedAccount {
                    account_id: AccountId::new([5; 32]),
                    account: Account::default(),
                },
            },
            public(6, None, Admission::Missing),
            public(7, None, Admission::Present),
            private_state(),
        ]);

        assert_eq!(
            manager.admitted_accounts(),
            BTreeSet::from([1, 2, 3, 5, 7].map(|tag| AccountId::new([tag; 32])))
        );
    }

    #[test]
    fn a_public_foreign_identity_names_its_keys_account_and_is_kept_without_signing() {
        let key = initial_key(&PublicAccountSecret::new([9; 32]));
        let account_id = AccountId::for_initial_key(&key);
        let foreign = AccountIdentity::public_foreign(key).expect("an initial key");

        assert!(foreign.is_public());
        assert_eq!(foreign.account_id(), account_id);
        assert_eq!(foreign.public_account_id(), Some(account_id));
        assert_eq!(foreign.clone().without_signing(), foreign);
    }

    #[test]
    fn an_unsigned_public_account_is_mentioned_alike_however_it_is_spelled() {
        let account_id = AccountId::new([7; 32]);
        for unsigned in [
            AccountIdentity::PublicNoSign(account_id).balance(),
            AccountIdentity::Public(account_id)
                .balance()
                .without_authorization(),
            AccountMention {
                identity: AccountIdentity::PublicNoSign(account_id),
                program_account_id: NATIVE_TOKEN_PROGRAM_ID,
                authorizes: true,
                address_openings: BTreeSet::new(),
            }
            .normalized(),
        ] {
            assert_eq!(unsigned.identity, AccountIdentity::Public(account_id));
            assert!(!unsigned.authorizes);
        }
    }

    #[test]
    fn an_account_holding_state_without_a_membership_proof_is_refused() {
        let nonce_only = Account {
            nonce: Nonce(1),
            ..Account::default()
        };
        for account in [Account::funded(5), nonce_only] {
            let State::Private(mut pre) = private_state() else {
                panic!("private_state builds a private account")
            };
            pre.pre_state.account = account;
            let account_id = pre.pre_state.account_id;

            assert!(matches!(
                manager(vec![State::Private(pre)]).private_witnesses(),
                Err(ExecutionFailureKind::MissingMembershipProof(refused)) if refused == account_id
            ));
        }
    }

    #[test]
    fn dummy_inputs_default_pads_private_count_to_max() {
        let max = AccountManager::PADDED_PRIVATE_ACTIONS;

        // Empty txs get padded to the max.
        assert_eq!(manager(vec![]).dummy_inputs_default().len(), max);
        // In a padded transaction, the padding amount depends on
        // the amount of private accounts used.
        assert_eq!(
            manager(vec![private_state(), private_state()])
                .dummy_inputs_default()
                .len(),
            max - 2
        );
        assert_eq!(
            manager(vec![private_state(), public_state(), private_state()])
                .dummy_inputs_default()
                .len(),
            max - 2
        );

        // If the private accounts in the transaction exceed the max, no padding
        // is done.
        let full: Vec<State> = std::iter::repeat_with(private_state).take(max).collect();
        assert_eq!(manager(full).dummy_inputs_default().len(), 0);
        let over: Vec<State> = std::iter::repeat_with(private_state)
            .take(max + 2)
            .collect();
        assert_eq!(manager(over).dummy_inputs_default().len(), 0);

        // A received message's spend takes a padding slot like an account's.
        let receiving = |states| AccountManager {
            message_path: Some((0, Vec::new())),
            ..manager(states)
        };
        assert_eq!(
            receiving(vec![private_state()])
                .dummy_inputs_default()
                .len(),
            max - 2
        );
        let full: Vec<State> = std::iter::repeat_with(private_state)
            .take(max - 1)
            .collect();
        assert_eq!(receiving(full).dummy_inputs_default().len(), 0);
        let over: Vec<State> = std::iter::repeat_with(private_state).take(max).collect();
        assert_eq!(receiving(over).dummy_inputs_default().len(), 0);
    }

    #[test]
    fn a_receipt_takes_only_the_message_path_at_its_position_that_reproduces_the_root() {
        let commitment = Commitment::new(&AccountId::new([0; 32]), &Account::default());
        let path = (3, vec![[1; 32], [2; 32]]);
        let root = compute_digest_for_path(&commitment, path.0, &path.1).unwrap();

        assert_eq!(
            message_path_at((3, commitment), Some(path.clone()), root).unwrap(),
            path
        );
        for (case, position, path, root) in [
            ("no path", 3, None, root),
            ("another position", 2, Some(path.clone()), root),
            ("another root", 3, Some(path), [4; 32]),
        ] {
            assert!(
                matches!(
                    message_path_at((position, commitment), path, root),
                    Err(ExecutionFailureKind::SequencerError(_))
                ),
                "{case}"
            );
        }
    }

    #[test]
    fn dummy_notes_are_padded_to_the_wallet_pad() {
        let expected = usize::try_from(CIPHERTEXT_PAD_SIZE).expect("pad size fits in usize");
        let lengths: Vec<usize> = manager(vec![])
            .dummy_inputs_default()
            .iter()
            .map(|dummy| dummy.output.note.ciphertext.as_bytes().len())
            .collect();

        assert_eq!(
            lengths,
            vec![expected; AccountManager::PADDED_PRIVATE_ACTIONS]
        );
    }

    #[test]
    fn oversized_private_accounts_are_reported() {
        let pad = usize::try_from(CIPHERTEXT_PAD_SIZE).expect("pad size fits in usize");
        let mut state = private_state();
        let State::Private(pre) = &mut state else {
            panic!("private_state builds a private account")
        };
        pre.pre_state
            .account
            .data
            .set_actor_state(AccountId::new([9_u8; 32]), vec![0_u8; pad].into());
        let account_id = pre.pre_state.account_id;

        assert_eq!(
            manager(vec![state]).accounts_outgrowing_pad(),
            vec![account_id]
        );
        assert!(
            manager(vec![private_state()])
                .accounts_outgrowing_pad()
                .is_empty()
        );
    }

    #[test]
    fn the_presenter_draws_a_fresh_alias_per_message_of_a_private_account() {
        let (private, public) = (AccountId::new([1; 32]), AccountId::new([2; 32]));
        let mut present = manager(vec![State::Private(Box::new(AccountPreparedData {
            kind: WitnessKind::Regular {
                initial_key: TEST_INITIAL_KEY,
                key: RegularKey::Nullifying([4; 32]),
            },
            vpk: ViewingPublicKey::from_seed(&[0; 32], &[0; 32]),
            pre_state: PreparedAccount {
                account_id: private,
                account: Account::default(),
            },
            proof: None,
            random_seed: [0; 32],
            address_openings: BTreeSet::from([[9; 32]]),
            signer_programs: BTreeSet::new(),
            signer: None,
        }))])
        .presenter(None);

        let factors: HashSet<[u8; 32]> = std::iter::repeat_with(|| {
            present.present(Presenting::Sender, Actor::native_balance(private))
        })
        .take(3)
        .map(|presentation| {
            let SenderPresentation::Blinded(factor) = presentation else {
                panic!("a private account presents an alias");
            };
            factor
        })
        .collect();

        assert_eq!(factors.len(), 3);
        assert!(!factors.contains(&[9; 32]));
        assert_eq!(
            present.present(Presenting::Sender, Actor::native_balance(public)),
            SenderPresentation::Canonical
        );
    }

    #[test]
    fn the_presenter_presents_a_grant_over_a_mentioned_actor_under_its_mention_opening() {
        let private = AccountId::new([1; 32]);
        let mentioned = Actor::native_balance(private);
        let other = Actor::new(private, AccountId::new([3; 32]));
        let mut present = AccountManager {
            mention_openings: HashMap::from([(mentioned, [9; 32])]),
            ..manager(vec![State::Private(Box::new(AccountPreparedData {
                kind: WitnessKind::Regular {
                    initial_key: TEST_INITIAL_KEY,
                    key: RegularKey::Nullifying([4; 32]),
                },
                vpk: ViewingPublicKey::from_seed(&[0; 32], &[0; 32]),
                pre_state: PreparedAccount {
                    account_id: private,
                    account: Account::default(),
                },
                proof: None,
                random_seed: [0; 32],
                address_openings: BTreeSet::from([[9; 32]]),
                signer_programs: BTreeSet::new(),
                signer: None,
            }))])
        }
        .presenter(None);

        let pinned = SenderPresentation::Blinded([9; 32]);
        assert_eq!(present.present(Presenting::Grant, mentioned), pinned);
        assert_eq!(present.present(Presenting::Grant, mentioned), pinned);
        assert_ne!(present.present(Presenting::Grant, other), pinned);
        assert_ne!(present.present(Presenting::Sender, mentioned), pinned);
    }

    #[test]
    fn the_presenter_presents_a_mentioned_fee_payers_grant_under_its_mention_opening() {
        let payer = AccountId::new([1; 32]);
        let balance = Actor::native_balance(payer);
        let mut present = AccountManager {
            mention_openings: HashMap::from([(balance, [9; 32])]),
            ..manager(Vec::new())
        }
        .presenter(Some((payer, [8; 32])));

        assert_eq!(
            present.present(Presenting::Grant, balance),
            SenderPresentation::Blinded([9; 32])
        );
        assert_eq!(
            present.present(Presenting::Sender, balance),
            SenderPresentation::Blinded([8; 32])
        );
    }
}
