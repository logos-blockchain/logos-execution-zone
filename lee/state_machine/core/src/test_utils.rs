//! Test-only private account keys: the one place tests derive a private account's id, witnesses
//! and recipients.

use std::collections::BTreeSet;

use crate::{
    AuthorizationSecretKey, DUMMY_COMMITMENT_HASH, EncryptedNote, EphemeralPublicKey,
    MembershipProof, NullifierPublicKey, NullifierSecretKey, NullifierWitness, PrivateAccountKind,
    PrivateWitness, Recipient, RegularKey, SealedMessage, SharedSecretKey, ViewingScheme,
    ViewingSeed, WitnessKind,
    account::{Account, AccountId},
    encryption::ViewingPublicKey,
    native_token::NATIVE_TOKEN_PROGRAM_ID,
    program::{MessageBody, PdaSeed},
};

/// A private account's keys as tests hold them. Fields are private: tests reach the keys through
/// the accessors.
#[derive(Clone)]
pub struct TestPrivateAccount {
    ask: AuthorizationSecretKey,
    viewing_seed: ViewingSeed,
    scheme: ViewingScheme,
    kind: PrivateAccountKind,
}

impl TestPrivateAccount {
    /// A regular account with `ask` `[tag; 32]` and viewing seed `[tag; 64]`.
    #[must_use]
    pub const fn new(tag: u8) -> Self {
        Self::from_parts([tag; 32], [tag; 64])
    }

    #[must_use]
    pub const fn from_parts(ask: [u8; 32], viewing_seed: [u8; 64]) -> Self {
        Self {
            ask: AuthorizationSecretKey(ask),
            viewing_seed: ViewingSeed(viewing_seed),
            scheme: ViewingScheme::MlKem768,
            kind: PrivateAccountKind::Regular,
        }
    }

    /// The same keys with their viewing key under `scheme`.
    #[must_use]
    pub fn with_scheme(self, scheme: ViewingScheme) -> Self {
        Self { scheme, ..self }
    }

    /// The private PDA of `authority` and `seed` held by these keys.
    #[must_use]
    pub fn pda(self, authority: AccountId, seed: PdaSeed) -> Self {
        Self {
            kind: PrivateAccountKind::Pda {
                account_id: authority,
                seed,
            },
            ..self
        }
    }

    #[must_use]
    pub const fn ask(&self) -> AuthorizationSecretKey {
        self.ask
    }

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
        ViewingPublicKey::from_seed(self.scheme, &self.viewing_seed)
    }

    #[must_use]
    pub fn decapsulate(&self, epk: &EphemeralPublicKey) -> Option<SharedSecretKey> {
        SharedSecretKey::decapsulate(self.scheme, epk, &self.viewing_seed)
    }

    /// Opens a sealed message to this account, as `SealedMessage::open`.
    #[must_use]
    pub fn open(&self, sealed: &SealedMessage) -> Option<(MessageBody, Recipient, [u8; 32])> {
        sealed.open(self.npk(), self.scheme, &self.viewing_seed)
    }

    /// Recovers the recipient a recovery note binds at `address`, as `Recipient::recover`.
    #[must_use]
    pub fn recover(&self, address: AccountId, note: &EncryptedNote) -> Option<Recipient> {
        Recipient::recover(address, note, self.scheme, &self.viewing_seed)
    }

    #[must_use]
    pub const fn kind(&self) -> &PrivateAccountKind {
        &self.kind
    }

    #[must_use]
    pub fn account_id(&self) -> AccountId {
        AccountId::for_private_account(&self.npk(), &self.vpk(), &self.kind)
    }

    /// Initializes the account: `Regular(Authorized(ask))`, or `Pda { nsk, binding }`.
    #[must_use]
    pub fn init_witness(&self) -> PrivateWitness {
        self.witness(self.authorized_kind(), Self::init())
    }

    #[must_use]
    pub fn update_witness(
        &self,
        account: Account,
        membership_proof: MembershipProof,
    ) -> PrivateWitness {
        self.witness(
            self.authorized_kind(),
            NullifierWitness::Update {
                account,
                membership_proof,
            },
        )
    }

    /// Initializes the account with `Regular(Nullifying(nsk))`.
    #[must_use]
    pub fn nullifying_init_witness(&self) -> PrivateWitness {
        self.witness(self.nullifying_kind(), Self::init())
    }

    #[must_use]
    pub fn nullifying_update_witness(
        &self,
        account: Account,
        membership_proof: MembershipProof,
    ) -> PrivateWitness {
        self.witness(
            self.nullifying_kind(),
            NullifierWitness::Update {
                account,
                membership_proof,
            },
        )
    }

    #[must_use]
    pub fn recipient(&self, opening: Option<[u8; 32]>) -> Recipient {
        Recipient {
            npk: self.npk(),
            vpk: self.vpk(),
            kind: self.kind.clone(),
            opening,
        }
    }

    const fn init() -> NullifierWitness {
        NullifierWitness::Init {
            commitment_root: DUMMY_COMMITMENT_HASH,
        }
    }

    fn authorized_kind(&self) -> WitnessKind {
        match &self.kind {
            PrivateAccountKind::Regular => WitnessKind::Regular(RegularKey::Authorized(self.ask)),
            PrivateAccountKind::Pda { account_id, seed } => WitnessKind::Pda {
                nsk: self.nsk(),
                binding: (*account_id, *seed),
            },
        }
    }

    fn nullifying_kind(&self) -> WitnessKind {
        assert!(
            self.kind == PrivateAccountKind::Regular,
            "a nullifying witness is for a regular account"
        );
        WitnessKind::Regular(RegularKey::Nullifying(self.nsk()))
    }

    /// Authorized witnesses grant the native token program at the root; others grant nothing.
    fn witness(&self, kind: WitnessKind, nullifier: NullifierWitness) -> PrivateWitness {
        let signer_programs = if kind.is_authorized() {
            BTreeSet::from([NATIVE_TOKEN_PROGRAM_ID])
        } else {
            BTreeSet::new()
        };
        PrivateWitness {
            vpk: self.vpk(),
            random_seed: [0; 32],
            kind,
            nullifier,
            address_openings: BTreeSet::new(),
            signer_programs,
        }
    }
}
