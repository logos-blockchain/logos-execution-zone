//! Test-only private account keys: the one place tests derive a private account's id, witnesses
//! and recipients.

use std::collections::BTreeSet;

use crate::{
    AuthorizationSecretKey, DUMMY_COMMITMENT_HASH, EncryptedNote, EphemeralPublicKey,
    MembershipProof, NoteEncapsulation, NullifierPublicKey, NullifierSecretKey, NullifierWitness,
    PrivateAccountKind, PrivateWitness, Recipient, RegularKey, SealedMessage, SharedSecretKey,
    WitnessKind,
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
    viewing_seed: [u8; 64],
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
            viewing_seed,
            kind: PrivateAccountKind::Regular,
        }
    }

    /// The private PDA of `authority` and `seed` held by these keys.
    #[must_use]
    pub const fn pda(self, authority: AccountId, seed: PdaSeed) -> Self {
        Self {
            kind: PrivateAccountKind::Pda {
                account_id: authority,
                seed,
            },
            ..self
        }
    }

    /// The shared account held by these keys.
    #[must_use]
    pub const fn shared(self) -> Self {
        Self {
            kind: PrivateAccountKind::Shared,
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
        let (d, z) = self.viewing_halves();
        ViewingPublicKey::from_seed(d, z)
    }

    #[must_use]
    pub fn decapsulate(&self, epk: &EphemeralPublicKey) -> Option<SharedSecretKey> {
        let (d, z) = self.viewing_halves();
        SharedSecretKey::decapsulate(epk, d, z)
    }

    /// Opens a sealed message to this account, as `SealedMessage::open`.
    #[must_use]
    pub fn open(&self, sealed: &SealedMessage) -> Option<(MessageBody, Recipient, [u8; 32])> {
        let (d, z) = self.viewing_halves();
        sealed.open(self.npk(), d, z)
    }

    /// Recovers the recipient a recovery note binds at `address`, as `Recipient::recover`.
    #[must_use]
    pub fn recover(&self, address: AccountId, note: &EncryptedNote) -> Option<Recipient> {
        let (d, z) = self.viewing_halves();
        Recipient::recover(address, note, d, z)
    }

    #[must_use]
    pub const fn kind(&self) -> &PrivateAccountKind {
        &self.kind
    }

    #[must_use]
    pub fn account_id(&self) -> AccountId {
        AccountId::for_private_account(&self.npk(), &self.vpk(), &self.kind)
    }

    /// Initializes the account: `Regular(Authorized(ask))`, `Shared(Authorized(ask))`, or
    /// `Pda { nsk, binding }`.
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

    /// Initializes the account with `Regular(Nullifying(nsk))`, or `Shared(Nullifying(nsk))`.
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

    const fn viewing_halves(&self) -> (&[u8; 32], &[u8; 32]) {
        (
            self.viewing_seed.first_chunk().expect("seed is 64 bytes"),
            self.viewing_seed.last_chunk().expect("seed is 64 bytes"),
        )
    }

    const fn init() -> NullifierWitness {
        NullifierWitness::Init {
            commitment_root: DUMMY_COMMITMENT_HASH,
        }
    }

    fn authorized_kind(&self) -> WitnessKind {
        match &self.kind {
            PrivateAccountKind::Regular => WitnessKind::Regular(RegularKey::Authorized(self.ask)),
            PrivateAccountKind::Shared => WitnessKind::Shared(RegularKey::Authorized(self.ask)),
            PrivateAccountKind::Pda { account_id, seed } => WitnessKind::Pda {
                nsk: self.nsk(),
                binding: (*account_id, *seed),
            },
        }
    }

    fn nullifying_kind(&self) -> WitnessKind {
        let key = RegularKey::Nullifying(self.nsk());
        match self.kind {
            PrivateAccountKind::Regular => WitnessKind::Regular(key),
            PrivateAccountKind::Shared => WitnessKind::Shared(key),
            PrivateAccountKind::Pda { .. } => {
                panic!("a nullifying witness is for a regular or shared account")
            }
        }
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
            encapsulation: NoteEncapsulation::Guest,
        }
    }
}
