#![expect(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "This is a CLI application, printing to stdout and stderr is expected and convenient"
)]
#![expect(
    clippy::shadow_unrelated,
    reason = "Most of the shadows come from args parsing which is ok"
)]

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet, hash_map::Entry},
    path::PathBuf,
    sync::{Arc, Mutex},
};

pub use account_manager::{
    AccountIdentity, AccountMention, CIPHERTEXT_PAD_SIZE, SelectedActorState,
};
use anyhow::{Context as _, Result, ensure};
use bip39::Mnemonic;
use common::{
    HashType, PageLimit,
    block::{Block, TransactionReceipt},
    transaction::LeeTransaction,
};
use config::WalletConfig;
pub use fees::{DeclaredFee, DryRunReport, FeeParams, PrivateFee};
use futures::TryFutureExt as _;
use key_protocol::key_management::key_tree::chain_index::ChainIndex;
use lee::{
    Account, AccountId, BoundaryStep, EncryptedNote, PredictedCrossMessages, Presenter, Presenting,
    PrivacyPreservingTransaction, ProgramId, ProvingInput, PublicExecutionContext, PublicationMode,
    PublicationsPage, Recipient, RecipientEncryption, SenderPresentation, Simulation,
    privacy_preserving_transaction::{
        circuit::{Dependency, ProgramCatalog, ProgramKind},
        message::Message,
    },
    signature::{INITIAL_KEY_TYPE, KeyType, Signer},
};
use lee_core::{
    BlockId, Commitment, CommitmentPosition, CommitmentSetDigest, EphemeralSecretKey, FeeTransfer,
    MembershipProof, MessageWitness, Nullifier, NullifierSecretKey, PrivateAccountKind, RootCall,
    SharedSecretKey,
    account::{Actor, ActorState, Nonce},
    execution_state::{Authority, TransactionEntry},
    native_token::NATIVE_TOKEN_PROGRAM_ID,
    program::{MessageBody, MessageData, PROGRAM_LOADER_ACCOUNT_ID, Publication},
    signing_key::{RotationCount, SignatureState, SigningKeyState, signature_program_id},
};
/// The fee quote a [`WalletSequencerClient`] returns.
pub use sequencer_service_rpc::FeeStateQuote;
use sequencer_service_rpc::{RpcClient, SequencerClient, SequencerClientBuilder};
use storage::{
    Storage, StorageKey,
    leaf_records::{LeafError, LeafRecords, SignerCount},
    spent_nullifiers::SpentNullifiers,
};
use tokio::io::AsyncWriteExt as _;
use tracing::warn;
use url::Url;

use crate::{
    account::{AccountIdWithPrivacy, Label},
    config::WalletConfigOverrides,
    poller::TxPoller,
    program_facades::program_loader::ProgramLoader,
    storage::key_chain::{SharedAccountDerivation, SharedAccountEntry, UserKeyChain},
};

pub mod account;
mod account_manager;
pub mod cli;
pub mod config;
mod fees;
mod keycard_support;
pub mod poller;
pub mod program_facades;
pub mod storage;
pub mod utils;

pub const SUPPRESS_VERBOSE_PRINTS: &str = "SUPPRESS_VERBOSE_PRINTS";

pub const HOME_DIR_ENV_VAR: &str = "LEE_WALLET_HOME_DIR";

/// Env var holding the storage password, read instead of prompting for it.
pub const PASSWORD_ENV_VAR: &str = "LEE_WALLET_PASSWORD";

/// Default execution gas limit for wallet-built public transactions,
/// equal to the max cap since dry-runs will determine the correct fee anyways,
/// or the excess will be refunded in the end.
pub const DEFAULT_GAS_LIMIT: u64 = fee_core::market::MAX_GAS_EXEC;

/// Base fee the default `max_fee` is sized against: 8x the genesis minimum,
/// so defaults survive early congestion without re-signing.
const ASSUMED_BASE_FEE: u128 = 64;

/// Serialized-size allowance the default `max_fee` is sized against.
const ASSUMED_DATA_BYTES: u128 = 100_000;

/// Default cap on the fee reservation for wallet-built public transactions.
pub const DEFAULT_MAX_FEE: u128 = max_fee_for(DEFAULT_GAS_LIMIT);

/// The most pending credits one send claims: with its accounts and a received root, a
/// transaction stays within the private actions the wallet pads to.
const MAX_SWEPT_CLAIMS: usize = 4;

/// The most blocks past the sync cursor a send scans for spent receipts before claiming pending
/// credits.
const MAX_SWEEP_SCAN_BLOCKS: u64 = 64;

/// How many times a send prices its reserve again after the screen finds it below the head fee.
const MAX_REPRICES: u32 = 2;

/// Info returned when creating a shared account.
pub struct SharedAccountInfo {
    pub account_id: AccountId,
    pub npk: lee_core::NullifierPublicKey,
    pub vpk: lee_core::encryption::ViewingPublicKey,
    /// A regular account's initial signing key; `None` for a PDA.
    pub initial_key: Option<SigningKeyState>,
}

#[derive(Default)]
pub struct AsyncDelivery {
    pub recoveries: Vec<RecipientEncryption>,
    pub seals: Vec<Recipient>,
    // Each names its sender canonically and must match a durable async message of private
    // execution, one apiece, which is published clear.
    pub clear_messages: Vec<MessageBody>,
    pub promotions: Promotions,
}

// The async messages to execute at once: the listed candidates and, unless `listed_only`, each
// async message to an account this transaction witnesses.
#[derive(Default)]
pub struct Promotions {
    pub public: BTreeSet<u64>,
    pub private: BTreeSet<u64>,
    pub listed_only: bool,
}

// A pending message's body as this wallet reads it, and the recipient its recovery note or seal
// names.
pub struct PendingMessage {
    pub position: CommitmentPosition,
    pub publication: Publication,
    pub body: MessageBody,
    pub recipient: Recipient,
    /// A sealed message's commitment randomness.
    pub rho: Option<[u8; 32]>,
    /// The nullifier receiving it.
    pub receipt: Nullifier,
}

impl PendingMessage {
    /// The amount this message credits its recipient's native balance with,
    /// if it is a native credit.
    #[must_use]
    pub fn native_credit(&self) -> Option<u128> {
        if self.body.to.program_account_id != NATIVE_TOKEN_PROGRAM_ID {
            return None;
        }
        match borsh::from_slice(&self.body.message).ok()? {
            lee_core::native_token::Message::Credit(amount) => Some(amount),
            lee_core::native_token::Message::Transfer { .. }
            | lee_core::native_token::Message::ReadState => None,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ExecutionFailureKind {
    #[error("Failed to get data from sequencer")]
    SequencerError(#[source] anyhow::Error),
    #[error("Inputs amounts does not match outputs")]
    AmountMismatchError,
    #[error("Accounts key not found")]
    KeyNotFoundError,
    #[error("Sequencer client error: {0}")]
    SequencerClientError(String),
    /// A privacy-preserving transaction's fee reserve the head fee outgrew: priced again off a
    /// fresh quote, it may pass.
    #[error("Sequencer client error: {0}")]
    PrivateFeeBelowHead(String),
    #[error("Can not pay for operation")]
    InsufficientFundsError,
    #[error("Account {0} data is invalid")]
    AccountDataError(AccountId),
    #[error("Account {0} is mentioned with conflicting identities")]
    ConflictingAccountIdentity(AccountId),
    #[error("Account {0} holds state but has no membership proof to update it")]
    MissingMembershipProof(AccountId),
    #[error("Account {0} is a foreign private account, which this wallet cannot witness")]
    ForeignPrivateAccount(AccountId),
    #[error("A claimed message reaches {0}, which the transaction does not witness")]
    UnwitnessedClaim(AccountId),
    #[error(transparent)]
    SegmentChain(#[from] program_loader_core::SegmentChainError),
    #[error("Program bytecode is not a valid RISC0 program binary")]
    InvalidProgramBinary(#[source] anyhow::Error),
    #[error(
        "Program uses a non-default kernel ELF; only programs built with the protocol's \
         default kernel can be deployed"
    )]
    UnsupportedKernelElf,
    #[error("Failed to build transaction: {0}")]
    TransactionBuildError(#[from] lee::error::LeeError),
    #[error("Failed to sign transaction: {0}")]
    SignError(anyhow::Error),
    #[error("Dry run: the transaction was simulated and not sent")]
    DryRun(Box<DryRunReport>),
    #[error(
        "The transaction reverts when simulated and would still pay its fee, so it was not sent: \
         {0}"
    )]
    SimulatedRevert(String),
    #[error(transparent)]
    LeavesExhausted(#[from] LeafError),
    #[error("Not signing again at a rotation count a transaction was already sent at")]
    ResendDeclined,
    #[error("Sending transaction failed for each client")]
    MultiSequencerTransactionSendError,
    #[error("Failed to store wallet data")]
    StorageError(#[source] anyhow::Error),
    #[error("Failed to join a task: {0}")]
    JoinError(#[from] tokio::task::JoinError),
}

#[expect(
    clippy::wildcard_enum_match_arm,
    reason = "It is by design, other variants of no use to wallet"
)]
impl From<sequencer_service_rpc::ClientError> for ExecutionFailureKind {
    fn from(value: sequencer_service_rpc::ClientError) -> Self {
        match value {
            sequencer_service_rpc::ClientError::Custom(val) => Self::SequencerClientError(val),
            sequencer_service_rpc::ClientError::Call(err_obj)
                if err_obj.code() == sequencer_service_rpc::PRIVATE_FEE_BELOW_HEAD_ERROR_CODE =>
            {
                Self::PrivateFeeBelowHead(err_obj.message().to_owned())
            }
            sequencer_service_rpc::ClientError::Call(err_obj) => {
                Self::SequencerClientError(err_obj.message().to_owned())
            }
            other => Self::SequencerError(anyhow::Error::from(other)),
        }
    }
}

/// What simulating a public transaction measured, see [`WalletCore::measure_public`].
struct PublicMeasure {
    cycles: u64,
    /// Why the action reverts; a reverted action still pays its fee.
    revert_reason: Option<String>,
    /// The size of the signed transaction.
    wire_bytes: u64,
    quote: FeeStateQuote,
    /// What the simulation ran on, to run it again.
    run: PublicRun,
}

/// An unsigned public transaction with the states and programs it is simulated against.
#[derive(Clone)]
struct PublicRun {
    tx: lee::PublicTransaction,
    simulation: Simulation,
    programs: ProgramCatalog,
}

impl PublicRun {
    /// Simulates the transaction within `budget` cycles, with `held` taken from its payer's
    /// native balance first as settlement holds the fee: its cycles and why it reverts.
    async fn simulate(
        &self,
        budget: u64,
        held: Option<(AccountId, u128)>,
    ) -> Result<(u64, Option<String>), ExecutionFailureKind> {
        let Self {
            tx,
            mut simulation,
            programs,
        } = self.clone();
        if let Some((payer, amount)) = held
            && let Some(state) = simulation
                .public_actor_states
                .get_mut(&Actor::native_balance(payer))
        {
            let balance = lee_core::native_token::decode_balance(state).unwrap_or_default();
            *state = lee_core::native_token::encode_balance(balance.saturating_sub(amount));
        }
        let (cycles, result) = tokio::task::spawn_blocking(move || {
            lee::simulate_public_transaction(&tx, &simulation, &programs, budget)
        })
        .await?;
        match result {
            Ok(()) => Ok((cycles, None)),
            Err(err) if err.is_chargeable() => {
                Ok((cycles, Some(format!("{:#}", anyhow::Error::from(err)))))
            }
            // Settlement would reject it outright rather than charge it.
            Err(err) => Err(ExecutionFailureKind::TransactionBuildError(err)),
        }
    }
}

/// The reserve a send prices at a quote, see [`WalletCore::reserve_pricing`].
struct ReservePricing {
    fee_at_head: u128,
    exec_ceiling: u64,
    stor_ceiling: u64,
    headroom_reserve: u128,
}

/// A received message a transaction starts from. Its membership path comes with the proofs of the
/// transaction's accounts, so every action spends under one root.
struct Receipt {
    body: MessageBody,
    position: CommitmentPosition,
    rho: Option<[u8; 32]>,
    commitment: Commitment,
}

// A presenter recording each actor as presented, for the publication choice to map back.
struct RecordingPresenter<P> {
    presenter: P,
    senders: Arc<Mutex<HashMap<Actor, Actor>>>,
}

impl<P: Presenter> Presenter for RecordingPresenter<P> {
    fn present(&mut self, presenting: Presenting, actor: Actor) -> SenderPresentation {
        let presentation = self.presenter.present(presenting, actor);
        let presented = match presentation {
            SenderPresentation::Canonical => actor,
            SenderPresentation::Blinded(factor) => {
                Actor::new(actor.account_id.blinded(&factor), actor.program_account_id)
            }
        };
        self.senders
            .lock()
            .expect("the sender map's lock is never poisoned")
            .insert(presented, actor);
        presentation
    }
}

#[expect(async_fn_in_trait, reason = "For internal usage only")]
pub trait WalletSequencerClient: Clone {
    type Error: std::error::Error + Into<ExecutionFailureKind> + Send + Sync + 'static;

    async fn send_transaction(&self, tx: LeeTransaction) -> Result<HashType, Self::Error>;

    /// The zone of the sequencer's head state, which every signature is bound to.
    async fn get_zone_id(&self) -> Result<[u8; 32], Self::Error>;

    async fn get_block(&self, block_id: BlockId) -> Result<Option<Block>, Self::Error>;

    async fn get_block_range(
        &self,
        start_block_id: BlockId,
        end_block_id: BlockId,
    ) -> Result<Vec<Block>, Self::Error>;

    async fn get_last_block_id(&self) -> Result<BlockId, Self::Error>;

    async fn get_account_balance(&self, account_id: AccountId) -> Result<u128, Self::Error>;

    async fn get_transaction(
        &self,
        tx_hash: HashType,
    ) -> Result<Option<(LeeTransaction, BlockId)>, Self::Error>;

    async fn get_transaction_receipt(
        &self,
        tx_hash: HashType,
    ) -> Result<Option<TransactionReceipt>, Self::Error>;

    async fn get_accounts_nonces(
        &self,
        account_ids: Vec<AccountId>,
    ) -> Result<Vec<Nonce>, Self::Error>;

    async fn get_account_view(
        &self,
        actor_state_selector: Actor,
    ) -> Result<Option<Account>, Self::Error>;

    /// The membership paths of `commitments` and of the message leaves at `message_positions`,
    /// all under the root returned with them.
    async fn get_proofs_and_root(
        &self,
        commitments: Vec<Commitment>,
        message_positions: Vec<CommitmentPosition>,
    ) -> Result<
        (
            Vec<Option<MembershipProof>>,
            Vec<Option<MembershipProof>>,
            CommitmentSetDigest,
        ),
        Self::Error,
    >;

    /// The head fee market, for pricing a transaction's fee.
    async fn get_fee_state(&self) -> Result<sequencer_service_rpc::FeeStateQuote, Self::Error>;

    async fn get_account(&self, account_id: AccountId) -> Result<Option<Account>, Self::Error>;

    async fn get_program_ids(&self) -> Result<BTreeMap<String, ProgramId>, Self::Error>;

    async fn get_publications(
        &self,
        from_position: CommitmentPosition,
        limit: PageLimit,
    ) -> Result<PublicationsPage, Self::Error>;

    async fn get_recovery_binding(
        &self,
        address: AccountId,
    ) -> Result<Option<EncryptedNote>, Self::Error>;
}

impl WalletSequencerClient for SequencerClient {
    type Error = sequencer_service_rpc::ClientError;

    async fn get_zone_id(&self) -> Result<[u8; 32], Self::Error> {
        RpcClient::get_zone_id(self).await.map(|id| id.0)
    }

    async fn send_transaction(&self, tx: LeeTransaction) -> Result<HashType, Self::Error> {
        RpcClient::send_transaction(self, tx.into()).await
    }

    async fn get_block(&self, block_id: BlockId) -> Result<Option<Block>, Self::Error> {
        RpcClient::get_block(self, block_id).await
    }

    async fn get_block_range(
        &self,
        start_block_id: BlockId,
        end_block_id: BlockId,
    ) -> Result<Vec<Block>, Self::Error> {
        RpcClient::get_block_range(self, start_block_id, end_block_id).await
    }

    async fn get_last_block_id(&self) -> Result<BlockId, Self::Error> {
        RpcClient::get_last_block_id(self)
            .await
            .map(|height_opt| height_opt.unwrap_or(0))
    }

    async fn get_account_balance(&self, account_id: AccountId) -> Result<u128, Self::Error> {
        RpcClient::get_account_balance(self, account_id, None).await
    }

    async fn get_transaction(
        &self,
        tx_hash: HashType,
    ) -> Result<Option<(LeeTransaction, BlockId)>, Self::Error> {
        RpcClient::get_transaction(self, tx_hash).await
    }

    async fn get_transaction_receipt(
        &self,
        tx_hash: HashType,
    ) -> Result<Option<TransactionReceipt>, Self::Error> {
        RpcClient::get_transaction_receipt(self, tx_hash).await
    }

    async fn get_accounts_nonces(
        &self,
        account_ids: Vec<AccountId>,
    ) -> Result<Vec<Nonce>, Self::Error> {
        RpcClient::get_accounts_nonces(self, account_ids, None).await
    }

    async fn get_account_view(
        &self,
        actor_state_selector: Actor,
    ) -> Result<Option<Account>, Self::Error> {
        RpcClient::get_account_view(self, actor_state_selector, None).await
    }

    async fn get_proofs_and_root(
        &self,
        commitments: Vec<Commitment>,
        message_positions: Vec<CommitmentPosition>,
    ) -> Result<
        (
            Vec<Option<MembershipProof>>,
            Vec<Option<MembershipProof>>,
            CommitmentSetDigest,
        ),
        Self::Error,
    > {
        RpcClient::get_proofs_and_root(self, commitments, message_positions, None).await
    }

    async fn get_fee_state(&self) -> Result<sequencer_service_rpc::FeeStateQuote, Self::Error> {
        RpcClient::get_fee_state(self).await
    }

    async fn get_account(&self, account_id: AccountId) -> Result<Option<Account>, Self::Error> {
        RpcClient::get_account(self, account_id, None).await
    }

    async fn get_program_ids(&self) -> Result<BTreeMap<String, ProgramId>, Self::Error> {
        RpcClient::get_program_ids(self).await
    }

    async fn get_publications(
        &self,
        from_position: CommitmentPosition,
        limit: PageLimit,
    ) -> Result<PublicationsPage, Self::Error> {
        RpcClient::get_publications(self, from_position, limit, None).await
    }

    async fn get_recovery_binding(
        &self,
        address: AccountId,
    ) -> Result<Option<EncryptedNote>, Self::Error> {
        RpcClient::get_recovery_binding(self, address, None).await
    }
}

pub struct WalletCore<C: WalletSequencerClient> {
    config_path: PathBuf,
    config_overrides: Option<WalletConfigOverrides>,
    config: WalletConfig,

    storage: Storage,
    storage_path: PathBuf,
    storage_key: Option<StorageKey>,
    spent_nullifiers: SpentNullifiers,

    sequencer_client: C,
    /// The zone signatures are bound to, resolved once.
    zone: tokio::sync::OnceCell<[u8; 32]>,

    /// Simulate transactions and report their cost instead of sending them.
    dry_run: bool,
    /// Send a public transaction whose simulation reverts instead of refusing it.
    allow_revert: bool,
    /// What every send declares in place of the wallet's defaults.
    fee_params: FeeParams,
    /// Receipts of the pending messages each send of this process claimed, by its transaction,
    /// which a later send leaves alone until the spent-nullifier cache covers them. A
    /// transaction seen reverted or not included gives its claims back.
    swept: std::sync::Mutex<HashMap<HashType, Vec<Nullifier>>>,
    /// The fee the last send of this process declared, see [`Self::take_declared_fee`].
    declared_fee: std::sync::Mutex<Option<DeclaredFee>>,
    /// Which WOTS+ leaf each account signs with next.
    leaf_records: std::sync::Mutex<LeafRecords>,
    /// Asked before signing again at a rotation count a transaction was already sent at; without
    /// it the wallet warns and signs.
    confirm_resend: Option<fn(&str) -> Result<bool>>,
    /// The key type each signer rotates to; `None` keeps its current type.
    next_key_type: Option<KeyType>,
}

impl<C: WalletSequencerClient> WalletCore<C> {
    /// Construct wallet using [`HOME_DIR_ENV_VAR`] env var for paths or user home dir if not set.
    pub fn from_env_with_client(sequencer_client: C) -> Result<Self> {
        let config_path = utils::fetch_config_path()?;
        let storage_path = utils::fetch_persistent_storage_path()?;
        let password = utils::read_password(&storage_path)?;

        Self::new_update_chain_with_client(
            config_path,
            storage_path,
            None,
            &password,
            sequencer_client,
        )
    }

    pub fn new_update_chain_with_client(
        config_path: PathBuf,
        storage_path: PathBuf,
        config_overrides: Option<WalletConfigOverrides>,
        password: &str,
        sequencer_client: C,
    ) -> Result<Self> {
        let (storage, storage_key) = Storage::from_path(&storage_path, password)
            .with_context(|| format!("Failed to load storage from {}", storage_path.display()))?;

        Self::new_with_client(
            config_path,
            storage_path,
            config_overrides,
            storage,
            storage_key,
            sequencer_client,
        )
    }

    pub fn new_init_storage_with_client(
        config_path: PathBuf,
        storage_path: PathBuf,
        config_overrides: Option<WalletConfigOverrides>,
        password: &str,
        sequencer_client: C,
    ) -> Result<(Self, Mnemonic)> {
        let (storage, mnemonic) = Storage::new();
        let storage_key = storage::storage_key_for(password)?;
        let wallet = Self::new_with_client(
            config_path,
            storage_path,
            config_overrides,
            storage,
            storage_key,
            sequencer_client,
        )?;

        Ok((wallet, mnemonic))
    }

    fn new_with_client(
        config_path: PathBuf,
        storage_path: PathBuf,
        config_overrides: Option<WalletConfigOverrides>,
        storage: Storage,
        storage_key: Option<StorageKey>,
        sequencer_client: C,
    ) -> Result<Self> {
        let mut config =
            WalletConfig::from_path_or_initialize_default(&config_path).with_context(|| {
                format!(
                    "Failed to deserialize wallet config at {}",
                    config_path.display()
                )
            })?;
        if let Some(config_overrides) = config_overrides.clone() {
            config.apply_overrides(config_overrides);
        }

        let spent_nullifiers = SpentNullifiers::open(storage_path.with_extension("nullifiers"))?;
        let leaf_records = LeafRecords::open(storage_path.with_extension("leaves"))?;

        Ok(Self {
            config_path,
            config_overrides,
            config,
            storage,
            storage_path,
            storage_key,
            spent_nullifiers,
            sequencer_client,
            zone: tokio::sync::OnceCell::new(),
            dry_run: false,
            allow_revert: false,
            fee_params: FeeParams::default(),
            swept: std::sync::Mutex::new(HashMap::new()),
            declared_fee: std::sync::Mutex::new(None),
            leaf_records: std::sync::Mutex::new(leaf_records),
            confirm_resend: None,
            next_key_type: None,
        })
    }

    /// Refunds every in-proof fee's surplus to `target`, a public account, instead of the payer's
    /// alias: for a transaction that already credits `target` publicly (a deshield), which then
    /// leaves nothing behind. Any other target links the transaction to it.
    pub const fn set_private_refund_target(&mut self, target: Option<AccountId>) {
        self.fee_params.refund_to = target;
    }

    /// Prices every fee at the base fees after `blocks` of the steepest climb past the quote,
    /// instead of the configured headroom.
    pub const fn set_fee_headroom_blocks(&mut self, blocks: u64) {
        self.fee_params.headroom_blocks = Some(blocks);
    }

    /// Declares every fee with `params` in place of the wallet's defaults, replacing any set
    /// before.
    pub const fn set_fee_params(&mut self, params: FeeParams) {
        self.fee_params = params;
    }

    /// Blocks of steepest base fee climb a fee is priced to cover.
    const fn fee_headroom_blocks(&self) -> u64 {
        match self.fee_params.headroom_blocks {
            Some(blocks) => blocks,
            None => self.config.fee_headroom_blocks,
        }
    }

    /// The private account to pay `reserve` when no mentioned private account is authorized and
    /// holds it: an owned regular private account holding it, outside the root call, else the
    /// first mentioned owned regular private account, which pays out of what the root credits it
    /// when nothing public can fail; otherwise a public signer declares the fee (a shielding into
    /// a fresh account).
    fn auto_fee_payer(&self, mentions: &[AccountMention], reserve: u128) -> Option<AccountId> {
        let holds = |account: &Account| {
            account
                .data
                .native_balance()
                .is_ok_and(|balance| balance >= reserve)
        };
        let owned_regular = |account_id: AccountId| {
            self.storage
                .key_chain()
                .managed_private_account(account_id)
                .filter(|managed| matches!(managed.kind, PrivateAccountKind::Regular { .. }))
        };
        let mentioned_candidate = mentions.iter().any(|mention| {
            mention.authorizes
                && match &mention.identity {
                    AccountIdentity::PrivateOwned(account_id) => {
                        owned_regular(*account_id).is_some_and(|managed| holds(managed.account))
                    }
                    AccountIdentity::PrivateShared { .. } => true,
                    AccountIdentity::Public(_)
                    | AccountIdentity::PublicNoSign(_)
                    | AccountIdentity::PublicForeign { .. }
                    | AccountIdentity::PublicPda { .. }
                    | AccountIdentity::PublicKeycard { .. }
                    | AccountIdentity::PrivateForeign { .. }
                    | AccountIdentity::PrivatePdaShared { .. } => false,
                }
        });
        if mentioned_candidate {
            return None;
        }
        self.storage
            .key_chain()
            .private_accounts()
            .filter(|found| {
                matches!(found.kind, PrivateAccountKind::Regular { .. }) && holds(found.account)
            })
            .map(|found| found.key_chain.regular_account_id())
            .next()
            .or_else(|| {
                mentions.iter().find_map(|mention| match mention.identity {
                    AccountIdentity::PrivateOwned(account_id) => {
                        owned_regular(account_id).map(|_| account_id)
                    }
                    AccountIdentity::Public(_)
                    | AccountIdentity::PublicNoSign(_)
                    | AccountIdentity::PublicForeign { .. }
                    | AccountIdentity::PublicPda { .. }
                    | AccountIdentity::PublicKeycard { .. }
                    | AccountIdentity::PrivateForeign { .. }
                    | AccountIdentity::PrivateShared { .. }
                    | AccountIdentity::PrivatePdaShared { .. } => None,
                })
            })
    }

    /// Simulate transactions and report their cost instead of sending them; a send then ends
    /// with [`ExecutionFailureKind::DryRun`].
    pub const fn set_dry_run(&mut self, dry_run: bool) {
        self.dry_run = dry_run;
    }

    /// Rotates every signer to a key of type `next_key_type`; `None` keeps each one's type.
    pub const fn set_next_key_type(&mut self, next_key_type: Option<KeyType>) {
        self.next_key_type = next_key_type;
    }

    /// Asks `confirm` before signing again at a rotation count a transaction was already sent at.
    pub fn set_confirm_resend(&mut self, confirm: fn(&str) -> Result<bool>) {
        self.confirm_resend = Some(confirm);
    }

    fn leaf_records(&self) -> std::sync::MutexGuard<'_, LeafRecords> {
        self.leaf_records
            .lock()
            .expect("the leaf records are not poisoned")
    }

    /// Marks a public account this wallet did not create whose current key is WOTS+: another
    /// wallet may have used leaves at its current rotation count. Without the chain, the mark
    /// applies at whatever count the account next signs at.
    pub async fn mark_foreign_account(&self, account_id: AccountId) -> Result<()> {
        let count = match self.current_signing_key(account_id).await {
            Ok((KeyType::Schnorr, _)) => return Ok(()),
            Ok((KeyType::Wots, count)) => Some(count),
            Err(error) => {
                warn!("Could not read the current key of {account_id}: {error:#}");
                None
            }
        };
        self.leaf_records().mark_foreign(account_id, count)
    }

    /// Marks a private account this wallet did not create whose current key is WOTS+, at the
    /// rotation count its known state holds, or at whatever count it next signs at.
    pub fn mark_foreign_private_account(&self, account_id: AccountId) -> Result<()> {
        let count = match self.private_account_state(account_id) {
            Some(account) => {
                let stored =
                    SignatureState::stored(account.data.actor_state(signature_program_id()))
                        .context("The account's signature state does not decode")?;
                let key_type = stored.map_or(Ok(INITIAL_KEY_TYPE), |state| {
                    KeyType::try_from(state.key.key_type)
                });
                match key_type {
                    Ok(KeyType::Wots) => Some(SignatureState::count_of(stored)),
                    Ok(KeyType::Schnorr) | Err(_) => return Ok(()),
                }
            }
            None => None,
        };
        self.leaf_records().mark_foreign(account_id, count)
    }

    /// Asks before signing again at a rotation count one of `signers` already sent a transaction
    /// at.
    fn confirm_resends(
        &self,
        signers: impl IntoIterator<Item = SignerCount>,
    ) -> Result<(), ExecutionFailureKind> {
        if self.dry_run {
            return Ok(());
        }
        let resent: Vec<String> = {
            let records = self.leaf_records();
            signers
                .into_iter()
                .filter(|(account, count)| records.sent_at(*account, *count))
                .map(|(account, _)| account.to_string())
                .collect()
        };
        if resent.is_empty() {
            return Ok(());
        }
        let question = format!(
            "A transaction was already sent at the current rotation count of {}; while it is \
             pending, the sequencer refuses this one. Sign it anyway?",
            resent.join(", ")
        );
        match self.confirm_resend {
            None => {
                warn!("{question}");
                Ok(())
            }
            Some(confirm) => {
                if confirm(&question).map_err(ExecutionFailureKind::SignError)? {
                    Ok(())
                } else {
                    Err(ExecutionFailureKind::ResendDeclined)
                }
            }
        }
    }

    /// Each WOTS+ signer set to its next leaf at its rotation count, and the `(account, count)`
    /// pairs to spend once the transaction is sent.
    fn with_next_leaves(
        &self,
        signers: Vec<Signer>,
    ) -> Result<(Vec<Signer>, Vec<SignerCount>), ExecutionFailureKind> {
        let records = self.leaf_records();
        let mut spent = Vec::new();
        let signers = signers
            .into_iter()
            .map(|signer| {
                if !signer.has_leaves() {
                    return Ok(signer);
                }
                let (account, count) = (signer.account_id(), signer.rotation_count());
                let leaf = records.next_leaf(account, count)?;
                spent.push((account, count));
                Ok(signer.with_leaf(leaf))
            })
            .collect::<Result<Vec<_>, LeafError>>()?;
        Ok((signers, spent))
    }

    /// Signs a transaction built outside the wallet: `sign` gets `signers`, each WOTS+ one at the
    /// next leaf of its rotation count. Unless this is a dry run, the leaves are recorded as spent
    /// before this returns, so the signatures may be sent.
    pub fn sign_and_spend_leaves<T>(
        &self,
        signers: Vec<Signer>,
        sign: impl FnOnce(&[Signer]) -> T,
    ) -> Result<T, ExecutionFailureKind> {
        let (signers, leaves) = self.with_next_leaves(signers)?;
        let signed = sign(&signers);
        if !self.dry_run {
            self.spend_leaves(&leaves)?;
        }
        Ok(signed)
    }

    /// Records the leaves of a transaction about to be sent as spent, and saves.
    fn spend_leaves(&self, spent: &[SignerCount]) -> Result<(), ExecutionFailureKind> {
        if spent.is_empty() {
            return Ok(());
        }
        self.leaf_records()
            .spend(spent)
            .map_err(ExecutionFailureKind::StorageError)
    }

    /// Send a public transaction whose simulation reverts, which pays its fee for nothing,
    /// instead of refusing it with [`ExecutionFailureKind::SimulatedRevert`].
    pub const fn set_allow_revert(&mut self, allow_revert: bool) {
        self.allow_revert = allow_revert;
    }

    /// Takes the fee the last send that reached the sequencer declared, leaving none.
    pub fn take_declared_fee(&self) -> Option<DeclaredFee> {
        self.declared_fee
            .lock()
            .expect("the declared fee is not poisoned")
            .take()
    }

    fn declare_fee(&self, fee: DeclaredFee) {
        *self
            .declared_fee
            .lock()
            .expect("the declared fee is not poisoned") = Some(fee);
    }

    /// Get configuration with applied overrides.
    #[must_use]
    pub const fn config(&self) -> &WalletConfig {
        &self.config
    }

    pub fn set_config(&mut self, config: WalletConfig) {
        self.config = config;
    }

    #[must_use]
    pub fn poller(&self) -> TxPoller<C> {
        TxPoller::new(self.config(), self.client_owned())
    }

    #[must_use]
    pub const fn client(&self) -> &C {
        &self.sequencer_client
    }

    #[must_use]
    pub fn client_owned(&self) -> C {
        self.sequencer_client.clone()
    }

    #[must_use]
    pub fn client_url(&self) -> Url {
        self.config.sequencer.sequencer_addr.clone()
    }

    /// Get storage.
    #[must_use]
    pub const fn storage(&self) -> &Storage {
        &self.storage
    }

    /// Get mutable reference to storage.
    #[must_use]
    pub const fn storage_mut(&mut self) -> &mut Storage {
        &mut self.storage
    }

    /// Restore storage from an existing mnemonic phrase.
    pub fn restore_storage(&mut self, mnemonic: &Mnemonic) {
        self.storage.restore(mnemonic);
    }

    /// Starts this wallet's history at the chain tip, which only a wallet with no older key may do.
    pub async fn start_at_chain_tip(&mut self) -> Result<BlockId> {
        let tip = self.get_last_block_id().await?;
        self.storage.set_synced_from_block(tip);
        self.storage.set_last_synced_block(tip);
        Ok(tip)
    }

    /// Saves the storage encrypted under `password`, or unencrypted for an empty one, and keeps
    /// saving it so.
    pub fn set_password(&mut self, password: &str) -> Result<()> {
        let storage_key = storage::storage_key_for(password)?;
        self.storage
            .save_to_path(&self.storage_path, storage_key.as_ref())
            .with_context(|| {
                format!(
                    "Failed to store persistent accounts at {}",
                    self.storage_path.display()
                )
            })?;
        self.storage_key = storage_key;
        Ok(())
    }

    /// Store persistent data at home.
    pub fn store_persistent_data(&self) -> Result<()> {
        self.storage
            .save_to_path(&self.storage_path, self.storage_key.as_ref())
            .with_context(|| {
                format!(
                    "Failed to store persistent accounts at {}",
                    self.storage_path.display()
                )
            })?;

        tracing::info!(
            path = %self.storage_path.display(),
            "Stored persistent accounts"
        );

        Ok(())
    }

    /// Store persistent data at home.
    pub async fn store_config_changes(&self) -> Result<()> {
        let config = serde_json::to_vec_pretty(&self.config)?;

        let mut config_file = tokio::fs::File::create(&self.config_path).await?;
        config_file.write_all(&config).await?;
        // Ensure data is flushed to disk before returning to prevent race conditions
        config_file.sync_all().await?;

        tracing::info!(path = %self.config_path.display(), "Stored data");

        Ok(())
    }

    pub fn create_new_account_public(
        &mut self,
        chain_index: Option<ChainIndex>,
    ) -> (AccountId, ChainIndex) {
        self.storage
            .key_chain_mut()
            .generate_new_public_transaction_private_key(chain_index)
    }

    pub fn create_private_accounts_key(&mut self, chain_index: Option<ChainIndex>) -> ChainIndex {
        self.storage
            .key_chain_mut()
            .create_private_accounts_key(chain_index)
    }

    pub fn create_new_account_private(
        &mut self,
        chain_index: Option<ChainIndex>,
    ) -> (AccountId, ChainIndex) {
        self.storage
            .key_chain_mut()
            .generate_new_privacy_preserving_transaction_key_chain(chain_index)
    }

    /// Insert a group key holder into storage. `created` only for a group this wallet made
    /// itself, whose accounts cannot predate this wallet's history.
    pub fn insert_group_key_holder(
        &mut self,
        name: Label,
        holder: key_protocol::key_management::group_key_holder::GroupKeyHolder,
        created: bool,
    ) {
        self.storage
            .key_chain_mut()
            .insert_group_key_holder(name, holder, created);
    }

    /// Set the wallet's dedicated sealing secret key.
    pub fn set_sealing_secret_key(
        &mut self,
        key: key_protocol::key_management::secret_holders::ViewingSecretKey,
    ) {
        self.storage.key_chain_mut().set_sealing_secret_key(key);
    }

    /// Resolve an `AccountId` to the appropriate `AccountIdentity` variant.
    /// Checks the key tree first, then shared private accounts.
    #[must_use]
    pub fn resolve_private_account(&self, account_id: lee::AccountId) -> Option<AccountIdentity> {
        // Check key tree first
        if self
            .storage
            .key_chain()
            .private_account(account_id)
            .is_some()
        {
            return Some(AccountIdentity::PrivateOwned(account_id));
        }

        // Check shared private accounts
        let entry = self
            .storage
            .key_chain()
            .shared_private_account(account_id)?;
        let keys = self.storage.key_chain().derive_shared_account_keys(entry)?;
        let vpk = keys.generate_viewing_public_key();

        Some(match entry.kind {
            lee_core::PrivateAccountKind::Pda {
                account_id: authority,
                seed,
            } => AccountIdentity::PrivatePdaShared {
                authority,
                seed,
                nsk: keys.nullifier_secret_key(),
                vpk,
            },
            lee_core::PrivateAccountKind::Regular { .. } => AccountIdentity::PrivateShared {
                ask: keys.authorization_secret_key,
                vpk,
            },
        })
    }

    /// Remove a group key holder from storage. Returns the removed holder if it existed.
    pub fn remove_group_key_holder(
        &mut self,
        name: &Label,
    ) -> Option<key_protocol::key_management::group_key_holder::GroupKeyHolder> {
        self.storage.key_chain_mut().remove_group_key_holder(name)
    }

    /// Records an account through `record`, at the state it has reached: the history from genesis
    /// to the chain's current tip, and at least to the last synced block, is scanned for its
    /// initialization's nullifier, and the nullifier pass decodes the init and every subsequent
    /// update. Nothing is recorded unless the scan covers every block and the record is saved.
    async fn record_caught_up(
        &mut self,
        record: impl FnOnce(&mut UserKeyChain) -> Result<()>,
        account_id: AccountId,
        nsk: &lee_core::NullifierSecretKey,
    ) -> Result<(), ExecutionFailureKind> {
        let tip = self
            .get_last_block_id()
            .await
            .map_err(ExecutionFailureKind::SequencerError)?
            .max(self.storage.last_synced_block());
        tracing::info!(%account_id, tip, "Scanning account from genesis");
        let poller = self.poller();
        let unrecorded = self.storage.key_chain().clone();
        self.storage
            .key_chain_mut()
            .record_caught_up(
                record,
                account_id,
                nsk,
                tip,
                poller.poll_block_range(1..=tip),
            )
            .await
            .map_err(ExecutionFailureKind::SequencerError)?;
        self.store_persistent_data().map_err(|err| {
            *self.storage.key_chain_mut() = unrecorded;
            ExecutionFailureKind::StorageError(err)
        })
    }

    /// Create a shared PDA account from a group's GMS. Returns the `AccountId` and derived keys.
    pub async fn create_shared_pda_account(
        &mut self,
        group_name: Label,
        pda_seed: lee_core::program::PdaSeed,
        actor: AccountId,
    ) -> Result<SharedAccountInfo> {
        let holder = self
            .storage
            .key_chain()
            .group_key_holder(&group_name)
            .context(format!("Group '{group_name}' not found"))?;

        let keys = holder.derive_keys_for_pda(&actor, &pda_seed);
        let npk = keys.generate_nullifier_public_key();
        let vpk = keys.generate_viewing_public_key();
        let account_id = AccountId::for_private_pda(&actor, &pda_seed, &npk, &vpk);

        let joined = !self
            .storage
            .key_chain()
            .is_locally_created_group(&group_name);
        let entry = SharedAccountEntry {
            group_label: group_name,
            derivation: SharedAccountDerivation::Pda {
                seed: pda_seed,
                actor,
            },
            kind: lee_core::PrivateAccountKind::Pda {
                account_id: actor,
                seed: pda_seed,
            },
            account: Account::default(),
        };
        if joined {
            self.storage.rewind_skipped_history();
        }
        self.record_caught_up(
            |key_chain| {
                key_chain.insert_shared_private_account(account_id, entry);
                Ok(())
            },
            account_id,
            &keys.nullifier_secret_key(),
        )
        .await?;

        Ok(SharedAccountInfo {
            account_id,
            npk,
            vpk,
            initial_key: None,
        })
    }

    /// Create a shared regular private account from a group's GMS under the given wallet-local
    /// `derivation_id`.
    pub async fn create_shared_regular_account(
        &mut self,
        group_name: Label,
        derivation_id: [u8; 32],
    ) -> Result<SharedAccountInfo> {
        let holder = self
            .storage
            .key_chain()
            .group_key_holder(&group_name)
            .context(format!("Group '{group_name}' not found"))?;

        let keys = holder.derive_regular_shared_account_keys(&derivation_id);
        let npk = keys.generate_nullifier_public_key();
        let vpk = keys.generate_viewing_public_key();
        let account_id = keys.regular_account_id();

        let joined = !self
            .storage
            .key_chain()
            .is_locally_created_group(&group_name);
        let entry = SharedAccountEntry {
            group_label: group_name,
            derivation: SharedAccountDerivation::Regular { derivation_id },
            kind: keys.regular_kind(),
            account: Account::default(),
        };
        if joined {
            self.storage.rewind_skipped_history();
        }
        self.record_caught_up(
            |key_chain| {
                key_chain.insert_shared_private_account(account_id, entry);
                Ok(())
            },
            account_id,
            &keys.nullifier_secret_key(),
        )
        .await?;

        Ok(SharedAccountInfo {
            account_id,
            npk,
            vpk,
            initial_key: Some(keys.initial_signing_key()),
        })
    }

    /// Get account balance.
    pub async fn get_account_balance(&self, acc: AccountId) -> Result<u128> {
        Ok(self.sequencer_client.get_account_balance(acc).await?)
    }

    /// Get accounts nonces.
    pub async fn get_accounts_nonces(&self, accs: &[AccountId]) -> Result<Vec<Nonce>> {
        Ok(self
            .sequencer_client
            .get_accounts_nonces(accs.to_vec())
            .await?)
    }

    /// Returns the account's nonce and the selected actor state; its balance is the actor state at
    /// the native token program.
    pub async fn get_account_view(&self, actor_state_selector: Actor) -> Result<Option<Account>> {
        // RPC projections include empty actor states; the wallet omits them.
        Ok(self
            .sequencer_client
            .get_account_view(actor_state_selector)
            .await?
            .map(|mut account| {
                account
                    .data
                    .actor_states
                    .retain(|_, actor_state| !actor_state.is_empty());
                account
            }))
    }

    pub async fn get_publications(
        &self,
        from_position: CommitmentPosition,
        limit: PageLimit,
    ) -> Result<PublicationsPage> {
        let page = self
            .sequencer_client
            .get_publications(from_position, limit)
            .await?;
        for (position, publication) in &page.publications {
            if let Publication::Clear(body) = publication {
                let address = body.to.account_id;
                ensure!(
                    page.recovery_bindings.contains_key(&address),
                    "No recovery binding for {address}, the destination of the publication at \
                     {position}"
                );
            }
        }
        Ok(page)
    }

    // Messages that one of this wallet's key pairs opens: a private address's recovery note, or a
    // sealed message.
    pub async fn owned_pending_messages(&mut self) -> Result<Vec<PendingMessage>> {
        self.sync_to_latest_block().await?;
        self.pending_messages().await
    }

    // The messages one of this wallet's key pairs opens that the spent-nullifier cache, as it
    // stands, does not see received.
    async fn pending_messages(&self) -> Result<Vec<PendingMessage>> {
        const PAGE: PageLimit = 256;
        let mut records = Vec::new();
        let mut from_position = 0;
        loop {
            let PublicationsPage {
                publications,
                recovery_bindings,
            } = self.get_publications(from_position, PAGE).await?;
            let Some((last, _)) = publications.last() else {
                return Ok(records);
            };
            from_position = last.saturating_add(1);
            records.extend(self.unreceived(publications.into_iter().filter_map(
                |(position, publication)| self.read(position, publication, &recovery_bindings),
            )));
        }
    }

    // The body, recipient, sealed record's commitment randomness and nullifier key of a
    // publication one of this wallet's key pairs opens.
    fn private_receipt(
        &self,
        publication: &Publication,
        recovery: Option<&EncryptedNote>,
    ) -> Option<(MessageBody, Recipient, Option<[u8; 32]>, NullifierSecretKey)> {
        match publication {
            Publication::Clear(body) => {
                let (recipient, nsk) = self
                    .storage
                    .key_chain()
                    .recover(body.to.account_id, recovery?)?;
                Some((body.clone(), recipient, None, nsk))
            }
            Publication::Sealed(sealed) => {
                let (body, recipient, rho, nsk) = self.storage.key_chain().open(sealed)?;
                Some((body, recipient, Some(rho), nsk))
            }
        }
    }

    fn read(
        &self,
        position: CommitmentPosition,
        publication: Publication,
        recovery_bindings: &BTreeMap<AccountId, EncryptedNote>,
    ) -> Option<(PendingMessage, Nullifier)> {
        let recovery = match &publication {
            Publication::Clear(body) => recovery_bindings.get(&body.to.account_id),
            Publication::Sealed(_) => None,
        };
        let (body, recipient, rho, nsk) = self.private_receipt(&publication, recovery)?;
        let receipt = Nullifier::for_message(&nsk, &publication.commitment(), position);
        Some((
            PendingMessage {
                position,
                publication,
                body,
                recipient,
                rho,
                receipt,
            },
            receipt,
        ))
    }

    pub async fn find_pending_message(
        &mut self,
        position: CommitmentPosition,
    ) -> Result<Option<PendingMessage>> {
        self.sync_to_latest_block().await?;
        let PublicationsPage {
            publications,
            recovery_bindings,
        } = self.get_publications(position, 1).await?;
        let found = publications
            .into_iter()
            .filter(|(found, _)| *found == position)
            .filter_map(|(found, publication)| self.read(found, publication, &recovery_bindings));
        Ok(self.unreceived(found).last())
    }

    // Drops the records whose receipt this wallet sees spent, or claimed by a send of this
    // process.
    fn unreceived(
        &self,
        records: impl IntoIterator<Item = (PendingMessage, Nullifier)>,
    ) -> impl Iterator<Item = PendingMessage> {
        let swept: HashSet<Nullifier> = self
            .swept
            .lock()
            .expect("the swept set is not poisoned")
            .values()
            .flatten()
            .copied()
            .collect();
        records
            .into_iter()
            .filter(move |(_, receipt)| {
                !self.spent_nullifiers.contains(receipt) && !swept.contains(receipt)
            })
            .map(|(pending, _)| pending)
    }

    pub async fn get_account(&self, account_id: AccountIdWithPrivacy) -> Result<Account> {
        match account_id {
            AccountIdWithPrivacy::Public(acc_id) => {
                Ok(self.get_account_public(acc_id).await?.unwrap_or_default())
            }
            AccountIdWithPrivacy::Private(acc_id) => {
                if let Some(account) = self.get_account_private(acc_id) {
                    Ok(account)
                } else {
                    anyhow::bail!("Private account with id {acc_id} not found in storage")
                }
            }
        }
    }

    /// The zone this wallet signs for: the configured one, else its sequencer's.
    pub async fn zone(&self) -> Result<[u8; 32], ExecutionFailureKind> {
        self.zone
            .get_or_try_init(|| async {
                match &self.config.zone_id {
                    Some(pinned) => Ok(pinned.0),
                    None => self
                        .sequencer_client
                        .get_zone_id()
                        .await
                        .map_err(Into::into),
                }
            })
            .await
            .copied()
    }

    pub async fn get_last_block_id(&self) -> Result<u64> {
        Ok(self.sequencer_client.get_last_block_id().await?)
    }

    pub async fn get_block(&self, block_id: u64) -> Result<Option<Block>> {
        Ok(self.sequencer_client.get_block(block_id).await?)
    }

    pub async fn get_transaction(
        &self,
        hash: HashType,
    ) -> Result<Option<(LeeTransaction, BlockId)>> {
        Ok(self.sequencer_client.get_transaction(hash).await?)
    }

    /// Get public account.
    pub async fn get_account_public(&self, account_id: AccountId) -> Result<Option<Account>> {
        Ok(self.sequencer_client.get_account(account_id).await?)
    }

    pub async fn get_recovery_binding(&self, address: AccountId) -> Result<Option<EncryptedNote>> {
        Ok(self.sequencer_client.get_recovery_binding(address).await?)
    }

    /// A held public account's initial key: what others name it by to pay it.
    #[must_use]
    pub fn get_account_initial_key(&self, account_id: AccountId) -> Option<SigningKeyState> {
        self.storage.key_chain().pub_account_initial_key(account_id)
    }

    /// A public account's stored signature state: its key and rotation count, if a key was ever
    /// set.
    pub(crate) async fn stored_signature_state(
        &self,
        account_id: AccountId,
    ) -> Result<Option<SignatureState>> {
        let Some(account) = self
            .get_account_view(Actor::new(account_id, signature_program_id()))
            .await?
        else {
            return Ok(None);
        };
        SignatureState::stored(account.data.actor_state(signature_program_id()))
            .context("The account's signature state does not decode")
    }

    /// The type of a held public account's current key and the rotation count it is derived at.
    pub async fn current_signing_key(
        &self,
        account_id: AccountId,
    ) -> Result<(KeyType, RotationCount)> {
        let Some(state) = self.stored_signature_state(account_id).await? else {
            return Ok((INITIAL_KEY_TYPE, RotationCount(0)));
        };
        let key_type = KeyType::try_from(state.key.key_type)
            .context("The account's key is of a type this wallet does not know")?;
        Ok((key_type, state.rotation_count))
    }

    #[must_use]
    pub fn get_account_private(&self, account_id: AccountId) -> Option<Account> {
        self.private_account_state(account_id).cloned()
    }

    #[must_use]
    pub fn private_account_state(&self, account_id: AccountId) -> Option<&Account> {
        self.storage
            .key_chain()
            .private_account(account_id)
            .map(|acc| acc.account)
            .or_else(|| {
                self.storage
                    .key_chain()
                    .shared_private_account(account_id)
                    .map(|entry| &entry.account)
            })
    }

    #[must_use]
    pub fn get_private_account_commitment(&self, account_id: AccountId) -> Option<Commitment> {
        self.private_account_state(account_id)
            .map(|account| Commitment::new(&account_id, account))
    }

    pub async fn get_program_ids(&self) -> Result<BTreeMap<String, ProgramId>> {
        Ok(self.sequencer_client.get_program_ids().await?)
    }

    /// Poll transactions.
    pub async fn poll_transaction(&self, tx_hash: HashType) -> Result<(LeeTransaction, BlockId)> {
        self.poller().poll_tx(tx_hash).await
    }

    /// The membership paths of `commitments` and of the message leaves at `message_positions`,
    /// all under the root returned with them.
    pub async fn get_proofs_and_root(
        &self,
        commitments: &[Commitment],
        message_positions: Vec<CommitmentPosition>,
    ) -> Result<(
        Vec<Option<MembershipProof>>,
        Vec<Option<MembershipProof>>,
        CommitmentSetDigest,
    )> {
        self.sequencer_client
            .get_proofs_and_root(commitments.to_vec(), message_positions)
            .await
            .map_err(anyhow::Error::from)
    }

    pub(crate) async fn await_inclusion(
        &self,
        tx_hash: HashType,
    ) -> Result<(LeeTransaction, BlockId)> {
        println!("Transaction hash is {tx_hash}");
        let (tx, block_id) = self.poll_transaction(tx_hash).await?;
        println!("Transaction is included in block {block_id}");
        if std::env::var_os(SUPPRESS_VERBOSE_PRINTS).is_none() {
            println!("Transaction data is {tx:?}");
        }
        Ok((tx, block_id))
    }

    // The included transaction updates the recorded accounts whose current nullifier it spends;
    // the sync cursor stays where it was.
    pub(crate) async fn finish_transaction(
        &mut self,
        tx_hash: HashType,
    ) -> Result<cli::SubcommandReturnValue> {
        let (tx, block_id) = match self.await_inclusion(tx_hash).await {
            Ok(included) => included,
            Err(error) => {
                self.forget_swept(tx_hash);
                return Err(error);
            }
        };
        if let LeeTransaction::PrivacyPreserving(tx) = tx {
            let reverted = !self
                .sequencer_client
                .get_transaction_receipt(tx_hash)
                .await?
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "Transaction {tx_hash} included in block {block_id} has no receipt"
                    )
                })?
                .success;
            if reverted {
                println!("Transaction reverted: its fee was charged and nothing else applied");
                self.forget_swept(tx_hash);
            }
            let key_chain = self.storage.key_chain_mut();
            let mut index = key_chain.build_latest_nullifier_index();
            key_chain.follow_transaction(&tx.message, reverted, false, &mut index);
        }
        self.store_persistent_data().with_context(|| {
            format!("Transaction {tx_hash} is included in block {block_id}, but storing the wallet failed")
        })?;
        Ok(cli::SubcommandReturnValue::TransactionExecuted { tx_hash })
    }

    pub async fn send_privacy_preserving_tx(
        &self,
        accounts: Vec<AccountMention>,
        root: usize,
        message: MessageData,
        programs: &ProgramCatalog,
    ) -> Result<(HashType, Vec<SharedSecretKey>), ExecutionFailureKind> {
        self.send_privacy_preserving_tx_with_pre_check(
            accounts,
            root,
            message,
            programs,
            None,
            |_| Ok(()),
        )
        .await
    }

    pub async fn send_tx(
        &self,
        accounts: Vec<AccountMention>,
        root: usize,
        message: MessageData,
        programs: &ProgramCatalog,
        cross_messages: Option<PredictedCrossMessages>,
        async_delivery: AsyncDelivery,
    ) -> Result<(HashType, Vec<SharedSecretKey>), ExecutionFailureKind> {
        self.send_tx_with_pre_check(
            accounts,
            root,
            message,
            programs,
            cross_messages,
            async_delivery,
            None,
            |_| Ok(()),
        )
        .await
    }

    // Public when every account is, no recovery binding is new and no candidate is selected,
    // privacy-preserving otherwise. A public transaction refuses a requested clear message, which
    // only private execution sends. A proof derives its boundary from current public state unless
    // `cross_messages` gives a conditional promise that settlement checks against live execution.
    // A proof pays its fee from `fee_payer` if given, see
    // [`Self::send_privacy_preserving_tx_with_pre_check`].
    #[expect(
        clippy::too_many_arguments,
        reason = "send_tx's arguments and the check of the accounts it reads"
    )]
    pub async fn send_tx_with_pre_check(
        &self,
        accounts: Vec<AccountMention>,
        root: usize,
        message: MessageData,
        programs: &ProgramCatalog,
        cross_messages: Option<PredictedCrossMessages>,
        async_delivery: AsyncDelivery,
        fee_payer: Option<AccountId>,
        tx_pre_check: impl FnOnce(&[SelectedActorState]) -> Result<(), ExecutionFailureKind>,
    ) -> Result<(HashType, Vec<SharedSecretKey>), ExecutionFailureKind> {
        let to = root_actor(&accounts, root)?;
        let async_delivery = self.unbound(async_delivery).await?;
        if async_delivery.recoveries.is_empty()
            && async_delivery.seals.is_empty()
            && async_delivery.promotions.public.is_empty()
            && async_delivery.promotions.private.is_empty()
            && !accounts.iter().any(|mention| mention.identity.is_private())
        {
            if !async_delivery.clear_messages.is_empty() {
                return Err(ExecutionFailureKind::TransactionBuildError(
                    lee::error::LeeError::InvalidInput(
                        "A public transaction has no private execution to send a requested clear \
                         message"
                            .to_owned(),
                    ),
                ));
            }
            self.send_public(accounts, to, message, None, tx_pre_check)
                .await
                .map(|tx_hash| (tx_hash, Vec::new()))
        } else {
            self.send_proven(
                accounts,
                TransactionEntry::Sync(RootCall { to, message }),
                async_delivery,
                programs,
                cross_messages,
                fee_payer,
                tx_pre_check,
            )
            .await
        }
    }

    // A binding already on chain is reused: it serves every publication to its address. A clear
    // message's destination must be bound, on chain or by a recovery this delivery introduces.
    async fn unbound(
        &self,
        async_delivery: AsyncDelivery,
    ) -> Result<AsyncDelivery, ExecutionFailureKind> {
        let mut unbound: Vec<RecipientEncryption> = Vec::new();
        for recovery in async_delivery.recoveries {
            let address = recovery.recipient.address();
            let bound = self
                .get_recovery_binding(address)
                .await
                .map_err(ExecutionFailureKind::SequencerError)?;
            if bound.is_none()
                && !unbound
                    .iter()
                    .any(|kept| kept.recipient.address() == address)
            {
                unbound.push(recovery);
            }
        }
        for clear in &async_delivery.clear_messages {
            let to = clear.to.account_id;
            if !unbound.iter().any(|kept| kept.recipient.address() == to) {
                self.require_binding(clear.to).await?;
            }
        }
        Ok(AsyncDelivery {
            recoveries: unbound,
            ..async_delivery
        })
    }

    // A durable async message is published only to a destination bound on chain.
    pub(crate) async fn require_binding(&self, to: Actor) -> Result<(), ExecutionFailureKind> {
        if self
            .get_recovery_binding(to.account_id)
            .await
            .map_err(ExecutionFailureKind::SequencerError)?
            .is_none()
        {
            return Err(ExecutionFailureKind::TransactionBuildError(
                lee::error::LeeError::UnboundAsyncDestination { actor: to },
            ));
        }
        Ok(())
    }

    // What settlement needs for an async message to `destination`: a public account to execute it,
    // declared, or a private account's recovery binding to publish it.
    pub fn async_destination(
        &self,
        destination: AccountMention,
    ) -> Result<(Option<AccountMention>, AsyncDelivery), ExecutionFailureKind> {
        if destination.identity.is_public() {
            return Ok((
                Some(AccountMention {
                    identity: destination.identity.without_signing(),
                    ..destination
                }),
                AsyncDelivery::default(),
            ));
        }
        Ok((
            None,
            AsyncDelivery {
                recoveries: self
                    .recipients(&destination)?
                    .into_iter()
                    .map(|recipient| RecipientEncryption {
                        recipient,
                        esk: EphemeralSecretKey(account_manager::random_bytes()),
                    })
                    .collect(),
                ..AsyncDelivery::default()
            },
        ))
    }

    // An async message that private execution sends to `destination`: a private destination's
    // recipient material seals it, and no recovery binding publishes the destination.
    pub fn seal_destination(
        &self,
        destination: AccountMention,
    ) -> Result<(Option<AccountMention>, AsyncDelivery), ExecutionFailureKind> {
        if destination.identity.public_account_id().is_some() {
            return self.async_destination(destination);
        }
        Ok((
            None,
            AsyncDelivery {
                seals: self.recipients(&destination)?,
                ..AsyncDelivery::default()
            },
        ))
    }

    // A private destination's recipient material at each blinded address it is mentioned at, or at
    // its canonical address.
    fn recipients(
        &self,
        destination: &AccountMention,
    ) -> Result<Vec<Recipient>, ExecutionFailureKind> {
        let recipient = account_manager::recipient(self, &destination.identity)
            .ok_or(ExecutionFailureKind::KeyNotFoundError)?;
        if destination.address_openings.is_empty() {
            return Ok(vec![recipient]);
        }
        Ok(destination
            .address_openings
            .iter()
            .map(|opening| Recipient {
                opening: Some(*opening),
                ..recipient.clone()
            })
            .collect())
    }

    // `async_destination` for each of `async_destinations` and `seal_destination` for each of
    // `seal_destinations`, joined.
    pub fn async_destinations(
        &self,
        async_destinations: Vec<AccountMention>,
        seal_destinations: Vec<AccountMention>,
    ) -> Result<(Vec<AccountMention>, AsyncDelivery), ExecutionFailureKind> {
        let mut declared = Vec::new();
        let mut joined = AsyncDelivery::default();
        let destinations = async_destinations
            .into_iter()
            .map(|destination| self.async_destination(destination))
            .chain(
                seal_destinations
                    .into_iter()
                    .map(|destination| self.seal_destination(destination)),
            );
        for destination in destinations {
            let (
                mention,
                AsyncDelivery {
                    recoveries, seals, ..
                },
            ) = destination?;
            declared.extend(mention);
            joined.recoveries.extend(recoveries);
            joined.seals.extend(seals);
        }
        Ok((declared, joined))
    }

    /// Sends a privacy-preserving transaction over `accounts`.
    ///
    /// The in-proof fee is reserved from `fee_payer` if given: an owned private account that need
    /// not be one of `accounts`. Otherwise the first authorized private account in `accounts`
    /// that can afford the reserve pays, else the first authorized one (see
    /// [`AccountManager::private_fee_payer_account_id`]).
    pub async fn send_privacy_preserving_tx_with_pre_check(
        &self,
        accounts: Vec<AccountMention>,
        root: usize,
        message: MessageData,
        programs: &ProgramCatalog,
        fee_payer: Option<AccountId>,
        tx_pre_check: impl FnOnce(&[SelectedActorState]) -> Result<(), ExecutionFailureKind>,
    ) -> Result<(HashType, Vec<SharedSecretKey>), ExecutionFailureKind> {
        let root = TransactionEntry::Sync(RootCall {
            to: root_actor(&accounts, root)?,
            message,
        });
        self.send_proven(
            accounts,
            root,
            AsyncDelivery::default(),
            programs,
            None,
            fee_payer,
            tx_pre_check,
        )
        .await
    }

    /// Refuses before proving when the signature guest this wallet carries is not the one
    /// deployed: the sequencer would refuse its proof.
    pub(crate) async fn ensure_current_signature_guest(&self) -> Result<(), ExecutionFailureKind> {
        use program_loader_core::LoaderActorState as _;

        let header = self
            .get_account_view(Actor::new(
                signature_program_id(),
                PROGRAM_LOADER_ACCOUNT_ID,
            ))
            .await
            .context("Failed to read the signature program's header")
            .map_err(ExecutionFailureKind::SequencerError)?
            .and_then(|account| {
                lee_core::program::ProgramHeader::from_loader_actor_state(
                    account.data.actor_state(PROGRAM_LOADER_ACCOUNT_ID),
                )
            })
            .ok_or_else(|| {
                ExecutionFailureKind::TransactionBuildError(lee::error::LeeError::InvalidInput(
                    "No signature program is deployed on this chain".to_owned(),
                ))
            })?;
        if header.image_id != programs::signature_program().id() {
            return Err(ExecutionFailureKind::TransactionBuildError(
                lee::error::LeeError::InvalidInput(
                    "This wallet's signature guest is out of date: the chain runs another \
                     version, so its proof would be refused. Update the wallet."
                        .to_owned(),
                ),
            ));
        }
        Ok(())
    }

    #[expect(
        clippy::too_many_arguments,
        clippy::cognitive_complexity,
        reason = "the proven send threads every input of the transaction it builds"
    )]
    async fn send_proven(
        &self,
        accounts: Vec<AccountMention>,
        root: TransactionEntry<Receipt>,
        async_delivery: AsyncDelivery,
        programs: &ProgramCatalog,
        cross_messages: Option<PredictedCrossMessages>,
        fee_payer: Option<AccountId>,
        tx_pre_check: impl FnOnce(&[SelectedActorState]) -> Result<(), ExecutionFailureKind>,
    ) -> Result<(HashType, Vec<SharedSecretKey>), ExecutionFailureKind> {
        let zone = self.zone().await?;
        let AsyncDelivery {
            recoveries,
            seals,
            clear_messages,
            promotions:
                Promotions {
                    public,
                    private,
                    listed_only,
                },
        } = async_delivery;
        let message = match &root {
            TransactionEntry::Async(receipt) => Some((receipt.position, receipt.commitment)),
            TransactionEntry::Sync(_) => None,
        };
        let mut quote = self
            .sequencer_client
            .get_fee_state()
            .await
            .map_err(Into::into)?;
        // A public payer declares the fee in place of the proof.
        let (named_payer, public_payer) = match fee_payer
            .map(AccountIdWithPrivacy::Private)
            .or(self.fee_params.payer)
        {
            Some(AccountIdWithPrivacy::Private(payer)) => (Some(payer), None),
            Some(AccountIdWithPrivacy::Public(payer)) => (None, Some(payer)),
            None => (None, None),
        };
        let fee_payer = match (named_payer, public_payer) {
            (None, None) => self.auto_fee_payer(
                &accounts,
                self.reserve_pricing(&quote, 0, fee_core::market::PROOF_BYTES)
                    .headroom_reserve,
            ),
            (named_payer, _) => named_payer,
        };
        // Pending native credits to the transaction's private accounts are claimed before the
        // root, so they count as balance; they take the action slots its accounts and root leave.
        let private_states: HashSet<AccountId> = accounts
            .iter()
            .filter(|mention| mention.identity.is_private())
            .map(|mention| mention.identity.account_id())
            .chain(fee_payer)
            .collect();
        let slots = account_manager::AccountManager::PADDED_PRIVATE_ACTIONS
            .saturating_sub(private_states.len())
            .saturating_sub(usize::from(message.is_some()));
        let claims = self
            .sweepable(
                &accounts,
                fee_payer,
                message.map(|(position, _)| position),
                slots.min(MAX_SWEPT_CLAIMS),
            )
            .await?;
        if !claims.is_empty() {
            tracing::info!(
                count = claims.len(),
                claims = ?claims
                    .iter()
                    .map(|claim| (claim.position, claim.native_credit()))
                    .collect::<Vec<_>>(),
                "Claiming pending credits before the root"
            );
        }
        let mut acc_manager =
            account_manager::AccountManager::new(self, accounts, message, fee_payer, &claims)
                .await?;

        tx_pre_check(&acc_manager.selected_actor_states())?;
        self.confirm_resends(acc_manager.signer_counts())?;
        // A private signature never leaves the wallet, but its leaf is spent once the
        // transaction carrying its proof is sent; every attempt resends the same signature.
        let private_leaves = std::sync::Mutex::new({
            let records = self.leaf_records();
            acc_manager.choose_private_leaves(|account, count| records.next_leaf(account, count))?
        });
        let spend_with_private = |mut leaves: Vec<SignerCount>| {
            leaves.extend(std::mem::take(
                &mut *private_leaves
                    .lock()
                    .expect("the private leaves are not poisoned"),
            ));
            self.spend_leaves(&leaves)
        };

        // Its signature authorizes the declaration.
        if let Some(payer) = public_payer
            && !acc_manager.signs_for(payer)
        {
            return Err(ExecutionFailureKind::TransactionBuildError(
                lee::error::LeeError::InvalidInput(format!(
                    "Fee payer {payer} does not sign this transaction"
                )),
            ));
        }
        // The signer a fee falls back to when no private account pays it: the best funded one.
        let public_signer = || {
            acc_manager
                .signers()
                .into_iter()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .max_by_key(|signer| acc_manager.native_balance(*signer))
        };

        for account_id in acc_manager.accounts_outgrowing_pad() {
            warn!(
                %account_id,
                pad_size_bytes = CIPHERTEXT_PAD_SIZE,
                "Account exceeds the note pad; its note is identifiable by length in this \
                 transaction"
            );
        }

        let shared_secrets = acc_manager.shared_secrets();
        let mut input = ProvingInput {
            root: root.map(|Receipt { body, rho, .. }| MessageWitness {
                body,
                rho,
                membership_proof: acc_manager
                    .message_path()
                    .expect("a received message's path is fetched with its accounts")
                    .clone(),
                filler: account_manager::dummy_output(),
            }),
            claims: claims
                .iter()
                .zip(acc_manager.claim_paths())
                .map(|(claim, path)| MessageWitness {
                    body: claim.body.clone(),
                    rho: claim.rho,
                    membership_proof: path.clone(),
                    filler: account_manager::dummy_output(),
                })
                .collect(),
            public_context: PublicExecutionContext {
                promotions: public,
                ..PublicExecutionContext::new(
                    acc_manager.public_actor_authority(),
                    acc_manager.signers(),
                )
            },
            private_witnesses: acc_manager.private_witnesses()?,
            dummy_inputs: acc_manager.dummy_inputs_default(),
            ciphertext_padding: Some(CIPHERTEXT_PAD_SIZE),
            recoveries,
            private_promotions: private,
            fee: None,
        };
        if input.public_root().is_some() {
            input.public_context.private_signers = acc_manager.private_signers();
        }
        acc_manager.sign_private(&mut input);
        let witnessed: HashSet<AccountId> = input
            .private_witnesses
            .iter()
            .flat_map(|witness| {
                let account_id = witness.account_id();
                std::iter::once(account_id).chain(
                    witness
                        .address_openings
                        .iter()
                        .map(move |opening| account_id.blinded(opening)),
                )
            })
            .collect();
        let select =
            move |_, body: &MessageBody| !listed_only && witnessed.contains(&body.to.account_id);
        let mut programs = programs.clone();
        if acc_manager.has_private_signer() {
            self.ensure_current_signature_guest().await?;
            programs
                .programs
                .entry(signature_program_id())
                .or_insert_with(|| Dependency {
                    program: ::programs::signature_program(),
                    kind: ProgramKind::Disclosed,
                });
        }

        // The in-proof fee: the inbox is a declared public actor so the reserve crosses to it,
        // priced off a simulation of the public part and paid under a fresh alias bound for
        // the refund.
        let fee_inbox = system_accounts::fee_inbox_account_id();
        let inbox_actor = Actor::native_balance(fee_inbox);
        input
            .public_context
            .actors
            .insert(inbox_actor, Authority::None);
        let mut simulation = Simulation {
            public_actor_states: acc_manager.public_actor_states(),
            admitted_accounts: Some(acc_manager.admitted_accounts()),
        };
        simulation.public_actor_states.insert(
            inbox_actor,
            self.get_account_view(inbox_actor)
                .await
                .map_err(ExecutionFailureKind::SequencerError)?
                .unwrap_or_default()
                .data
                .actor_state(NATIVE_TOKEN_PROGRAM_ID)
                .clone(),
        );
        if let Some(admitted) = &mut simulation.admitted_accounts {
            admitted.insert(fee_inbox);
        }
        for (actor, state) in acc_manager.signer_signature_states() {
            simulation.public_actor_states.entry(actor).or_insert(state);
        }
        let signers = acc_manager.signers();
        let (mut input, simulation, programs, cycles) = match cross_messages {
            None => {
                let (present, mut select) = (acc_manager.presenter(None), select.clone());
                let signers = signers.clone();
                tokio::task::spawn_blocking(move || {
                    let cycles = lee::simulate_privacy_preserving_transaction(
                        &input,
                        &simulation,
                        &programs,
                        signers,
                        present,
                        &mut select,
                    )?;
                    Ok::<_, lee::error::LeeError>((input, simulation, programs, cycles))
                })
                .await??
            }
            // Given cross messages stand in for the simulation; the public part is priced free.
            Some(_) => (input, simulation, programs, 0),
        };
        let run_unproven = async |input: ProvingInput, present| {
            let (present, choose_publications) =
                present_and_publish(present, seals.clone(), clear_messages.clone());
            let select = select.clone();
            let (programs, simulation, cross_messages) =
                (programs.clone(), simulation.clone(), cross_messages.clone());
            tokio::task::spawn_blocking(move || match cross_messages {
                None => lee::execute_unproven(
                    input,
                    &simulation,
                    &programs,
                    present,
                    select,
                    choose_publications,
                ),
                Some(cross_messages) => lee::execute_unproven_with_cross_messages(
                    input,
                    cross_messages,
                    &programs,
                    present,
                    select,
                    choose_publications,
                ),
            })
            .await
            .map(|output| {
                let output = output?;
                refuse_rotating_a_signer(&output.execution.boundary, &signers)?;
                Ok::<_, lee::error::LeeError>(output)
            })
        };
        let run_proven = async |input: ProvingInput, present| {
            let (present, choose_publications) =
                present_and_publish(present, seals.clone(), clear_messages.clone());
            let select = select.clone();
            let (programs, simulation, cross_messages) =
                (programs.clone(), simulation.clone(), cross_messages.clone());
            tokio::task::spawn_blocking(move || match cross_messages {
                None => lee::execute_and_prove(
                    input,
                    &simulation,
                    &programs,
                    present,
                    select,
                    choose_publications,
                ),
                Some(cross_messages) => lee::execute_and_prove_with_cross_messages(
                    input,
                    cross_messages,
                    &programs,
                    present,
                    select,
                    choose_publications,
                ),
            })
            .await
            .map(|proven| {
                let (output, proof) = proven?;
                refuse_rotating_a_signer(&output.execution.boundary, &signers)?;
                Ok::<_, lee::error::LeeError>((output, proof))
            })
        };

        // A public signer's declared fee lies outside the proof, so the transaction is measured
        // unproven and priced before it is proven and signed.
        let send_publicly_paid = async |payer: AccountId, mut input: ProvingInput| {
            // Only the in-proof reserve crosses to the inbox.
            input.public_context.actors.remove(&inbox_actor);
            let FeeParams {
                gas_limit,
                max_fee,
                tip,
                ..
            } = self.fee_params;
            let declared = |fee, output| Message {
                admission_evidence: acc_manager.admission_evidence(),
                fee: Some(fee),
                ..Message::from_circuit_output(acc_manager.public_account_nonces(), output)
            };
            let output = run_unproven(input.clone(), acc_manager.presenter(None)).await??;
            let unsigned = PrivacyPreservingTransaction::new(
                declared(lee::FeeDeclaration::new(payer, 0, tip, 0), output),
                lee::privacy_preserving_transaction::witness_set::WitnessSet::from_raw_parts(
                    Vec::new(),
                    lee::privacy_preserving_transaction::circuit::Proof::from_inner(Vec::new()),
                ),
            );
            let wire_bytes = signed_wire_bytes(
                &LeeTransaction::PrivacyPreserving(unsigned),
                &acc_manager.signing_keys(self.next_key_type),
            )?;
            let verify_gas = fee_core::market::PRIVATE_VERIFY_GAS;
            let (exec_ceiling, stor_ceiling) = self.base_fee_ceilings(&quote);
            // Given cross messages the public part is unmeasured, so it gets what an in-proof
            // payer's reserve buys at head: the headroom past the verification and storage.
            let gas_limit = match (gas_limit, &cross_messages) {
                (Some(gas_limit), _) => gas_limit,
                (None, Some(_)) => fee_core::assess::private_cycles_affordable(
                    fee_core::assess::private_fee_required(
                        0,
                        wire_bytes,
                        exec_ceiling,
                        stor_ceiling,
                    ),
                    wire_bytes,
                    quote.base_fee_exec,
                    quote.base_fee_stor,
                ),
                (None, None) => self.with_gas_margin(cycles),
            }
            .saturating_add(verify_gas)
            .min(fee_core::market::MAX_GAS_EXEC);
            let max_fee = max_fee.unwrap_or_else(|| {
                fee_core::assess::fee_for(gas_limit, wire_bytes, tip, exec_ceiling, stor_ceiling)
            });
            let at_head = |gas| {
                fee_core::assess::fee_for(
                    gas,
                    wire_bytes,
                    tip,
                    quote.base_fee_exec,
                    quote.base_fee_stor,
                )
            };
            let fee = lee::FeeDeclaration::new(payer, gas_limit, tip, max_fee);

            // Settlement holds the reserve from the payer before the transaction runs, so an
            // action spending the payer's balance runs on what is left of it.
            let mut revert_reason = None;
            let reserve = at_head(gas_limit);
            let payer_actor = Actor::native_balance(payer);
            if cross_messages.is_none()
                && let Some(Ok(balance)) = simulation
                    .public_actor_states
                    .get(&payer_actor)
                    .map(|state| lee_core::native_token::decode_balance(state))
                && balance >= reserve
            {
                let mut held = simulation.clone();
                held.public_actor_states.insert(
                    payer_actor,
                    lee_core::native_token::encode_balance(balance.saturating_sub(reserve)),
                );
                let (input, programs) = (input.clone(), programs.clone());
                let (present, select) = (acc_manager.presenter(None), select.clone());
                let signers = signers.clone();
                if let Err(err) = tokio::task::spawn_blocking(move || {
                    lee::simulate_privacy_preserving_transaction(
                        &input, &held, &programs, signers, present, select,
                    )
                })
                .await?
                {
                    revert_reason = Some(format!("{:#}", anyhow::Error::from(err)));
                }
            }
            if self.dry_run {
                return Err(ExecutionFailureKind::DryRun(Box::new(
                    DryRunReport::Public {
                        fee,
                        quote: quote.clone(),
                        cycles,
                        wire_bytes,
                        fee_at_head: at_head(cycles.saturating_add(verify_gas)),
                        reserve_at_head: reserve,
                        revert_reason,
                        signer_actors: acc_manager.signer_actors(),
                    },
                )));
            }
            // The sequencer drops a payer short of the reserve; fail before the proof.
            if acc_manager.native_balance(payer) < reserve {
                return Err(ExecutionFailureKind::InsufficientFundsError);
            }
            self.gate_revert(revert_reason)?;

            let (output, proof) = run_proven(input, acc_manager.presenter(None)).await??;
            let message = declared(fee, output);
            let (signers, leaves) =
                self.with_next_leaves(acc_manager.signing_keys(self.next_key_type))?;
            let witness_set = lee::privacy_preserving_transaction::witness_set::WitnessSet::sign(
                &message, proof, &zone, &signers,
            );
            let tx = PrivacyPreservingTransaction::new(message, witness_set);
            spend_with_private(leaves)?;
            let tx_hash = self
                .sequencer_client
                .send_transaction(LeeTransaction::PrivacyPreserving(tx))
                .await
                .map_err(Into::into)?;
            self.declare_fee(DeclaredFee::Public(fee));
            self.record_swept(tx_hash, &claims);
            Ok((tx_hash, shared_secrets.clone()))
        };

        if let Some(payer) = public_payer {
            return send_publicly_paid(payer, input).await;
        }
        let Some(payer) = acc_manager.private_fee_payer_account_id(
            // The transaction is measured once its payer is known; its proof bounds it below.
            //
            // TODO: An account holding less than the measured reserve can be chosen over a
            // richer one; measuring before choosing would fix that, as the size does not
            // depend on which of these accounts pays.
            self.reserve_pricing(&quote, cycles, fee_core::market::PROOF_BYTES)
                .headroom_reserve,
        ) else {
            let Some(payer) = public_signer() else {
                return Err(ExecutionFailureKind::TransactionBuildError(
                    lee::error::LeeError::InvalidInput(
                        "Privacy-preserving transaction has no account to pay its fee".to_owned(),
                    ),
                ));
            };
            return send_publicly_paid(payer, input).await;
        };
        // What the payer holds before the root: its note plus the credits it claims.
        let swept: u128 = claims
            .iter()
            .filter(|claim| claim.recipient.account_id() == payer)
            .filter_map(PendingMessage::native_credit)
            .sum();
        let balance = acc_manager.native_balance(payer).saturating_add(swept);
        let FeeParams { refund_to, tip, .. } = self.fee_params;
        if let Some(target) = refund_to
            && !acc_manager
                .public_actor_authority()
                .iter()
                .any(|(actor, _)| *actor == Actor::native_balance(target))
        {
            warn!(
                %target,
                "Refund target is not credited publicly by this transaction; the refund links the \
                 transaction to it"
            );
        }
        let opening = account_manager::random_bytes();
        // Where the fee's recovery sits; a publicly paid transaction goes without it.
        let mut fee_recovery_idx = None;
        // A refund to a public target is never published to the payer's alias.
        if refund_to.is_none() {
            fee_recovery_idx = Some(input.recoveries.len());
            input
                .recoveries
                .push(acc_manager.fee_recovery(payer, opening)?);
        }
        let priced = |amount| {
            let mut priced = input.clone();
            priced.fee = Some(FeeTransfer {
                payer,
                recipient: fee_inbox,
                amount,
                refund_to,
                tip,
            });
            priced
        };
        // Also the leaves to spend if it is sent.
        let assemble = |output, proof| {
            let message = Message {
                admission_evidence: acc_manager.admission_evidence(),
                ..Message::from_circuit_output(acc_manager.public_account_nonces(), output)
            };
            let (signers, leaves) =
                self.with_next_leaves(acc_manager.signing_keys(self.next_key_type))?;
            let witness_set = lee::privacy_preserving_transaction::witness_set::WitnessSet::sign(
                &message, proof, &zone, &signers,
            );
            Ok::<_, ExecutionFailureKind>((
                PrivacyPreservingTransaction::new(message, witness_set),
                leaves,
            ))
        };

        // The fee's amount is fixed-width, so an unproven run paying nothing measures the
        // transaction, its proof charged at a fixed size. Its payer covers that fee, so it carries
        // the fee fallback a payer whose note falls short of the reserve goes without.
        let (wire_bytes, fallback_bytes, public_part_can_fail) = {
            let output =
                run_unproven(priced(0), acc_manager.presenter(Some((payer, opening)))).await??;
            let proof = lee::privacy_preserving_transaction::circuit::Proof::from_inner(Vec::new());
            let (tx, _) = assemble(output, proof)?;
            let fallback = tx
                .message()
                .execution
                .proven_fee
                .as_ref()
                .and_then(|fee| fee.fallback.as_ref())
                .map_or(0, |fallback| {
                    borsh::object_length(fallback).expect("a fee fallback serializes")
                });
            let tx = LeeTransaction::PrivacyPreserving(tx);
            (
                tx.charged_bytes().expect("a transaction serializes"),
                u64::try_from(fallback).expect("a fee fallback's size fits u64"),
                tx.public_part_can_fail(),
            )
        };
        let note = acc_manager.native_balance(payer);
        // The sequencer refuses a public part that can fail without a fee fallback to pay for it,
        // so there the reserve stays within the note, which keeps the fallback.
        let reservable = if public_part_can_fail { note } else { balance };
        // A payer short of the fee has a public signer declare it instead, unless it was named.
        // Where the public part can fail the note alone must cover the fee, to keep its fallback;
        // elsewhere the payer may pay out of what the root credits it.
        if named_payer.is_none()
            && let Some(signer) = public_signer()
        {
            let fee_floor = self.reserve_pricing(&quote, cycles, wire_bytes).fee_at_head;
            let short = if public_part_can_fail {
                note < fee_floor
            } else {
                balance < fee_floor
                    && run_unproven(
                        priced(fee_floor),
                        acc_manager.presenter(Some((payer, opening))),
                    )
                    .await?
                    .is_err()
            };
            if short {
                let mut unpaid = input.clone();
                if let Some(index) = fee_recovery_idx {
                    unpaid.recoveries.remove(index);
                }
                return send_publicly_paid(signer, unpaid).await;
            }
        }

        // Base fees move between the quote and inclusion; a reserve the screen finds below the
        // head fee is priced again off a fresh quote and proven again.
        let mut reprices = 0;
        loop {
            // Never reserve more than the payer holds, nor less than the fee at head.
            let at = |bytes| {
                let pricing = self.reserve_pricing(&quote, cycles, bytes);
                let reserve = pricing
                    .headroom_reserve
                    .min(reservable)
                    .max(pricing.fee_at_head);
                (pricing, reserve)
            };
            // A note short of the reserve gets no fee fallback, so the transaction is shorter by
            // it, unless pricing the shorter one lets the note cover it again.
            //
            // Between the two prices neither size holds: the full price is kept and the shorter
            // transaction pays less than it reserves.
            let full = at(wire_bytes);
            let (
                ReservePricing {
                    fee_at_head,
                    exec_ceiling,
                    stor_ceiling,
                    headroom_reserve,
                },
                reserve,
            ) = if note < full.1 {
                let shorter = at(wire_bytes.saturating_sub(fallback_bytes));
                if note < shorter.1 { shorter } else { full }
            } else {
                full
            };
            let wire_bytes = if note < reserve {
                wire_bytes.saturating_sub(fallback_bytes)
            } else {
                wire_bytes
            };
            // The sequencer would refuse it; fail before the proof.
            if public_part_can_fail && note < reserve {
                return Err(ExecutionFailureKind::TransactionBuildError(
                    lee::error::LeeError::InvalidInput(format!(
                        "Fee payer {payer} holds {note}, short of the fee of {reserve}: fund it \
                         first, or have a public signer pay the fee"
                    )),
                ));
            }
            let fee = PrivateFee {
                payer,
                reserve,
                tip,
                refund_to,
            };
            if self.dry_run {
                return Err(ExecutionFailureKind::DryRun(Box::new(
                    DryRunReport::Private {
                        fee,
                        quote,
                        cycles,
                        wire_bytes,
                        fee_at_head,
                        headroom_blocks: self.fee_headroom_blocks(),
                        exec_ceiling,
                        stor_ceiling,
                        headroom_reserve,
                        claims: claims.len(),
                        swept,
                        signer_actors: acc_manager.signer_actors(),
                    },
                )));
            }

            let priced = priced(reserve);
            let (output, proof) = run_proven(priced, acc_manager.presenter(Some((payer, opening))))
                .await?
                .map_err(|error| {
                    // The transaction simulated without its fee, so the reserve is what broke it.
                    if cross_messages.is_none()
                        && let lee::error::LeeError::InvalidProgramBehavior(cause) = error
                    {
                        lee::error::LeeError::InvalidInput(format!(
                            "Fee reserve of {reserve} from payer {payer} fails, though the \
                             transaction runs without it: {cause}"
                        ))
                    } else {
                        error
                    }
                })?;

            let (tx, leaves) = assemble(output, proof)?;
            let tx = LeeTransaction::PrivacyPreserving(tx);
            debug_assert!(
                tx.charged_bytes().is_ok_and(|bytes| bytes == wire_bytes),
                "the proven transaction differs from its measurement"
            );
            spend_with_private(leaves)?;

            match self
                .sequencer_client
                .send_transaction(tx)
                .await
                .map_err(Into::into)
            {
                Ok(tx_hash) => {
                    self.declare_fee(DeclaredFee::Private(fee));
                    self.record_swept(tx_hash, &claims);
                    return Ok((tx_hash, shared_secrets));
                }
                Err(ExecutionFailureKind::PrivateFeeBelowHead(_)) if reprices < MAX_REPRICES => {
                    reprices = reprices.saturating_add(1);
                    warn!(
                        %reserve,
                        reprices,
                        max_reprices = MAX_REPRICES,
                        "The sequencer prices the fee above the reserve; pricing it again off a \
                         fresh quote"
                    );
                    quote = self
                        .sequencer_client
                        .get_fee_state()
                        .await
                        .map_err(Into::into)?;
                }
                Err(rejection) => return Err(rejection),
            }
        }
    }

    /// The reserve a privacy-preserving transaction of `cycles` public cycles and `wire_bytes`
    /// serialized bytes takes at `quote`: the fee at the head and at the
    /// [`Self::base_fee_ceilings`].
    fn reserve_pricing(
        &self,
        quote: &sequencer_service_rpc::FeeStateQuote,
        cycles: u64,
        wire_bytes: u64,
    ) -> ReservePricing {
        let (exec_ceiling, stor_ceiling) = self.base_fee_ceilings(quote);
        let tip = u128::from(self.fee_params.tip);
        ReservePricing {
            fee_at_head: fee_core::assess::private_fee_required(
                cycles,
                wire_bytes,
                quote.base_fee_exec,
                quote.base_fee_stor,
            )
            .saturating_add(tip),
            exec_ceiling,
            stor_ceiling,
            headroom_reserve: fee_core::assess::private_fee_required(
                cycles,
                wire_bytes,
                exec_ceiling,
                stor_ceiling,
            )
            .saturating_add(tip),
        }
    }

    /// The execution and storage base fees after the headroom blocks of full blocks past
    /// `quote`, the steepest climb allowed.
    fn base_fee_ceilings(&self, quote: &sequencer_service_rpc::FeeStateQuote) -> (u64, u64) {
        let blocks = self.fee_headroom_blocks();
        let climb = |base, max_gas, target, damping, lo, hi| {
            (0..blocks).fold(base, |fee, _| {
                fee_core::market::next_base_fee(fee, max_gas, target, damping, lo, hi)
            })
        };
        let exec_ceiling = climb(
            quote.base_fee_exec,
            fee_core::market::MAX_GAS_EXEC,
            fee_core::market::TARGET_GAS_EXEC,
            fee_core::market::D_EXEC,
            fee_core::market::BASE_FEE_EXEC_MIN,
            fee_core::market::BASE_FEE_EXEC_MAX,
        );
        let stor_ceiling = climb(
            quote.base_fee_stor,
            fee_core::market::MAX_GAS_STOR,
            fee_core::market::TARGET_GAS_STOR,
            fee_core::market::D_STOR,
            fee_core::market::BASE_FEE_STOR_MIN,
            fee_core::market::BASE_FEE_STOR_MAX,
        );
        (exec_ceiling, stor_ceiling)
    }

    /// A measured cycle count padded by the configured margin.
    const fn with_gas_margin(&self, cycles: u64) -> u64 {
        cycles
            .saturating_mul(self.config.public_gas_margin_percent.saturating_add(100))
            .div_ceil(100)
    }

    /// Refuses a simulated revert unless reverts are allowed; a failed action is charged its whole
    /// gas limit.
    fn gate_revert(&self, revert_reason: Option<String>) -> Result<(), ExecutionFailureKind> {
        if let Some(reason) = revert_reason {
            if !self.allow_revert {
                return Err(ExecutionFailureKind::SimulatedRevert(reason));
            }
            warn!(%reason, "The transaction reverts when simulated, and still pays its fee");
        }
        Ok(())
    }

    /// Holds the claims `tx_hash` sweeps out of the pending messages until it is seen included.
    fn record_swept(&self, tx_hash: HashType, claims: &[PendingMessage]) {
        if !claims.is_empty() {
            self.swept
                .lock()
                .expect("the swept set is not poisoned")
                .insert(tx_hash, claims.iter().map(|claim| claim.receipt).collect());
        }
    }

    /// Gives the claims of `tx_hash` back to the pending messages: it reverted or was not
    /// included.
    fn forget_swept(&self, tx_hash: HashType) {
        self.swept
            .lock()
            .expect("the swept set is not poisoned")
            .remove(&tx_hash);
    }

    /// The pending native credits a transaction over `mentions`, paid by `fee_payer`, claims
    /// before its root, the message at `root` if it receives one: those reaching its authorized
    /// private accounts this wallet manages, largest first, up to `limit`. The blocks past the
    /// sync cursor are scanned for receipts spent since; none is claimed when they exceed
    /// [`MAX_SWEEP_SCAN_BLOCKS`].
    async fn sweepable(
        &self,
        mentions: &[AccountMention],
        fee_payer: Option<AccountId>,
        root: Option<CommitmentPosition>,
        limit: usize,
    ) -> Result<Vec<PendingMessage>, ExecutionFailureKind> {
        use futures::TryStreamExt as _;

        let claimants: HashSet<AccountId> = mentions
            .iter()
            .filter(|mention| mention.authorizes && mention.identity.is_private())
            .map(|mention| mention.identity.account_id())
            .chain(fee_payer)
            .filter(|account_id| {
                self.storage
                    .key_chain()
                    .managed_private_account(*account_id)
                    .is_some()
            })
            .collect();
        if claimants.is_empty() || limit == 0 {
            return Ok(Vec::new());
        }
        let head = self
            .get_last_block_id()
            .await
            .map_err(ExecutionFailureKind::SequencerError)?;
        let synced = self.storage.last_synced_block();
        if head.saturating_sub(synced) > MAX_SWEEP_SCAN_BLOCKS {
            tracing::info!(
                synced,
                head,
                "Pending credits are not claimed: the wallet is not synced to the head"
            );
            return Ok(Vec::new());
        }
        let mut spent_since = HashSet::new();
        if synced < head {
            let poller = self.poller();
            let mut blocks =
                std::pin::pin!(poller.poll_block_range(synced.saturating_add(1)..=head));
            while let Some(block) = blocks
                .try_next()
                .await
                .map_err(ExecutionFailureKind::SequencerError)?
            {
                spent_since.extend(spent_in(&block));
            }
        }
        let mut credits: Vec<PendingMessage> = self
            .pending_messages()
            .await
            .map_err(ExecutionFailureKind::SequencerError)?
            .into_iter()
            .filter(|pending| {
                Some(pending.position) != root
                    && claimants.contains(&pending.recipient.account_id())
                    && pending.native_credit().is_some()
                    && !spent_since.contains(&pending.receipt)
            })
            .collect();
        credits.sort_by_key(|pending| std::cmp::Reverse(pending.native_credit()));
        credits.truncate(limit);
        Ok(credits)
    }

    pub async fn send_pub_tx(
        &self,
        accounts: Vec<AccountMention>,
        root: usize,
        message: MessageData,
    ) -> Result<HashType, ExecutionFailureKind> {
        self.send_pub_tx_paid_by(accounts, root, message, None)
            .await
    }

    /// Like [`Self::send_pub_tx`], but `payer` (if given) covers the fee instead of the wallet's
    /// self-pay selection. See [`Self::send_pub_tx_with_pre_check`].
    pub async fn send_pub_tx_paid_by(
        &self,
        accounts: Vec<AccountMention>,
        root: usize,
        message: MessageData,
        payer: Option<AccountId>,
    ) -> Result<HashType, ExecutionFailureKind> {
        self.send_pub_tx_with_pre_check(accounts, root, message, payer, |_| Ok(()))
            .await
    }

    /// Sends a public transaction over `accounts`, paid by `payer` if given.
    ///
    /// `payer: None` picks the best funded signing account in `accounts`, and fails if none is
    /// funded (see [`AccountManager::fee_payer_account_id`]).
    ///
    /// An explicit payer may be one of `accounts`' signing entries, or any other public account
    /// whose signing key the wallet holds: the latter co-signs (nonce and signature appended
    /// after `accounts`' own) without its declared actors gaining authority, so programs with a
    /// fixed account shape (like the `program_loader`, whose accounts are all freshly claimed
    /// and unfunded) can still be paid for.
    pub async fn send_pub_tx_with_pre_check(
        &self,
        accounts: Vec<AccountMention>,
        root: usize,
        message: MessageData,
        payer: Option<AccountId>,
        tx_pre_check: impl FnOnce(&[SelectedActorState]) -> Result<(), ExecutionFailureKind>,
    ) -> Result<HashType, ExecutionFailureKind> {
        let to = root_actor(&accounts, root)?;
        self.send_public(accounts, to, message, payer, tx_pre_check)
            .await
    }

    async fn send_public(
        &self,
        accounts: Vec<AccountMention>,
        to: Actor,
        message: MessageData,
        payer: Option<AccountId>,
        tx_pre_check: impl FnOnce(&[SelectedActorState]) -> Result<(), ExecutionFailureKind>,
    ) -> Result<HashType, ExecutionFailureKind> {
        // Public transaction, all accounts must be public
        if accounts.iter().any(|mention| mention.identity.is_private()) {
            return Err(ExecutionFailureKind::TransactionBuildError(
                lee::error::LeeError::InvalidInput(
                    "Private accounts are not allowed in public transactions".to_owned(),
                ),
            ));
        }

        let mut acc_manager =
            account_manager::AccountManager::new(self, accounts, None, None, &[]).await?;

        tx_pre_check(&acc_manager.selected_actor_states())?;

        let public_actors = acc_manager.public_actor_authority();
        let mut nonces = acc_manager.public_account_nonces();

        let invalid_input = |msg: &str| {
            ExecutionFailureKind::TransactionBuildError(lee::error::LeeError::InvalidInput(
                msg.to_owned(),
            ))
        };
        // The payer's balance where it is already read; `None` leaves the reserve unchecked.
        let (payer, co_signer, payer_balance) = match payer {
            None => {
                let payer = acc_manager
                    .fee_payer_account_id(self)
                    .await?
                    .ok_or_else(|| {
                        invalid_input(
                            "Public transaction has no funded signing account to pay its fee: \
                             fund one or name a fee payer",
                        )
                    })?;
                (payer, None, Some(acc_manager.native_balance(payer)))
            }
            Some(payer) if acc_manager.signs_for(payer) => (payer, None, None),
            // Signs for the fee alone; its declared actors stay without authority.
            Some(payer) => {
                let secret = self
                    .storage
                    .key_chain()
                    .pub_account_secret(payer)
                    .cloned()
                    .ok_or_else(|| {
                        invalid_input("Fee payer's signing key is not held by this wallet")
                    })?;
                let account = self
                    .get_account_view(Actor::native_balance(payer))
                    .await
                    .map_err(ExecutionFailureKind::SequencerError)?
                    .unwrap_or_default();
                nonces.insert(payer, account.nonce);
                let (key_type, rotation_count) = self
                    .current_signing_key(payer)
                    .await
                    .map_err(ExecutionFailureKind::SequencerError)?;
                (
                    payer,
                    Some(account_manager::signer(
                        &secret,
                        rotation_count,
                        key_type,
                        self.next_key_type,
                    )),
                    Some(account.data.native_balance().unwrap_or(0)),
                )
            }
        };

        let FeeParams {
            gas_limit,
            max_fee,
            tip,
            ..
        } = self.fee_params;
        // Simulated within the limit it declares; a measured limit stays under the configured one.
        let budget = gas_limit
            .unwrap_or(self.config.gas_limit)
            .min(fee_core::market::MAX_GAS_EXEC);
        // Signed later: the fee is filled in once measured, and its fields are fixed width.
        let mut message = lee::public_transaction::Message::new(
            to,
            message,
            public_actors,
            nonces,
            Some(lee::FeeDeclaration::new(payer, budget, tip, 0)),
            acc_manager.admission_evidence(),
        );
        // Measure if dry-run, or if either gas limit or max fee is unset;
        // pinning both fields skips the simulation and its revert check.
        let mut signers = acc_manager.signing_keys(self.next_key_type);
        signers.extend(co_signer);
        let mut measured = if self.dry_run || gas_limit.is_none() || max_fee.is_none() {
            Some(
                self.measure_public(&message, budget, &acc_manager, &signers)
                    .await?,
            )
        } else {
            None
        };
        let gas_limit = gas_limit.map_or_else(
            || {
                let cycles = measured.as_ref().map_or(budget, |measured| measured.cycles);
                self.with_gas_margin(cycles).min(budget)
            },
            // Held to the protocol cap, which admission enforces.
            |_| budget,
        );
        let max_fee = max_fee.unwrap_or_else(|| {
            let measured = measured
                .as_ref()
                .expect("a public send without a cap is measured");
            let (exec_ceiling, stor_ceiling) = self.base_fee_ceilings(&measured.quote);
            fee_core::assess::fee_for(
                gas_limit,
                measured.wire_bytes,
                tip,
                exec_ceiling,
                stor_ceiling,
            )
        });
        let reserve = measured.as_ref().map(|measured| {
            fee_core::assess::fee_for(
                gas_limit,
                measured.wire_bytes,
                tip,
                measured.quote.base_fee_exec,
                measured.quote.base_fee_stor,
            )
        });
        // Settlement holds the reserve from the `payer` before the action runs,
        // so an action that spends the `payer`'s balance runs on what is left of it.
        if let Some(measured) = &mut measured
            && let Some(reserve) = reserve
            && measured
                .run
                .simulation
                .public_actor_states
                .contains_key(&Actor::native_balance(payer))
        {
            // if payer has more balance than the measured reserve, do a second run to see
            // see if "balance - reserve" passed the simulation as well,
            //
            // if not, sequencer will reject (as in "drop", not revert!) during its fee screening
            if acc_manager.native_balance(payer) >= reserve {
                (measured.cycles, measured.revert_reason) = measured
                    .run
                    .simulate(gas_limit, Some((payer, reserve)))
                    .await?;
            }
        }
        let fee = lee::FeeDeclaration::new(payer, gas_limit, tip, max_fee);
        message.fee = Some(fee);

        self.confirm_resends(
            signers
                .iter()
                .map(|signer| (signer.account_id(), signer.rotation_count())),
        )?;
        let (signers, leaves) = self.with_next_leaves(signers)?;
        let witness_set =
            lee::public_transaction::WitnessSet::sign(&message, &self.zone().await?, &signers);

        let tx = lee::public_transaction::PublicTransaction::new(message, witness_set);
        if self.dry_run
            && let Some(PublicMeasure {
                cycles,
                revert_reason,
                quote,
                ..
            }) = measured
        {
            let wire_bytes = LeeTransaction::Public(tx)
                .charged_bytes()
                .map_err(|err| ExecutionFailureKind::SignError(err.into()))?;
            // The fee of `gas` execution gas at the head base fees; the reserve prices the limit.
            let at_head = |gas| {
                fee_core::assess::fee_for(
                    gas,
                    wire_bytes,
                    tip,
                    quote.base_fee_exec,
                    quote.base_fee_stor,
                )
            };
            return Err(ExecutionFailureKind::DryRun(Box::new(
                DryRunReport::Public {
                    fee,
                    cycles,
                    wire_bytes,
                    fee_at_head: at_head(cycles),
                    reserve_at_head: at_head(gas_limit),
                    revert_reason,
                    quote,
                    signer_actors: acc_manager.signer_actors(),
                },
            )));
        }

        // The sequencer drops a payer short of the reserve; fail before submitting.
        if let (Some(balance), Some(reserve)) = (payer_balance, reserve)
            && balance < reserve
        {
            return Err(ExecutionFailureKind::InsufficientFundsError);
        }
        self.gate_revert(measured.and_then(|measured| measured.revert_reason))?;
        self.spend_leaves(&leaves)?;
        let tx_hash = self
            .sequencer_client
            .send_transaction(LeeTransaction::Public(tx))
            .await
            .map_err(Into::into)?;
        self.declare_fee(DeclaredFee::Public(fee));
        Ok(tx_hash)
    }

    /// Simulates `message`, to be signed by `signers` and the other accounts in its `nonces`,
    /// within `budget` cycles against the fetched states of its accounts, at the head fee state.
    async fn measure_public(
        &self,
        message: &lee::public_transaction::Message,
        budget: u64,
        acc_manager: &account_manager::AccountManager,
        signers: &[Signer],
    ) -> Result<PublicMeasure, ExecutionFailureKind> {
        // Every program the transaction may call is a declared actor's; the native token and the
        // loader run as protocol code.
        let mut programs = ProgramCatalog::default();
        let declared: BTreeSet<AccountId> = message
            .public_context
            .actors
            .keys()
            .map(|actor| actor.program_account_id)
            .collect();
        for program in declared {
            if program == NATIVE_TOKEN_PROGRAM_ID || program == PROGRAM_LOADER_ACCOUNT_ID {
                continue;
            }
            let deployed = ProgramLoader(self)
                .program(program)
                .await
                .map_err(ExecutionFailureKind::SequencerError)?
                .ok_or_else(|| {
                    ExecutionFailureKind::TransactionBuildError(lee::error::LeeError::InvalidInput(
                        format!("Program {program} is not deployed"),
                    ))
                })?;
            programs.programs.insert(
                program,
                Dependency {
                    program: deployed,
                    kind: ProgramKind::Disclosed,
                },
            );
        }
        let mut simulation = Simulation {
            public_actor_states: acc_manager.public_actor_states(),
            admitted_accounts: Some(acc_manager.admitted_accounts()),
        };
        for (actor, state) in acc_manager.signer_signature_states() {
            simulation.public_actor_states.entry(actor).or_insert(state);
        }
        // A co-signing fee payer is a signer outside `acc_manager`; settlement admits and rotates
        // it like any other.
        for &signer in message.nonces.keys() {
            if let Some(admitted) = &mut simulation.admitted_accounts {
                admitted.insert(signer);
            }
            let actor = Actor::new(signer, signature_program_id());
            if let Entry::Vacant(slot) = simulation.public_actor_states.entry(actor) {
                let state = self
                    .get_account_view(actor)
                    .await
                    .map_err(ExecutionFailureKind::SequencerError)?
                    .map_or_else(ActorState::empty, |account| {
                        account.data.actor_state(signature_program_id()).clone()
                    });
                slot.insert(state);
            }
        }
        // The loader reads segments the transaction does not declare, as settlement does.
        for (segment, state) in ProgramLoader(self)
            .undeclared_reads(&message.execution.root)
            .await
            .map_err(ExecutionFailureKind::SequencerError)?
        {
            simulation
                .public_actor_states
                .entry(Actor::new(segment, PROGRAM_LOADER_ACCOUNT_ID))
                .or_insert(state);
        }
        let tx = lee::PublicTransaction::new(
            message.clone(),
            lee::public_transaction::WitnessSet::from_raw_parts(Vec::new()),
        );
        let wire_bytes = signed_wire_bytes(&LeeTransaction::Public(tx.clone()), signers)?;
        let run = PublicRun {
            tx,
            simulation,
            programs,
        };
        let (cycles, revert_reason) = run.simulate(budget, None).await?;
        let quote = self
            .sequencer_client
            .get_fee_state()
            .await
            .map_err(Into::into)?;
        Ok(PublicMeasure {
            cycles,
            revert_reason,
            wire_bytes,
            quote,
            run,
        })
    }

    pub async fn receive_pending_message(
        &mut self,
        pending: PendingMessage,
    ) -> Result<(HashType, Vec<SharedSecretKey>), ExecutionFailureKind> {
        self.receive_pending_message_with(
            pending,
            Vec::new(),
            &ProgramCatalog::default(),
            None,
            AsyncDelivery::default(),
        )
        .await
    }

    // Executes the message as published. Its recipient takes part as `accounts` declare its
    // account, and each declared program missing from `programs` runs from its deployment. The
    // published message carries no grant, so authorizing the recipient authorizes nothing it asks.
    pub async fn receive_pending_message_with(
        &mut self,
        PendingMessage {
            position,
            publication,
            ..
        }: PendingMessage,
        mut accounts: Vec<AccountMention>,
        programs: &ProgramCatalog,
        cross_messages: Option<PredictedCrossMessages>,
        async_delivery: AsyncDelivery,
    ) -> Result<(HashType, Vec<SharedSecretKey>), ExecutionFailureKind> {
        let recovery = match &publication {
            Publication::Clear(body) => {
                let address = body.to.account_id;
                Some(
                    self.get_recovery_binding(address)
                        .await
                        .map_err(ExecutionFailureKind::SequencerError)?
                        .ok_or_else(|| {
                            ExecutionFailureKind::SequencerError(anyhow::anyhow!(
                                "No recovery binding for {address}, the destination of the \
                                 publication at {position}"
                            ))
                        })?,
                )
            }
            Publication::Sealed(_) => None,
        };
        let Some((body, recipient, rho, nsk)) =
            self.private_receipt(&publication, recovery.as_ref())
        else {
            return Err(ExecutionFailureKind::TransactionBuildError(
                lee::error::LeeError::InvalidInput(format!(
                    "No key pair of this wallet opens the message published at {position}"
                )),
            ));
        };
        let account_id = recipient.account_id();
        if self.resolve_private_account(account_id).is_none() {
            self.record_caught_up(
                |key_chain| key_chain.record_received(&recipient),
                account_id,
                &nsk,
            )
            .await?;
        }
        let identity = self
            .resolve_private_account(account_id)
            .ok_or(ExecutionFailureKind::KeyNotFoundError)?;
        let receiver = Actor::new(account_id, body.to.program_account_id);
        let index = accounts
            .iter()
            .position(|mention| mention.actor() == receiver)
            .unwrap_or_else(|| {
                let mention = accounts
                    .iter()
                    .find(|mention| mention.identity.account_id() == account_id)
                    .map_or_else(
                        || {
                            identity
                                .select_program_actor_state(receiver.program_account_id)
                                .without_authorization()
                        },
                        |declared| AccountMention {
                            program_account_id: receiver.program_account_id,
                            ..declared.clone()
                        },
                    );
                accounts.insert(0, mention);
                0
            });
        accounts[index].address_openings.extend(recipient.opening);

        let mut programs = programs.clone();
        let declared: BTreeSet<AccountId> = accounts
            .iter()
            .map(|mention| mention.program_account_id)
            .collect();
        // The native program runs as protocol code.
        for program in declared {
            if program != NATIVE_TOKEN_PROGRAM_ID
                && !programs.programs.contains_key(&program)
                && let Some(deployed) = ProgramLoader(self)
                    .program(program)
                    .await
                    .map_err(ExecutionFailureKind::SequencerError)?
            {
                programs.programs.insert(
                    program,
                    Dependency {
                        program: deployed,
                        kind: ProgramKind::Disclosed,
                    },
                );
            }
        }

        let async_delivery = self.unbound(async_delivery).await?;
        let receipt = Receipt {
            body,
            position,
            rho,
            commitment: publication.commitment(),
        };
        self.send_proven(
            accounts,
            TransactionEntry::Async(receipt),
            async_delivery,
            &programs,
            cross_messages,
            None,
            |_| Ok(()),
        )
        .await
    }

    pub async fn sync_to_latest_block(&mut self) -> Result<u64> {
        let latest_block_id = self.get_last_block_id().await?;
        println!("Latest block is {latest_block_id}");
        self.sync_to_block(latest_block_id).await?;
        Ok(latest_block_id)
    }

    pub async fn sync_to_block(&mut self, block_id: u64) -> Result<()> {
        self.sync(block_id, false).await
    }

    /// Syncs to the latest block like [`Self::sync_to_latest_block`], also trial-decrypting with
    /// every owned key pair each note no followed nullifier claims. Restoration needs this for the
    /// private PDAs under its keys, which no record names.
    pub async fn restore_to_latest_block(&mut self) -> Result<()> {
        let latest_block_id = self.get_last_block_id().await?;
        self.sync(latest_block_id, true).await
    }

    /// Rediscovers the private accounts this wallet's keys hold from genesis through the current
    /// tip, keeping every other record, the sync cursor and the spent-nullifier cache. A failed
    /// scan changes nothing.
    pub async fn rescan_private_accounts(&mut self) -> Result<()> {
        let tip = self
            .get_last_block_id()
            .await?
            .max(self.storage.last_synced_block());
        tracing::info!(tip, "Rescanning private accounts from genesis");
        let poller = self.poller();
        let rescanned = self
            .storage
            .key_chain()
            .clone()
            .rescan(tip, poller.poll_block_range(1..=tip))
            .await?;
        let unscanned = std::mem::replace(self.storage.key_chain_mut(), rescanned);
        self.store_persistent_data().inspect_err(|_| {
            *self.storage.key_chain_mut() = unscanned;
        })
    }

    pub async fn restore_keys(&mut self, depth: u32) -> Result<()> {
        self.storage.key_chain_mut().generate_trees_for_depth(depth);

        println!(
            "Public tree generated\n\
             Private tree generated"
        );

        self.restore_to_latest_block().await?;

        // A key a pending message names stays, though the account it credits is not initialized
        // yet.
        let awaited = self
            .owned_pending_messages()
            .await?
            .into_iter()
            .map(|pending| {
                lee::AccountId::for_private_account(
                    &pending.recipient.npk,
                    &pending.recipient.vpk,
                    &pending.recipient.kind,
                )
            })
            .collect();
        let leader_client = self.client_owned();

        self.storage
            .key_chain_mut()
            .cleanup_trees_remove_uninit_layered(
                depth,
                |account_id| {
                    leader_client
                        .get_account(account_id)
                        .map_ok(Option::unwrap_or_default)
                        .map_err(anyhow::Error::from)
                },
                &awaited,
            )
            .await?;

        println!(
            "Public tree cleaned up\n\
             Private tree cleaned up"
        );

        let key_chain = self.storage.key_chain();
        let public: Vec<AccountId> = key_chain.public_account_ids().map(|(id, _)| id).collect();
        let private: Vec<AccountId> = key_chain.private_account_ids().map(|(id, _)| id).collect();
        for account_id in public {
            self.mark_foreign_account(account_id).await?;
        }
        for account_id in private {
            self.mark_foreign_private_account(account_id)?;
        }

        self.store_persistent_data()?;

        Ok(())
    }

    async fn sync(&mut self, block_id: u64, discover: bool) -> Result<()> {
        use futures::TryStreamExt as _;

        // The cursor and the cache claim the same blocks above where this history starts.
        let cursor = self.storage.last_synced_block();
        let from = self.storage.synced_from_block().min(cursor);
        self.storage.set_synced_from_block(from);
        self.spent_nullifiers.keep(cursor.saturating_sub(from))?;
        self.storage.set_last_synced_block(
            cursor.min(from.saturating_add(self.spent_nullifiers.covered())),
        );
        let last_synced_block = self.storage.last_synced_block();
        if last_synced_block >= block_id {
            return Ok(());
        }

        let before_polling = std::time::Instant::now();
        let num_of_blocks = block_id.saturating_sub(last_synced_block);
        if num_of_blocks == 0 {
            return Ok(());
        }

        println!("Syncing to block {block_id}. Blocks to sync: {num_of_blocks}");

        let poller = self.poller();
        let mut blocks =
            std::pin::pin!(poller.poll_block_range(last_synced_block.saturating_add(1)..=block_id));

        // Watch every recorded account, initialized or not, for its next transition's nullifier.
        let mut index = self.storage.key_chain().build_latest_nullifier_index();
        let bar = indicatif::ProgressBar::new(num_of_blocks);
        let mut expected = last_synced_block.saturating_add(1)..=block_id;
        while let Some(block) = blocks.try_next().await? {
            ensure!(
                expected.next() == Some(block.header.block_id),
                "History reaches block {} out of sequence",
                block.header.block_id
            );
            let spent = spent_in(&block);
            for (position, tx) in block.body.transactions.iter().enumerate() {
                let LeeTransaction::PrivacyPreserving(pp_tx) = tx else {
                    continue;
                };
                self.storage.key_chain_mut().follow_transaction(
                    &pp_tx.message,
                    block.body.is_reverted(position),
                    discover,
                    &mut index,
                );
            }

            self.spent_nullifiers.append(spent)?;
            self.storage.set_last_synced_block(block.header.block_id);
            self.store_persistent_data()?;
            bar.inc(1);
        }
        bar.finish();

        println!(
            "Synced to block {block_id} in {:?}",
            before_polling.elapsed()
        );

        Ok(())
    }

    #[must_use]
    pub const fn config_path(&self) -> &PathBuf {
        &self.config_path
    }

    #[must_use]
    pub const fn storage_path(&self) -> &PathBuf {
        &self.storage_path
    }

    #[must_use]
    pub const fn config_overrides(&self) -> &Option<WalletConfigOverrides> {
        &self.config_overrides
    }
}

impl WalletCore<SequencerClient> {
    pub fn client_from_config(config: &WalletConfig) -> Result<SequencerClient> {
        let mut builder = SequencerClientBuilder::default();
        if let Some(basic_auth) = &config.sequencer.basic_auth {
            builder = builder.set_headers(
                std::iter::once((
                    "Authorization".parse().expect("Header name is valid"),
                    format!("Basic {basic_auth}")
                        .parse()
                        .context("Invalid basic auth format")?,
                ))
                .collect(),
            );
        }
        builder
            .build(&config.sequencer.sequencer_addr)
            .context("Failed to create sequencer client")
    }

    fn new(
        config_path: PathBuf,
        storage_path: PathBuf,
        config_overrides: Option<WalletConfigOverrides>,
        storage: Storage,
        storage_key: Option<StorageKey>,
    ) -> Result<Self> {
        let mut config =
            WalletConfig::from_path_or_initialize_default(&config_path).with_context(|| {
                format!(
                    "Failed to deserialize wallet config at {}",
                    config_path.display()
                )
            })?;
        if let Some(config_overrides) = config_overrides.clone() {
            config.apply_overrides(config_overrides);
        }

        let sequencer_client = Self::client_from_config(&config)?;
        let spent_nullifiers = SpentNullifiers::open(storage_path.with_extension("nullifiers"))?;
        let leaf_records = LeafRecords::open(storage_path.with_extension("leaves"))?;

        Ok(Self {
            config_path,
            config_overrides,
            config,
            storage,
            storage_path,
            storage_key,
            spent_nullifiers,
            sequencer_client,
            zone: tokio::sync::OnceCell::new(),
            dry_run: false,
            allow_revert: false,
            fee_params: FeeParams::default(),
            swept: std::sync::Mutex::new(HashMap::new()),
            declared_fee: std::sync::Mutex::new(None),
            leaf_records: std::sync::Mutex::new(leaf_records),
            confirm_resend: None,
            next_key_type: None,
        })
    }

    /// Creates a wallet from a fresh mnemonic, its storage encrypted under `password`, or
    /// unencrypted for an empty one.
    pub fn new_init_storage(
        config_path: PathBuf,
        storage_path: PathBuf,
        config_overrides: Option<WalletConfigOverrides>,
        password: &str,
    ) -> Result<(Self, Mnemonic)> {
        let (storage, mnemonic) = Storage::new();
        let storage_key = storage::storage_key_for(password)?;
        let wallet = Self::new(
            config_path,
            storage_path,
            config_overrides,
            storage,
            storage_key,
        )?;

        Ok((wallet, mnemonic))
    }

    /// Opens the wallet whose storage is encrypted under `password`, or unencrypted for an empty
    /// one.
    pub fn new_update_chain(
        config_path: PathBuf,
        storage_path: PathBuf,
        config_overrides: Option<WalletConfigOverrides>,
        password: &str,
    ) -> Result<Self> {
        let (storage, storage_key) = Storage::from_path(&storage_path, password)
            .with_context(|| format!("Failed to load storage from {}", storage_path.display()))?;

        Self::new(
            config_path,
            storage_path,
            config_overrides,
            storage,
            storage_key,
        )
    }

    /// Construct wallet using [`HOME_DIR_ENV_VAR`] env var for paths or user home dir if not set,
    /// reading the password with [`utils::read_password`].
    pub fn from_env() -> Result<Self> {
        let config_path = utils::fetch_config_path()?;
        let storage_path = utils::fetch_persistent_storage_path()?;
        let password = utils::read_password(&storage_path)?;

        Self::new_update_chain(config_path, storage_path, None, &password)
    }
}

/// Sizes a fee cap for a given gas limit: a wallet that raises its gas limit
/// must raise its fee cap in step, or the reservation cannot cover the gas.
#[must_use]
#[expect(
    clippy::as_conversions,
    reason = "u128::from is not const; the widening is lossless"
)]
#[expect(
    clippy::arithmetic_side_effects,
    reason = "gas_limit and ASSUMED_DATA_BYTES both fit well within u128::MAX, so the widened \
              sum and product cannot overflow"
)]
pub const fn max_fee_for(gas_limit: u64) -> u128 {
    (gas_limit as u128 + ASSUMED_DATA_BYTES) * ASSUMED_BASE_FEE
}

/// The bytes settlement charges `unsigned` once `signers` sign it.
fn signed_wire_bytes(
    unsigned: &LeeTransaction,
    signers: &[Signer],
) -> Result<u64, ExecutionFailureKind> {
    let nonces = match unsigned {
        LeeTransaction::Public(tx) => &tx.message().nonces,
        LeeTransaction::PrivacyPreserving(tx) => &tx.message().nonces,
    };
    let entry_bytes = |auth_data_len, next| {
        borsh::object_length(&lee::public_transaction::WitnessEntry {
            auth_data: vec![0; auth_data_len],
            next,
        })
        .map_err(|err| ExecutionFailureKind::SignError(err.into()))
    };
    // A signer the wallet holds no secret for signs on a keycard, with Schnorr; at nonce 0 its
    // entry also carries the account's initial key.
    let schnorr = SigningKeyState {
        key_type: KeyType::Schnorr.into(),
        key_commitment: [0; 32],
    };
    let schnorr_len = size_of::<lee::signature::SchnorrAuthData>();
    let mut witness_bytes = 0_usize;
    for (account_id, nonce) in nonces {
        let bytes = match signers
            .iter()
            .find(|signer| signer.account_id() == *account_id)
        {
            Some(signer) => entry_bytes(signer.auth_data_len(), signer.next())?,
            None if *nonce == Nonce(0) => entry_bytes(schnorr_len.saturating_add(33), schnorr)?,
            None => entry_bytes(schnorr_len, schnorr)?,
        };
        witness_bytes = witness_bytes.saturating_add(bytes);
    }
    let unsigned = unsigned
        .charged_bytes()
        .map_err(|err| ExecutionFailureKind::SignError(err.into()))?;
    Ok(unsigned
        .saturating_add(u64::try_from(witness_bytes).expect("the witness entries' size fits u64")))
}

/// The nullifiers `block` spends: a reverted transaction's fee fallback alone, every private
/// action of the others.
fn spent_in(block: &Block) -> Vec<Nullifier> {
    block
        .body
        .transactions
        .iter()
        .enumerate()
        .filter_map(|(position, tx)| match tx {
            LeeTransaction::PrivacyPreserving(pp_tx) => Some((position, &pp_tx.message.execution)),
            LeeTransaction::Public(_) => None,
        })
        .flat_map(|(position, execution)| {
            let fallback = execution
                .proven_fee
                .as_ref()
                .and_then(|fee| fee.fallback.as_ref());
            match (block.body.is_reverted(position), fallback) {
                (true, Some(fallback)) => vec![fallback.nullifier],
                (true, None) => Vec::new(),
                (false, _) => execution
                    .private_actions
                    .iter()
                    .map(|action| action.nullifier)
                    .collect(),
            }
        })
        .collect()
}

/// Whether the sequencer turned a transaction away for a reserve below the fee at its head.
fn decrypt_note(
    action: &lee_core::PrivateAction,
    secret: &SharedSecretKey,
    commitment: &Commitment,
) -> Option<(lee_core::PrivateAccountKind, Account)> {
    lee_core::EncryptionScheme::decrypt(&action.encrypted_post_state.ciphertext, secret, commitment)
}

fn decrypt_fee_fallback_note(
    action: &lee_core::PrivateAction,
    secret: &SharedSecretKey,
    commitment: &Commitment,
) -> Option<(lee_core::PrivateAccountKind, Account)> {
    lee_core::EncryptionScheme::decrypt_fee_fallback(
        &action.encrypted_post_state.ciphertext,
        secret,
        commitment,
    )
}

// `presenter` recording each sender as presented, as the interpreter derives it, and the
// publication choice that maps the presented senders back to their actors.
fn present_and_publish(
    presenter: impl Presenter + Send + 'static,
    seals: Vec<Recipient>,
    clear_messages: Vec<MessageBody>,
) -> (
    impl Presenter + Send + 'static,
    impl FnMut(&[MessageBody]) -> Result<Vec<PublicationMode>, lee::error::LeeError>,
) {
    let senders = Arc::new(Mutex::new(HashMap::new()));
    (
        RecordingPresenter {
            presenter,
            senders: Arc::clone(&senders),
        },
        choose_publications_with(seals, clear_messages, senders),
    )
}

// How private execution publishes its durable async messages: clear when one of `clear_messages`
// matches it, with `senders` mapping its presented sender back, each matching once; else sealed to
// the recipient in `seals` it addresses. A clear message left unmatched refuses them all.
fn choose_publications_with(
    seals: Vec<Recipient>,
    clear_messages: Vec<MessageBody>,
    senders: Arc<Mutex<HashMap<Actor, Actor>>>,
) -> impl FnMut(&[MessageBody]) -> Result<Vec<PublicationMode>, lee::error::LeeError> {
    move |bodies: &[MessageBody]| {
        let presented = senders
            .lock()
            .expect("the sender map's lock is never poisoned");
        let mut requested: Vec<&MessageBody> = clear_messages.iter().collect();
        let cleared: Vec<bool> = bodies
            .iter()
            .map(|body| {
                let sender = presented.get(&body.from);
                let matched = requested.iter().position(|clear| {
                    Some(&clear.from) == sender
                        && clear.to == body.to
                        && clear.message == body.message
                });
                if let Some(index) = matched {
                    requested.swap_remove(index);
                }
                matched.is_some()
            })
            .collect();
        if let Some(unmatched) = requested.first() {
            return Err(lee::error::LeeError::InvalidInput(format!(
                "No durable async message matches the clear message requested to {} ({} \
                 unmatched)",
                unmatched.to.account_id,
                requested.len()
            )));
        }
        bodies
            .iter()
            .zip(cleared)
            .map(|(body, clear)| {
                if clear {
                    return Ok(PublicationMode::Clear);
                }
                let to = body.to.account_id;
                seals
                    .iter()
                    .find(|recipient| recipient.address() == to)
                    .map(|recipient| {
                        PublicationMode::Sealed(RecipientEncryption {
                            recipient: recipient.clone(),
                            esk: EphemeralSecretKey(account_manager::random_bytes()),
                        })
                    })
                    .ok_or_else(|| {
                        lee::error::LeeError::InvalidInput(format!(
                            "No recipient material seals an async message to {to}"
                        ))
                    })
            })
            .collect()
    }
}

// The root is one of the transaction's accounts, so it runs with the placement declared for it.
/// Refuses a transaction that sets the key of one of its own public signers: settlement would
/// refuse it, since the signer's own rotation would overwrite that key.
fn refuse_rotating_a_signer(
    boundary: &[BoundaryStep],
    signers: &HashSet<AccountId>,
) -> Result<(), lee::error::LeeError> {
    let rotated_signer = boundary.iter().find_map(|step| match step {
        BoundaryStep::PrivateToPublic(delivery)
            if delivery.envelope.to.program_account_id == signature_program_id()
                && signers.contains(&delivery.envelope.to.account_id) =>
        {
            Some(delivery.envelope.to.account_id)
        }
        BoundaryStep::PrivateToPublic(_)
        | BoundaryStep::PublicToPrivate(_)
        | BoundaryStep::EndPrivateSubtree
        | BoundaryStep::EndPublicSubtree => None,
    });
    rotated_signer.map_or(Ok(()), |account| {
        Err(lee::error::LeeError::InvalidInput(format!(
            "{account} signs this transaction and has its key set by it: settlement refuses a \
             transaction that rotates one of its own signers"
        )))
    })
}

fn root_actor(accounts: &[AccountMention], root: usize) -> Result<Actor, ExecutionFailureKind> {
    accounts
        .get(root)
        .map(AccountMention::actor)
        .ok_or_else(|| {
            ExecutionFailureKind::TransactionBuildError(lee::error::LeeError::InvalidInput(
                format!("Root index {root} is not one of the transaction's accounts"),
            ))
        })
}

#[cfg(test)]
mod tests {
    use std::{
        collections::{BTreeMap, BTreeSet, HashMap},
        ffi::CString,
        str::FromStr as _,
        sync::{Arc, Mutex},
    };

    use bip39::Mnemonic;
    use common::{
        Finality, PageLimit, block::Block, test_utils::produce_dummy_block,
        transaction::LeeTransaction,
    };
    use jsonrpsee::{
        RpcModule,
        server::{Server, ServerHandle},
        types::ErrorObjectOwned,
    };
    use lee::{
        AccountId, BoundaryStep, PublicationsPage,
        error::{InvalidProgramBehaviorError, LeeError},
        privacy_preserving_transaction::circuit::ProgramCatalog,
        program::Program,
        signature::{INITIAL_KEY_TYPE, KeyType},
    };
    use lee_core::{
        Commitment, CommitmentPosition, EncryptedNote, EphemeralSecretKey, MembershipProof,
        Nullifier, NullifierPublicKey, PrivateAccountKind, ProgramImageClaim, PublicationMode,
        Recipient, RecipientEncryption, RecoveryBinding,
        account::{Account, Actor, ActorState, Nonce},
        compute_digest_for_path,
        encryption::ViewingPublicKey,
        native_token::{self, TransferError},
        program::{MessageBody, PROGRAM_LOADER_ACCOUNT_ID, PdaSeed, ProgramHeader, Publication},
        signing_key::{RotationCount, SignatureState, TEST_INITIAL_KEY},
    };
    use program_loader_core::{LoaderActorState as _, MAX_SEGMENT_DATA_LEN, ProgramSegment};
    use sequencer_service_rpc::SequencerClient;
    use sequencer_stake_core::{SequencerKey, StakeRecord, ed25519_dalek::SigningKey};
    use test_guest_core::Script;

    use super::{
        AccountIdentity, AccountMention, AsyncDelivery, ExecutionFailureKind, LeafRecords,
        NATIVE_TOKEN_PROGRAM_ID, PendingMessage, WalletCore, account_manager,
        choose_publications_with,
    };
    use crate::{
        account::{AccountIdWithPrivacy, Label},
        cli::SubcommandReturnValue,
        config::{SequencerConnectionData, WalletConfig},
        program_facades::{
            CreditDelivery, credit_destination, native_token_transfer::NativeTokenTransfer,
            sequencer_stake::SequencerStake,
        },
        storage::{
            Storage, WrongPassword,
            key_chain::tests::{block_of, transition_message},
        },
    };

    #[derive(Default)]
    struct Served {
        blocks: Vec<Block>,
        publications: Vec<(CommitmentPosition, Publication)>,
        recovery_bindings: BTreeMap<AccountId, EncryptedNote>,
        accounts: HashMap<AccountId, Account>,
        submitted: Vec<LeeTransaction>,
    }

    #[test]
    fn mnemonic_roundtrip() {
        let mnemonic =
            Mnemonic::from_entropy(&[1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]).unwrap();

        let c_mnemonic_string = CString::new(mnemonic.to_string()).unwrap();
        let c_mnemonic_string_raw = c_mnemonic_string.into_raw();
        // Safety: Will be safe, pointer is created from CString
        let c_str = unsafe { CString::from_raw(c_mnemonic_string_raw) };
        let mn_string = c_str.to_str().unwrap();

        let mn_ret = Mnemonic::from_str(mn_string).unwrap();

        assert_eq!(mnemonic, mn_ret);
    }

    // A wallet in a fresh home whose one sequencer serves `sequencer`.
    async fn served_wallet<Context: Send + Sync + 'static>(
        sequencer: RpcModule<Context>,
    ) -> (WalletCore<SequencerClient>, tempfile::TempDir, ServerHandle) {
        let server = Server::builder().build("127.0.0.1:0").await.unwrap();
        let address = server.local_addr().unwrap();
        let handle = server.start(sequencer);
        let home = tempfile::tempdir().unwrap();
        let config_path = home.path().join("wallet_config.json");
        std::fs::write(
            &config_path,
            serde_json::to_vec(&WalletConfig {
                sequencer: SequencerConnectionData {
                    sequencer_addr: format!("http://{address}").parse().unwrap(),
                    basic_auth: None,
                },
                // The mock serves no zone id; its state is in the default zone.
                zone_id: Some(sequencer_service_protocol::ZoneId([0; 32])),
                ..WalletConfig::default()
            })
            .unwrap(),
        )
        .unwrap();
        let (wallet, _) = WalletCore::new_init_storage(
            config_path,
            home.path().join("storage.json"),
            None,
            "password",
        )
        .unwrap();
        (wallet, home, handle)
    }

    #[tokio::test]
    async fn a_set_password_reopens_the_storage_and_an_empty_one_leaves_it_unencrypted() {
        let (mut wallet, _home, _sequencer) = served_wallet(RpcModule::new(())).await;
        let (config_path, storage_path) = (wallet.config_path.clone(), wallet.storage_path.clone());
        let reopen = |password: &str| {
            WalletCore::new_update_chain(config_path.clone(), storage_path.clone(), None, password)
        };

        wallet.set_password("new password").unwrap();
        assert!(reopen("password").is_err());
        assert!(reopen("new password").is_ok());

        wallet.set_password("").unwrap();
        assert!(!Storage::is_encrypted(&storage_path).unwrap());
        assert!(reopen("").is_ok());
    }

    #[tokio::test]
    async fn opening_with_a_password_that_does_not_open_the_storage_is_a_wrong_password() {
        let (mut wallet, _home, _sequencer) = served_wallet(RpcModule::new(())).await;
        let (config_path, storage_path) = (wallet.config_path.clone(), wallet.storage_path.clone());
        let reopen = |password: &str| {
            WalletCore::new_update_chain(config_path.clone(), storage_path.clone(), None, password)
                .err()
                .unwrap()
        };
        wallet.store_persistent_data().unwrap();

        assert!(reopen("wrong password").is::<WrongPassword>());
        assert!(reopen("").is::<WrongPassword>());

        wallet.set_password("").unwrap();
        assert!(reopen("password").is::<WrongPassword>());
    }

    #[tokio::test]
    async fn a_destination_is_recorded_as_of_the_tip_and_saved_before_its_receipt() {
        let history: Arc<Mutex<Vec<Block>>> = Arc::default();
        let mut sequencer = RpcModule::new(Arc::clone(&history));
        sequencer
            .register_method("getLastBlockId", |_, _, _| {
                Ok::<_, ErrorObjectOwned>(Some(2_u64))
            })
            .unwrap();
        sequencer
            .register_method("getBlockRange", |params, history, _| {
                let (start, end) = params.parse::<(u64, u64)>()?;
                Ok::<_, ErrorObjectOwned>(
                    history
                        .lock()
                        .unwrap()
                        .iter()
                        .filter(|block| (start..=end).contains(&block.header.block_id))
                        .cloned()
                        .collect::<Vec<_>>(),
                )
            })
            .unwrap();
        let (mut wallet, home, _sequencer) = served_wallet(sequencer).await;
        let storage_path = wallet.storage_path.clone();
        // Synced to block 1; the destination is initialized in block 2, past the cursor.
        wallet.storage.set_last_synced_block(1);
        let (_, chain_index) = wallet
            .storage
            .key_chain_mut()
            .generate_new_privacy_preserving_transaction_key_chain(None);
        let key_chain = wallet
            .storage
            .key_chain()
            .private_account_key_chain_by_index(&chain_index)
            .unwrap()
            .clone();
        let nsk = key_chain.private_key_holder.nullifier_secret_key();
        let recipient = Recipient {
            npk: key_chain.nullifier_public_key,
            vpk: key_chain.viewing_public_key.clone(),
            kind: PrivateAccountKind::Pda {
                account_id: AccountId::new([4; 32]),
                seed: PdaSeed::new([5; 32]),
            },
            opening: None,
        };
        let pda_id = recipient.account_id();
        let initialized = Account::funded(70);
        let initialization = transition_message(
            pda_id,
            &recipient.kind,
            &recipient.vpk,
            Nullifier::for_account_initialization(&pda_id, &nsk),
            &initialized,
        );
        *history.lock().unwrap() = vec![
            produce_dummy_block(1, None, Vec::new()),
            block_of(2, initialization),
        ];
        wallet.storage_path = home.path().join("missing").join("storage.json");

        assert!(matches!(
            wallet
                .record_caught_up(
                    |key_chain| key_chain.record_received(&recipient),
                    pda_id,
                    &nsk,
                )
                .await,
            Err(ExecutionFailureKind::StorageError(_))
        ));
        assert!(wallet.resolve_private_account(pda_id).is_none());

        wallet.storage_path = storage_path.clone();
        wallet
            .record_caught_up(
                |key_chain| key_chain.record_received(&recipient),
                pda_id,
                &nsk,
            )
            .await
            .unwrap();

        for key_chain in [
            wallet.storage.key_chain(),
            Storage::from_path(&storage_path, "password")
                .unwrap()
                .0
                .key_chain(),
        ] {
            assert_eq!(
                key_chain.private_account(pda_id).unwrap().account,
                &initialized
            );
        }
    }

    #[tokio::test]
    async fn completion_applies_the_included_transaction_without_moving_the_cursor() {
        let included: Arc<Mutex<Option<Block>>> = Arc::default();
        let mut sequencer = RpcModule::new(Arc::clone(&included));
        sequencer
            .register_method("getLastBlockId", |_, _, _| {
                Ok::<_, ErrorObjectOwned>(Some(2_u64))
            })
            .unwrap();
        sequencer
            .register_method("getTransaction", |_, included, _| {
                Ok::<_, ErrorObjectOwned>(
                    included
                        .lock()
                        .unwrap()
                        .as_ref()
                        .map(|block| (block.body.transactions[0].clone(), 2_u64)),
                )
            })
            .unwrap();
        sequencer
            .register_method("getTransactionReceipt", |_, included, _| {
                Ok::<_, ErrorObjectOwned>(
                    included
                        .lock()
                        .unwrap()
                        .as_ref()
                        .and_then(|block| block.body.receipts.first().copied()),
                )
            })
            .unwrap();
        let (mut wallet, _home, _sequencer) = served_wallet(sequencer).await;
        wallet.storage.set_last_synced_block(1);
        let (account_id, chain_index) = wallet
            .storage
            .key_chain_mut()
            .generate_new_privacy_preserving_transaction_key_chain(None);
        let key_chain = wallet
            .storage
            .key_chain()
            .private_account_key_chain_by_index(&chain_index)
            .unwrap()
            .clone();
        let initialized = Account::funded(1);
        let block = block_of(
            2,
            transition_message(
                account_id,
                &PrivateAccountKind::Regular {
                    initial_key: key_chain.initial_signing_key(),
                },
                &key_chain.viewing_public_key,
                Nullifier::for_account_initialization(
                    &account_id,
                    &key_chain.private_key_holder.nullifier_secret_key(),
                ),
                &initialized,
            ),
        );
        let tx_hash = block.body.transactions[0].hash();
        *included.lock().unwrap() = Some(block);

        assert!(matches!(
            wallet.finish_transaction(tx_hash).await.unwrap(),
            SubcommandReturnValue::TransactionExecuted { tx_hash: executed } if executed == tx_hash
        ));
        assert_eq!(wallet.storage.last_synced_block(), 1);
        for storage in [
            &wallet.storage,
            &Storage::from_path(&wallet.storage_path, "password")
                .unwrap()
                .0,
        ] {
            assert_eq!(
                storage
                    .key_chain()
                    .private_account(account_id)
                    .unwrap()
                    .account,
                &initialized
            );
        }

        // Completing it again leaves the newer state the account has moved on to.
        let newer = Account::funded(2);
        wallet
            .storage
            .key_chain_mut()
            .insert_private_account(
                account_id,
                PrivateAccountKind::Regular {
                    initial_key: key_chain.initial_signing_key(),
                },
                newer.clone(),
            )
            .unwrap();
        wallet.finish_transaction(tx_hash).await.unwrap();
        assert_eq!(
            wallet
                .storage
                .key_chain()
                .private_account(account_id)
                .unwrap()
                .account,
            &newer
        );
    }

    #[tokio::test]
    async fn a_credit_takes_part_at_once_only_for_a_controlled_recipient_it_does_not_defer() {
        let mut sequencer = RpcModule::new(());
        sequencer
            .register_method("getLastBlockId", |_, (), _| {
                Ok::<_, ErrorObjectOwned>(Some(1_u64))
            })
            .unwrap();
        let (mut wallet, _home, _sequencer) = served_wallet(sequencer).await;
        let key_chain = wallet.storage.key_chain_mut();
        let (sender_id, _) = key_chain.generate_new_privacy_preserving_transaction_key_chain(None);
        let (recipient_id, recipient_index) =
            key_chain.generate_new_privacy_preserving_transaction_key_chain(None);
        let recipient_keys = key_chain
            .private_account_key_chain_by_index(&recipient_index)
            .unwrap()
            .clone();
        let (sender, recipient) = (
            AccountIdentity::PrivateOwned(sender_id),
            AccountIdentity::PrivateOwned(recipient_id),
        );
        let public = AccountIdentity::Public(AccountId::new([1; 32]));
        let recipient_material = Recipient {
            kind: recipient_keys.regular_kind(),
            npk: recipient_keys.nullifier_public_key,
            vpk: recipient_keys.viewing_public_key,
            opening: None,
        };
        let route = |sender: &AccountIdentity, recipient: AccountIdentity, delivery| {
            credit_destination(
                &wallet,
                sender,
                recipient,
                NATIVE_TOKEN_PROGRAM_ID,
                delivery,
            )
            .unwrap()
        };

        // A controlled recipient takes part, without spending authority.
        let (declared, async_delivery) =
            route(&public, recipient.clone(), CreditDelivery::Automatic);
        let declared = declared.unwrap();
        assert!(declared.identity == recipient && !declared.authorizes);
        assert!(async_delivery.seals.is_empty() && async_delivery.recoveries.is_empty());

        // Deferred, its credit is sealed and stays pending even where the account takes part.
        let (declared, async_delivery) = route(&sender, recipient, CreditDelivery::DeferredPrivate);
        assert!(declared.is_none() && async_delivery.promotions.listed_only);
        assert_eq!(
            async_delivery.seals,
            std::slice::from_ref(&recipient_material)
        );

        // A recipient named by its keys stays pending, even when they are this wallet's.
        let (declared, async_delivery) = route(
            &public,
            AccountIdentity::PrivateForeign {
                npk: recipient_material.npk,
                vpk: recipient_material.vpk.clone(),
                kind: recipient_material.kind.clone(),
            },
            CreditDelivery::Automatic,
        );
        assert!(declared.is_none() && async_delivery.promotions.listed_only);
        assert_eq!(async_delivery.recoveries.len(), 1);
        assert_eq!(async_delivery.recoveries[0].recipient, recipient_material);

        // A public recipient takes part either way, as the caller named it, without authorizing.
        let (declared, _) = route(&sender, public.clone(), CreditDelivery::DeferredPrivate);
        let declared = declared.unwrap();
        assert!(declared.identity == public && !declared.authorizes);

        // A sender crediting itself takes part once.
        let (declared, _) = route(&sender, sender.clone(), CreditDelivery::Automatic);
        assert!(declared.is_none());

        // Mentioned at a blinded address, a destination is sealed and bound there instead.
        let blinded = AccountMention {
            address_openings: BTreeSet::from([[4; 32]]),
            ..AccountIdentity::PrivateOwned(recipient_id).balance()
        };
        let addressed = Recipient {
            opening: Some([4; 32]),
            ..recipient_material
        };
        let (_, sealed) = wallet.seal_destination(blinded.clone()).unwrap();
        assert_eq!(sealed.seals, std::slice::from_ref(&addressed));
        let (_, bound) = wallet.async_destination(blinded).unwrap();
        assert_eq!(bound.recoveries.len(), 1);
        assert_eq!(bound.recoveries[0].recipient, addressed);
    }

    // Sealing material for a regular account under keys filled with `seed`.
    fn recipient_of(seed: u8) -> Recipient {
        Recipient {
            npk: NullifierPublicKey([seed; 32]),
            vpk: ViewingPublicKey::from_seed(&[seed; 32], &[seed; 32]),
            kind: PrivateAccountKind::Regular {
                initial_key: TEST_INITIAL_KEY,
            },
            opening: None,
        }
    }

    fn credit_message(from: Actor, to: Actor, amount: u128) -> MessageBody {
        MessageBody {
            from,
            to,
            message: borsh::to_vec(&native_token::Message::Credit(amount)).unwrap(),
        }
    }

    // The refusal of `count` clear messages that no durable async message matches, one of them
    // requested to `to`.
    fn unmatched(to: AccountId, count: usize) -> String {
        format!(
            "No durable async message matches the clear message requested to {to} ({count} \
             unmatched)"
        )
    }

    #[test]
    fn each_requested_clear_message_takes_one_matching_async_message_or_refuses_them_all() {
        let (recipient, elsewhere) = (recipient_of(1), recipient_of(2));
        let to = Actor::native_balance(recipient.address());
        let token = AccountId::new([3; 32]);
        let (requested, other) = (AccountId::new([4; 32]), AccountId::new([5; 32]));
        let (alias, other_alias) = (AccountId::new([6; 32]), AccountId::new([7; 32]));
        let senders = HashMap::from([
            (
                Actor::native_balance(alias),
                Actor::native_balance(requested),
            ),
            (
                Actor::native_balance(other_alias),
                Actor::native_balance(other),
            ),
            (Actor::new(alias, token), Actor::new(requested, token)),
        ]);
        let request = credit_message(Actor::native_balance(requested), to, 20);
        let sent = credit_message(Actor::native_balance(alias), to, 20);
        // Another amount, source account, source program, destination account and destination
        // program.
        let mismatched = [
            credit_message(Actor::native_balance(alias), to, 21),
            credit_message(Actor::native_balance(other_alias), to, 20),
            MessageBody {
                from: Actor::new(alias, token),
                ..sent.clone()
            },
            MessageBody {
                to: Actor::native_balance(elsewhere.address()),
                ..sent.clone()
            },
            MessageBody {
                to: Actor::new(to.account_id, token),
                ..sent.clone()
            },
        ];
        let seals = [recipient, elsewhere];
        // Which messages are published clear, or why the batch is refused.
        let choose = |material: &[Recipient], requests: usize, bodies: &[MessageBody]| {
            choose_publications_with(
                material.to_vec(),
                vec![request.clone(); requests],
                Arc::new(Mutex::new(senders.clone())),
            )(bodies)
            .map(|modes| {
                modes
                    .iter()
                    .map(|mode| matches!(mode, PublicationMode::Clear))
                    .collect::<Vec<_>>()
            })
            .map_err(|error| error.to_string())
        };
        let refused = |message: String| Err(LeeError::InvalidInput(message).to_string());

        // Each mismatch is sealed where nothing is requested, so only the request it leaves
        // unmatched refuses it.
        assert_eq!(choose(&seals, 0, &mismatched), Ok(vec![false; 5]));
        for mismatch in &mismatched {
            assert_eq!(
                choose(&seals, 1, std::slice::from_ref(mismatch)),
                refused(unmatched(to.account_id, 1))
            );
        }
        for (requests, bodies, expected) in [
            (1, Vec::new(), refused(unmatched(to.account_id, 1))),
            (2, vec![sent.clone()], refused(unmatched(to.account_id, 1))),
            (2, vec![sent.clone(), sent.clone()], Ok(vec![true, true])),
            (
                1,
                vec![mismatched[1].clone(), sent.clone(), sent.clone()],
                Ok(vec![false, true, false]),
            ),
        ] {
            assert_eq!(choose(&seals, requests, &bodies), expected);
        }
        // An unmatched request is reported before a missing seal, which a message no request
        // takes still needs.
        assert_eq!(
            choose(&[], 1, std::slice::from_ref(&mismatched[0])),
            refused(unmatched(to.account_id, 1))
        );
        assert_eq!(
            choose(&[], 1, &[sent.clone(), sent]),
            refused(format!(
                "No recipient material seals an async message to {}",
                to.account_id
            ))
        );
    }

    #[tokio::test]
    async fn an_unstake_request_is_refused_before_submission_only_for_an_unpayable_destination() {
        let owner_key = lee::signature::PublicAccountSecret::new([3; 32]);
        let ownership = lee::test_utils::TestSigner::from(&owner_key).account_id();
        let public = AccountId::new([7; 32]);
        let bound = AccountId::new([8; 32]);
        let absent = AccountId::new([9; 32]);
        let sequencer_key =
            SequencerKey::new(SigningKey::from_bytes(&[4; 32]).verifying_key().to_bytes()).unwrap();
        let staked = Account::default().with_actor_state(
            programs::sequencer_stake_account_id(),
            ActorState::from(StakeRecord { sequencer_key }.to_bytes()),
        );
        let submitted: Arc<Mutex<Vec<LeeTransaction>>> = Arc::default();
        let mut sequencer = RpcModule::new(Arc::clone(&submitted));
        sequencer
            .register_method("getLastBlockId", |_, _, _| {
                Ok::<_, ErrorObjectOwned>(Some(2_u64))
            })
            .unwrap();
        sequencer
            .register_method("getAccount", move |params, _, _| {
                let mut params = params.sequence();
                let account_id = params.next::<AccountId>()?;
                let _finality = params.next::<Option<Finality>>()?;
                Ok::<_, ErrorObjectOwned>((account_id == public).then(Account::default))
            })
            .unwrap();
        sequencer
            .register_method("getRecoveryBinding", move |params, _, _| {
                let mut params = params.sequence();
                let address = params.next::<AccountId>()?;
                let _finality = params.next::<Option<Finality>>()?;
                Ok::<_, ErrorObjectOwned>((address == bound).then(EncryptedNote::default))
            })
            .unwrap();
        sequencer
            .register_method("getAccountView", move |params, _, _| {
                let mut params = params.sequence();
                let actor = params.next::<Actor>()?;
                let _finality = params.next::<Option<Finality>>()?;
                Ok::<_, ErrorObjectOwned>((actor.account_id == ownership).then(|| staked.clone()))
            })
            .unwrap();
        sequencer
            .register_method("getProofsAndRoot", |_, _, _| {
                Ok::<_, ErrorObjectOwned>((
                    Vec::<Option<lee_core::MembershipProof>>::new(),
                    Vec::<Option<lee_core::MembershipProof>>::new(),
                    [0_u8; 32],
                ))
            })
            .unwrap();
        sequencer
            .register_method("sendTransaction", |params, submitted, _| {
                let tx = params.one::<LeeTransaction>()?;
                let hash = tx.hash();
                submitted.lock().unwrap().push(tx);
                Ok::<_, ErrorObjectOwned>(hash)
            })
            .unwrap();
        let (mut wallet, _home, _sequencer) = served_wallet(sequencer).await;
        wallet
            .storage
            .key_chain_mut()
            .add_imported_public_account(owner_key);
        // The mock serves no stake program to simulate, so the fee is pinned.
        wallet.set_fee_params(crate::FeeParams {
            gas_limit: Some(crate::DEFAULT_GAS_LIMIT),
            max_fee: Some(crate::DEFAULT_MAX_FEE),
            ..crate::FeeParams::default()
        });

        for destination in [public, bound] {
            SequencerStake(&wallet)
                .send_unstake_request(ownership, 5, destination, Some(ownership))
                .await
                .unwrap();
            let Some(LeeTransaction::Public(tx)) = submitted.lock().unwrap().pop() else {
                panic!("the request to {destination} should have been submitted publicly");
            };
            assert!(matches!(
                borsh::from_slice(&tx.message.execution.root.message),
                Ok(sequencer_stake_core::Message::UnstakeRequest { destination: requested, .. })
                    if requested == destination
            ));
        }

        assert!(matches!(
            SequencerStake(&wallet)
                .send_unstake_request(ownership, 5, absent, None)
                .await,
            Err(ExecutionFailureKind::TransactionBuildError(
                lee::error::LeeError::InvalidInput(message)
            )) if message.contains("FinalizeUnstake cannot pay")
        ));
        assert!(submitted.lock().unwrap().is_empty());
    }

    /// A sequencer whose only account is `account` at `nonce`, holding `stored`.
    fn sequencer_with_key(
        account: AccountId,
        nonce: Nonce,
        stored: SignatureState,
    ) -> RpcModule<()> {
        let held = Account {
            nonce,
            ..Account::default()
        }
        .with_actor_state(
            lee_core::signing_key::signature_program_id(),
            stored.encode(),
        );
        let mut sequencer = RpcModule::new(());
        sequencer
            .register_method("getAccountView", move |params, (), _| {
                let mut params = params.sequence();
                let actor = params.next::<Actor>()?;
                let _finality = params.next::<Option<Finality>>()?;
                Ok::<_, ErrorObjectOwned>((actor.account_id == account).then(|| held.clone()))
            })
            .unwrap();
        sequencer
    }

    /// A sequencer holding only the signature program's header for `image_id`.
    // The signature program's header, naming the guest `image_id`.
    fn signature_guest_header(image_id: lee_core::program::ProgramId) -> Account {
        use program_loader_core::LoaderActorState as _;
        Account::default().with_actor_state(
            lee_core::program::PROGRAM_LOADER_ACCOUNT_ID,
            lee_core::program::ProgramHeader {
                image_id,
                program_first_segment: AccountId::new([1; 32]),
                immutable: false,
            }
            .to_loader_actor_state()
            .into(),
        )
    }

    fn sequencer_with_guest(image_id: lee_core::program::ProgramId) -> RpcModule<()> {
        let signature = lee_core::signing_key::signature_program_id();
        let header = signature_guest_header(image_id);
        let mut sequencer = RpcModule::new(());
        sequencer
            .register_method("getAccountView", move |params, (), _| {
                let mut params = params.sequence();
                let actor = params.next::<Actor>()?;
                let _finality = params.next::<Option<Finality>>()?;
                Ok::<_, ErrorObjectOwned>((actor.account_id == signature).then(|| header.clone()))
            })
            .unwrap();
        sequencer
    }

    fn rotation_error<T: std::fmt::Debug>(result: Result<T, ExecutionFailureKind>) -> String {
        match result {
            Err(ExecutionFailureKind::TransactionBuildError(error)) => error.to_string(),
            other => panic!("expected a refused manual rotation, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn manual_rotation_requires_a_private_fee_payer() {
        let (wallet, _home, _sequencer) =
            served_wallet(sequencer_with_guest(programs::signature_program().id())).await;
        let error = rotation_error(
            crate::program_facades::signature::Signature(&wallet)
                .manual_rotation(&[AccountId::new([2; 32])], AccountId::new([3; 32]))
                .await,
        );
        assert!(
            error.contains("private account this wallet holds"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn manual_rotation_refuses_a_stale_guest() {
        let (mut wallet, _home, _sequencer) = served_wallet(sequencer_with_guest([9; 8])).await;
        let (payer, _) = wallet.create_new_account_private(None);
        let error = rotation_error(
            crate::program_facades::signature::Signature(&wallet)
                .manual_rotation(&[AccountId::new([2; 32])], payer)
                .await,
        );
        assert!(error.contains("out of date"), "{error}");
    }

    #[tokio::test]
    async fn manual_rotation_refuses_an_account_the_wallet_does_not_hold() {
        let (mut wallet, _home, _sequencer) =
            served_wallet(sequencer_with_guest(programs::signature_program().id())).await;
        let (payer, _) = wallet.create_new_account_private(None);
        let error = rotation_error(
            crate::program_facades::signature::Signature(&wallet)
                .manual_rotation(&[AccountId::new([2; 32])], payer)
                .await,
        );
        assert!(error.contains("holds no secret"), "{error}");
    }

    #[tokio::test]
    async fn manual_rotation_refuses_no_accounts() {
        let (mut wallet, _home, _sequencer) =
            served_wallet(sequencer_with_guest(programs::signature_program().id())).await;
        let (payer, _) = wallet.create_new_account_private(None);
        let error = rotation_error(
            crate::program_facades::signature::Signature(&wallet)
                .manual_rotation(&[], payer)
                .await,
        );
        assert!(error.contains("at least one account"), "{error}");
    }

    #[tokio::test]
    async fn manual_rotation_refuses_an_account_named_twice() {
        let (mut wallet, _home, _sequencer) =
            served_wallet(sequencer_with_guest(programs::signature_program().id())).await;
        let (payer, _) = wallet.create_new_account_private(None);
        let account = AccountId::new([2; 32]);
        let error = rotation_error(
            crate::program_facades::signature::Signature(&wallet)
                .manual_rotation(&[account, AccountId::new([4; 32]), account], payer)
                .await,
        );
        assert!(error.contains("named twice"), "{error}");
    }

    #[tokio::test]
    async fn private_manual_rotation_refuses_the_fee_payer_as_a_rotated_account() {
        let (mut wallet, _home, _sequencer) =
            served_wallet(sequencer_with_guest(programs::signature_program().id())).await;
        let (payer, _) = wallet.create_new_account_private(None);
        let error = rotation_error(
            crate::program_facades::signature::Signature(&wallet)
                .private_manual_rotation(&[payer], payer)
                .await,
        );
        assert!(
            error.contains("would pay the fee and be rotated"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn private_manual_rotation_refuses_an_account_the_wallet_does_not_own() {
        let (mut wallet, _home, _sequencer) =
            served_wallet(sequencer_with_guest(programs::signature_program().id())).await;
        let (payer, _) = wallet.create_new_account_private(None);
        let error = rotation_error(
            crate::program_facades::signature::Signature(&wallet)
                .private_manual_rotation(&[AccountId::new([2; 32])], payer)
                .await,
        );
        assert!(error.contains("does not own"), "{error}");
    }

    #[tokio::test]
    async fn private_manual_rotation_refuses_no_accounts() {
        let (mut wallet, _home, _sequencer) =
            served_wallet(sequencer_with_guest(programs::signature_program().id())).await;
        let (payer, _) = wallet.create_new_account_private(None);
        let error = rotation_error(
            crate::program_facades::signature::Signature(&wallet)
                .private_manual_rotation(&[], payer)
                .await,
        );
        assert!(error.contains("at least one account"), "{error}");
    }

    #[test]
    fn a_transaction_setting_one_of_its_signers_keys_is_refused() {
        let signer = AccountId::new([2; 32]);
        let other = AccountId::new([4; 32]);
        let signature = lee_core::signing_key::signature_program_id();
        let crossing =
            |to: Actor, step: fn(lee_core::execution_state::Delivery<Actor>) -> BoundaryStep| {
                step(lee_core::execution_state::Delivery {
                    envelope: lee_core::program::MessageEnvelope {
                        from: Actor::new(AccountId::new([9; 32]), signature),
                        to,
                        message: Vec::new(),
                    },
                    grants: BTreeSet::new(),
                    pda_seeds: BTreeSet::new(),
                })
            };
        let signers = std::collections::HashSet::from([signer]);

        let error = super::refuse_rotating_a_signer(
            &[
                crossing(Actor::new(other, signature), BoundaryStep::PrivateToPublic),
                crossing(Actor::new(signer, signature), BoundaryStep::PrivateToPublic),
            ],
            &signers,
        )
        .unwrap_err();
        assert!(error.to_string().contains(&signer.to_string()), "{error}");

        for allowed in [
            crossing(Actor::new(other, signature), BoundaryStep::PrivateToPublic),
            crossing(Actor::native_balance(signer), BoundaryStep::PrivateToPublic),
            crossing(Actor::new(signer, signature), BoundaryStep::PublicToPrivate),
        ] {
            assert!(super::refuse_rotating_a_signer(&[allowed], &signers).is_ok());
        }
    }

    #[tokio::test]
    async fn the_current_key_is_at_the_stored_rotation_count() {
        let secret = lee::signature::PublicAccountSecret::new([3; 32]);
        let account = lee::signature::public_account_id(&secret);
        for rotation_count in [RotationCount(4), RotationCount(6)] {
            let stored = SignatureState {
                key: lee::signature::key_state(&secret, KeyType::Schnorr, rotation_count),
                rotation_count,
            };
            let (wallet, _home, _sequencer) =
                served_wallet(sequencer_with_key(account, Nonce(4), stored)).await;

            assert_eq!(
                wallet.current_signing_key(account).await.unwrap(),
                (KeyType::Schnorr, rotation_count)
            );
        }
    }

    #[tokio::test]
    async fn an_account_with_no_stored_key_signs_with_its_initial_key() {
        let (wallet, _home, _sequencer) =
            served_wallet(sequencer_with_guest(programs::signature_program().id())).await;
        assert_eq!(
            wallet
                .current_signing_key(AccountId::new([2; 32]))
                .await
                .unwrap(),
            (INITIAL_KEY_TYPE, RotationCount(0))
        );
    }

    // A wallet holding the key of a funded public account, whose sequencer binds `bound` alone and
    // keeps what it is sent.
    async fn wallet_with_a_public_sender(
        bound: AccountId,
    ) -> (
        WalletCore<SequencerClient>,
        tempfile::TempDir,
        ServerHandle,
        Arc<Mutex<Vec<LeeTransaction>>>,
        AccountId,
    ) {
        let key = lee::signature::PublicAccountSecret::new([1; 32]);
        let sender = lee::test_utils::TestSigner::from(&key).account_id();
        let submitted: Arc<Mutex<Vec<LeeTransaction>>> = Arc::default();
        let mut sequencer = RpcModule::new(Arc::clone(&submitted));

        sequencer
            .register_method("getRecoveryBinding", move |params, _, _| {
                let mut params = params.sequence();
                let address = params.next::<AccountId>()?;
                let _finality = params.next::<Option<Finality>>()?;
                Ok::<_, ErrorObjectOwned>((address == bound).then(EncryptedNote::default))
            })
            .unwrap();
        sequencer
            .register_method("getAccountView", move |params, _, _| {
                let mut params = params.sequence();
                let actor = params.next::<Actor>()?;
                let _finality = params.next::<Option<Finality>>()?;
                Ok::<_, ErrorObjectOwned>(
                    (actor.account_id == sender).then(|| Account::funded(100)),
                )
            })
            .unwrap();
        sequencer
            .register_method("getProofsAndRoot", |_, _, _| {
                Ok::<
                    (
                        Vec<Option<MembershipProof>>,
                        Vec<Option<MembershipProof>>,
                        [u8; 32],
                    ),
                    ErrorObjectOwned,
                >((Vec::new(), Vec::new(), [0; 32]))
            })
            .unwrap();
        sequencer
            .register_method("sendTransaction", |params, submitted, _| {
                let tx = params.one::<LeeTransaction>()?;
                let hash = tx.hash();
                submitted.lock().unwrap().push(tx);
                Ok::<_, ErrorObjectOwned>(hash)
            })
            .unwrap();
        let (mut wallet, home, handle) = served_wallet(sequencer).await;
        wallet
            .storage
            .key_chain_mut()
            .add_imported_public_account(key);
        // The mock serves no fee quote to measure a public send against, so the fee is pinned.
        wallet.set_fee_params(crate::FeeParams {
            gas_limit: Some(crate::DEFAULT_GAS_LIMIT),
            max_fee: Some(crate::DEFAULT_MAX_FEE),
            ..crate::FeeParams::default()
        });
        (wallet, home, handle, submitted, sender)
    }

    #[tokio::test]
    async fn a_clear_transfer_to_an_unbound_address_is_refused_before_it_is_prepared() {
        let reached: Arc<Mutex<Vec<&'static str>>> = Arc::default();
        let mut sequencer = RpcModule::new(Arc::clone(&reached));
        sequencer
            .register_method("getRecoveryBinding", |_, _, _| {
                Ok::<_, ErrorObjectOwned>(None::<EncryptedNote>)
            })
            .unwrap();
        // Preparation starts at the fee quote and ends at the submission.
        for method in ["getFeeState", "sendTransaction"] {
            sequencer
                .register_method(method, move |_, reached, _| {
                    reached.lock().unwrap().push(method);
                    Ok::<_, ErrorObjectOwned>(())
                })
                .unwrap();
        }
        let (mut wallet, _home, _sequencer) = served_wallet(sequencer).await;
        let (payer, _) = wallet
            .storage
            .key_chain_mut()
            .generate_new_privacy_preserving_transaction_key_chain(None);
        let address = AccountId::new([1; 32]);

        assert!(matches!(
            NativeTokenTransfer(&wallet)
                .transfer_clear(AccountIdentity::PrivateOwned(payer), address, 40)
                .await,
            Err(ExecutionFailureKind::TransactionBuildError(
                LeeError::UnboundAsyncDestination { actor }
            )) if actor == Actor::native_balance(address)
        ));
        assert!(reached.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_clear_message_is_prepared_only_to_an_address_its_chain_or_its_delivery_binds() {
        let bound = AccountId::new([1; 32]);
        let mut sequencer = RpcModule::new(());
        sequencer
            .register_method("getRecoveryBinding", move |params, (), _| {
                let mut params = params.sequence();
                let address = params.next::<AccountId>()?;
                let _finality = params.next::<Option<Finality>>()?;
                Ok::<_, ErrorObjectOwned>((address == bound).then(EncryptedNote::default))
            })
            .unwrap();
        let (wallet, _home, _sequencer) = served_wallet(sequencer).await;
        let (recipient, stranger) = (recipient_of(2), recipient_of(3));
        let request = |to| {
            credit_message(
                Actor::native_balance(AccountId::new([4; 32])),
                Actor::native_balance(to),
                40,
            )
        };
        let recovery = |of: &Recipient| RecipientEncryption {
            recipient: of.clone(),
            esk: EphemeralSecretKey([5; 32]),
        };

        let prepared = wallet
            .unbound(AsyncDelivery {
                clear_messages: vec![request(bound)],
                ..AsyncDelivery::default()
            })
            .await
            .unwrap();
        assert!(prepared.recoveries.is_empty());
        assert_eq!(prepared.clear_messages, [request(bound)]);

        let prepared = wallet
            .unbound(AsyncDelivery {
                recoveries: vec![recovery(&recipient)],
                clear_messages: vec![request(recipient.address())],
                ..AsyncDelivery::default()
            })
            .await
            .unwrap();
        assert_eq!(prepared.recoveries.len(), 1);
        assert_eq!(prepared.recoveries[0].recipient, recipient);
        assert_eq!(prepared.clear_messages, [request(recipient.address())]);

        // A recovery of another address binds nothing of the destination.
        assert!(matches!(
            wallet
                .unbound(AsyncDelivery {
                    recoveries: vec![recovery(&stranger)],
                    clear_messages: vec![request(recipient.address())],
                    ..AsyncDelivery::default()
                })
                .await,
            Err(ExecutionFailureKind::TransactionBuildError(
                LeeError::UnboundAsyncDestination { actor }
            )) if actor == Actor::native_balance(recipient.address())
        ));
    }

    #[tokio::test]
    async fn a_public_transaction_refuses_a_requested_clear_message() {
        let bound = AccountId::new([2; 32]);
        let (wallet, _home, _sequencer, submitted, sender) =
            wallet_with_a_public_sender(bound).await;

        assert!(matches!(
            wallet
                .send_tx(
                    vec![AccountIdentity::Public(sender).balance()],
                    0,
                    borsh::to_vec(&native_token::Message::Transfer {
                        to: bound,
                        amount: 40,
                    })
                    .unwrap(),
                    &ProgramCatalog::default(),
                    None,
                    AsyncDelivery {
                        clear_messages: vec![credit_message(
                            Actor::native_balance(sender),
                            Actor::native_balance(bound),
                            40,
                        )],
                        ..AsyncDelivery::default()
                    },
                )
                .await,
            Err(ExecutionFailureKind::TransactionBuildError(LeeError::InvalidInput(message)))
                if message.starts_with("A public transaction has no private execution")
        ));
        assert!(submitted.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_public_senders_clear_transfer_is_sent_publicly_only_to_a_bound_address() {
        let (bound, absent) = (AccountId::new([2; 32]), AccountId::new([3; 32]));
        let (wallet, _home, _sequencer, submitted, sender) =
            wallet_with_a_public_sender(bound).await;

        NativeTokenTransfer(&wallet)
            .transfer_clear(AccountIdentity::Public(sender), bound, 40)
            .await
            .unwrap();
        let Some(LeeTransaction::Public(tx)) = submitted.lock().unwrap().pop() else {
            panic!("the transfer to a bound address should have been submitted publicly");
        };
        assert_eq!(
            borsh::from_slice::<native_token::Message>(&tx.message.execution.root.message).unwrap(),
            native_token::Message::Transfer {
                to: bound,
                amount: 40,
            }
        );
        // The destination stays undeclared, so its credit is published and not executed at once.
        assert_eq!(
            tx.message.public_context.actors,
            BTreeMap::from([(Actor::native_balance(sender), lee::Authority::Signer)])
        );

        assert!(matches!(
            NativeTokenTransfer(&wallet)
                .transfer_clear(AccountIdentity::Public(sender), absent, 40)
                .await,
            Err(ExecutionFailureKind::TransactionBuildError(
                LeeError::UnboundAsyncDestination { actor }
            )) if actor == Actor::native_balance(absent)
        ));
        assert!(submitted.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_signing_public_account_authorizes_only_its_authorizing_mentions() {
        let (wallet, _home, _sequencer, submitted, sender) =
            wallet_with_a_public_sender(AccountId::new([2; 32])).await;
        let other = Actor::new(sender, AccountId::new([5; 32]));

        wallet
            .send_tx(
                vec![
                    AccountIdentity::Public(sender).balance(),
                    AccountIdentity::Public(sender)
                        .select_program_actor_state(other.program_account_id)
                        .without_authorization(),
                ],
                0,
                borsh::to_vec(&native_token::Message::Transfer {
                    to: sender,
                    amount: 0,
                })
                .unwrap(),
                &ProgramCatalog::default(),
                None,
                AsyncDelivery::default(),
            )
            .await
            .unwrap();

        let Some(LeeTransaction::Public(tx)) = submitted.lock().unwrap().pop() else {
            panic!("the transaction should have been submitted publicly");
        };
        assert_eq!(
            tx.message.public_context.actors,
            BTreeMap::from([
                (Actor::native_balance(sender), lee::Authority::Signer),
                (other, lee::Authority::None),
            ])
        );
        assert!(tx.message.nonces.contains_key(&sender));
    }

    #[tokio::test]
    async fn a_payer_declared_without_authority_co_signs_for_the_fee_alone() {
        let (wallet, _home, _sequencer, submitted, sender) =
            wallet_with_a_public_sender(AccountId::new([2; 32])).await;
        let other = Actor::new(sender, AccountId::new([5; 32]));

        wallet
            .send_pub_tx_paid_by(
                vec![
                    AccountIdentity::Public(sender)
                        .select_program_actor_state(other.program_account_id)
                        .without_authorization(),
                ],
                0,
                Vec::new(),
                Some(sender),
            )
            .await
            .unwrap();

        let Some(LeeTransaction::Public(tx)) = submitted.lock().unwrap().pop() else {
            panic!("the transaction should have been submitted publicly");
        };
        assert_eq!(
            tx.message.public_context.actors,
            BTreeMap::from([(other, lee::Authority::None)])
        );
        assert!(tx.message.nonces.contains_key(&sender));
    }

    #[tokio::test]
    async fn a_private_account_marks_only_the_programs_its_authorizing_mentions_select() {
        let (mut wallet, _home, _sequencer, _served) = wallet_with_a_received_message().await;
        let (other, _) = wallet.create_new_account_private(None);
        let unmarked = AccountId::new([5; 32]);

        let manager = crate::account_manager::AccountManager::new(
            &wallet,
            vec![
                AccountIdentity::PrivateOwned(other).balance(),
                AccountIdentity::PrivateOwned(other)
                    .select_program_actor_state(unmarked)
                    .without_authorization(),
            ],
            None,
            None,
            &[],
        )
        .await
        .unwrap();

        let witnesses = manager.private_witnesses().unwrap();
        let witness = witnesses
            .iter()
            .find(|witness| witness.account_id() == other)
            .unwrap();
        assert!(witness.kind.is_authorized());
        assert_eq!(
            witness.signer_programs,
            BTreeSet::from([NATIVE_TOKEN_PROGRAM_ID])
        );
    }

    // A private fee payer authorizing through its balance reports its other mention as mentioned:
    // without authority, as the proof grants it none.
    #[tokio::test]
    async fn a_private_payers_rows_report_only_the_authority_they_are_mentioned_with() {
        let (mut wallet, _home, _sequencer, _served) = wallet_with_a_received_message().await;
        let (payer, _) = wallet.create_new_account_private(None);
        let unmarked = AccountId::new([5; 32]);

        let manager = crate::account_manager::AccountManager::new(
            &wallet,
            vec![
                AccountIdentity::PrivateOwned(payer).balance(),
                AccountIdentity::PrivateOwned(payer)
                    .select_program_actor_state(unmarked)
                    .without_authorization(),
            ],
            None,
            Some(payer),
            &[],
        )
        .await
        .unwrap();

        assert_eq!(
            manager
                .selected_actor_states()
                .iter()
                .map(|state| (state.selector, state.is_authorized))
                .collect::<Vec<_>>(),
            vec![
                (Actor::native_balance(payer), true),
                (Actor::new(payer, unmarked), false),
            ]
        );
    }

    async fn wallet_with_a_received_message() -> (
        WalletCore<SequencerClient>,
        tempfile::TempDir,
        ServerHandle,
        Arc<Mutex<Served>>,
    ) {
        let served: Arc<Mutex<Served>> = Arc::default();
        let mut sequencer = RpcModule::new(Arc::clone(&served));
        sequencer
            .register_method("getLastBlockId", |_, _, _| {
                Ok::<_, ErrorObjectOwned>(Some(3_u64))
            })
            .unwrap();
        sequencer
            .register_method("getBlockRange", |params, served, _| {
                let (start, end) = params.parse::<(u64, u64)>()?;
                Ok::<_, ErrorObjectOwned>(
                    served
                        .lock()
                        .unwrap()
                        .blocks
                        .iter()
                        .filter(|block| (start..=end).contains(&block.header.block_id))
                        .cloned()
                        .collect::<Vec<_>>(),
                )
            })
            .unwrap();
        sequencer
            .register_method("getPublications", |params, served, _| {
                let (from_position, limit, _finality) =
                    params.parse::<(CommitmentPosition, PageLimit, Option<Finality>)>()?;
                let served = served.lock().unwrap();
                Ok::<_, ErrorObjectOwned>(PublicationsPage {
                    publications: served
                        .publications
                        .iter()
                        .filter(|(position, _)| *position >= from_position)
                        .take(usize::try_from(limit).unwrap())
                        .cloned()
                        .collect(),
                    recovery_bindings: served.recovery_bindings.clone(),
                })
            })
            .unwrap();
        sequencer
            .register_method("getRecoveryBinding", |params, served, _| {
                let mut params = params.sequence();
                let address = params.next::<AccountId>()?;
                let _finality = params.next::<Option<Finality>>()?;
                Ok::<_, ErrorObjectOwned>(
                    served
                        .lock()
                        .unwrap()
                        .recovery_bindings
                        .get(&address)
                        .cloned(),
                )
            })
            .unwrap();
        sequencer
            .register_method("getAccountView", |params, served, _| {
                let mut params = params.sequence();
                let actor = params.next::<Actor>()?;
                let _finality = params.next::<Option<Finality>>()?;
                Ok::<_, ErrorObjectOwned>(
                    served
                        .lock()
                        .unwrap()
                        .accounts
                        .get(&actor.account_id)
                        .cloned(),
                )
            })
            .unwrap();
        sequencer
            .register_method("getFeeState", |_, _, _| {
                Ok::<_, ErrorObjectOwned>(sequencer_service_rpc::FeeStateQuote {
                    height: 3,
                    base_fee_exec: 0,
                    base_fee_stor: 0,
                    next_base_fee_exec_floor: 0,
                    next_base_fee_exec_ceiling: 0,
                    next_base_fee_stor_floor: 0,
                    next_base_fee_stor_ceiling: 0,
                    max_gas_exec: u64::MAX,
                    max_gas_stor: u64::MAX,
                })
            })
            .unwrap();
        sequencer
            .register_method("getProofsAndRoot", |params, served, _| {
                let (commitments, positions, _finality) =
                    params
                        .parse::<(Vec<Commitment>, Vec<CommitmentPosition>, Option<Finality>)>()?;
                // One message path is served, under a root computed from it.
                let paths: Vec<Option<MembershipProof>> = positions
                    .iter()
                    .map(|position| Some((*position, vec![[0; 32]])))
                    .collect();
                let root = positions.first().map_or([0; 32], |position| {
                    let served = served.lock().unwrap();
                    let (_, publication) = served
                        .publications
                        .iter()
                        .find(|(published, _)| published == position)
                        .unwrap();
                    compute_digest_for_path(&publication.commitment(), *position, &[[0; 32]])
                        .unwrap()
                });
                Ok::<_, ErrorObjectOwned>((
                    vec![None::<MembershipProof>; commitments.len()],
                    paths,
                    root,
                ))
            })
            .unwrap();
        sequencer
            .register_method("sendTransaction", |params, served, _| {
                let tx = params.one::<LeeTransaction>()?;
                let hash = tx.hash();
                served.lock().unwrap().submitted.push(tx);
                Ok::<_, ErrorObjectOwned>(hash)
            })
            .unwrap();
        let (mut wallet, home, handle) = served_wallet(sequencer).await;
        let (_, chain_index) = wallet
            .storage
            .key_chain_mut()
            .generate_new_privacy_preserving_transaction_key_chain(None);
        let key_chain = wallet
            .storage
            .key_chain()
            .private_account_key_chain_by_index(&chain_index)
            .unwrap()
            .clone();
        let RecoveryBinding { address, note } = RecipientEncryption {
            recipient: Recipient {
                npk: key_chain.nullifier_public_key,
                vpk: key_chain.viewing_public_key.clone(),
                kind: PrivateAccountKind::Regular {
                    initial_key: key_chain.initial_signing_key(),
                },
                opening: None,
            },
            esk: EphemeralSecretKey([5; 32]),
        }
        .bind_recovery();
        let publications: Vec<_> = (0..2)
            .map(|position| {
                let body = MessageBody {
                    from: Actor::native_balance(AccountId::new([1; 32])),
                    to: Actor::native_balance(address),
                    message: borsh::to_vec(&native_token::Message::Credit(u128::from(position)))
                        .unwrap(),
                };
                (position, Publication::Clear(body))
            })
            .collect();
        let receipt = Nullifier::for_message(
            &key_chain.private_key_holder.nullifier_secret_key(),
            &publications[0].1.commitment(),
            0,
        );
        *served.lock().unwrap() = Served {
            blocks: vec![
                produce_dummy_block(1, None, Vec::new()),
                block_of(
                    2,
                    transition_message(
                        AccountId::new([6; 32]),
                        &PrivateAccountKind::Regular {
                            initial_key: key_chain.initial_signing_key(),
                        },
                        &key_chain.viewing_public_key,
                        receipt,
                        &Account::default(),
                    ),
                ),
                produce_dummy_block(3, None, Vec::new()),
            ],
            publications,
            recovery_bindings: BTreeMap::from([(address, note)]),
            accounts: HashMap::from([(
                lee_core::signing_key::signature_program_id(),
                signature_guest_header(programs::signature_program().id()),
            )]),
            ..Served::default()
        };
        (wallet, home, handle, served)
    }

    // A wallet synced past a private PDA's history under its key without discovering it, which
    // knows its own account at a newer state than that account's note, and holds a label and an
    // imported key.
    async fn wallet_past_an_undiscovered_pda() -> (
        WalletCore<SequencerClient>,
        tempfile::TempDir,
        ServerHandle,
        Arc<Mutex<Served>>,
        AccountId,
        PrivateAccountKind,
    ) {
        let (mut wallet, home, handle, served) = wallet_with_a_received_message().await;
        let found = wallet
            .storage
            .key_chain()
            .private_accounts()
            .next()
            .unwrap();
        let npk = found.key_chain.nullifier_public_key;
        let vpk = found.key_chain.viewing_public_key.clone();
        let nsk = found.key_chain.private_key_holder.nullifier_secret_key();
        let regular_kind = found.key_chain.regular_kind();
        let regular = AccountId::for_private_account(&npk, &vpk, &regular_kind);
        let pda_kind = PrivateAccountKind::Pda {
            account_id: AccountId::new([4; 32]),
            seed: PdaSeed::new([5; 32]),
        };
        let pda = AccountId::for_private_account(&npk, &vpk, &pda_kind);
        let funded = Account::funded(70);
        served.lock().unwrap().blocks = vec![
            block_of(
                1,
                transition_message(
                    pda,
                    &pda_kind,
                    &vpk,
                    Nullifier::for_account_initialization(&pda, &nsk),
                    &funded,
                ),
            ),
            block_of(
                2,
                transition_message(
                    pda,
                    &pda_kind,
                    &vpk,
                    Nullifier::for_account_update(&Commitment::new(&pda, &funded), &nsk),
                    &Account::funded(90),
                ),
            ),
            block_of(
                3,
                transition_message(
                    regular,
                    &regular_kind,
                    &vpk,
                    Nullifier::for_account_initialization(&regular, &nsk),
                    &Account::funded(5),
                ),
            ),
        ];
        wallet.sync_to_latest_block().await.unwrap();
        assert!(wallet.storage.key_chain().private_account(pda).is_none());

        let key_chain = wallet.storage.key_chain_mut();
        key_chain
            .insert_private_account(regular, regular_kind.clone(), Account::funded(9))
            .unwrap();
        key_chain.add_imported_public_account(lee::signature::PublicAccountSecret::new([3; 32]));
        wallet
            .storage
            .add_label(
                Label::new("owner".to_owned()),
                AccountIdWithPrivacy::Private(regular),
            )
            .unwrap();
        wallet.store_persistent_data().unwrap();
        (wallet, home, handle, served, pda, pda_kind)
    }

    // Serves `program` deployed at the header `[tag; 32]`, its user ELF chained over segments.
    fn deploy(served: &Mutex<Served>, program: &Program, tag: u8) -> AccountId {
        let loader = |bytes| {
            Account::default().with_actor_state(PROGRAM_LOADER_ACCOUNT_ID, ActorState::from(bytes))
        };
        let user_elf = program.user_elf().unwrap();
        let chunks: Vec<&[u8]> = user_elf.chunks(MAX_SEGMENT_DATA_LEN).collect();
        let segments: Vec<AccountId> = (0..chunks.len())
            .map(|index| {
                let mut account_id = [tag; 32];
                account_id[0] = u8::try_from(index).unwrap();
                AccountId::new(account_id)
            })
            .collect();
        let next_segments = segments.iter().skip(1).copied().map(Some).chain([None]);
        let header = AccountId::new([tag; 32]);
        let mut served = served.lock().unwrap();
        for ((segment, bytecode), next_segment) in segments.iter().zip(chunks).zip(next_segments) {
            let segment_state = ProgramSegment {
                bytecode: bytecode.to_vec(),
                next_segment,
            };
            served
                .accounts
                .insert(*segment, loader(segment_state.to_loader_actor_state()));
        }
        let header_state = ProgramHeader {
            image_id: program.id(),
            program_first_segment: segments[0],
            immutable: false,
        };
        served
            .accounts
            .insert(header, loader(header_state.to_loader_actor_state()));
        header
    }

    // Replaces the pending message with `message` from `from` to its recipient at `program`.
    fn publish(
        served: &Mutex<Served>,
        from: Actor,
        program: AccountId,
        message: &impl borsh::BorshSerialize,
    ) {
        let mut served = served.lock().unwrap();
        let Publication::Clear(body) = &mut served.publications[1].1 else {
            panic!("the fixture publishes in the clear");
        };
        *body = MessageBody {
            from,
            to: Actor::new(body.to.account_id, program),
            message: borsh::to_vec(message).unwrap(),
        };
    }

    fn positions(pending: Vec<PendingMessage>) -> Vec<u64> {
        pending
            .into_iter()
            .map(|pending| pending.position)
            .collect()
    }

    #[tokio::test]
    async fn a_message_received_in_a_synced_block_is_no_longer_pending() {
        let (mut wallet, _home, _sequencer, _served) = wallet_with_a_received_message().await;

        assert_eq!(
            positions(wallet.owned_pending_messages().await.unwrap()),
            [1]
        );
        assert!(wallet.find_pending_message(0).await.unwrap().is_none());
        assert!(wallet.find_pending_message(1).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn a_page_without_a_clear_destinations_binding_is_an_error_not_an_absence() {
        let (mut wallet, _home, _sequencer, served) = wallet_with_a_received_message().await;
        served.lock().unwrap().recovery_bindings.clear();

        let Err(scanned) = wallet.owned_pending_messages().await else {
            panic!("a scan over an incomplete page fails");
        };
        let Err(found) = wallet.find_pending_message(1).await else {
            panic!("a lookup in an incomplete page fails");
        };
        for error in [scanned, found] {
            assert!(
                error.to_string().starts_with("No recovery binding for "),
                "{error}"
            );
        }
    }

    #[tokio::test]
    async fn the_nullifier_cache_and_the_cursor_recover_together_from_a_torn_cache_or_a_reset() {
        let (mut wallet, home, _sequencer, _served) = wallet_with_a_received_message().await;
        wallet.owned_pending_messages().await.unwrap();
        let cache_path = home.path().join("storage.nullifiers");
        let synced = std::fs::read(&cache_path).unwrap();

        // Block 1's record and the start of block 2's.
        std::fs::write(&cache_path, &synced[..6]).unwrap();
        let mut restarted = WalletCore::new_update_chain(
            wallet.config_path.clone(),
            wallet.storage_path.clone(),
            None,
            "password",
        )
        .unwrap();
        assert_eq!(
            positions(restarted.owned_pending_messages().await.unwrap()),
            [1]
        );
        assert_eq!(std::fs::read(&cache_path).unwrap(), synced);

        for cursor in [2, 0] {
            restarted.storage.set_last_synced_block(cursor);
            assert_eq!(
                positions(restarted.owned_pending_messages().await.unwrap()),
                [1]
            );
            assert_eq!(std::fs::read(&cache_path).unwrap(), synced);
        }
    }

    #[tokio::test]
    async fn a_wallet_started_at_the_tip_keeps_its_cursor_and_scans_nothing_earlier() {
        let (mut wallet, _home, _sequencer, _served) = wallet_with_a_received_message().await;

        assert_eq!(wallet.start_at_chain_tip().await.unwrap(), 3);
        assert_eq!(wallet.sync_to_latest_block().await.unwrap(), 3);
        assert_eq!(wallet.storage.last_synced_block(), 3);
        assert_eq!(wallet.spent_nullifiers.covered(), 0);

        wallet.storage.set_last_synced_block(0);
        wallet.sync_to_latest_block().await.unwrap();
        assert_eq!(wallet.storage.synced_from_block(), 0);
        assert_eq!(wallet.spent_nullifiers.covered(), 3);
    }

    #[tokio::test]
    async fn a_tip_start_hands_its_blocks_back_before_an_older_key_reads_them() {
        let (mut wallet, _home, _sequencer, _served) = wallet_with_a_received_message().await;

        // Position 0's receipt was spent in block 2, which a tip start never read.
        wallet.start_at_chain_tip().await.unwrap();
        assert_eq!(
            positions(wallet.owned_pending_messages().await.unwrap()),
            [0, 1]
        );

        wallet.storage.rewind_skipped_history();
        assert_eq!(
            positions(wallet.owned_pending_messages().await.unwrap()),
            [1]
        );
    }

    #[tokio::test]
    async fn only_a_joined_group_hands_the_skipped_blocks_back() {
        use key_protocol::key_management::group_key_holder::GroupKeyHolder;

        let (mut wallet, _home, _sequencer, _served) = wallet_with_a_received_message().await;
        let (mine, theirs) = (Label::new("mine"), Label::new("theirs"));
        wallet.insert_group_key_holder(mine.clone(), GroupKeyHolder::new(), true);
        wallet.insert_group_key_holder(theirs.clone(), GroupKeyHolder::new(), false);
        wallet.start_at_chain_tip().await.unwrap();

        wallet
            .create_shared_regular_account(mine, [1; 32])
            .await
            .unwrap();
        assert_eq!(wallet.storage.synced_from_block(), 3);

        wallet
            .create_shared_regular_account(theirs, [2; 32])
            .await
            .unwrap();
        assert_eq!(wallet.storage.synced_from_block(), 0);
    }

    #[tokio::test]
    async fn a_gap_in_the_served_history_stops_the_sync_before_it() {
        let (mut wallet, _home, _sequencer, served) = wallet_with_a_received_message().await;
        served.lock().unwrap().blocks.remove(1);

        assert_eq!(
            wallet.sync_to_latest_block().await.unwrap_err().to_string(),
            "History reaches block 3 out of sequence"
        );
        assert_eq!(wallet.storage.last_synced_block(), 1);
        assert_eq!(wallet.spent_nullifiers.covered(), 1);
    }

    #[tokio::test]
    async fn a_message_to_a_program_deployed_anywhere_is_received_from_that_deployment() {
        let (mut wallet, _home, _sequencer, served) = wallet_with_a_received_message().await;
        let listener = deploy(&served, &test_programs::listener(), 0x40);
        publish(
            &served,
            Actor::new(AccountId::new([1; 32]), listener),
            listener,
            &(),
        );
        let pending = wallet.find_pending_message(1).await.unwrap().unwrap();

        wallet.receive_pending_message(pending).await.unwrap();

        let Some(LeeTransaction::PrivacyPreserving(receipt)) =
            served.lock().unwrap().submitted.pop()
        else {
            panic!("the receipt should have been submitted privately");
        };
        assert_eq!(
            receipt.message.execution.program_image_claims,
            [
                ProgramImageClaim::Disclosed {
                    account_id: lee_core::signing_key::signature_program_id(),
                    image_id: programs::signature_program().id(),
                },
                ProgramImageClaim::Disclosed {
                    account_id: listener,
                    image_id: test_programs::listener().id(),
                }
            ]
        );
    }

    #[tokio::test]
    async fn a_received_message_is_executed_with_its_subcall_to_the_declared_listener() {
        let (mut wallet, _home, _sequencer, served) = wallet_with_a_received_message().await;
        let scripted = deploy(&served, &test_programs::scripted(), 0x40);
        let listener = Actor::new(
            AccountId::new([9; 32]),
            deploy(&served, &test_programs::listener(), 0x80),
        );
        served
            .lock()
            .unwrap()
            .accounts
            .insert(listener.account_id, Account::default());
        publish(
            &served,
            Actor::new(AccountId::new([1; 32]), scripted),
            scripted,
            &Script::default().send_sync(listener, &7_u8),
        );
        let pending = wallet.find_pending_message(1).await.unwrap().unwrap();

        wallet
            .receive_pending_message_with(
                pending,
                vec![
                    AccountIdentity::PublicNoSign(listener.account_id)
                        .select_program_actor_state(listener.program_account_id),
                ],
                &ProgramCatalog::default(),
                None,
                AsyncDelivery::default(),
            )
            .await
            .unwrap();

        let Some(LeeTransaction::PrivacyPreserving(receipt)) =
            served.lock().unwrap().submitted.pop()
        else {
            panic!("the receipt should have been submitted privately");
        };
        assert!(
            receipt
                .message
                .execution
                .boundary
                .iter()
                .any(|step| matches!(
                    step,
                    BoundaryStep::PrivateToPublic(delivery)
                        if delivery.envelope.to == listener && delivery.envelope.message == [7]
                ))
        );
    }

    #[tokio::test]
    async fn a_receipt_sending_nothing_durable_is_refused_its_requested_clear_message() {
        let (mut wallet, _home, _sequencer, served) = wallet_with_a_received_message().await;
        let listener = deploy(&served, &test_programs::listener(), 0x40);
        publish(
            &served,
            Actor::new(AccountId::new([1; 32]), listener),
            listener,
            &(),
        );
        let pending = wallet.find_pending_message(1).await.unwrap().unwrap();
        // The pending message's own address is bound, which the scan that found it required.
        let to = pending.body.to;
        let request = MessageBody {
            from: Actor::new(pending.recipient.account_id(), listener),
            to,
            message: Vec::new(),
        };

        assert!(matches!(
            wallet
                .receive_pending_message_with(
                    pending,
                    Vec::new(),
                    &ProgramCatalog::default(),
                    None,
                    AsyncDelivery {
                        clear_messages: vec![request],
                        ..AsyncDelivery::default()
                    },
                )
                .await,
            Err(ExecutionFailureKind::TransactionBuildError(LeeError::InvalidInput(message)))
                if message == unmatched(to.account_id, 1)
        ));
        assert!(served.lock().unwrap().submitted.is_empty());
    }

    #[tokio::test]
    async fn an_async_message_executed_at_once_does_not_fulfil_a_clear_request_for_it() {
        let (mut wallet, _home, _sequencer, served) = wallet_with_a_received_message().await;
        let scripted = deploy(&served, &test_programs::scripted(), 0x40);
        let listener = Actor::new(
            AccountId::new([9; 32]),
            deploy(&served, &test_programs::listener(), 0x80),
        );
        served
            .lock()
            .unwrap()
            .accounts
            .insert(listener.account_id, Account::default());
        served
            .lock()
            .unwrap()
            .recovery_bindings
            .insert(listener.account_id, EncryptedNote::default());
        publish(
            &served,
            Actor::new(AccountId::new([1; 32]), scripted),
            scripted,
            &Script::default().send_async(listener, &7_u8),
        );
        let pending = wallet.find_pending_message(1).await.unwrap().unwrap();
        let request = MessageBody {
            from: Actor::new(pending.recipient.account_id(), scripted),
            to: listener,
            message: borsh::to_vec(&7_u8).unwrap(),
        };

        // Declared, the listener takes the message at once: nothing durable is left to match.
        assert!(matches!(
            wallet
                .receive_pending_message_with(
                    pending,
                    vec![
                        AccountIdentity::PublicNoSign(listener.account_id)
                            .select_program_actor_state(listener.program_account_id),
                    ],
                    &ProgramCatalog::default(),
                    None,
                    AsyncDelivery {
                        clear_messages: vec![request.clone()],
                        ..AsyncDelivery::default()
                    },
                )
                .await,
            Err(ExecutionFailureKind::TransactionBuildError(LeeError::InvalidInput(message)))
                if message == unmatched(listener.account_id, 1)
        ));
        assert!(served.lock().unwrap().submitted.is_empty());

        // Undeclared, the same message stays durable and the same request publishes it clear.
        let pending = wallet.find_pending_message(1).await.unwrap().unwrap();
        wallet
            .receive_pending_message_with(
                pending,
                Vec::new(),
                &ProgramCatalog::default(),
                None,
                AsyncDelivery {
                    clear_messages: vec![request],
                    ..AsyncDelivery::default()
                },
            )
            .await
            .unwrap();
        let Some(LeeTransaction::PrivacyPreserving(receipt)) =
            served.lock().unwrap().submitted.pop()
        else {
            panic!("the receipt should have been submitted privately");
        };
        assert!(matches!(
            receipt.message.execution.async_messages.as_slice(),
            [Publication::Clear(body)] if body.to == listener && body.message == [7]
        ));
    }

    // The recipient pays the receipt's fee, but its key authorizes only the fee entry: the message
    // carries no grant, so the transfer it asks of the recipient never runs.
    #[tokio::test]
    async fn a_receipt_runs_unauthorized_even_when_its_caller_authorizes_the_recipient() {
        let (mut wallet, _home, _sequencer, served) = wallet_with_a_received_message().await;
        let recipient = wallet
            .find_pending_message(1)
            .await
            .unwrap()
            .unwrap()
            .recipient
            .account_id();
        publish(
            &served,
            Actor::native_balance(AccountId::new([1; 32])),
            NATIVE_TOKEN_PROGRAM_ID,
            &native_token::Message::Transfer {
                to: recipient,
                amount: 0,
            },
        );

        let pending = wallet.find_pending_message(1).await.unwrap().unwrap();
        assert!(matches!(
            wallet.receive_pending_message(pending).await,
            Err(ExecutionFailureKind::TransactionBuildError(
                LeeError::InvalidProgramBehavior(InvalidProgramBehaviorError::NativeTransferFailed(
                    TransferError::UnauthorizedSender { account_id }
                ))
            )) if account_id == recipient
        ));

        // A message someone else wrote carries no grant, so marking the recipient changes nothing.
        let pending = wallet.find_pending_message(1).await.unwrap().unwrap();
        assert!(matches!(
            wallet
                .receive_pending_message_with(
                    pending,
                    vec![AccountIdentity::PrivateOwned(recipient).balance()],
                    &ProgramCatalog::default(),
                    None,
                    AsyncDelivery::default(),
                )
                .await,
            Err(ExecutionFailureKind::TransactionBuildError(
                LeeError::InvalidProgramBehavior(InvalidProgramBehaviorError::NativeTransferFailed(
                    TransferError::UnauthorizedSender { account_id }
                ))
            )) if account_id == recipient
        ));
        assert!(served.lock().unwrap().submitted.is_empty());
    }

    #[tokio::test]
    async fn a_rescan_discovers_a_private_pda_below_the_cursor_and_keeps_every_other_record() {
        let (mut wallet, home, _sequencer, _served, pda, pda_kind) =
            wallet_past_an_undiscovered_pda().await;
        let cache_path = home.path().join("storage.nullifiers");
        let cache = std::fs::read(&cache_path).unwrap();
        let mut expected = Storage::from_path(&wallet.storage_path, "password")
            .unwrap()
            .0;
        expected
            .key_chain_mut()
            .insert_private_account(pda, pda_kind, Account::funded(90))
            .unwrap();

        wallet.rescan_private_accounts().await.unwrap();

        assert_eq!(wallet.storage, expected);
        assert_eq!(
            Storage::from_path(&wallet.storage_path, "password")
                .unwrap()
                .0,
            expected
        );
        assert_eq!(std::fs::read(&cache_path).unwrap(), cache);
    }

    #[tokio::test]
    async fn an_incomplete_rescan_leaves_the_account_records_unchanged() {
        let (mut wallet, _home, _sequencer, served, ..) = wallet_past_an_undiscovered_pda().await;
        let recorded = Storage::from_path(&wallet.storage_path, "password")
            .unwrap()
            .0;
        let history = served.lock().unwrap().blocks.clone();

        for remaining in [[0, 2], [0, 1]] {
            served.lock().unwrap().blocks = remaining.map(|i| history[i].clone()).into();

            assert!(wallet.rescan_private_accounts().await.is_err());
            assert_eq!(wallet.storage, recorded);
            assert_eq!(
                Storage::from_path(&wallet.storage_path, "password")
                    .unwrap()
                    .0,
                recorded
            );
        }
    }

    /// Signs as `secret`'s account at rotation count 0 with its next leaf, spending it if `send`.
    fn signed_at_count_zero(
        wallet: &WalletCore<SequencerClient>,
        secret: &lee::signature::PublicAccountSecret,
        current: KeyType,
        send: bool,
    ) -> Result<Vec<u8>, ExecutionFailureKind> {
        let signer = account_manager::signer(secret, RotationCount(0), current, None);
        let (signers, leaves) = wallet.with_next_leaves(vec![signer])?;
        let auth_data = signers.first().unwrap().auth_data(&[0; 32]);
        if send {
            wallet.spend_leaves(&leaves)?;
        }
        Ok(auth_data)
    }

    fn account_at_count_zero(
        secret: &lee::signature::PublicAccountSecret,
        key_type: KeyType,
    ) -> AccountId {
        account_manager::signer(secret, RotationCount(0), key_type, None).account_id()
    }

    fn next_leaf(
        wallet: &WalletCore<SequencerClient>,
        account: AccountId,
        count: RotationCount,
    ) -> Result<u8, crate::storage::leaf_records::LeafError> {
        wallet.leaf_records().next_leaf(account, count)
    }

    #[tokio::test]
    async fn each_transaction_sent_at_a_count_takes_the_next_leaf() {
        let (wallet, home, _sequencer) = served_wallet(RpcModule::new(())).await;
        let secret = lee::signature::PublicAccountSecret::new([3; 32]);
        let account = account_at_count_zero(&secret, KeyType::Wots);

        let first = signed_at_count_zero(&wallet, &secret, KeyType::Wots, true).unwrap();
        let second = signed_at_count_zero(&wallet, &secret, KeyType::Wots, true).unwrap();
        assert_ne!(first, second);
        assert_eq!(next_leaf(&wallet, account, RotationCount(0)), Ok(2));

        // A signature that is never sent spends no leaf.
        signed_at_count_zero(&wallet, &secret, KeyType::Wots, false).unwrap();
        assert_eq!(next_leaf(&wallet, account, RotationCount(0)), Ok(2));

        let saved = LeafRecords::open(home.path().join("storage.leaves")).unwrap();
        assert_eq!(saved.next_leaf(account, RotationCount(0)), Ok(2));
    }

    #[tokio::test]
    async fn a_schnorr_signature_spends_no_leaf() {
        let (wallet, _home, _sequencer) = served_wallet(RpcModule::new(())).await;
        let secret = lee::signature::PublicAccountSecret::new([3; 32]);
        let account = account_at_count_zero(&secret, KeyType::Schnorr);

        signed_at_count_zero(&wallet, &secret, KeyType::Schnorr, true).unwrap();
        assert!(!wallet.leaf_records().sent_at(account, RotationCount(0)));
    }

    #[tokio::test]
    async fn a_second_send_at_a_count_goes_ahead_only_if_confirmed() {
        let (mut wallet, _home, _sequencer) = served_wallet(RpcModule::new(())).await;
        let secret = lee::signature::PublicAccountSecret::new([3; 32]);
        let signer = (
            account_at_count_zero(&secret, KeyType::Wots),
            RotationCount(0),
        );

        wallet.set_confirm_resend(|_| Ok(false));
        assert!(wallet.confirm_resends([signer]).is_ok());

        signed_at_count_zero(&wallet, &secret, KeyType::Wots, true).unwrap();
        assert!(matches!(
            wallet.confirm_resends([signer]),
            Err(ExecutionFailureKind::ResendDeclined)
        ));

        wallet.set_confirm_resend(|_| Ok(true));
        assert!(wallet.confirm_resends([signer]).is_ok());

        // A dry run sends nothing, so it asks nothing.
        wallet.set_confirm_resend(|_| Ok(false));
        wallet.set_dry_run(true);
        assert!(wallet.confirm_resends([signer]).is_ok());
    }

    #[tokio::test]
    async fn signing_stops_once_every_leaf_at_a_count_is_spent() {
        let (wallet, _home, _sequencer) = served_wallet(RpcModule::new(())).await;
        let secret = lee::signature::PublicAccountSecret::new([3; 32]);

        for _ in 0..lee::signature::WOTS_LEAVES {
            signed_at_count_zero(&wallet, &secret, KeyType::Wots, true).unwrap();
        }
        assert!(matches!(
            signed_at_count_zero(&wallet, &secret, KeyType::Wots, true),
            Err(ExecutionFailureKind::LeavesExhausted(_))
        ));
    }

    #[tokio::test]
    async fn only_a_foreign_account_on_a_wots_key_counts_down_and_only_at_its_current_count() {
        let on_wots = lee::signature::PublicAccountSecret::new([3; 32]);
        let on_schnorr = lee::signature::PublicAccountSecret::new([4; 32]);
        let stored = |secret: &lee::signature::PublicAccountSecret, key_type| {
            Account::default().with_actor_state(
                lee_core::signing_key::signature_program_id(),
                SignatureState {
                    key: lee::signature::key_state(secret, key_type, RotationCount(3)),
                    rotation_count: RotationCount(3),
                }
                .encode(),
            )
        };
        let views = HashMap::from([
            (
                lee::signature::public_account_id(&on_wots),
                stored(&on_wots, KeyType::Wots),
            ),
            (
                lee::signature::public_account_id(&on_schnorr),
                stored(&on_schnorr, KeyType::Schnorr),
            ),
        ]);
        let mut sequencer = RpcModule::new(views);
        sequencer
            .register_method("getAccountView", |params, views, _| {
                let mut params = params.sequence();
                let actor = params.next::<Actor>()?;
                let _finality = params.next::<Option<Finality>>()?;
                Ok::<_, ErrorObjectOwned>(views.get(&actor.account_id).cloned())
            })
            .unwrap();
        let (wallet, _home, _sequencer) = served_wallet(sequencer).await;

        for secret in [&on_wots, &on_schnorr] {
            wallet
                .mark_foreign_account(lee::signature::public_account_id(secret))
                .await
                .unwrap();
        }

        let leaves = lee::signature::WOTS_LEAVES;
        let wots_id = lee::signature::public_account_id(&on_wots);
        assert_eq!(
            next_leaf(&wallet, wots_id, RotationCount(3)),
            Ok(leaves - 1)
        );
        assert_eq!(next_leaf(&wallet, wots_id, RotationCount(4)), Ok(0));
        let schnorr_id = lee::signature::public_account_id(&on_schnorr);
        assert_eq!(next_leaf(&wallet, schnorr_id, RotationCount(3)), Ok(0));
    }

    #[tokio::test]
    async fn a_restored_private_account_counts_down_from_the_last_leaf() {
        let (mut wallet, _home, _sequencer) = served_wallet(RpcModule::new(())).await;
        let key_chain = key_protocol::key_management::KeyChain::new_os_random();
        let account_id = key_chain.regular_account_id();
        let account = Account::default().with_actor_state(
            lee_core::signing_key::signature_program_id(),
            SignatureState {
                key: lee::signature::private_key_state(
                    &lee_core::AuthorizationSecretKey([8; 32]),
                    KeyType::Wots,
                    RotationCount(5),
                ),
                rotation_count: RotationCount(5),
            }
            .encode(),
        );
        wallet
            .storage_mut()
            .key_chain_mut()
            .add_imported_private_account(key_chain, None, account);

        wallet.mark_foreign_private_account(account_id).unwrap();

        let leaves = lee::signature::WOTS_LEAVES;
        assert_eq!(
            next_leaf(&wallet, account_id, RotationCount(5)),
            Ok(leaves - 1)
        );
        assert_eq!(next_leaf(&wallet, account_id, RotationCount(6)), Ok(0));
    }

    fn unsigned_public(nonces: BTreeMap<AccountId, Nonce>) -> LeeTransaction {
        let to = Actor::native_balance(AccountId::new([9; 32]));
        LeeTransaction::Public(lee::PublicTransaction::new(
            lee::public_transaction::Message::new(
                to,
                vec![1, 2, 3],
                [(to, lee_core::execution_state::Authority::None)],
                nonces,
                None,
                Vec::new(),
            ),
            lee::public_transaction::WitnessSet::from_raw_parts(Vec::new()),
        ))
    }

    #[test]
    fn a_wots_signer_prices_609_bytes_of_auth_data() {
        let secret = lee::signature::PublicAccountSecret::new([3; 32]);
        let bytes = |key_type| {
            let signer = account_manager::signer(&secret, RotationCount(1), key_type, None);
            let tx = unsigned_public(BTreeMap::from([(signer.account_id(), Nonce(1))]));
            super::signed_wire_bytes(&tx, &[signer]).unwrap()
        };
        assert_eq!(
            bytes(KeyType::Wots) - bytes(KeyType::Schnorr),
            u64::try_from(size_of::<lee::signature::WotsAuthData>() - 96).unwrap()
        );
    }

    #[test]
    fn a_private_signer_adds_no_storage_gas() {
        // A private signer is in no public nonce: its signature stays in the proof's witness.
        let tx = unsigned_public(BTreeMap::new());
        assert_eq!(
            super::signed_wire_bytes(&tx, &[]).unwrap(),
            tx.charged_bytes().unwrap()
        );
    }
}
