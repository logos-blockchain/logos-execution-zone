use chain_state::ChainMismatch;
use kameo::error::{Infallible, SendError};
use lee_core::BlockId;
use sequencer_actors_common::{ErasedMessage, SendErrorExt as _};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(
        "Sequencer store diverges from the Bedrock channel ({0}). \
         Delete the sequencer storage directory or point at the correct channel."
    )]
    StoreAndChannelDivergence(ChainMismatch),

    #[error("Invalid sequencer key")]
    InvalidSequencerKey,

    #[error("Invalid genesis configuration")]
    InvalidGenesisConfig(#[source] anyhow::Error),

    #[error("Channel {0} does not exist, and creating it needs a `genesis` config")]
    MissingGenesisConfig(crate::protocol::ChannelId),

    #[error(
        "Channel {0} is configured but holds no blocks, so there is nothing to join and it \
         cannot be created anew"
    )]
    ChannelWithoutBlocks(crate::protocol::ChannelId),

    #[error("This node cannot run on this channel")]
    UnsupportedChannelParams(#[source] anyhow::Error),

    #[error("Failed to load the Bedrock funding public key")]
    FundingKeyUnavailable(#[source] anyhow::Error),

    #[error("Failed to reconstruct block {block_id} while bootstrapping")]
    BlockReconstructionFailed {
        block_id: BlockId,
        #[source]
        source: chain_state::ingest_error::BlockIngestError,
    },

    #[error(
        "sequencer_stake config account is absent or undecodable; \
         this chain's state is not one this sequencer can operate on"
    )]
    SequencerStakeConfigNotFound,

    #[error("The sequencer is not online, wait until bootstrap completes")]
    NotOnline,

    #[error("The mempool is full")]
    MempoolIsFull,

    #[error(
        "The transaction does not raise the tip per gas enough over the pending one it would evict"
    )]
    MempoolUnderpriced,

    #[error("The transaction's nonces order it both before and after a pending transaction")]
    MempoolNonceCycle,

    #[error(
        "Only the sequencer builds system injections: bridge deposits, system upgrades, slashes \
         and stake releases"
    )]
    SystemInjectionNotSequencer,

    #[error("Transaction too large: size {size}, max {max}")]
    TransactionTooLarge { size: u64, max: u64 },

    #[error("Failed to start the sequencer")]
    SequencerStartFailed(#[source] anyhow::Error),

    #[error("Storage inconsistency detected: {0}")]
    StorageInconsistency(String),

    #[error("Storage request failed")]
    StorageRequestFailed(#[source] SendError<ErasedMessage, sequencer_storage_actor::error::Error>),

    #[error("The Bedrock actor of the channel failed to start")]
    BedrockActorStartFailed,

    #[error("Bedrock request failed")]
    BedrockRequestFailed(#[source] BedrockRequestError),

    #[error("Slasher request failed")]
    SlasherRequestFailed(#[source] SendError<ErasedMessage, sequencer_slasher_actor::error::Error>),

    #[error("Failed to read the system_upgrader proposals")]
    SystemProposalsUnavailable(#[source] anyhow::Error),

    #[error("Refused the system_upgrader approval: {0:#}")]
    SystemApprovalRefused(#[source] anyhow::Error),

    #[error("Incorrect fee")]
    IncorrectFee(#[source] anyhow::Error),

    /// The transaction is malformed, so it is invalid whatever the head.
    #[error("Invalid transaction")]
    InvalidTransaction(#[source] lee::error::LeeError),

    /// Against this node's head, a signer's nonce is below its account's, or a signer at its
    /// account's nonce fails authentication.
    #[error("Refused against the head state")]
    RefusedAtHead(#[source] lee::error::LeeError),

    /// A private transaction's commitment, nullifier or recovery binding is already in this
    /// node's head: checked first, before its fee and proof.
    #[error("Already seen at the head state")]
    AlreadySeen(#[source] lee::error::LeeError),

    /// A signer ahead of its account's nonce has no pending transaction before it in this node's
    /// mempool, or fails against the key that transaction commits it to.
    #[error("Not authenticated against a pending transaction")]
    PendingAuthentication(#[source] lee::error::LeeError),

    /// A slot the transaction claims is already pending, or a signer's account is at its limit.
    #[error("Refused by the mempool")]
    PendingSlot(#[source] anyhow::Error),

    /// A privacy-preserving transaction's reserve the head fee outgrew: priced again off a fresh
    /// quote, it may pass.
    #[error(
        "Privacy-preserving fee reserve {reserve} is below the {required} required at the head"
    )]
    PrivateFeeBelowHead { required: u128, reserve: u128 },

    /// Queried more events than quota alloves.
    #[error(
        "Max event query quota exceeded, allowed: {allowed}, spent: {spent}, stopping quereing at {stopped_at}"
    )]
    MaxEventQuotaExceeded {
        allowed: usize,
        spent: usize,
        stopped_at: u64,
    },
}

#[derive(Debug, thiserror::Error)]
#[error(transparent)]
pub enum BedrockRequestError {
    WithError(SendError<ErasedMessage, sequencer_bedrock_actor::error::Error>),
    Infallible(SendError<ErasedMessage, Infallible>),
}

impl Error {
    pub fn from_infallible_bedrock_error<M>(err: SendError<M, Infallible>) -> Self {
        Self::BedrockRequestFailed(BedrockRequestError::Infallible(err.erase_message()))
    }

    /// Whether the transaction can **never** be valid, whatever the node's head: fee and mempool
    /// refusals depend on the head, and may pass elsewhere or later.
    ///
    /// Gossip neither forwards nor rechecks a definitive refusal.
    #[must_use]
    pub const fn is_definitive(&self) -> bool {
        matches!(
            self,
            Self::InvalidTransaction(_) | Self::SystemInjectionNotSequencer
        )
    }

    /// Whether the head refused it (a replay, a stale nonce, a failing signer): a peer neither
    /// forwards it nor is penalized for it, since another node's head may accept it.
    #[must_use]
    pub const fn is_refused_at_head(&self) -> bool {
        matches!(self, Self::AlreadySeen(_) | Self::RefusedAtHead(_))
    }
}

impl<M> From<SendError<M, sequencer_storage_actor::error::Error>> for Error {
    fn from(err: SendError<M, sequencer_storage_actor::error::Error>) -> Self {
        Self::StorageRequestFailed(err.erase_message())
    }
}

impl<M> From<SendError<M, sequencer_slasher_actor::error::Error>> for Error {
    fn from(err: SendError<M, sequencer_slasher_actor::error::Error>) -> Self {
        Self::SlasherRequestFailed(err.erase_message())
    }
}

impl<M> From<SendError<M, sequencer_bedrock_actor::error::Error>> for Error {
    fn from(err: SendError<M, sequencer_bedrock_actor::error::Error>) -> Self {
        Self::BedrockRequestFailed(BedrockRequestError::WithError(err.erase_message()))
    }
}
