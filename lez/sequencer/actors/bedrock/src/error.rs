use kameo::error::SendError;
use sequencer_actors_common::{ErasedMessage, SendErrorExt as _};

use crate::protocol::{MsgId, Slot};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("The follower failed to handle a channel event")]
    ChannelEventDeliveryFailed(#[source] anyhow::Error),

    #[error(
        "Stored checkpoint has channel activity but the channel does not exist on the \
         connected chain; the channel was wiped or the node points at a different chain. \
         Refusing to resume onto a foreign channel."
    )]
    CheckpointChannelMissing,

    #[error("Checkpoint (de-)serialization failed")]
    CheckpointSerializationFailed(#[from] logos_blockchain_zone_sdk::binary_codec::bincode::Error),

    #[error("Zone-sdk readiness channel closed before becoming ready")]
    ReadinessChannelClosed,

    #[error("Storage request failed")]
    StorageRequestFailed(
        #[source] kameo::error::SendError<ErasedMessage, sequencer_storage_actor::error::Error>,
    ),

    #[error("Node request failed")]
    NodeRequestFailed(#[source] anyhow::Error),

    #[error("Invalid node URL: {0}")]
    InvalidNodeUrl(String),

    #[error("The node holds no final block at slot {0}")]
    FinalBlockMissing(u64),

    #[error("The node's final blocks in slots {from}..={to} do not form one chain")]
    FinalRangeInconsistent { from: u64, to: u64 },

    #[error("The node holds no block {0}")]
    BlockMissing(logos_blockchain_zone_sdk::node_types::HeaderId),

    #[error("The node's block {0} is not what its id commits to, or not above its parent")]
    BlockInvalid(logos_blockchain_zone_sdk::node_types::HeaderId),

    #[error("Block {0} is not on the chain under the node's LIB")]
    BlockNotFinal(logos_blockchain_zone_sdk::node_types::HeaderId),

    #[error("Slot {0} is not final on the node yet")]
    SlotNotFinal(u64),

    #[error("The final block at slot {slot} does not hold inscription {msg:?}")]
    InscriptionNotInSlot { msg: MsgId, slot: u64 },

    #[error("Inscription {0:?} carries another block on L1 than the one to judge")]
    InscriptionMismatch(MsgId),

    #[error("No final block at or under slot {descendant_slot} holds inscription {msg:?}")]
    FinalInscriptionMissing { msg: MsgId, descendant_slot: u64 },

    #[error("Reading L1 for a stake release verdict ran out of time")]
    VerdictTimedOut,

    #[error("Failed to fetch zone messages from blocks {from:?}..={to:?}")]
    ChannelReadFailed {
        from: Slot,
        to: Slot,
        #[source]
        cause: anyhow::Error,
    },

    #[error("Channel publisher is not initialized, send `InitializeChannelPublisher` first")]
    ChannelPublisherIsNotInitialized,

    #[error("Channel is followed already")]
    ChannelAlreadyFollowed,

    #[error("Creating the channel requires our own key first; creation gives the turn to index 0")]
    ChannelCreationRequiresOurKey,

    #[error("Block encoding failed")]
    BlockEncodingFailed(#[source] std::io::Error),

    #[error("Inscription exceeds maximum allowed size")]
    InscriptionTooLarge,

    #[error("Invalid channel config")]
    InvalidChannelConfig(#[source] anyhow::Error),

    #[error("Invalid channel key list")]
    InvalidChannelKeyList(#[source] anyhow::Error),

    #[error("Failed to assemble channel multi-sig proof")]
    ChannelMultiSigProofAssemblyFailed(#[source] anyhow::Error),

    #[error("Transaction assemble failed")]
    TransactionAssembleFailed(
        #[from] logos_blockchain_zone_sdk::core::mantle::transactions::tx_list::signed_ops::Error,
    ),

    #[error("Too many operation proofs")]
    TooManyOperationProofs(#[source] anyhow::Error),

    #[error("Failed to submit signed transaction")]
    SubmitSignedTransactionFailed(#[source] anyhow::Error),

    #[error("Failed to publish atomic withdraw transaction")]
    PublishAtomicWithdrawFailed(#[source] anyhow::Error),

    // TODO: Not a technical limitation, but rather a complexity of dealing with zone sdk
    #[error("Cannot publish block on parent with withdrawals")]
    CannotPublishBlockOnParentWithWithdrawals,

    #[error("Deposited note {0:?} is not a channel note on the current branch")]
    DepositNoteNotOnBranch(logos_blockchain_zone_sdk::core::mantle::NoteId),

    #[error("Failed to assemble the deposit pin transfer")]
    DepositPinAssemblyFailed(#[source] anyhow::Error),

    #[error("The channel moved by an update the follower has not applied yet")]
    ChannelMoved,

    #[error("Zone-sdk error")]
    ZoneSdkError(#[from] logos_blockchain_zone_sdk::sequencer::Error),
}

impl<M> From<SendError<M, sequencer_storage_actor::error::Error>> for Error {
    fn from(err: SendError<M, sequencer_storage_actor::error::Error>) -> Self {
        Self::StorageRequestFailed(err.erase_message())
    }
}
