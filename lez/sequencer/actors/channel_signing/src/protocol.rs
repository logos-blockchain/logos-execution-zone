use std::num::NonZero;

use kameo::Reply;
use logos_blockchain_zone_sdk::{
    binary_codec::canonical::{BinaryDecodeExt as _, BinaryEncode as _},
    core::{
        events::DepositNote,
        mantle::{
            ops::channel::{ChannelKeyIndex, MsgId},
            traits::MantleTx as _,
            transactions::{Ops, TxDecodeContext},
        },
        proofs::channel_multi_sig_proof::{IndexedSignature, IndexedSignatures},
    },
    key_management_system_service::keys::{Ed25519PublicKey, Ed25519Signature},
};

/// Tags the message shapes on the wire. A draft is a whole transaction, in
/// the layout of its era: with its fork digest, or without one in a legacy
/// era. A signature is worthless without the transaction it was signed over,
/// so it carries that transaction's hash.
const DRAFT: u8 = 0;
const SIGNATURE: u8 = 1;
const LEGACY_DRAFT: u8 = 2;

/// The channel config this node wants installed next.
///
/// Every accredited node derives the same target from the same finalized
/// state, which is what lets a peer judge someone else's draft without
/// trusting it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigTarget {
    /// The committee to install, in the order the op will carry it.
    pub keys: Vec<Ed25519PublicKey>,
    /// The config tip the op chains on. A draft dies when this moves.
    pub parent: MsgId,
    pub posting_timeframe: u32,
    pub posting_timeout: u32,
    /// Signatures the *next* config will have to carry, not this one.
    pub configuration_threshold: NonZero<u16>,
    pub transfer_threshold: NonZero<u16>,
}

/// What this node last saw of the live channel, plus the committee it should
/// have. Recomputed every turn, so a stale view is corrected rather than kept.
#[derive(Clone, Debug)]
pub struct ChannelView {
    /// Live accredited keys in index order; a signature names its index here.
    pub live_keys: Vec<Ed25519PublicKey>,
    /// Signatures the live channel demands of the next config op.
    pub required_signatures: u16,
    /// Signatures the live channel demands of a channel transfer.
    pub transfer_signatures: u16,
    /// The config to install, or `None` when live already matches.
    pub target: Option<ConfigTarget>,
}

/// Asks what this turn owes the channel config. Only the turn holder proposes,
/// so only the turn holder sends this.
pub struct Propose;

/// What this turn owes the channel config, in answer to [`Propose`].
#[derive(Reply)]
pub enum Action {
    /// Nothing to do, or waiting on peers.
    Idle,
    /// No draft covers the target yet. Fund one and hand it back as
    /// [`FundedTx`]; funding needs a node round trip the actor cannot make.
    Build(Box<ConfigTarget>),
    /// Enough signatures are in. Submit the draft with these.
    Submit(Box<Submission>),
}

/// The signatures that complete a funded draft.
pub struct Submission {
    /// The draft they were signed over.
    pub tx_hash: [u8; 32],
    /// Exactly the threshold.
    pub signatures: IndexedSignatures,
}

/// A draft zone-sdk funded for the target the actor asked to build.
pub struct FundedTx {
    pub target: Box<ConfigTarget>,
    pub tx: Box<Ops>,
    /// The accredited keys zone-sdk will index the signatures against.
    pub accredited_keys: Vec<Ed25519PublicKey>,
    /// The signatures zone-sdk expects the draft to carry.
    pub signing_threshold: u16,
}

/// A funded config or pin transaction on the wire, for whoever receives it
/// to check and sign.
#[derive(Clone, Debug)]
pub struct Draft {
    pub tx: Box<Ops>,
}

/// One accredited key's signature over a draft's transaction hash, carrying
/// the index that names the key in the live list.
#[derive(Clone, Debug)]
pub struct Signature {
    /// The draft signed. Signatures are worthless against any other.
    pub tx_hash: [u8; 32],
    pub signature: IndexedSignature,
}

/// Where this node publishes its own drafts and signatures; unset until
/// gossip is up, or when it is off.
pub struct SetPublisher(pub tokio::sync::mpsc::Sender<Wire>);

/// The draft has the signatures it needs; submit it. A config carries no
/// inscription, so this waits for no turn.
pub struct SubmitConfig(pub Box<Submission>);

/// Where this node sends a draft that is ready to go out. Weak, because the
/// holder of the draft owns this actor.
pub struct SetSubmitter(pub kameo::actor::WeakRecipient<SubmitConfig>);

/// Drops the draft this node holds, for a core that has given up on it.
pub struct Reset;

/// Collects signatures over a funded pin, starting with this node's own, and
/// answers with exactly the live transfer threshold in index order, or `None`
/// when this node cannot sign.
pub struct SignPin(pub Box<Ops>);

/// The deposit op ids a block inscription mints, or `None` when it is not a
/// block.
pub type BlockDeposits = fn(&[u8]) -> Option<Vec<[u8; 32]>>;

/// A deposit seen on L1, whose notes a peer's pin may re-create.
#[derive(Clone, Debug)]
pub struct ObservedDeposit {
    pub op_id: [u8; 32],
    pub notes: Vec<DepositNote>,
}

/// Deposits seen on L1 since the last of these.
pub struct ObservedDeposits(pub Vec<ObservedDeposit>);

/// Op ids of deposits minted in final blocks. A pin lands only on the channel
/// tip, which holds their mints already, so no valid pin carries them.
pub struct FinalMints(pub Vec<[u8; 32]>);

/// The two message shapes the channel-config topic carries, either way.
#[derive(Clone, Debug)]
pub enum Wire {
    Draft(Draft),
    Signature(Signature),
}

impl Wire {
    /// Encodes for gossip. The payload types are Bedrock's own, so they use
    /// Bedrock's codec rather than the borsh the zone's transactions use.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let (tag, payload): (u8, Vec<u8>) = match self {
            Self::Draft(draft) => {
                let tag = if draft.tx.fork_digest().is_some() {
                    DRAFT
                } else {
                    LEGACY_DRAFT
                };
                (tag, draft.tx.encode().into_vec())
            }
            Self::Signature(signature) => {
                let mut bytes = signature.tx_hash.to_vec();
                bytes.extend_from_slice(&signature.signature.signature.encode());
                bytes.extend_from_slice(&signature.signature.channel_key_index.encode());
                (SIGNATURE, bytes)
            }
        };
        let mut bytes = Vec::with_capacity(payload.len().saturating_add(1));
        bytes.push(tag);
        bytes.extend_from_slice(&payload);

        bytes
    }

    /// Decodes a gossiped message. `None` for anything this build does not
    /// recognise, which a peer running a later one may well send.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let (tag, payload) = bytes.split_first()?;
        match *tag {
            DRAFT => Self::decode_draft(payload, TxDecodeContext::UNBOUNDED),
            LEGACY_DRAFT => Self::decode_draft(payload, TxDecodeContext::UNBOUNDED_LEGACY),
            SIGNATURE => {
                let (tx_hash, rest) = payload.split_at_checked(32)?;
                let (rest, signature) = Ed25519Signature::decode(rest).ok()?;

                Some(Self::Signature(Signature {
                    tx_hash: tx_hash.try_into().ok()?,
                    signature: IndexedSignature::new(
                        ChannelKeyIndex::decode_all(rest).ok()?,
                        signature,
                    ),
                }))
            }
            _ => None,
        }
    }

    /// A draft is only signed once it matches this node's own target, so no
    /// op data bound is enforced here beyond the codec's own.
    fn decode_draft(payload: &[u8], context: TxDecodeContext) -> Option<Self> {
        let tx =
            <Ops as logos_blockchain_zone_sdk::binary_codec::canonical::BinaryDecode>::decode_all(
                payload, &context,
            )
            .ok()?;

        Some(Self::Draft(Draft { tx: Box::new(tx) }))
    }
}
