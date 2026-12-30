//! A node serving a scripted chain, for tests that run zone-sdk inside the actor.

use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    num::NonZero,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU8, Ordering},
    },
};

use ark_bn254::Fr;
use async_trait::async_trait;
use futures::{Stream, StreamExt as _, stream};
use logos_blockchain_zone_sdk::{
    adapter::{BoxStream, Node},
    binary_codec::bincode::DeserializeOp as _,
    common_http_client::{ApiHeader, CryptarchiaInfo, EraTiming, PhaseTag, State},
    core::{
        era::ForkDigest,
        events::{DepositNote, Event as ChainEvent, TxEvent, TxEventPayload},
        header::ContentId,
        mantle::{
            SignedOps,
            ledger::{BoundedInputs, NoteId, verification_mode::StandardMode},
            ops::{
                Op, OpId as _, OpProof,
                channel::{
                    ChannelId, MsgId, UnverifiedChannelKeys,
                    deposit::{DepositOp, Metadata},
                    inscribe::{Inscription, InscriptionOp},
                },
            },
            traits::Hashable as _,
            transactions::{MantleTxBuilder, OpProofs, states::Unverified},
        },
        proofs::leader_proof::Groth16LeaderProof,
    },
    key_management_system_service::keys::{Ed25519Key, ZkPublicKey, ZkSignature},
    node_types::{
        ApiBlock, BlockInfo, ChainServiceInfo, ChannelState, Error, Events, HeaderId,
        LimitsResponseBody, ProcessedBlockEvent, Slot, TimeInfo, WalletFundRequestBody,
        WalletFundResponseBody,
    },
};

type Tx = SignedOps<Unverified, StandardMode>;

const FORK_DIGEST: ForkDigest = ForkDigest::new([0x11; 32]);

pub fn header_id(id: u8) -> HeaderId {
    let mut bytes = [0; 32];
    bytes[0] = id;
    HeaderId::from(bytes)
}

/// The key of the only sequencer of the channel.
pub fn channel_key() -> Ed25519Key {
    Ed25519Key::from_bytes(&[7; 32])
}

/// What a block of a [`MockNode`] holds for the channel, a tx for each entry.
#[derive(Clone)]
pub enum Entry {
    Deposit(u64),
    Inscription(Vec<u8>),
}

/// An [`Entry`] by what a consumer is told of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Item {
    Deposit {
        slot: u64,
        op_id: [u8; 32],
        amount: u64,
    },
    Inscription {
        slot: u64,
        msg: MsgId,
        parent: MsgId,
    },
}

/// Blocks each on the one before, with ids from 1.
#[derive(Clone)]
pub struct Chain {
    pub blocks: Vec<ApiBlock>,
    pub events: HashMap<HeaderId, Events>,
    pub items: Vec<Item>,
    pub last_msg: MsgId,
}

impl Chain {
    /// A chain of blocks at a slot, with entries of `channel_id`.
    pub fn new(channel_id: ChannelId, blocks: Vec<(u64, Vec<Entry>)>) -> Self {
        let mut chain = Self {
            blocks: Vec::new(),
            events: HashMap::new(),
            items: Vec::new(),
            last_msg: MsgId::root(),
        };
        for ((slot, entries), id) in blocks.into_iter().zip(1_u8..) {
            let mut events = Events::new();
            let mut transactions = Vec::new();
            for entry in entries {
                transactions.push(match entry {
                    Entry::Deposit(amount) => {
                        let note = NoteId::from(Fr::from(amount));
                        let deposit = DepositOp {
                            channel_id,
                            inputs: BoundedInputs::from(note).into(),
                            metadata: Metadata::new_unchecked(vec![id]),
                        };
                        let tx = signed(
                            Op::ChannelDeposit(deposit.clone()),
                            OpProof::ZkSig(ZkSignature::from_bytes(&[0; 128]).expect("128 bytes")),
                        );
                        let notes = vec![DepositNote {
                            note_id: NoteId::from(Fr::from(amount.wrapping_add(1000))),
                            value: amount,
                            pk: ZkPublicKey::zero(),
                        }];
                        events.extend(Events::from(ChainEvent::Tx(TxEvent::new(
                            tx.hash(),
                            deposit.op_id(),
                            TxEventPayload::Deposit {
                                channel_id,
                                amount,
                                metadata: deposit.metadata.clone(),
                                notes: notes.try_into().expect("one note fits"),
                            },
                        ))));
                        chain.items.push(Item::Deposit {
                            slot,
                            op_id: deposit.op_id(),
                            amount,
                        });
                        tx
                    }
                    Entry::Inscription(data) => {
                        let inscription = InscriptionOp {
                            channel_id,
                            inscription: Inscription::new_unchecked(data),
                            parent: chain.last_msg,
                            signer: channel_key().public_key().into_unverified(),
                        };
                        chain.items.push(Item::Inscription {
                            slot,
                            msg: inscription.id(),
                            parent: chain.last_msg,
                        });
                        chain.last_msg = inscription.id();
                        inscription_tx(inscription)
                    }
                });
            }
            chain.events.insert(header_id(id), events);
            chain.blocks.push(ApiBlock {
                header: ApiHeader {
                    id: header_id(id),
                    parent_block: header_id(id.saturating_sub(1)),
                    slot: slot.into(),
                    body_root: ContentId::from([0; 32]),
                    proof_of_leadership: Groth16LeaderProof::genesis(),
                },
                uncle_headers: Vec::new(),
                transactions,
            });
        }
        chain
    }

    fn block(&self, id: u8) -> &ApiBlock {
        self.blocks
            .get(usize::from(id.saturating_sub(1)))
            .expect("the chain has the block")
    }

    /// A node of this chain with its LIB at `lib`. Each of `streams` is a connection serving
    /// blocks with the LIB they come with; all but the last then end.
    pub fn node(&self, lib: u8, streams: &[&[(u8, u8)]]) -> MockNode {
        let streams = streams
            .iter()
            .map(|events| {
                events
                    .iter()
                    .map(|&(id, block_lib)| {
                        let block = self.block(id);
                        let event = ProcessedBlockEvent {
                            block: block.clone(),
                            tip: block.header.id,
                            tip_slot: block.header.slot,
                            lib: header_id(block_lib),
                            lib_slot: self.block(block_lib).header.slot,
                        };
                        (block_lib, event)
                    })
                    .collect()
            })
            .collect();
        MockNode {
            chain: Arc::new(self.clone()),
            lib: Arc::new(AtomicU8::new(lib)),
            channel: Some(ChannelState {
                accredited_keys: UnverifiedChannelKeys::from(
                    channel_key().public_key().into_unverified(),
                )
                .into(),
                configuration_threshold: 1,
                tip_message: self.last_msg,
                config_tip_hash: MsgId::root(),
                tip_slot: Slot::from(0),
                tip_sequencer: 0,
                tip_sequencer_starting_slot: Slot::from(0),
                posting_timeframe: 0_u32.into(),
                posting_timeout: 0_u32.into(),
                transfer_threshold: 1,
            }),
            streams: Arc::new(Mutex::new(streams)),
            posted: Arc::default(),
            refuses_posts: Arc::default(),
        }
    }
}

fn signed(op: Op, proof: OpProof) -> Tx {
    let ops = MantleTxBuilder::new()
        .extend_ops([op])
        .expect("the op fits")
        .build(FORK_DIGEST)
        .expect("the tx builds");
    SignedOps::from_parts(ops, OpProofs::from([proof])).expect("one proof for the op")
}

/// `inscription` alone in a tx.
pub fn inscription_tx(inscription: InscriptionOp) -> Tx {
    let proof = OpProof::Ed25519Sig(channel_key().sign_payload(&[0; 32]));
    signed(Op::ChannelInscribe(inscription), proof)
}

/// What a connection serves: blocks, each with the LIB it comes with.
type Served = Vec<(u8, ProcessedBlockEvent)>;

#[derive(Clone)]
pub struct MockNode {
    pub chain: Arc<Chain>,
    /// Moves with the blocks served.
    pub lib: Arc<AtomicU8>,
    pub channel: Option<ChannelState>,
    pub streams: Arc<Mutex<VecDeque<Served>>>,
    /// Every tx posted, refused ones too.
    pub posted: Arc<Mutex<Vec<Tx>>>,
    pub refuses_posts: Arc<AtomicBool>,
}

impl MockNode {
    fn lib_header(&self) -> &ApiHeader {
        &self.chain.block(self.lib.load(Ordering::Relaxed)).header
    }

    fn serve(&self, events: Served) -> impl Stream<Item = ProcessedBlockEvent> + Send + 'static {
        let node_lib = Arc::clone(&self.lib);
        stream::iter(events).map(move |(lib, event)| {
            node_lib.fetch_max(lib, Ordering::Relaxed);
            event
        })
    }
}

#[async_trait]
impl Node for MockNode {
    async fn consensus_info(&self) -> Result<ChainServiceInfo, Error> {
        let lib = self.lib_header();
        Ok(ChainServiceInfo {
            cryptarchia_info: CryptarchiaInfo {
                lib: lib.id,
                lib_slot: lib.slot,
                tip: lib.id,
                slot: lib.slot,
                height: 0,
                state: State::Online,
            },
            phase: PhaseTag::Following,
        })
    }

    async fn time_info(&self) -> Result<TimeInfo, Error> {
        Ok(TimeInfo {
            genesis_time: std::time::SystemTime::UNIX_EPOCH.into(),
            current_slot: 0,
            current_epoch: 0,
            era_timings: BTreeMap::from([(
                0,
                EraTiming {
                    slot_duration: std::time::Duration::from_secs(1),
                    slots_per_epoch: NonZero::new(1000).expect("not zero"),
                },
            )]),
        })
    }

    async fn limits(&self) -> Result<LimitsResponseBody, Error> {
        Ok(LimitsResponseBody {
            slot: 0,
            max_transactions: u16::MAX,
            max_transactions_size: u32::MAX,
            max_op_data_size: u32::MAX,
        })
    }

    async fn channel_state(&self, _channel_id: ChannelId) -> Result<Option<ChannelState>, Error> {
        Ok(self.channel.clone())
    }

    async fn block_stream(&self) -> Result<BoxStream<ProcessedBlockEvent>, Error> {
        let mut streams = self.streams.lock().expect("not poisoned");
        if streams.len() > 1 {
            let events = streams.pop_front().expect("more than one");
            return Ok(Box::pin(self.serve(events)));
        }
        let events = streams.front().cloned().unwrap_or_default();
        Ok(Box::pin(self.serve(events).chain(stream::pending())))
    }

    async fn lib_stream(&self) -> Result<BoxStream<BlockInfo>, Error> {
        Ok(Box::pin(stream::pending()))
    }

    async fn block(&self, id: HeaderId) -> Result<Option<ApiBlock>, Error> {
        let mut blocks = self.chain.blocks.iter();
        Ok(blocks.find(|block| block.header.id == id).cloned())
    }

    async fn block_events(&self, id: HeaderId) -> Result<Option<Events>, Error> {
        Ok(self.chain.events.get(&id).cloned())
    }

    async fn immutable_blocks(
        &self,
        slot_from: Slot,
        slot_to: Slot,
    ) -> Result<Vec<ApiBlock>, Error> {
        let blocks = self.chain.blocks.iter();
        Ok(blocks
            .filter(|block| (slot_from..=slot_to).contains(&block.header.slot))
            .cloned()
            .collect())
    }

    async fn post_transaction(&self, tx: Tx) -> Result<(), Error> {
        self.posted.lock().expect("not poisoned").push(tx);
        if self.refuses_posts.load(Ordering::Relaxed) {
            return Err(Error::Client("refused".to_owned()));
        }
        Ok(())
    }

    async fn fund_tx(
        &self,
        request: WalletFundRequestBody,
    ) -> Result<WalletFundResponseBody, Error> {
        Ok(WalletFundResponseBody {
            tip: self.lib_header().id,
            funded_tx: request
                .tx_builder
                .build(FORK_DIGEST)
                .expect("the tx builds"),
            transfer_proof: None,
        })
    }
}
