//! Proof for finding 20261229T110734-ca1809/8.
//!
//! Spec (Indexer flow / Block consumption): a failing inscription parks the
//! indexer, which "keeps its indexed tip frozen"; "a re-delivered block already
//! applied is skipped"; "A later block that chains onto the tip resumes
//! ingestion."
//!
//! A slot is re-read whole whenever a pass ends before the slot is complete
//! (a channel read error, a store error, a retry, or a restart before the
//! cursor is saved). On the re-read the failing inscription records the stall
//! again, but the block that resumed ingestion is now `AlreadyApplied`, and
//! that path does not clear the stall. The indexer is left reporting a stall
//! that was already resolved, with its tip on the block that resolved it.
//!
//! The real ingest loop, store and LEE execution run unchanged; only the
//! finalized-channel reader is replaced, because the real one needs a Bedrock
//! node.

include!("../../src/lib.rs");

use common::test_utils::produce_dummy_block;

/// Passes the scripted channel serves before it goes quiet.
const MAX_PASSES: usize = 10;
/// The one L1 slot that carries the scripted inscriptions.
const SLOT: u64 = 7;

// Shadows the `chain_state::zone_indexer` path `lib.rs` imports, so the ingest
// loop reads the scripted channel below. Everything else is the real crate.
mod chain_state {
    pub use ::chain_state::*;

    pub mod zone_indexer {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use logos_blockchain_zone_sdk::{
            UnverifiedEd25519PublicKey, ZoneBlock,
            core::mantle::ops::channel::{MsgId, inscribe::Inscription},
        };

        use crate::{Slot, ZoneMessage};

        /// Serves `data` as block inscriptions of slot `SLOT`, honouring the
        /// exclusive resume cursor the way the real reader does.
        pub struct ZoneIndexer<N> {
            pub data: Vec<Vec<u8>>,
            pub passes: AtomicUsize,
            _node: N,
        }

        impl<N> ZoneIndexer<N> {
            pub fn new(
                _: crate::config::ChannelId,
                node: N,
                _: std::num::NonZero<u64>,
            ) -> Self {
                Self {
                    data: Vec::new(),
                    passes: AtomicUsize::new(0),
                    _node: node,
                }
            }

            pub async fn next_messages(
                &self,
                cursor: Option<Slot>,
            ) -> anyhow::Result<impl futures::Stream<Item = anyhow::Result<(ZoneMessage, Slot)>>>
            {
                let slot = Slot::from(crate::SLOT);
                if self.passes.fetch_add(1, Ordering::SeqCst) >= crate::MAX_PASSES {
                    std::future::pending::<()>().await;
                }
                Ok(futures::stream::iter(
                    self.data
                        .clone()
                        .into_iter()
                        .filter(move |_| cursor < Some(slot))
                        .map(move |data| {
                            Ok((
                                ZoneMessage::Block(ZoneBlock {
                                    data: Inscription::new_unchecked(data),
                                    id: MsgId::root(),
                                    signer: UnverifiedEd25519PublicKey::from_bytes(&[0; 32])
                                        .expect("valid key"),
                                }),
                                slot,
                            ))
                        }),
                ))
            }
        }
    }
}

fn core_at(dir: &Path) -> IndexerCore {
    IndexerCore::open(
        IndexerConfig {
            consensus_info_polling_interval: std::time::Duration::from_millis(1),
            bedrock_config: config::ClientConfig {
                addr: "http://localhost:1".parse().expect("url"),
                auth: None,
            },
            channel_id: config::ChannelId::from([1; 32]),
            allow_chain_reset: false,
            backfill_batch_slots: config::default_backfill_batch_slots(),
            event_filter: config::EventFilterConfig::default(),
        },
        dir,
    )
    .expect("open core")
}

#[tokio::test]
async fn audit_8_rereading_a_slot_brings_back_a_stall_that_was_already_resolved() {
    let dir = tempfile::tempdir().expect("tempdir");
    let genesis = produce_dummy_block(1, None, vec![]);
    // Slot 7: an undecodable inscription, then the valid genesis block.
    let channel = vec![vec![0xff], borsh::to_vec(&genesis).expect("borsh")];

    // First run: the garbage parks, the genesis block resumes ingestion and
    // clears the stall. The run stops right there, before the slot is complete
    // and so before the cursor moves onto it.
    {
        let mut core = core_at(dir.path());
        Arc::get_mut(&mut core.zone_indexer).expect("sole owner").data = channel.clone();
        let mut stream = std::pin::pin!(core.subscribe_parse_block_stream());
        let indexed = stream.next().await.expect("a block").expect("ok");
        assert_eq!(indexed.header.hash, genesis.header.hash);
        assert!(
            core.store.get_stall_reason().expect("stall").is_none(),
            "the valid block resolved the stall"
        );
        assert_eq!(core.store.get_zone_cursor().expect("cursor"), None);
    }

    // Second run over the unchanged channel: slot 7 is re-read whole.
    let mut core = core_at(dir.path());
    Arc::get_mut(&mut core.zone_indexer).expect("sole owner").data = channel;
    {
        let mut stream = std::pin::pin!(core.subscribe_parse_block_stream());
        let _ = tokio::time::timeout(std::time::Duration::from_millis(1_000), stream.next()).await;
    }

    // The slot is consumed and the tip is the block that resolved the stall.
    assert_eq!(
        core.store.get_zone_cursor().expect("cursor"),
        Some(Slot::from(SLOT))
    );
    assert_eq!(core.store.get_last_block_id().expect("tip"), Some(1));

    let status = core.status();
    assert!(
        status.stall_reason.is_none() && status.sync.state != status::IndexerSyncState::Stalled,
        "the indexer is on the valid tip with nothing left to read, yet it reports {:?} with \
         stall {:?}",
        status.sync,
        status.stall_reason,
    );
}
