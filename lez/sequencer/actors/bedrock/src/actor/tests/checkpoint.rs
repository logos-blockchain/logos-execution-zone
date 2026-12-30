//! The stored checkpoint covers what the follower applied, no more, and holds every publish the
//! actor took, whenever the node stops.

use std::sync::{Arc, Mutex, atomic::Ordering};

use chain_state::timeout_node::TimeoutNode;
use logos_blockchain_zone_sdk::sequencer::channel_inscriptions;
use sequencer_storage_actor::{
    encoding::SingletonKey,
    mock::{MockStorageActor, StoredValues},
};

use super::{
    mock_node::{Chain, Entry, Item, MockNode, channel_key},
    *,
};
use crate::{
    actor::node::NodeBackend, protocol::InitializeChannelPublisher, storage::ZoneCheckpoint,
};

/// Longer than anything zone-sdk waits for before it reads on. The clock is paused, so it passes
/// once nothing is left to do.
const QUIET: Duration = Duration::from_secs(60);

/// Puts a node in place of the one the actor's URL names.
struct UseNode(MockNode);

impl Message<UseNode> for TestBedrockActor {
    type Reply = ();

    async fn handle(&mut self, UseNode(node): UseNode, _ctx: &mut Context<Self, Self::Reply>) {
        self.node = TimeoutNode::new(NodeBackend::Mock(node));
    }
}

/// What a follower has applied, which outlives it like a store.
#[derive(Default)]
struct Applied {
    items: Vec<Item>,
}

/// Applies updates. Like the executor, it follows the channel until `Ready`, then sets up the
/// publisher while it handles that.
#[derive(Actor)]
struct Follower {
    bedrock: ActorRef<TestBedrockActor>,
    applied: Arc<Mutex<Applied>>,
    /// Updates it still applies. It never answers for the one after.
    applies: usize,
    publishes: bool,
}

impl Message<ChannelEvent> for Follower {
    type Reply = std::result::Result<(), ChannelEventFailed>;

    async fn handle(
        &mut self,
        msg: ChannelEvent,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        match msg.event {
            ChannelEventKind::Update(update) => {
                let Some(applies) = self.applies.checked_sub(1) else {
                    return std::future::pending().await;
                };
                self.applies = applies;
                apply(&mut self.applied.lock().expect("not poisoned"), *update);
            }
            ChannelEventKind::Ready => {
                if !self.publishes {
                    self.bedrock
                        .ask(InitializeChannelPublisher {
                            channel_id: channel_id(),
                            channel_signing_key: channel_key(),
                            funding_pk: ZkPublicKey::zero(),
                            priority_fee_percent: 0,
                            resubmit_interval: Duration::from_secs(5),
                            stale_refund_slots: 0,
                        })
                        .await
                        .expect("zone-sdk gets ready again");
                    self.publishes = true;
                }
            }
            ChannelEventKind::Turn { .. } | ChannelEventKind::Config(_) => {}
        }
        Ok(())
    }
}

/// Final ops in the order they have on L1.
fn apply(applied: &mut Applied, update: ChannelUpdate) {
    let inscriptions = update.finalized.into_iter().map(|entry| {
        let item = Item::Inscription {
            slot: entry.final_slot.expect("it is final"),
            msg: entry.msg,
            parent: entry.parent,
        };
        ((entry.final_slot, entry.final_index), item)
    });
    let deposits = update.deposits.into_iter().map(|(at, deposit)| {
        let item = Item::Deposit {
            slot: at.slot,
            op_id: deposit.op_id,
            amount: deposit.amount,
        };
        ((Some(at.slot), Some(at.index)), item)
    });
    let mut items: Vec<_> = inscriptions.chain(deposits).collect();
    items.sort_by_key(|(at, _item)| *at);
    applied
        .items
        .extend(items.into_iter().map(|(_at, item)| item));
}

/// Runs the actor over `store`, with a follower applying up to `applies` updates, until there is
/// nothing left to do.
async fn start(
    node: MockNode,
    store: &StoredValues,
    applied: &Arc<Mutex<Applied>>,
    applies: usize,
) -> ActorRef<TestBedrockActor> {
    start_on(
        MockStorageActor::with_values(store.clone()),
        node,
        applied,
        applies,
    )
    .await
}

/// [`start`] on `storage`.
async fn start_on(
    storage: MockStorageActor,
    node: MockNode,
    applied: &Arc<Mutex<Applied>>,
    applies: usize,
) -> ActorRef<TestBedrockActor> {
    let bedrock = TestBedrockActor::spawn(Args {
        node_url: "http://127.0.0.1:1".parse().expect("a valid URL"),
        basic_auth: None,
        channel_id: channel_id(),
        backfill_batch_slots: NonZero::new(100).expect("not zero"),
        storage_ref: MockStorageActor::spawn(storage),
    });
    bedrock.ask(UseNode(node)).await.expect("the actor runs");
    let follower = Follower::spawn(Follower {
        bedrock: bedrock.clone(),
        applied: Arc::clone(applied),
        applies,
        publishes: false,
    });
    bedrock
        .ask(FollowChannel {
            channel_id: channel_id(),
            recipient: follower.reply_recipient(),
        })
        .await
        .expect("the channel is followed");
    tokio::time::sleep(QUIET).await;
    bedrock
}

/// Stops the actor where it is.
async fn kill(bedrock: ActorRef<TestBedrockActor>) {
    bedrock.kill();
    bedrock.wait_for_shutdown().await;
}

fn publish(parent: MsgId) -> PublishBlock {
    PublishBlock {
        channel_id: channel_id(),
        block: common::test_utils::produce_dummy_block(9, None, vec![]),
        withdrawals: Vec::new(),
        parent: Some(parent),
    }
}

fn channel_id() -> ChannelId {
    ChannelId::from([1; 32])
}

fn dummy_block(id: u64) -> Vec<u8> {
    let block = common::test_utils::produce_dummy_block(id, None, vec![]);
    borsh::to_vec(&block).expect("a block encodes")
}

/// An inscription, then several deposits a block.
fn chain() -> Chain {
    let inscription = Entry::Inscription(dummy_block(1));
    Chain::new(
        channel_id(),
        vec![
            (10, vec![Entry::Deposit(1), inscription]),
            (20, vec![Entry::Deposit(2), Entry::Deposit(3)]),
            (30, vec![Entry::Deposit(4)]),
            (31, Vec::new()),
            (50, vec![Entry::Deposit(5), Entry::Deposit(6)]),
            (51, Vec::new()),
        ],
    )
}

/// The inscriptions the stored checkpoint holds as pending.
fn pending(store: &StoredValues) -> Vec<MsgId> {
    let ZoneCheckpoint(checkpoint) = store
        .get(&SingletonKey)
        .expect("it decodes")
        .expect("one is stored");
    let txs = checkpoint.pending_txs.iter();
    txs.flat_map(|(_hash, tx)| channel_inscriptions(tx, channel_id()))
        .map(|inscription| inscription.this_msg)
        .collect()
}

/// The node of `chain` with all of it final.
fn grown(chain: &Chain) -> MockNode {
    chain.node(5, &[&[(6, 5)]])
}

/// The node stops as the follower gets each of its updates. What it had applied is not given
/// again, and the rest is, in order.
#[tokio::test(start_paused = true)]
async fn an_update_never_applied_is_given_again() {
    let chain = chain();
    for applies in 0..4 {
        let (store, applied) = (StoredValues::default(), Arc::default());
        let node = chain.node(1, &[&[(2, 1)], &[(4, 3), (6, 5)]]);
        kill(start(node, &store, &applied, applies).await).await;
        kill(start(grown(&chain), &store, &applied, usize::MAX).await).await;
        assert_eq!(
            applied.lock().unwrap().items,
            chain.items,
            "after {applies}"
        );
    }
}

/// A publish the next start would not know of is refused, and never reaches Bedrock.
#[tokio::test(start_paused = true)]
async fn a_publish_that_can_not_be_stored_is_not_posted() {
    let chain = chain();
    let (store, applied) = (StoredValues::default(), Arc::default());
    let mut storage = MockStorageActor::with_values(store);
    storage.fail_stores::<ZoneCheckpoint>();
    let node = grown(&chain);
    let posted = Arc::clone(&node.posted);
    let bedrock = start_on(storage, node, &applied, usize::MAX).await;

    let refused = bedrock.ask(publish(chain.last_msg)).await;
    assert!(
        matches!(
            refused,
            Err(SendError::HandlerError(Error::StorageRequestFailed(_)))
        ),
        "got {refused:?}"
    );
    tokio::time::timeout(QUIET, bedrock.wait_for_shutdown())
        .await
        .expect("the actor stops");
    assert!(posted.lock().unwrap().is_empty());
}

/// The node stops before Bedrock took a publish. The next start posts it.
#[tokio::test(start_paused = true)]
async fn a_publish_outlives_a_restart() {
    let chain = chain();
    let (store, applied) = (StoredValues::default(), Arc::default());
    let refusing = grown(&chain);
    refusing.refuses_posts.store(true, Ordering::Relaxed);
    let bedrock = start(refusing, &store, &applied, usize::MAX).await;
    let outcome = bedrock
        .ask(publish(chain.last_msg))
        .await
        .expect("the publish is taken");
    kill(bedrock).await;
    assert_eq!(pending(&store), vec![outcome.this_msg]);

    let node = grown(&chain);
    let posted = Arc::clone(&node.posted);
    kill(start(node, &store, &applied, usize::MAX).await).await;
    let posted = posted.lock().unwrap();
    let mut inscriptions = posted
        .iter()
        .flat_map(|tx| channel_inscriptions(tx, channel_id()));
    assert!(inscriptions.any(|inscription| inscription.this_msg == outcome.this_msg));
    assert_eq!(applied.lock().unwrap().items, chain.items);
}
