//! Startup recovery of pending channel entries.

use std::collections::{BTreeSet, HashMap, HashSet};

use anyhow::Result;
use chain_state::{ChainState, ChannelEntry, note_key};
use kameo::actor::ActorRef;
use sequencer_bedrock_actor::{
    BedrockActorTrait,
    protocol::{ChannelId, Ed25519PublicKey, L1Position, MsgId, PendingBlock},
};
use sequencer_storage_actor::protocol::WriteBatch;
use sharding_pool_actor::ShardingPoolActor;
use tracing::warn;

use crate::{
    record_published_block, release_finality,
    storage::{
        CoreStorage,
        blocks::{StoredChain, chain_writes},
    },
};

/// The entries chained from `pin`, nearest first, up to a fork.
#[must_use]
pub fn pending_lineage(pin: MsgId, pending: Vec<PendingBlock>) -> Vec<PendingBlock> {
    let mut seen = HashSet::new();
    let mut children: HashMap<MsgId, Vec<PendingBlock>> = HashMap::new();
    for entry in pending {
        if seen.insert(entry.outcome.this_msg) {
            children
                .entry(entry.outcome.parent)
                .or_default()
                .push(entry);
        }
    }
    let mut walked = HashSet::from([pin]);
    let mut lineage = Vec::new();
    let mut next = pin;
    while let Some(mut entries) = children.remove(&next) {
        let (Some(entry), true) = (entries.pop(), entries.is_empty()) else {
            warn!(parent = %next, "Pending entries fork, recovering only up to the fork");
            break;
        };
        if !walked.insert(entry.outcome.this_msg) {
            break;
        }
        next = entry.outcome.this_msg;
        lineage.push(entry);
    }
    lineage
}

/// Records the entries chained on the pin, judged as a peer judges them; only `own_key`'s count
/// as ours.
pub async fn recover_pending_blocks<S: CoreStorage, B: BedrockActorTrait>(
    chain: &mut ChainState,
    storage_ref: &ActorRef<S>,
    bedrock_pool_ref: &ActorRef<ShardingPoolActor<B, ChannelId>>,
    channel_id: ChannelId,
    own_key: &Ed25519PublicKey,
    pending: Vec<PendingBlock>,
) -> Result<()> {
    let depth = release_finality::finality_depth(chain.final_state());
    for PendingBlock {
        block,
        outcome,
        signer,
    } in pending_lineage(chain.pin(), pending)
    {
        let finally_absent_keys = match &block {
            Some(block) => {
                release_finality::finally_absent_keys(
                    bedrock_pool_ref,
                    channel_id,
                    L1Position::Msg(outcome.this_msg),
                    block,
                    depth,
                )
                .await
            }
            None => BTreeSet::new(),
        };
        match block {
            Some(block) if signer.as_ref() == Some(own_key) => {
                record_published_block(chain, storage_ref, outcome, block, finally_absent_keys)
                    .await?;
            }
            block => {
                let stored = StoredChain::of(chain);
                chain.apply_extension(vec![ChannelEntry {
                    msg: outcome.this_msg,
                    parent: outcome.parent,
                    block,
                    finally_absent_keys,
                    final_slot: None,
                    final_index: None,
                    pinned_notes: outcome.pinned_notes.iter().map(note_key).collect(),
                }]);
                storage_ref
                    .ask(WriteBatch(chain_writes(&stored, chain, &[], Vec::new())))
                    .await?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use sequencer_bedrock_actor::protocol::PublishOutcome;

    use super::*;

    fn msg(n: u8) -> MsgId {
        MsgId::from([n; 32])
    }

    fn pending(n: u8, parent: u8) -> PendingBlock {
        PendingBlock {
            block: None,
            outcome: PublishOutcome {
                this_msg: msg(n),
                parent: msg(parent),
                released_notes: Vec::new(),
                pinned_notes: Vec::new(),
            },
            signer: None,
        }
    }

    fn walked(pin: u8, entries: Vec<PendingBlock>) -> Vec<MsgId> {
        pending_lineage(msg(pin), entries)
            .iter()
            .map(|entry| entry.outcome.this_msg)
            .collect()
    }

    #[test]
    fn the_walk_orders_entries_handed_child_first() {
        assert_eq!(
            walked(0, vec![pending(3, 2), pending(2, 1), pending(1, 0)]),
            [msg(1), msg(2), msg(3)]
        );
    }

    #[test]
    fn the_walk_stops_at_a_gap() {
        assert_eq!(
            walked(0, vec![pending(1, 0), pending(3, 2), pending(4, 3)]),
            [msg(1)]
        );
    }

    #[test]
    fn the_walk_stops_at_a_fork() {
        assert_eq!(
            walked(
                0,
                vec![pending(1, 0), pending(2, 1), pending(5, 1), pending(3, 2)]
            ),
            [msg(1)]
        );
    }

    #[test]
    fn the_walk_ends_on_a_cycle() {
        assert_eq!(
            walked(0, vec![pending(1, 0), pending(2, 1), pending(0, 2)]),
            [msg(1), msg(2)]
        );
    }

    #[test]
    fn the_walk_ignores_a_repeated_entry() {
        assert_eq!(
            walked(0, vec![pending(1, 0), pending(1, 0), pending(2, 1)]),
            [msg(1), msg(2)]
        );
    }
}
