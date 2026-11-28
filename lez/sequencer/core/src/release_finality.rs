//! Which full stake releases a block may hold: those whose removal config Bedrock reports final.

use std::{
    collections::{BTreeSet, HashSet},
    time::Duration,
};

use chain_state::{ChainState, ChannelEntry, full_stake_releases};
use common::block::Block;
use kameo::actor::ActorRef;
use sequencer_bedrock_actor::{
    BedrockActorTrait,
    protocol::{ChannelId, FilterFinallyAbsent, L1Position, MsgId, ViewChange},
};
use sequencer_stake_core::SequencerKey;
use sharding_pool_actor::ShardingPoolActor;
use tokio::sync::Mutex;
use tracing::warn;

/// Pause between attempts at reading a verdict.
const RETRY_INTERVAL: Duration = Duration::from_secs(1);

/// A channel update's entries with their `finally_absent_keys` filled in.
pub struct JudgedUpdate {
    pub finalized: Vec<ChannelEntry>,
    pub view: ViewChange,
    /// The `finally_absent_keys` of every held entry the chain may finalize with this update, by
    /// message.
    pub held_finally_absent_keys: Vec<(MsgId, BTreeSet<SequencerKey>)>,
}

/// The removal finality depth genesis set in `state`, `None` before genesis.
#[must_use]
pub fn finality_depth(state: &lee::V03State) -> Option<u64> {
    crate::committee_discovery::channel_params(state).map(|params| params.finality_depth)
}

/// The keys `block`, landed at `at`, may release in full, read again until a read succeeds.
pub async fn finally_absent_keys<B: BedrockActorTrait>(
    bedrock_pool_ref: &ActorRef<ShardingPoolActor<B, ChannelId>>,
    channel_id: ChannelId,
    at: L1Position,
    block: &Block,
    depth: Option<u64>,
) -> BTreeSet<SequencerKey> {
    let keys = full_stake_releases::finalize_unstake_keys(block);
    let Some(depth) = depth.filter(|_| !keys.is_empty()) else {
        return BTreeSet::new();
    };
    loop {
        let request = FilterFinallyAbsent {
            channel_id,
            at,
            keys: keys.clone(),
            depth,
        };
        match bedrock_pool_ref.ask(request).await {
            Ok(absent_keys) => return absent_keys,
            Err(err) => {
                warn!(
                    block_id = block.header.block_id,
                    error = %err,
                    "Failed to read whether the block's stake releases are final, retrying"
                );
                tokio::time::sleep(RETRY_INTERVAL).await;
            }
        }
    }
}

/// `finalized` and `view` judged, with the held entries they finalize judged from final blocks.
pub async fn judged_update<B: BedrockActorTrait>(
    bedrock_pool_ref: &ActorRef<ShardingPoolActor<B, ChannelId>>,
    channel_id: ChannelId,
    chain: &Mutex<ChainState>,
    finalized: &[ChannelEntry],
    view: &ViewChange,
) -> JudgedUpdate {
    let (depth, held_entries) = {
        let chain = chain.lock().await;
        (
            finality_depth(chain.final_state()),
            held_entries_finalized_with(&chain, finalized),
        )
    };
    let mut finalized = finalized.to_vec();
    judge_entries(bedrock_pool_ref, channel_id, &mut finalized, depth).await;
    let mut view = view.clone();
    judge_view(bedrock_pool_ref, channel_id, &mut view, depth).await;
    let mut held_finally_absent_keys: Vec<_> = finalized
        .iter()
        .map(|entry| (entry.msg, entry.finally_absent_keys.clone()))
        .collect();
    held_finally_absent_keys
        .extend(judge_held_entries(bedrock_pool_ref, channel_id, held_entries, depth).await);
    JudgedUpdate {
        finalized,
        view,
        held_finally_absent_keys,
    }
}

/// Sets `finally_absent_keys` on each block of `view`.
pub async fn judge_view<B: BedrockActorTrait>(
    bedrock_pool_ref: &ActorRef<ShardingPoolActor<B, ChannelId>>,
    channel_id: ChannelId,
    view: &mut ViewChange,
    depth: Option<u64>,
) {
    let (ViewChange::Extension(entries)
    | ViewChange::Conflict {
        canonical: entries, ..
    }) = view;
    judge_entries(bedrock_pool_ref, channel_id, entries, depth).await;
}

/// Sets `finally_absent_keys` on each block of `entries`, judged where its report places it.
async fn judge_entries<B: BedrockActorTrait>(
    bedrock_pool_ref: &ActorRef<ShardingPoolActor<B, ChannelId>>,
    channel_id: ChannelId,
    entries: &mut [ChannelEntry],
    depth: Option<u64>,
) {
    for entry in entries {
        if let Some(block) = &entry.block {
            entry.finally_absent_keys = finally_absent_keys(
                bedrock_pool_ref,
                channel_id,
                l1_position(entry),
                block,
                depth,
            )
            .await;
        }
    }
}

/// The `finally_absent_keys` of `held` entries, each judged at its position.
pub async fn judge_held_entries<B: BedrockActorTrait>(
    bedrock_pool_ref: &ActorRef<ShardingPoolActor<B, ChannelId>>,
    channel_id: ChannelId,
    held: Vec<(ChannelEntry, L1Position)>,
    depth: Option<u64>,
) -> Vec<(MsgId, BTreeSet<SequencerKey>)> {
    let mut keys = Vec::new();
    for (entry, at) in held {
        if let Some(block) = &entry.block {
            keys.push((
                entry.msg,
                finally_absent_keys(bedrock_pool_ref, channel_id, at, block, depth).await,
            ));
        }
    }
    keys
}

/// Where `entry` sits on L1, as far as its report says.
fn l1_position(entry: &ChannelEntry) -> L1Position {
    entry
        .final_slot
        .map_or(L1Position::Msg(entry.msg), L1Position::FinalSlot)
}

/// The held entries the chain finalizes along with `finalized` because one chains on them, each
/// with where it sits on L1.
#[must_use]
pub fn held_entries_finalized_with(
    chain: &ChainState,
    finalized: &[ChannelEntry],
) -> Vec<(ChannelEntry, L1Position)> {
    let finalized_msgs: HashSet<MsgId> = finalized.iter().map(|entry| entry.msg).collect();
    let mut seen = HashSet::new();
    finalized
        .iter()
        .flat_map(|entry| {
            chain
                .held_lineage(entry.parent)
                .into_iter()
                .take_while(|held| !finalized_msgs.contains(&held.msg))
                .map(move |held| {
                    let at = entry.final_slot.map_or(L1Position::Msg(held.msg), |slot| {
                        L1Position::FinalAncestor {
                            msg: held.msg,
                            descendant_slot: slot,
                        }
                    });
                    (held, at)
                })
        })
        .filter(|(held, _)| seen.insert(held.msg))
        .collect()
}

/// The fully pending keys a block built now may release, judged `2 * depth - 1` blocks under the
/// tip.
pub async fn producible_releases<B: BedrockActorTrait>(
    bedrock_pool_ref: &ActorRef<ShardingPoolActor<B, ChannelId>>,
    channel_id: ChannelId,
    state: &lee::V03State,
) -> BTreeSet<SequencerKey> {
    let keys = full_stake_releases::fully_pending_keys(&full_stake_releases::stake_entries(state));
    let Some(depth) = finality_depth(state).filter(|_| !keys.is_empty()) else {
        return BTreeSet::new();
    };
    let depth = depth.saturating_mul(2).saturating_sub(1);
    bedrock_pool_ref
        .ask(FilterFinallyAbsent {
            channel_id,
            at: L1Position::Unknown,
            keys,
            depth,
        })
        .await
        .unwrap_or_else(|err| {
            warn!(error = %err, "Releasing no full stake this block");
            BTreeSet::new()
        })
}
