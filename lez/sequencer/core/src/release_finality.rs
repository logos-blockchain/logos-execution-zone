//! Which full stake releases a block may hold: those whose removal config Bedrock reports final.

use std::{collections::BTreeSet, time::Duration};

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
    /// The `finally_absent_keys` of every held entry the chain finalizes because an entry of
    /// `finalized` chains on it, by message.
    pub held_finally_absent_keys: Vec<(MsgId, BTreeSet<SequencerKey>)>,
}

/// The removal finality depth genesis set in `state`, `None` before genesis.
#[must_use]
pub fn finality_depth(state: &lee::V03State) -> Option<u64> {
    crate::committee_discovery::channel_params(state).map(|params| params.finality_depth)
}

/// The keys `block`, landed at `at`, may release in full, read again until a read succeeds.
///
/// Updates wait only for a block L1 decides on, so missing evidence holds no other one up.
pub(crate) async fn finally_absent_keys<B: BedrockActorTrait>(
    bedrock_pool_ref: &ActorRef<ShardingPoolActor<B, ChannelId>>,
    channel_id: ChannelId,
    at: L1Position,
    block: &Block,
    depth: Option<u64>,
) -> BTreeSet<SequencerKey> {
    loop {
        if let Some(absent_keys) =
            read_finally_absent_keys(bedrock_pool_ref, channel_id, at, block, depth).await
        {
            return absent_keys;
        }
        tokio::time::sleep(RETRY_INTERVAL).await;
    }
}

/// [`finally_absent_keys`] in one read, `None` when it fails.
async fn read_finally_absent_keys<B: BedrockActorTrait>(
    bedrock_pool_ref: &ActorRef<ShardingPoolActor<B, ChannelId>>,
    channel_id: ChannelId,
    at: L1Position,
    block: &Block,
    depth: Option<u64>,
) -> Option<BTreeSet<SequencerKey>> {
    let keys = full_stake_releases::finalize_unstake_keys(block);
    let Some(depth) = depth.filter(|_| !keys.is_empty()) else {
        return Some(BTreeSet::new());
    };
    let request = FilterFinallyAbsent {
        channel_id,
        at,
        keys,
        depth,
    };
    bedrock_pool_ref
        .ask(request)
        .await
        .inspect_err(|err| {
            warn!(
                block_id = block.header.block_id,
                error = %err,
                "Failed to read whether the block's stake releases are final"
            );
        })
        .ok()
}

/// `finalized` and `view` judged, with the held entries they finalize judged from final blocks.
///
/// `prepare` makes the changes to the chain that come before its entries.
pub async fn judged_update<B: BedrockActorTrait>(
    bedrock_pool_ref: &ActorRef<ShardingPoolActor<B, ChannelId>>,
    channel_id: ChannelId,
    chain: &Mutex<ChainState>,
    prepare: impl FnOnce(&mut ChainState),
    finalized: &[ChannelEntry],
    view: &ViewChange,
) -> JudgedUpdate {
    let mut judged = JudgedUpdate {
        finalized: finalized.to_vec(),
        view: view.clone(),
        held_finally_absent_keys: Vec::new(),
    };
    // The outcome of an entry depends on those before it, so they are applied to a copy as they are
    // judged.
    let mut chain = {
        let chain = chain.lock().await;
        let entries = finalized.iter().chain(view_entries(view));
        if !entries.chain(chain.view()).any(releases_a_stake) {
            return judged;
        }
        chain.clone()
    };
    prepare(&mut chain);
    for entry in &mut judged.finalized {
        let held = judge_finalized(bedrock_pool_ref, channel_id, &mut chain, entry).await;
        judged.held_finally_absent_keys.extend(held);
    }
    judge_view_on(bedrock_pool_ref, channel_id, chain, &mut judged.view).await;
    judged
}

/// Sets `finally_absent_keys` on a finalized `entry` about to be applied to `chain`, and returns
/// those of the held entries it finalizes, by message.
pub async fn judge_finalized_entry<B: BedrockActorTrait>(
    bedrock_pool_ref: &ActorRef<ShardingPoolActor<B, ChannelId>>,
    channel_id: ChannelId,
    chain: &ChainState,
    entry: &mut ChannelEntry,
) -> Vec<(MsgId, BTreeSet<SequencerKey>)> {
    if !std::iter::once(&*entry)
        .chain(chain.view())
        .any(releases_a_stake)
    {
        return Vec::new();
    }
    judge_finalized(bedrock_pool_ref, channel_id, &mut chain.clone(), entry).await
}

/// Sets `finally_absent_keys` on each block of `view`, about to be applied to `chain`.
pub async fn judge_view<B: BedrockActorTrait>(
    bedrock_pool_ref: &ActorRef<ShardingPoolActor<B, ChannelId>>,
    channel_id: ChannelId,
    chain: &ChainState,
    view: &mut ViewChange,
) {
    if view_entries(view).iter().any(releases_a_stake) {
        judge_view_on(bedrock_pool_ref, channel_id, chain.clone(), view).await;
    }
}

/// Judges `entry` and the held entries it finalizes, applying each to `chain`.
async fn judge_finalized<B: BedrockActorTrait>(
    bedrock_pool_ref: &ActorRef<ShardingPoolActor<B, ChannelId>>,
    channel_id: ChannelId,
    chain: &mut ChainState,
    entry: &mut ChannelEntry,
) -> Vec<(MsgId, BTreeSet<SequencerKey>)> {
    let mut held_finally_absent_keys = Vec::new();
    for held in chain.held_lineage(entry.parent).into_iter().rev() {
        let at = entry
            .final_slot
            .map_or(L1Position::Msg(held.msg), |descendant_slot| {
                L1Position::FinalAncestor {
                    inscribed: held.inscribed(),
                    descendant_slot,
                }
            });
        // The chain finalizes it where the entry chained on it is.
        let mut held = ChannelEntry {
            final_slot: entry.final_slot,
            final_index: entry.final_index,
            ..held
        };
        judge_and_finalize(bedrock_pool_ref, channel_id, chain, at, &mut held).await;
        held_finally_absent_keys.push((held.msg, held.finally_absent_keys));
    }
    let at = entry
        .final_slot
        .map_or(L1Position::Msg(entry.msg), |slot| L1Position::Final {
            inscribed: entry.inscribed(),
            slot,
        });
    judge_and_finalize(bedrock_pool_ref, channel_id, chain, at, entry).await;
    held_finally_absent_keys
}

/// Sets `finally_absent_keys` on `entry`, at `at`, and applies it to `chain`.
async fn judge_and_finalize<B: BedrockActorTrait>(
    bedrock_pool_ref: &ActorRef<ShardingPoolActor<B, ChannelId>>,
    channel_id: ChannelId,
    chain: &mut ChainState,
    at: L1Position,
    entry: &mut ChannelEntry,
) {
    entry.finally_absent_keys = match &entry.block {
        Some(block)
            if chain.finalizing_depends_on_releases(
                entry,
                &full_stake_releases::finalize_unstake_keys(block),
            ) =>
        {
            let depth = finality_depth(chain.final_state());
            finally_absent_keys(bedrock_pool_ref, channel_id, at, block, depth).await
        }
        _ => BTreeSet::new(),
    };
    chain.apply_finalized_at(
        entry.msg,
        entry.parent,
        entry.block.as_ref(),
        &entry.finally_absent_keys,
        entry.final_order(),
    );
}

/// Judges the entries of `view`, applying each to `chain`.
async fn judge_view_on<B: BedrockActorTrait>(
    bedrock_pool_ref: &ActorRef<ShardingPoolActor<B, ChannelId>>,
    channel_id: ChannelId,
    mut chain: ChainState,
    view: &mut ViewChange,
) {
    let entries = match view {
        ViewChange::Extension(entries) => entries,
        ViewChange::Conflict { canonical, .. } => {
            chain.apply_conflict(Vec::new());
            canonical
        }
    };
    let depth = finality_depth(chain.final_state());
    for entry in entries {
        let at = L1Position::Msg(entry.msg);
        entry.finally_absent_keys = match &entry.block {
            Some(block)
                if chain.viewing_depends_on_releases(
                    entry,
                    &full_stake_releases::finalize_unstake_keys(block),
                ) =>
            {
                finally_absent_keys(bedrock_pool_ref, channel_id, at, block, depth).await
            }
            // A later deposit or parent may let the head have the block, so it is judged now too,
            // but not waited for. Without evidence it may release nothing.
            Some(block) => read_finally_absent_keys(bedrock_pool_ref, channel_id, at, block, depth)
                .await
                .unwrap_or_default(),
            None => BTreeSet::new(),
        };
        chain.apply_extension(vec![entry.clone()]);
    }
}

fn view_entries(view: &ViewChange) -> &[ChannelEntry] {
    let (ViewChange::Extension(entries)
    | ViewChange::Conflict {
        canonical: entries, ..
    }) = view;
    entries
}

fn releases_a_stake(entry: &ChannelEntry) -> bool {
    entry
        .block
        .as_ref()
        .is_some_and(|block| !full_stake_releases::finalize_unstake_keys(block).is_empty())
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
