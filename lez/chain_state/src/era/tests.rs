//! Chains that start in a past era: the current one, replayed through its library built from the
//! working tree. Expected states come from the same blocks applied as current ones.

use borsh::BorshDeserialize as _;
use common::test_utils::producer_account_for_testing;
use era_host::test_utils::{current_era_as_past, read_as_past};
use lee::{
    PublicAccountEvidence,
    signature::{PublicAccountSecret, initial_key},
};
use logos_blockchain_zone_sdk::core::mantle::ops::channel::MsgId;
use sequencer_genesis::{GenesisAction, GenesisSpec, genesis_block_and_state};
use sequencer_stake_core::ChannelParams;

use super::*;
use crate::{
    AcceptOutcome, ChainState, ChannelEntry,
    chain::tests::{NO_RELEASES, deposit, era_entry, msg, settled, state_bytes},
};

const CHANNEL_ID: [u8; 32] = [5; 32];

/// A chain at its start in the past era, whose states become this era's unchanged.
fn chain_in_past() -> ChainState {
    let library = current_era_as_past().get(CURRENT_ERA).unwrap();
    ChainState::new(library.open_pre_genesis(&CHANNEL_ID).unwrap()).with_eras(Eras::with_migration(
        current_era_as_past().clone(),
        |exported| V03State::try_from_slice(exported).map_err(|_err| MigrationError::NoPreviousEra),
    ))
}

fn past(block: &Block) -> EraBlock {
    read_as_past(borsh::to_vec(block).unwrap()).into()
}

/// Genesis and the state it leaves, with the test accounts and the test producer funded.
fn genesis() -> (Block, V03State) {
    let mut actions = sequencer_genesis::test_account_supplies();
    actions.push(GenesisAction::SupplyAccount {
        recipient: bridge_core::DepositRecipient::Identified(PublicAccountEvidence::Key(
            initial_key(&PublicAccountSecret::new([37; 32])),
        )),
        balance: 1,
    });
    let (block, state, _) = genesis_block_and_state(&GenesisSpec {
        channel_id: CHANNEL_ID,
        salt: [7; 32],
        channel_params: ChannelParams {
            minimum_sequencer_stake: system_accounts::DEFAULT_MINIMUM_SEQUENCER_STAKE,
            posting_timeframe: system_accounts::DEFAULT_SEQUENCER_POSTING_TIMEFRAME,
            posting_timeout: system_accounts::DEFAULT_SEQUENCER_POSTING_TIMEOUT,
            max_block_size: system_accounts::DEFAULT_MAX_BLOCK_SIZE,
            finality_depth: system_accounts::DEFAULT_FINALITY_DEPTH,
        },
        actions,
    });
    assert!(
        state
            .get_account_by_id_ref(producer_account_for_testing())
            .is_some(),
        "Fees credit the producer"
    );
    (block, state)
}

/// `state` after `block`, both of this era.
fn after(state: &V03State, block: &Block) -> V03State {
    let mut next = state.clone();
    crate::apply_block_to_state(block, &mut next).unwrap();
    next
}

/// `n` empty blocks on genesis, genesis first, each with the state after it.
fn chain_of(n: u64) -> Vec<(Block, V03State)> {
    let mut chain = vec![genesis()];
    for id in 2..=n {
        let (parent, state) = chain.last().unwrap();
        let block = settled(state, id, parent.header.hash, vec![]);
        let state = after(state, &block);
        chain.push((block, state));
    }
    chain
}

/// One view entry per block, the first `past_len` of them of the past era.
fn entries_for(blocks: &[(Block, V03State)], past_len: usize) -> Vec<ChannelEntry> {
    let mut parent = MsgId::root();
    blocks
        .iter()
        .zip(1_u8..)
        .map(|((block, _), n)| {
            let block = if usize::from(n) <= past_len {
                past(block)
            } else {
                block.clone().into()
            };
            let entry = era_entry(n, parent, Some(block));
            parent = entry.msg;
            entry
        })
        .collect()
}

fn finalize(chain: &mut ChainState, entry: &ChannelEntry) -> AcceptOutcome {
    chain
        .apply_finalized(entry.msg, entry.parent, entry.block.as_ref(), NO_RELEASES)
        .unwrap()
}

fn parked(outcome: AcceptOutcome) -> BlockIngestError {
    match outcome {
        AcceptOutcome::Parked(err) => err,
        AcceptOutcome::Applied(_)
        | AcceptOutcome::AlreadyApplied
        | AcceptOutcome::RetryableFailure(_) => panic!("The block parks"),
    }
}

fn head_id(chain: &ChainState) -> Option<u64> {
    chain.head_tip().map(|tip| tip.block_id)
}

/// A block on `parent` that mints `deposit`, with the state after it.
fn minting(deposit: &Deposit, (parent, state): &(Block, V03State)) -> (Block, V03State) {
    let mint =
        sequencer_bridge::deposit_mint(deposit.op_id, deposit.amount, &deposit.metadata).unwrap();
    let block = settled(
        state,
        parent.header.block_id.checked_add(1).unwrap(),
        parent.header.hash,
        vec![LeeTransaction::Public(mint)],
    );
    let state = after(state, &block);
    (block, state)
}

#[test]
fn a_chain_crosses_into_this_era_in_both_tiers() {
    let blocks = chain_of(4);
    let entries = entries_for(&blocks, 2);
    let mut chain = chain_in_past();
    assert_eq!(chain.finality_depth(), None);

    chain.apply_extension(entries[..2].to_vec());
    assert_eq!(head_id(&chain), Some(2));
    assert!(chain.head_state().is_none(), "the head is in the past era");

    chain.apply_extension(entries[2..].to_vec());
    assert_eq!(head_id(&chain), Some(4));
    assert_eq!(
        state_bytes(chain.head_state().unwrap()),
        state_bytes(&blocks[3].1)
    );
    let head_ids: Vec<_> = chain
        .head_blocks()
        .map(|block| block.header.block_id)
        .collect();
    assert_eq!(head_ids, [3, 4], "only blocks of this era");

    let applied = finalize(&mut chain, &entries[1]);
    assert!(matches!(applied, AcceptOutcome::Applied(events) if events.is_empty()));
    assert_eq!(chain.final_tip().unwrap().block_id, 2);
    assert!(chain.final_state().is_none());
    assert_eq!(
        chain.finality_depth(),
        Some(system_accounts::DEFAULT_FINALITY_DEPTH)
    );

    let crossed = finalize(&mut chain, &entries[2]);
    assert!(matches!(crossed, AcceptOutcome::Applied(events) if events.len() == 1));
    assert_eq!(
        state_bytes(chain.final_state().unwrap()),
        state_bytes(&blocks[2].1)
    );
    assert_eq!(head_id(&chain), Some(4));
    let newly_final: Vec<_> = chain
        .take_newly_final()
        .iter()
        .map(|block| (block.block_id(), block.as_current().is_some()))
        .collect();
    assert_eq!(newly_final, [(1, false), (2, false), (3, true)]);
}

#[test]
fn a_conflict_can_take_the_head_back_to_the_past_era() {
    let blocks = chain_of(3);
    let entries = entries_for(&blocks, 2);
    let mut chain = chain_in_past();
    chain.apply_extension(entries.clone());
    assert!(chain.head_state().is_some());

    chain.apply_conflict(entries[..2].to_vec());

    assert_eq!(head_id(&chain), Some(2));
    assert!(chain.head_state().is_none());
}

#[test]
fn a_past_era_block_does_not_follow_this_era() {
    let blocks = chain_of(3);
    let mut entries = entries_for(&blocks, 1);
    entries[2].block = Some(past(&blocks[2].0));
    let mut chain = chain_in_past();
    chain.apply_extension(entries.clone());
    assert_eq!(head_id(&chain), Some(2), "skipped in the view");

    let err = parked(finalize(&mut chain, &entries[2]));

    assert!(
        matches!(err, BlockIngestError::EraOutOfOrder { .. }),
        "{err}"
    );
    assert!(!err.blames_producer());
    assert_eq!(chain.final_tip().unwrap().block_id, 2);
}

#[test]
fn a_state_that_does_not_migrate_parks_the_first_block_of_this_era() {
    let blocks = chain_of(2);
    let entries = entries_for(&blocks, 1);
    // The first era's own migration, which has no era to migrate from.
    let mut chain = chain_in_past().with_eras(Eras::new(current_era_as_past().clone()));

    finalize(&mut chain, &entries[0]);
    let err = parked(finalize(&mut chain, &entries[1]));

    assert!(
        matches!(err, BlockIngestError::EraMigration { .. }),
        "{err}"
    );
    assert!(!err.blames_producer());
    assert_eq!(chain.final_tip().unwrap().block_id, 1);
}

#[test]
fn a_past_era_mint_is_judged_again_once_final() {
    let start = genesis();
    let pinned = deposit([7; 32], false, None);
    let blocks = [start.clone(), minting(&pinned.deposit, &start)];
    let mut entries = entries_for(&blocks, 2);
    entries[1].pinned_notes = pinned.notes.iter().copied().collect();
    let mut chain = chain_in_past();

    chain.apply_extension(entries.clone());
    assert_eq!(head_id(&chain), Some(1), "a deposit never seen on L1");
    chain.record_l1_deposits([pinned]);
    assert_eq!(head_id(&chain), Some(2), "a pinned deposit");

    // The pin backs the mint in the view only.
    let mut unfinal = chain_in_past();
    unfinal.record_l1_deposits([deposit([7; 32], false, None)]);
    unfinal.apply_extension(entries.clone());
    let err = parked(finalize(&mut unfinal, &entries[1]));
    assert!(
        matches!(&err, BlockIngestError::RefusedByPastEra { reason, .. }
            if reason.contains("mints deposit")),
        "{err}"
    );

    chain.record_l1_deposits([deposit([7; 32], true, None)]);
    let applied = finalize(&mut chain, &entries[1]);
    assert!(matches!(applied, AcceptOutcome::Applied(_)));
    assert!(!chain.knows_l1_deposit(&[7; 32]), "minted for good");
}

#[test]
fn a_deposit_this_era_cannot_mint_is_held_only_during_past_eras() {
    let unmintable = || crate::L1DepositRecord {
        deposit: Deposit {
            metadata: vec![0xff],
            ..deposit([8; 32], true, None).deposit
        },
        ..deposit([8; 32], true, None)
    };
    let entries = entries_for(&chain_of(2), 1);
    let mut chain = chain_in_past();
    chain.record_l1_deposits([unmintable(), deposit([9; 32], true, None)]);
    finalize(&mut chain, &entries[0]);
    assert!(chain.knows_l1_deposit(&[8; 32]));

    finalize(&mut chain, &entries[1]);
    assert!(!chain.knows_l1_deposit(&[8; 32]));
    assert!(chain.knows_l1_deposit(&[9; 32]));
    chain.record_l1_deposits([unmintable()]);
    assert!(!chain.knows_l1_deposit(&[8; 32]));
}

#[test]
fn a_held_past_era_block_is_not_final_before_genesis() {
    let entries = entries_for(&chain_of(2), 2);
    let mut chain = chain_in_past();
    chain.apply_extension(entries.clone());

    // Reported off the lineage, so the held genesis does not finalize first.
    let outcome = chain
        .apply_finalized_redelivery(msg(40), entries[1].block.as_ref(), NO_RELEASES)
        .unwrap();

    assert!(matches!(
        parked(outcome),
        BlockIngestError::UnexpectedBlockId { .. }
    ));
    assert!(chain.final_tip().is_none());
}

/// `chain` as its stored final state and view restore it.
fn restored(chain: &ChainState) -> ChainState {
    let final_state = match chain.final_era_state() {
        EraState::Current(state) => state.clone().into(),
        EraState::Past(state) => chain
            .eras()
            .import_state(state.era(), &state.export().unwrap())
            .unwrap(),
    };
    let mut restored =
        ChainState::from_final(final_state, chain.final_tip()).with_eras(chain.eras().clone());
    restored.restore_view(&chain.encode_view()).unwrap();
    restored
}

#[test]
fn a_chain_restored_in_a_past_era_continues_into_this_one() {
    let blocks = chain_of(4);
    let entries = entries_for(&blocks, 3);
    let mut chain = chain_in_past();
    chain.apply_extension(entries.clone());
    finalize(&mut chain, &entries[0]);

    let mut restored = restored(&chain);

    assert!(restored.final_state().is_none());
    assert_eq!(restored.encode_view(), chain.encode_view());
    assert_eq!(head_id(&restored), Some(4));
    assert_eq!(
        state_bytes(restored.head_state().unwrap()),
        state_bytes(&blocks[3].1)
    );
    finalize(&mut restored, &entries[3]);
    assert_eq!(
        state_bytes(restored.final_state().unwrap()),
        state_bytes(&blocks[3].1)
    );
}

#[test]
fn a_stale_past_era_block_stays_in_the_stored_view() {
    let blocks = chain_of(3);
    let mut entries = entries_for(&blocks, 1);
    entries[2].block = Some(past(&blocks[2].0));
    let mut chain = chain_in_past();
    chain.apply_extension(entries.clone());
    finalize(&mut chain, &entries[1]);

    let restored = restored(&chain);

    assert_eq!(restored.pin(), entries[2].msg);
    assert!(matches!(restored.view()[0].block, Some(EraBlock::Past(_))));
    assert_eq!(head_id(&restored), Some(2), "skipped as before");
}

#[test]
fn a_view_with_past_era_blocks_needs_their_library() {
    let entries = entries_for(&chain_of(1), 1);
    let mut chain = chain_in_past();
    chain.apply_extension(entries);

    let mut without_library = ChainState::new(V03State::default());
    let empty = without_library.encode_view();

    assert!(without_library.restore_view(&chain.encode_view()).is_err());
    assert_eq!(without_library.encode_view(), empty);
    let err = without_library
        .eras()
        .import_state(CURRENT_ERA, &[])
        .err()
        .unwrap();
    assert!(err.to_string().contains("not loaded"), "{err}");
}
