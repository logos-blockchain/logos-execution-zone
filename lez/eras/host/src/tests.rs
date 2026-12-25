use std::fs;

use common::{block::Block, test_utils::produce_dummy_block};
use era_core::{CURRENT_ERA, EraId, PastEra};
use sequencer_genesis::{GenesisSpec, genesis_block_and_state};
use sequencer_stake_core::ChannelParams;

use super::*;
use crate::test_utils::{CURRENT_ERA_AS_PAST, install_current_era_library};

const CHANNEL_ID: [u8; 32] = [5; 32];

fn genesis() -> (Block, Vec<u8>) {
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
        actions: Vec::new(),
    });
    (block, borsh::to_vec(&state).unwrap())
}

fn read(library: &dyn EraLibrary, block: &Block) -> PastBlock {
    library.read_block(borsh::to_vec(block).unwrap()).unwrap()
}

fn on(tip: Option<Tip>, block: &PastBlock) -> ApplyInput {
    ApplyInput {
        tip,
        block: block.bytes().to_vec(),
        deposits: Vec::new(),
        finally_absent_keys: Some(Vec::new()),
    }
}

/// Load failures, then a replay, in one test so the library is built once.
#[test]
fn the_current_era_replays_through_its_library() {
    let dir = tempfile::tempdir().unwrap();
    install_current_era_library(dir.path());

    let other_era = PastEra {
        id: EraId(CURRENT_ERA.0 + 1),
        ..CURRENT_ERA_AS_PAST
    };
    fs::copy(
        dir.path().join(CURRENT_ERA_AS_PAST.library_file_name()),
        dir.path().join(other_era.library_file_name()),
    )
    .unwrap();
    assert!(matches!(
        PastEras::load(dir.path(), &[other_era]).err(),
        Some(LoadError::Mismatch { found_era, .. }) if found_era == CURRENT_ERA
    ));

    let eras = PastEras::load(dir.path(), &[CURRENT_ERA_AS_PAST]).unwrap();
    assert!(eras.get(other_era.id).is_none());
    let library = eras.get(CURRENT_ERA).unwrap();

    let (genesis, after_genesis) = genesis();
    let first = read(library, &genesis);
    assert_eq!(first.summary().hash, genesis.header.hash.0);
    let mut state = library.open_pre_genesis(&CHANNEL_ID).unwrap();
    assert_eq!(state.summary().unwrap().finality_depth, None);
    let pre_genesis = state.clone();

    state.apply_block(&on(None, &first)).unwrap();
    assert_eq!(state.export().unwrap(), after_genesis);
    assert_eq!(
        state.summary().unwrap().finality_depth,
        Some(system_accounts::DEFAULT_FINALITY_DEPTH)
    );
    assert_ne!(pre_genesis.export().unwrap(), after_genesis);

    let imported = library.import_state(&after_genesis).unwrap();
    assert_eq!(imported.export().unwrap(), after_genesis);
    assert!(library.import_state(&[1, 2, 3]).is_err());

    let far_block =
        produce_dummy_block(first.tip().block_id + 2, Some(genesis.header.hash), vec![]);
    let err = state
        .apply_block(&on(Some(first.tip()), &read(library, &far_block)))
        .unwrap_err();
    assert!(err.message.contains("Unexpected block id"), "{err}");
    assert!(!err.is_retryable);
    assert_eq!(state.export().unwrap(), after_genesis);

    assert!(library.read_block(vec![1, 2, 3]).is_err());
    assert!(library.migrate_from_previous(&after_genesis).is_err());
}

#[test]
fn a_missing_library_says_how_to_get_it() {
    let dir = tempfile::tempdir().unwrap();
    let err = PastEras::load(dir.path(), &[CURRENT_ERA_AS_PAST])
        .err()
        .unwrap();
    assert_eq!(
        err.to_string(),
        format!(
            "era {CURRENT_ERA} library not found in {}: rebuild the sequencer from source \
             (`cargo build`), or run `era_builder {CURRENT_ERA}` and pass `--eras-dir`",
            dir.path().display()
        )
    );
}

#[test]
fn a_file_that_is_no_library_does_not_load() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join(CURRENT_ERA_AS_PAST.library_file_name()),
        b"no library",
    )
    .unwrap();
    assert!(matches!(
        PastEras::load(dir.path(), &[CURRENT_ERA_AS_PAST]).err(),
        Some(LoadError::Open { .. })
    ));
}
