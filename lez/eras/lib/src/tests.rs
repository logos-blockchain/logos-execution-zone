//! The library's calls, made the way a node makes them, against the same code run directly.

use std::collections::{BTreeMap, BTreeSet};

use block_execution::{BlockIngestError, Tip, apply_judged_block_to_state, validate_against_tip};
use common::{
    HashType,
    block::Block,
    test_utils::{produce_dummy_block, producer_seed},
    transaction::LeeTransaction,
};
use era_core::{
    CURRENT_ERA,
    abi::{
        ABI_VERSION,
        stable::{Buf, Slice},
        v1::{self, State, Status},
    },
};
use lee::{
    AccountId, Actor, Authority, PublicTransaction, V03State,
    public_transaction::{Message, WitnessSet},
    test_utils::TestSigner,
};
use sequencer_genesis::{GenesisSpec, genesis_block_and_state};
use sequencer_stake_core::{ChannelParams, SequencerKey};
use testnet_initial_state::test_initial_state;

use super::{
    era_apply_block, era_block_summary, era_export_state, era_import_state, era_info,
    era_migrate_from_previous, era_open_pre_genesis, era_state_clone, era_state_free,
    era_state_summary,
};

const CHANNEL_ID: [u8; 32] = [5; 32];

/// A library state, freed on drop.
struct LibState(State);

impl LibState {
    fn import(state: &V03State) -> Self {
        let bytes = borsh::to_vec(state).unwrap();
        let mut made = std::ptr::null_mut();
        // SAFETY: `made` and `out` are valid for writes.
        ok(|out| unsafe { era_import_state(Slice::from(bytes.as_slice()), &raw mut made, out) });
        Self(made)
    }

    fn pre_genesis(channel_id: [u8; 32]) -> Self {
        let mut made = std::ptr::null_mut();
        // SAFETY: `channel_id` is valid for reads, `made` and `out` for writes.
        ok(|out| unsafe { era_open_pre_genesis(&raw const channel_id, &raw mut made, out) });
        Self(made)
    }

    fn export(&self) -> Vec<u8> {
        // SAFETY: `self.0` is a live state of the library.
        ok(|out| unsafe { era_export_state(self.0, out) })
    }

    fn summary(&self) -> v1::StateSummary {
        // SAFETY: `self.0` is a live state of the library and `out` is valid for writes.
        let bytes = ok(|out| unsafe { era_state_summary(self.0, out) });
        borsh::from_slice(&bytes).unwrap()
    }

    fn apply(&self, tip: Option<&Tip>, block: &Block) -> (Status, Vec<u8>) {
        self.apply_backed(tip, block, Vec::new())
    }

    fn apply_backed(
        &self,
        tip: Option<&Tip>,
        block: &Block,
        deposits: Vec<v1::Deposit>,
    ) -> (Status, Vec<u8>) {
        let input = borsh::to_vec(&v1::ApplyInput {
            tip: tip.map(|tip| v1::Tip {
                block_id: tip.block_id,
                hash: tip.hash.0,
            }),
            block: borsh::to_vec(block).unwrap(),
            deposits,
            finally_absent_keys: Some(Vec::new()),
        })
        .unwrap();
        // SAFETY: `self.0` is a live state of the library and `out` is valid for writes.
        call(|out| unsafe { era_apply_block(self.0, Slice::from(input.as_slice()), out) })
    }
}

impl Clone for LibState {
    fn clone(&self) -> Self {
        // SAFETY: `self.0` is a live state of the library.
        let copy = unsafe { era_state_clone(self.0) };
        assert!(!copy.is_null());
        Self(copy)
    }
}

impl Drop for LibState {
    fn drop(&mut self) {
        // SAFETY: `self.0` is a live state of the library, not used after this.
        unsafe {
            era_state_free(self.0);
        }
    }
}

/// The status and output of a call that writes to `out`.
fn call(make: impl FnOnce(*mut Buf) -> Status) -> (Status, Vec<u8>) {
    let mut out = Buf::EMPTY;
    let status = make(&raw mut out);
    (status, out.as_slice().to_vec())
}

fn ok(make: impl FnOnce(*mut Buf) -> Status) -> Vec<u8> {
    let (status, bytes) = call(make);
    assert_eq!(status, v1::OK, "{}", String::from_utf8_lossy(&bytes));
    bytes
}

fn block_summary(block: &Block) -> v1::BlockSummary {
    let encoded = borsh::to_vec(block).unwrap();
    // SAFETY: `out` is valid for writes.
    let bytes = ok(|out| unsafe { era_block_summary(Slice::from(encoded.as_slice()), out) });
    borsh::from_slice(&bytes).unwrap()
}

/// The test state with the test producer's reward account claimed, as `chain_state` tests start.
fn claimed_initial_state() -> V03State {
    test_initial_state().with_public_accounts([producer_seed()])
}

/// A deposit crediting a public account.
fn deposit(op_id: [u8; 32]) -> v1::Deposit {
    let recipient = bridge_core::DepositRecipient::Identified(TestSigner::new(9).evidence());
    v1::Deposit {
        op_id,
        source_tx_hash: [0; 32],
        amount: 5,
        metadata: borsh::to_vec(&bridge_core::DepositMetadata { recipient }).unwrap(),
    }
}

/// Block 2 on `parent`, minting `deposit`.
fn block_minting(deposit: &v1::Deposit, parent: &Block) -> Block {
    let mint =
        sequencer_bridge::deposit_mint(deposit.op_id, deposit.amount, &deposit.metadata).unwrap();
    produce_dummy_block(
        2,
        Some(parent.header.hash),
        vec![LeeTransaction::Public(mint)],
    )
}

fn chain_of(n: u64) -> Vec<Block> {
    let mut blocks: Vec<Block> = Vec::new();
    for id in 1..=n {
        let prev = blocks.last().map(|block| block.header.hash);
        blocks.push(produce_dummy_block(id, prev, vec![]));
    }
    blocks
}

/// The block applied the way `ChainState` applies it.
fn apply_directly(
    tip: Option<&Tip>,
    block: &Block,
    state: &V03State,
) -> Result<V03State, BlockIngestError> {
    let mut next = state.clone();
    validate_against_tip(tip, block)?;
    apply_judged_block_to_state(block, &mut next, Some(&BTreeSet::new()))?;
    Ok(next)
}

#[test]
fn the_library_reports_this_era_and_abi() {
    let info = era_info();
    assert_eq!(info.abi_version, ABI_VERSION);
    assert_eq!(info.era_id, CURRENT_ERA.0);
}

#[test]
fn the_pre_genesis_state_is_the_one_the_node_starts_from() {
    let state = LibState::pre_genesis(CHANNEL_ID);
    assert_eq!(
        state.export(),
        borsh::to_vec(&sequencer_genesis::build_initial_state(CHANNEL_ID)).unwrap()
    );
}

#[test]
fn a_replayed_chain_matches_applying_it_directly() {
    let initial = claimed_initial_state();
    let library = LibState::import(&initial);
    let mut direct = initial;
    let mut tip = None;

    for block in chain_of(4) {
        assert_eq!(
            block_summary(&block),
            v1::BlockSummary {
                block_id: block.header.block_id,
                hash: block.header.hash.0,
                prev_block_hash: block.header.prev_block_hash.0,
                deposit_op_ids: Vec::new(),
                release_keys: Vec::new(),
            }
        );

        let (status, message) = library.apply(tip.as_ref(), &block);
        assert_eq!(status, v1::OK, "{}", String::from_utf8_lossy(&message));
        direct = apply_directly(tip.as_ref(), &block, &direct).unwrap();
        assert_eq!(library.export(), borsh::to_vec(&direct).unwrap());
        tip = Some(Tip::from(&block));
    }
}

#[test]
fn a_block_off_the_tip_fails_alike_and_leaves_the_state() {
    let initial = claimed_initial_state();
    let library = LibState::import(&initial);
    let blocks = chain_of(2);
    let skipped_one = blocks.last().unwrap();

    let before = library.export();
    let (status, message) = library.apply(None, skipped_one);
    let Err(direct) = apply_directly(None, skipped_one, &initial) else {
        panic!("a block off the tip applies");
    };

    assert_eq!(status, v1::FAILED);
    assert_eq!(String::from_utf8(message).unwrap(), direct.to_string());
    assert_eq!(library.export(), before);
}

#[test]
fn a_clone_moves_on_alone() {
    let original = LibState::import(&claimed_initial_state());
    let before = original.export();
    let copy = original.clone();

    let block = produce_dummy_block(1, Some(HashType::default()), vec![]);
    let (status, message) = copy.apply(None, &block);

    assert_eq!(status, v1::OK, "{}", String::from_utf8_lossy(&message));
    assert_ne!(copy.export(), before);
    assert_eq!(original.export(), before);
}

#[test]
fn this_era_migrates_from_no_previous_era() {
    let mut made = std::ptr::null_mut();
    let (status, message) = call(|out| {
        // SAFETY: `made` and `out` are valid for writes.
        unsafe { era_migrate_from_previous(Slice::from(&[][..]), &raw mut made, out) }
    });

    assert_eq!(status, v1::FAILED);
    assert_eq!(
        String::from_utf8(message).unwrap(),
        block_execution::MigrationError::NoPreviousEra.to_string()
    );
    assert!(made.is_null());
}

#[test]
fn bytes_that_are_no_block_fail_to_decode() {
    let bytes = [1_u8, 2, 3];
    let (status, _) = call(|out| {
        // SAFETY: `out` is valid for writes.
        unsafe { era_block_summary(Slice::from(bytes.as_slice()), out) }
    });
    assert_eq!(status, v1::FAILED);
}

#[test]
fn genesis_applies_to_the_pre_genesis_state_and_sets_the_finality_depth() {
    let (genesis, after_genesis, _) = genesis_block_and_state(&GenesisSpec {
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
    let library = LibState::pre_genesis(CHANNEL_ID);
    assert_eq!(library.summary().finality_depth, None);

    let (status, message) = library.apply(None, &genesis);

    assert_eq!(status, v1::OK, "{}", String::from_utf8_lossy(&message));
    assert_eq!(library.export(), borsh::to_vec(&after_genesis).unwrap());
    assert_eq!(
        library.summary().finality_depth,
        Some(system_accounts::DEFAULT_FINALITY_DEPTH)
    );
}

#[test]
fn a_block_mints_only_the_deposits_given() {
    let library = LibState::import(&claimed_initial_state());
    let first = produce_dummy_block(1, None, vec![]);
    assert_eq!(library.apply(None, &first).0, v1::OK);
    let backing = deposit([7; 32]);
    let block = block_minting(&backing, &first);
    let tip = Tip::from(&first);
    assert_eq!(block_summary(&block).deposit_op_ids, vec![[7; 32]]);

    let before = library.export();
    let other_amount = v1::Deposit {
        amount: 6,
        ..backing.clone()
    };
    for deposits in [vec![], vec![deposit([8; 32])], vec![other_amount]] {
        let (status, message) = library.apply_backed(Some(&tip), &block, deposits);
        assert_eq!(status, v1::FAILED);
        assert!(
            String::from_utf8(message)
                .unwrap()
                .contains("mints deposit"),
            "an unbacked deposit"
        );
    }
    assert_eq!(library.export(), before);

    let (status, message) = library.apply_backed(Some(&tip), &block, vec![backing]);
    assert_eq!(status, v1::OK, "{}", String::from_utf8_lossy(&message));
}

#[test]
fn a_block_names_the_keys_it_can_release_in_full() {
    let signing = sequencer_stake_core::ed25519_dalek::SigningKey::from_bytes(&[1; 32]);
    let sequencer_key = SequencerKey::new(signing.verifying_key().to_bytes()).unwrap();
    let stake_program = Actor::new(
        AccountId::new([1; 32]),
        programs::sequencer_stake_account_id(),
    );
    let message = Message::try_new(
        stake_program,
        vec![(stake_program, Authority::None)],
        BTreeMap::new(),
        sequencer_stake_core::Message::FinalizeUnstake { sequencer_key },
    )
    .unwrap();
    let release = LeeTransaction::Public(PublicTransaction::new(
        message,
        WitnessSet::from_raw_parts(vec![]),
    ));

    let block = produce_dummy_block(1, None, vec![release]);

    assert_eq!(
        block_summary(&block).release_keys,
        vec![sequencer_key.to_bytes()]
    );
}
