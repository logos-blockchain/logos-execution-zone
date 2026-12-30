//! Proof for finding 20261229T015431-4677f9/1.
//!
//! Spec (builtin_programs.md, System upgrader program, `Apply`): "valid only in block
//! `activation_height`". `Schedule` accepts any `activation_height` (it is valid "only before"
//! it), including `BlockId::MAX`, but `Apply` builds its window as
//! `activation_height..activation_height.saturating_add(1)`, which is the empty `MAX..MAX` at the
//! top height, and panics with "a one-block window is valid". The committee-approved upgrade is
//! recorded as pending yet can never apply in its own block.
//!
//! Drives the committed `system_upgrader` ELF (package `programs`, feature `artifacts`) through
//! lee, not the source.
#![cfg(feature = "artifacts")]

use std::collections::BTreeMap;

use lee::{Account, AccountId, Actor, PublicTransaction, V03State, public_transaction};
use lee_core::{
    BlockId,
    program::{PROGRAM_LOADER_ACCOUNT_ID, SYSTEM_UPGRADER_ACCOUNT_ID, SystemProgramName},
};
use program_loader_core::LoaderActorState as _;
use programs::{
    CLOCK_NAME, bridge, clock, clock_account_id, sequencer_stake, sequencer_stake_account_id,
    system_upgrader, system_upgrader_account_id,
};
use system_upgrader_core::{
    Approval, Message, Proposal, Registry, ScheduledUpgrade, approval_message, committee_actor,
    loader_actor, registry_account_id, registry_actor, staging_actor,
};

const CHANNEL_ID: [u8; 32] = [5; 32];
const SALT: [u8; 32] = [6; 32];
const VALID_UNTIL: BlockId = BlockId::MAX;
const ACTIVATION_HEIGHT: BlockId = BlockId::MAX;

fn committee_key(seed: u8) -> sequencer_stake_core::ed25519_dalek::SigningKey {
    sequencer_stake_core::ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
}

fn committee_config() -> (AccountId, Account) {
    let entries = (1..=3)
        .map(|seed| {
            (
                sequencer_stake_core::SequencerKey::new(
                    committee_key(seed).verifying_key().to_bytes(),
                )
                .unwrap(),
                sequencer_stake_core::SequencerEntry {
                    account_id: AccountId::new([seed; 32]),
                    total_staked: 10,
                    pending_unstake: None,
                },
            )
        })
        .collect();
    let config = sequencer_stake_core::SequencerStakeConfig {
        channel_params: Some(sequencer_stake_core::ChannelParams {
            minimum_sequencer_stake: 1,
            posting_timeframe: 1,
            posting_timeout: 2,
            max_block_size: 1 << 20,
            finality_depth: 1,
        }),
        channel_id: Some(CHANNEL_ID),
        salt: SALT,
        entries,
        params_votes: BTreeMap::new(),
    };
    (
        committee_actor().account_id,
        Account::default().with_actor_state(sequencer_stake_account_id(), config.to_bytes().into()),
    )
}

fn approvals_for(proposal: &Proposal, seeds: &[u8]) -> Vec<Approval> {
    use sequencer_stake_core::ed25519_dalek::Signer as _;
    seeds
        .iter()
        .map(|seed| {
            let key = committee_key(*seed);
            Approval {
                signer: sequencer_stake_core::SequencerKey::new(key.verifying_key().to_bytes())
                    .unwrap(),
                valid_until: VALID_UNTIL,
                signature: key
                    .sign(&approval_message(CHANNEL_ID, SALT, proposal, VALID_UNTIL))
                    .to_bytes()
                    .to_vec(),
            }
        })
        .collect()
}

fn system_upgrader_tx(actors: &[Actor], message: &Message) -> PublicTransaction {
    let message = public_transaction::Message::try_new(
        registry_actor(),
        std::iter::once(registry_actor())
            .chain(actors.iter().copied())
            .map(|actor| (actor, lee::Authority::None)),
        BTreeMap::new(),
        message,
    )
    .unwrap();
    PublicTransaction::new(
        message,
        public_transaction::WitnessSet::from_raw_parts(vec![]),
    )
}

/// `clock` deployed upgradable and registered, `bridge`'s code uploaded as a segment chain.
fn staged() -> (V03State, Vec<AccountId>) {
    let user_elf = risc0_binfmt::ProgramBinary::decode(bridge().elf())
        .unwrap()
        .user_elf
        .to_vec();
    let ids: Vec<AccountId> = (0..program_loader_core::segment_count(&user_elf))
        .map(|i| AccountId::new([0x40_u8.wrapping_add(u8::try_from(i).unwrap()); 32]))
        .collect();
    let segments = program_loader_core::build_segments(&user_elf, &ids).unwrap();
    let registry = Registry {
        programs: BTreeMap::from([(CLOCK_NAME, None)]),
    };
    let state = V03State::new()
        .with_programs_at([
            (system_upgrader_account_id(), system_upgrader(), true),
            (sequencer_stake_account_id(), sequencer_stake(), false),
            (clock_account_id(), clock(), false),
        ])
        .with_public_accounts([
            committee_config(),
            (
                registry_account_id(),
                Account::default()
                    .with_actor_state(SYSTEM_UPGRADER_ACCOUNT_ID, registry.to_bytes().into()),
            ),
        ])
        .with_public_accounts(ids.iter().zip(segments).map(|(id, segment)| {
            (
                *id,
                Account::default().with_actor_state(
                    PROGRAM_LOADER_ACCOUNT_ID,
                    segment.to_loader_actor_state().into(),
                ),
            )
        }));
    (state, ids)
}

fn schedule_tx(name: SystemProgramName, first_segment: AccountId) -> PublicTransaction {
    let upgrade = ScheduledUpgrade {
        first_segment,
        image_id: bridge().id(),
        immutable: false,
        activation_height: ACTIVATION_HEIGHT,
    };
    let proposal = Proposal::Schedule {
        name,
        first_segment,
        image_id: bridge().id(),
        immutable: false,
        activation_height: ACTIVATION_HEIGHT,
    };
    system_upgrader_tx(
        &[
            committee_actor(),
            loader_actor(&name),
            staging_actor(&name, &upgrade),
        ],
        &Message::approved(proposal, approvals_for(&proposal, &[1, 2])),
    )
}

fn apply_tx(name: SystemProgramName) -> PublicTransaction {
    system_upgrader_tx(
        &[loader_actor(&name)],
        &Message::Apply {
            name,
            activation_height: ACTIVATION_HEIGHT,
        },
    )
}

#[test]
fn an_upgrade_scheduled_for_the_top_height_applies_in_that_block() {
    let (mut state, ids) = staged();

    state
        .transition_from_public_transaction(&schedule_tx(CLOCK_NAME, ids[0]), 1, 0)
        .expect("Schedule is valid before activation_height = BlockId::MAX");
    assert_eq!(
        Registry::from_bytes(
            state
                .get_account_by_id(registry_account_id())
                .data
                .actor_state(SYSTEM_UPGRADER_ACCOUNT_ID),
        )
        .unwrap()
        .scheduled(&CLOCK_NAME)
        .map(|u| u.activation_height),
        Some(ACTIVATION_HEIGHT),
        "the upgrade is recorded as pending at BlockId::MAX"
    );

    // Spec: `Apply` is "valid only in block `activation_height`" — so it must be valid here.
    let result =
        state.transition_from_public_transaction(&apply_tx(CLOCK_NAME), ACTIVATION_HEIGHT, 0);
    assert!(
        result.is_ok(),
        "spec: Apply is valid in block activation_height (= BlockId::MAX), but it failed: {:?}",
        result.err()
    );
    assert_eq!(
        state.get_program_image_id(clock_account_id()),
        Some(bridge().id())
    );
}
