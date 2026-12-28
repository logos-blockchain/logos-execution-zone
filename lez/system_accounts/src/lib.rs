//! This crate provides system accounts used by LEZ.

use std::collections::BTreeMap;

use clock_core::ClockAccountData;
use lee_core::account::{Account, AccountId, Actor};

// TODO: Replace with a real minimum value for testnet
/// Minimum summed stake for a Bedrock sequencer key to be a committee candidate.
pub const DEFAULT_MINIMUM_SEQUENCER_STAKE: u128 = 149;

/// Channel administration defaults, in slots (1 slot = 1s on the devnet).
///
/// A 300-slot turn is about twenty blocks at the 15s `block_create_timeout`,
/// and a turn nobody posts in passes on after 25. The timeout must stay above
/// that block interval, or a healthy sequencer loses its turn between its own
/// blocks.
pub const DEFAULT_SEQUENCER_POSTING_TIMEFRAME: Slots = 300;
pub const DEFAULT_SEQUENCER_POSTING_TIMEOUT: Slots = 25;

/// Largest block a sequencer builds, in bytes.
pub const DEFAULT_MAX_BLOCK_SIZE: u64 = 1024 * 1024;

// TODO: Size against mainnet finality before launch.
/// L1 blocks on top of a key's removal config before its whole stake is released.
pub const DEFAULT_FINALITY_DEPTH: u64 = 180;

pub type Slots = u32;

#[must_use]
pub fn bridge_account_id() -> AccountId {
    bridge_core::compute_bridge_account_id(programs::bridge_account_id())
}

/// Holds the whole supply: genesis allocations and L1 deposits are both
/// `Deposit`s that draw on it, so what it still holds is the unissued supply.
#[must_use]
pub fn bridge_account() -> Account {
    Account::funded(u128::MAX)
}

#[must_use]
pub fn fee_program_id() -> AccountId {
    programs::fee_account_id()
}

#[must_use]
pub fn fee_state_account_id() -> AccountId {
    fee_core::compute_fee_state_account_id(programs::fee_account_id())
}

#[must_use]
pub fn fee_escrow_account_id() -> AccountId {
    fee_core::compute_fee_escrow_account_id(programs::fee_account_id())
}

#[must_use]
pub fn fee_inbox_account_id() -> AccountId {
    fee_core::compute_fee_inbox_account_id(programs::fee_account_id())
}

/// Fee program account IDs in the order expected by the fee program.
#[must_use]
pub fn fee_account_ids() -> [AccountId; 3] {
    [
        fee_state_account_id(),
        fee_escrow_account_id(),
        fee_inbox_account_id(),
    ]
}

/// The fee-state account initialized with the genesis market state.
#[must_use]
pub fn fee_state_account() -> Account {
    Account::default().with_actor_state(
        programs::fee_account_id(),
        fee_core::state::FeeState::genesis().to_bytes().into(),
    )
}

/// The clock and fee accounts: no user transaction changes them and nothing pays out to them.
#[must_use]
pub fn restricted_account_ids() -> [AccountId; 4] {
    let [state, escrow, inbox] = fee_account_ids();
    [clock_account_id(), state, escrow, inbox]
}

#[must_use]
pub const fn clock_account_id() -> AccountId {
    clock_core::CLOCK_PROGRAM_ACCOUNT_ID
}

#[must_use]
pub fn clock_actor() -> Actor {
    clock_core::clock_actor()
}

#[must_use]
pub fn sequencer_stake_config_account_id() -> AccountId {
    sequencer_stake_core::sequencer_stake_config_account_id(programs::sequencer_stake_account_id())
}

#[must_use]
pub fn stake_funds_account_id(ownership_id: &AccountId) -> AccountId {
    sequencer_stake_core::stake_funds_account_id(
        programs::sequencer_stake_account_id(),
        ownership_id,
    )
}

/// Starts with no entries; every stake, including the bootstrap sequencer's
/// own, is added by replaying a transaction, not seeded here.
///
/// Genesis passes `None` and lets the `InitChannelParams` transaction set the
/// params, so the base state is identical on every node whatever its own config
/// says. Tests that execute instructions without replaying genesis pass
/// `Some`.
#[must_use]
pub fn sequencer_stake_config_account(
    channel_params: Option<sequencer_stake_core::ChannelParams>,
    channel_id: Option<[u8; 32]>,
) -> Account {
    Account::default().with_actor_state(
        programs::sequencer_stake_account_id(),
        sequencer_stake_core::SequencerStakeConfig {
            next_serial: 0,
            channel_params,
            channel_id,
            salt: [0; 32],
            entries: BTreeMap::new(),
            params_votes: BTreeMap::new(),
            slashed: std::collections::BTreeSet::new(),
        }
        .to_bytes()
        .into(),
    )
}

#[must_use]
pub fn clock_account() -> Account {
    Account::default().with_actor_state(
        programs::clock_account_id(),
        ClockAccountData {
            block_id: 0,
            timestamp: 0,
        }
        .to_bytes()
        .into(),
    )
}
