//! Proof for finding 20261229T092012-7e766e/3.
//!
//! Spec (Genesis / State initialisation): the founding stakes are funded through "a fixed genesis
//! funding account (the public account whose initial key comes from the fixed, public secret
//! `[9u8; 32]`; it holds nothing once genesis has run)".
//!
//! A `SupplyAccount` action may name that same account as its recipient. Genesis accepts it, a
//! follower replays it, and the account ends genesis holding the supplied balance under a secret
//! everybody knows.
use bridge_core::DepositRecipient;
use lee::{
    PublicAccountEvidence,
    signature::{PublicAccountSecret, initial_key},
};
use sequencer_genesis::{
    GenesisAction, GenesisSpec, genesis_block_and_state, genesis_stake_funding_account, self_stake,
};
use sequencer_stake_core::{ChannelParams, SequencerKey};

#[test]
fn ordinary_supply_cannot_leave_money_on_the_public_funding_key() {
    let channel_id = [1; 32];
    let key = (1..=255u8)
        .find_map(|b| SequencerKey::new([b; 32]))
        .unwrap();
    let params = ChannelParams {
        minimum_sequencer_stake: system_accounts::DEFAULT_MINIMUM_SEQUENCER_STAKE,
        posting_timeframe: system_accounts::DEFAULT_SEQUENCER_POSTING_TIMEFRAME,
        posting_timeout: system_accounts::DEFAULT_SEQUENCER_POSTING_TIMEOUT,
        max_block_size: system_accounts::DEFAULT_MAX_BLOCK_SIZE,
        finality_depth: system_accounts::DEFAULT_FINALITY_DEPTH,
    };
    let spec = GenesisSpec {
        channel_id,
        salt: [7; 32],
        channel_params: params,
        actions: vec![
            GenesisAction::SupplyAccount {
                recipient: DepositRecipient::Identified(PublicAccountEvidence::Key(initial_key(
                    &PublicAccountSecret::new([9; 32]),
                ))),
                balance: 123456789,
            },
            self_stake(
                key,
                &channel_id,
                &PublicAccountSecret::new([5; 32]),
                params.minimum_sequencer_stake,
            ),
        ],
    };
    let (block, state, _) = genesis_block_and_state(&spec);
    let mut follower = sequencer_genesis::build_initial_state(channel_id);
    chain_state::apply_block(None, &block, &mut follower).expect("genesis must replay");
    assert!(follower == state);
    let balance = state
        .get_account_by_id(genesis_stake_funding_account())
        .data
        .native_balance()
        .unwrap();
    assert_eq!(
        balance, 0,
        "genesis left funds under the publicly known secret"
    );
}
