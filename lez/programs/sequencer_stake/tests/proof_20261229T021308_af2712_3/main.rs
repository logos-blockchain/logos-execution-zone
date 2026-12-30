//! Proof for finding 20261229T021308-af2712/3: `Stake` carries no signature by the sequencer key it
//! names, so any account can bind a stranger's Bedrock key first; "one key has one ownership
//! account" then locks the key's real holder out of staking it.
//!
//! `main.rs` is included verbatim (it stays byte-identical) so its private handlers are callable.
#![allow(dead_code, unused_imports, clippy::all, clippy::pedantic, clippy::nursery)]

include!("../../src/main.rs");

mod proof {
    use std::collections::BTreeMap;

    use lee_core::account::ActorState;
    use sequencer_stake_core::ed25519_dalek::SigningKey;

    use super::*;

    const PROGRAM: AccountId = AccountId::new([7; 32]);
    const SQUATTER: AccountId = AccountId::new([4; 32]);
    const KEY_HOLDER: AccountId = AccountId::new([1; 32]);
    const FUNDING: AccountId = AccountId::new([5; 32]);
    const MINIMUM: u128 = 1_000;

    fn victim_key() -> SequencerKey {
        // Only the victim holds this secret; the squatter needs just the public key.
        SequencerKey::new(SigningKey::from_bytes(&[1; 32]).verifying_key().to_bytes()).unwrap()
    }

    fn run(
        account: AccountId,
        authorized: bool,
        from: Option<AccountId>,
        pre_state: &[u8],
        message: Message,
    ) -> lee_core::program::Transition {
        let receiver = Actor::new(account, PROGRAM);
        let input = ReceiveInput {
            receiver,
            from: from.map(|sender| Actor::new(sender, sender)),
            grants: authorized.then_some(receiver).into_iter().collect(),
            pre_state: ActorState::from(pre_state.to_vec()),
            message: borsh::to_vec(&message).unwrap(),
        };
        handle_message(&input, message).into_transition(input)
    }

    /// One `Stake` from `ownership`: the ownership actor's handler, then the RecordStake it sends.
    fn stake_from(ownership: AccountId, config: &[u8]) -> Vec<u8> {
        let stake = Message::Stake {
            sequencer_key: victim_key(),
            amount: MINIMUM,
            has_record: false,
            funding: FUNDING,
        };
        // Signed by the ownership account only; nothing from the sequencer key.
        let _owner_side = run(ownership, true, None, &[], stake);
        let config_side = run(
            sequencer_stake_config_account_id(PROGRAM),
            false,
            Some(PROGRAM),
            config,
            Message::RecordStake {
                sequencer_key: victim_key(),
                ownership,
                amount: MINIMUM,
                has_record: false,
            },
        );
        config_side.response.post_state.unwrap().to_vec()
    }

    #[test]
    fn only_the_holder_of_a_sequencer_key_can_bind_it_to_an_ownership_account() {
        let genesis = SequencerStakeConfig {
            channel_params: Some(ChannelParams {
                minimum_sequencer_stake: MINIMUM,
                posting_timeframe: 300,
                posting_timeout: 25,
                max_block_size: 1 << 20,
                finality_depth: 5,
            }),
            channel_id: Some([9; 32]),
            salt: [10; 32],
            entries: BTreeMap::new(),
            params_votes: BTreeMap::new(),
        }
        .to_bytes();

        let squatted = stake_from(SQUATTER, &genesis);
        assert_eq!(
            SequencerStakeConfig::from_bytes(&squatted)
                .unwrap()
                .entries
                .get(&victim_key())
                .map(|entry| entry.account_id),
            Some(SQUATTER),
            "the squatter bound the victim's key without its secret"
        );

        let holder = std::panic::catch_unwind(|| stake_from(KEY_HOLDER, &squatted));
        assert!(
            holder.is_ok(),
            "the real holder of the sequencer key can no longer stake it: an account that never \
             proved control of the key owns its config entry"
        );
    }
}
