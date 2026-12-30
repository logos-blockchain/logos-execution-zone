//! Proof for finding 20261229T021308-af2712/2: the spec says "With fewer than three accredited
//! members the threshold cannot be met without the offender, so no slash is possible." The
//! program counts only accredited keys, and an offender with its whole stake pending release is
//! not one of them, so two accredited members slash it on their own.
//!
//! `main.rs` is included verbatim (it stays byte-identical) so its private handlers are callable.
#![allow(dead_code, unused_imports, clippy::all, clippy::pedantic, clippy::nursery)]

include!("../../src/main.rs");

mod proof {
    use std::collections::BTreeMap;

    use lee_core::account::ActorState;
    use sequencer_stake_core::ed25519_dalek::{Signer as _, SigningKey};

    use super::*;

    const PROGRAM: AccountId = AccountId::new([7; 32]);
    const OWNER: AccountId = AccountId::new([1; 32]);
    const OTHER_OWNER: AccountId = AccountId::new([2; 32]);
    const DESTINATION: AccountId = AccountId::new([3; 32]);
    const INSCRIPTION: [u8; 32] = [8; 32];
    const CHANNEL_ID: [u8; 32] = [9; 32];
    const SALT: [u8; 32] = [10; 32];
    const MINIMUM: u128 = 1_000;

    fn signing_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn key(seed: u8) -> SequencerKey {
        SequencerKey::new(signing_key(seed).verifying_key().to_bytes()).unwrap()
    }

    fn approval(seed: u8, offender: SequencerKey) -> SlashApproval {
        SlashApproval {
            signer: key(seed),
            signature: signing_key(seed)
                .sign(&slash_approval_message(CHANNEL_ID, SALT, offender, INSCRIPTION))
                .to_bytes()
                .to_vec(),
        }
    }

    #[test]
    fn no_slash_is_possible_with_fewer_than_three_accredited_members() {
        let config = SequencerStakeConfig {
            channel_params: Some(ChannelParams {
                minimum_sequencer_stake: MINIMUM,
                posting_timeframe: 300,
                posting_timeout: 25,
                max_block_size: 1 << 20,
                finality_depth: 5,
            }),
            channel_id: Some(CHANNEL_ID),
            salt: SALT,
            entries: BTreeMap::from([
                // The offender has asked to release its whole stake: net stake 0.
                (
                    key(1),
                    SequencerEntry {
                        account_id: OWNER,
                        total_staked: 3_000,
                        pending_unstake: Some(PendingUnstake {
                            amount: 3_000,
                            destination: DESTINATION,
                        }),
                    },
                ),
                (
                    key(2),
                    SequencerEntry {
                        account_id: OTHER_OWNER,
                        total_staked: 3_000,
                        pending_unstake: None,
                    },
                ),
                (
                    key(3),
                    SequencerEntry {
                        account_id: OTHER_OWNER,
                        total_staked: 3_000,
                        pending_unstake: None,
                    },
                ),
            ]),
            params_votes: BTreeMap::new(),
        };
        assert_eq!(
            config.accredited_committee_members_count(),
            2,
            "fewer than three accredited members"
        );

        let message = Message::Slash {
            sequencer_key: key(1),
            inscription: INSCRIPTION,
            approvals: vec![approval(2, key(1)), approval(3, key(1))],
        };
        let pre_state = config.to_bytes();
        let outcome = std::panic::catch_unwind(|| {
            let input = ReceiveInput {
                receiver: Actor::new(sequencer_stake_config_account_id(PROGRAM), PROGRAM),
                from: None,
                grants: std::iter::empty::<Actor>().collect(),
                pre_state: ActorState::from(pre_state.clone()),
                message: borsh::to_vec(&message).unwrap(),
            };
            handle_message(&input, message.clone()).into_transition(input)
        });

        assert!(
            outcome.is_err(),
            "two accredited members slashed key 1 (burning {} to the sink) without the offender; \
             the spec says no slash is possible below three accredited members",
            3_000
        );
    }
}
