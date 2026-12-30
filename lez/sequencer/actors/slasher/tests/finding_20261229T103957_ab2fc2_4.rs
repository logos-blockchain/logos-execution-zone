//! 20261229T103957-ab2fc2/4
use std::collections::BTreeMap;

use kameo::actor::{ActorRef, Spawn as _};
use lee::AccountId;
use logos_blockchain_zone_sdk::key_management_system_service::keys::Ed25519Key;
use sequencer_slasher_actor::{
    SlasherActor,
    protocol::{Approval, Fault, Offence, Propose, Report, ReportedOffence, SetCommittee},
};
use sequencer_stake_core::{SequencerEntry, SequencerKey, SequencerStakeConfig};
use sequencer_storage_actor::mock::MockStorageActor;

const CHANNEL: [u8; 32] = [1; 32];
const SALT: [u8; 32] = [9; 32];
const INSCRIPTION: [u8; 32] = [7; 32];

fn key(secret: u8) -> Ed25519Key {
    Ed25519Key::from_bytes(&[secret; 32])
}

fn seq_key(k: &Ed25519Key) -> SequencerKey {
    SequencerKey::new(k.public_key().to_bytes()).expect("valid key")
}

fn storage() -> ActorRef<MockStorageActor> {
    let mut mock = MockStorageActor::new();
    mock.expect_handle_get_slash_record_bytes()
        .returning(|_, _| Ok(None));
    mock.expect_handle_put_slash_record_bytes()
        .returning(|_, _| Ok(()));
    MockStorageActor::spawn(mock)
}

fn committee(keys: &[SequencerKey]) -> SequencerStakeConfig {
    SequencerStakeConfig {
        channel_params: Some(sequencer_stake_core::ChannelParams {
            minimum_sequencer_stake: 1,
            posting_timeframe: 300,
            posting_timeout: 25,
            max_block_size: 1 << 20,
            finality_depth: 5,
        }),
        channel_id: Some(CHANNEL),
        salt: SALT,
        entries: keys
            .iter()
            .map(|key| {
                (
                    *key,
                    SequencerEntry {
                        account_id: AccountId::new(key.to_bytes()),
                        total_staked: 1,
                        pending_unstake: None,
                    },
                )
            })
            .collect(),
        params_votes: BTreeMap::new(),
    }
}

fn approval_by(signer: &Ed25519Key, offender: SequencerKey, inscription: [u8; 32]) -> Approval {
    let message =
        sequencer_stake_core::slash_approval_message(CHANNEL, SALT, offender, inscription);
    Approval {
        offence: Offence {
            offender,
            inscription,
        },
        signer: seq_key(signer),
        signature: signer.sign_payload(&message).to_bytes(),
    }
}

#[tokio::test]
async fn one_offence_cannot_slash_a_new_stake() {
    let keys: Vec<_> = (1..=3).map(|i| seq_key(&key(i))).collect();
    let config = committee(&keys);
    let offender = keys[1];
    let actor = SlasherActor::spawn(SlasherActor::load(storage(), key(1), CHANNEL).await);
    actor.ask(SetCommittee(config.clone())).await.unwrap();
    actor
        .ask(Report {
            offences: vec![ReportedOffence {
                signer: offender.to_bytes(),
                inscription: INSCRIPTION,
                fault: Fault::NotABlock,
            }],
        })
        .await
        .unwrap();
    let needed = sequencer_stake_core::slash_approval_threshold(keys.len());
    for i in 3..=(needed + 1) as u8 {
        let vote = approval_by(&key(i), offender, INSCRIPTION);
        assert!(vote.verify(CHANNEL, SALT));
        actor.ask(vote).await.unwrap();
    }
    let proposed = actor
        .ask(Propose {
            config: config.clone(),
        })
        .await
        .unwrap();
    assert_eq!(proposed.len(), 1);
    // Apply the stake program's removal, then model a fresh stake by another owner.
    let mut after = config;
    let mut entry = after.remove_key(&offender).unwrap();
    actor.ask(SetCommittee(after.clone())).await.unwrap();
    assert!(
        actor
            .ask(Propose {
                config: after.clone()
            })
            .await
            .unwrap()
            .is_empty()
    );
    entry.account_id = AccountId::new([42; 32]);
    entry.total_staked = 100;
    after.entries.insert(offender, entry);
    actor.ask(SetCommittee(after.clone())).await.unwrap();
    let again = actor.ask(Propose { config: after }).await.unwrap();
    assert!(
        again.is_empty(),
        "a new owner's stake was targeted by the already punished inscription"
    );
}
