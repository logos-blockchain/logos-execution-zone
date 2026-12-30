//! Proof for finding 20261229T103957-ab2fc2/2.
//!
//! Spec, Sequencer committee / Slashing: "For each offence it signs an approval
//! with its Bedrock key and gossips it; once enough approvals are collected, it
//! proposes a `Slash` transaction for its next block."
//!
//! The slasher holds approvals for offences it has not followed yet in an
//! `early` buffer capped at 64 offences that drops newcomers once full and is
//! never pruned of offences that are never found. The accredited offender
//! itself fills it with 64 self-signed approvals for made-up inscriptions; an
//! honest peer's genuine approval for the real offence is then discarded, so
//! when this node follows the offence it holds a threshold of approvals that it
//! received but threw away, and proposes no `Slash`.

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
                        account_id: AccountId::new([8; 32]),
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

/// Runs the scenario; `poison` decides whether the offender floods first.
async fn slashes_proposed(poison: bool) -> usize {
    let own = key(5);
    let offender = key(3);
    let peer = key(6);
    // Three accredited keys: `slash_approval_threshold` asks two approvals.
    let config = committee(&[seq_key(&own), seq_key(&offender), seq_key(&peer)]);

    let slasher = SlasherActor::spawn(SlasherActor::load(storage(), own, CHANNEL).await);
    slasher
        .tell(SetCommittee(config.clone()))
        .await
        .expect("committee accepted");

    if poison {
        // The offender, an accredited key, signs 64 approvals of offences that
        // never happened. Each verifies, so the slasher holds them all.
        for n in 0..64_u8 {
            let mut bogus = [0xEE; 32];
            bogus[0] = n;
            slasher
                .ask(approval_by(&offender, seq_key(&offender), bogus))
                .await
                .expect("approval handled");
        }
    }

    // The honest peer followed the offence first and gossips its approval.
    slasher
        .ask(approval_by(&peer, seq_key(&offender), INSCRIPTION))
        .await
        .expect("approval handled");

    // This node now follows the offence itself.
    slasher
        .ask(Report {
            offences: vec![ReportedOffence {
                signer: seq_key(&offender).to_bytes(),
                inscription: INSCRIPTION,
                fault: Fault::NotABlock,
            }],
        })
        .await
        .expect("report persisted");

    slasher
        .ask(Propose { config })
        .await
        .expect("propose answered")
        .len()
}

#[tokio::test]
async fn control_a_peer_approval_held_early_reaches_the_slash() {
    assert_eq!(
        slashes_proposed(false).await,
        1,
        "control: own approval plus the peer's early one clear the threshold"
    );
}

#[tokio::test]
async fn the_offender_cannot_crowd_out_an_honest_approval_it_received() {
    let proposed = slashes_proposed(true).await;
    println!("Slash transactions proposed after the offender's flood: {proposed}");
    assert_eq!(
        proposed, 1,
        "Slashing: once enough approvals are collected the slasher proposes a Slash; the \
         peer's valid approval was received but dropped because the offender filled the \
         early buffer with 64 self-signed bogus offences"
    );
}
