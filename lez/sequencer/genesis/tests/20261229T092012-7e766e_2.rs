//! Proof for finding 20261229T092012-7e766e/2.
//!
//! Spec (Genesis / Creating the channel): "When the config stakes founding sequencers, the
//! genesis block is published together with the channel creation, which lists the founding
//! committee's Bedrock keys (the creator's first, then the others sorted), sets both channel
//! thresholds for that committee, and hands the first turn to the creator."
//!
//! `founding_committee` puts the creator's key first even when the config's `StakeSequencer`
//! actions do not stake it, so the channel lists (and gives the first turn to) a key that is not
//! a founding committee member and holds no genesis stake.

use lee::signature::PublicAccountSecret;
use sequencer_genesis::{GenesisAction, founding_committee, sign_genesis_stake};
use sequencer_stake_core::SequencerKey;

fn valid_keys(n: usize) -> Vec<SequencerKey> {
    (1..=u8::MAX)
        .filter_map(|b| SequencerKey::new([b; 32]))
        .take(n)
        .collect()
}

fn stake(key: SequencerKey, secret: u8) -> GenesisAction {
    let secret = PublicAccountSecret::new([secret; 32]);
    GenesisAction::StakeSequencer {
        sequencer_key: key,
        ownership_id: lee::signature::public_account_id(&secret),
        stake_entry: sign_genesis_stake(0, key, &[1; 32], &secret, 1_000),
    }
}

#[test]
fn founding_committee_lists_only_staked_founders() {
    let keys = valid_keys(2);
    let (founder, creator) = (keys[0], keys[1]);

    // The config stakes one founder; the channel creator is not among them.
    let actions = vec![stake(founder, 5)];
    let committee = founding_committee(&actions, creator).expect("config stakes a founder");
    println!("committee = {committee:?}");

    assert!(
        committee.iter().all(|key| *key == founder),
        "founding_committee lists the unstaked creator {creator:?} (first, with the turn) \
         in a committee whose only founding stake is {founder:?}: {committee:?}"
    );
}
