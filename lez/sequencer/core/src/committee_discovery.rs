//! Discovery process for the `sequencer_stake` committee.

use std::num::NonZero;

use sequencer_stake_core::{SequencerKey, SequencerStakeConfig};
use tracing::warn;

use crate::Ed25519PublicKey;

/// What the live Bedrock channel config holds.
#[derive(Clone, Copy, Debug)]
pub struct LiveChannel<'keys> {
    pub accredited_keys: &'keys [SequencerKey],
    pub configuration_threshold: u16,
    pub transfer_threshold: u16,
    pub posting_timeframe: u32,
    pub posting_timeout: u32,
}

/// Signatures a `ChannelConfigOp` must carry: two thirds of the accredited
/// keys, capped at `committee_size - 1`, floored at one.
///
/// Bedrock verifies this, not a LEE program, so the rule lives here rather
/// than in the guest crate.
///
/// The cap is what makes ejection possible: a config that removes a key cannot
/// count on that key to sign it, so the bar has to be clearable by the rest of
/// the committee alone. Slashing depends on this, since a burnt sequencer is
/// removed by exactly such a config.
///
/// From three keys up the cap and two thirds coexist, so no single key
/// reconfigures the channel alone. At two they cannot: a threshold of two
/// would need the ejected key's own signature. Two keys therefore stay
/// single-signer, which follows from the size rather than from oversight.
///
/// The op carries the threshold for the *next* config; the one it must satisfy
/// itself is whatever the live channel already records.
///
/// Channel transfers take the same threshold, since a config op can rewrite theirs.
#[must_use]
pub fn channel_config_threshold(committee_size: usize) -> NonZero<u16> {
    let threshold = committee_size
        .saturating_mul(2)
        .div_ceil(3)
        .min(committee_size.saturating_sub(1));
    let threshold = NonZero::new(threshold).unwrap_or(NonZero::<usize>::MIN);

    NonZero::<u16>::try_from(threshold).unwrap_or(NonZero::<u16>::MAX)
}

/// The accredited-keys list LEZ state says the channel should have, or `None`
/// if the live Bedrock config already matches it, thresholds and posting params included.
///
/// Level-triggered: re-fires on every block where the two disagree, not just
/// the block a key crossed the minimum in, so a submission that never lands
/// on Bedrock gets retried instead of being asked for once and forgotten.
#[must_use]
pub fn committee_update(
    state: &lee::V03State,
    live: &LiveChannel<'_>,
) -> Option<Vec<SequencerKey>> {
    let config = read_config(state)?;
    // Absent only before genesis, which no committee update can precede.
    let params = config.channel_params?;
    let minimum_sequencer_stake = params.minimum_sequencer_stake;

    // Sorted by key bytes so the list is deterministic across calls: a
    // `ChannelConfigOp`'s `keys` field must reproduce the same order every
    // time given the same state, since Bedrock's accredited-key index is
    // positional.
    let mut desired: Vec<SequencerKey> = config
        .entries
        .iter()
        .filter(|(_, entry)| entry.is_accredited(minimum_sequencer_stake))
        .map(|(key, _)| *key)
        // Dropped before the comparison, so a key the channel refuses costs its seat rather than
        // a config op retried on every event.
        .filter(|key| {
            let accepted = Ed25519PublicKey::from_bytes(&key.to_bytes()).is_ok();
            if !accepted {
                warn!(
                    ?key,
                    "The channel refuses this staked key, leaving it out of the committee"
                );
            }
            accepted
        })
        .collect();
    desired.sort_unstable();

    if desired.is_empty() {
        warn!(
            "No staked sequencer key meets the minimum and is accepted by the channel; leaving \
             the live committee untouched since a channel cannot have zero accredited keys"
        );
        return None;
    }

    let mut live_keys = live.accredited_keys.to_vec();
    live_keys.sort_unstable();

    // A mismatch in either threshold or either posting param triggers a channel update too.
    let threshold = channel_config_threshold(desired.len()).get();
    let stale_threshold =
        live.configuration_threshold != threshold || live.transfer_threshold != threshold;
    let stale_posting = live.posting_timeframe != params.posting_timeframe
        || live.posting_timeout != params.posting_timeout;

    (desired != live_keys || stale_threshold || stale_posting).then_some(desired)
}

/// Ownership-account id, sequencer key and payout destination for every pending release.
#[must_use]
pub fn finalize_unstake_candidates(
    state: &lee::V03State,
) -> Vec<(lee::AccountId, SequencerKey, lee::AccountId)> {
    let Some(config) = read_config(state) else {
        return Vec::new();
    };

    config
        .entries
        .into_iter()
        .filter_map(|(sequencer_key, entry)| {
            let pending = entry.pending_unstake?;
            Some((entry.account_id, sequencer_key, pending.destination))
        })
        .collect()
}

/// Reads the `sequencer_stake` config account.
///
/// A single account read, not a scan, since every
/// `Stake`/`UnstakeRequest`/`FinalizeUnstake` keeps its `entries` map current
/// as it executes. `None` only if the account is absent or undecodable, which
/// genesis rules out.
#[must_use]
pub fn read_config(state: &lee::V03State) -> Option<SequencerStakeConfig> {
    let Some(account) =
        state.get_account_by_id_ref(system_accounts::sequencer_stake_config_account_id())
    else {
        warn!("sequencer_stake config account is absent");
        return None;
    };
    let sequencer_stake_program_id = programs::sequencer_stake_account_id();
    let config = SequencerStakeConfig::from_bytes(
        account
            .data
            .actor_state(sequencer_stake_program_id)
            .as_ref(),
    );
    if config.is_none() {
        warn!("sequencer_stake config account did not decode as SequencerStakeConfig");
    }
    config
}

/// Channel params from the config account. `None` before genesis set them, which a live chain
/// rules out.
#[must_use]
pub fn channel_params(state: &lee::V03State) -> Option<crate::config::ChannelParams> {
    read_config(state)?.channel_params
}

#[cfg(test)]
mod tests {

    use lee_core::account::Account;
    use logos_blockchain_zone_sdk::key_management_system_service::keys::Ed25519Key;
    use sequencer_stake_core::{PendingUnstake, SequencerEntry};

    use super::*;

    const MINIMUM: u128 = system_accounts::DEFAULT_MINIMUM_SEQUENCER_STAKE;

    /// One staked key's config entry.
    #[derive(Clone, Copy)]
    struct Staked {
        key: SequencerKey,
        account_id: lee::AccountId,
        /// The config entry's tracked stake.
        total: u128,
        pending: Option<PendingUnstake>,
    }

    impl Staked {
        fn new(tag: u8, total: u128) -> Self {
            Self {
                key: test_key(tag),
                account_id: lee::AccountId::new([tag.wrapping_add(100); 32]),
                total,
                pending: None,
            }
        }

        fn pending(mut self, amount: u128) -> Self {
            self.pending = Some(PendingUnstake {
                amount,
                destination: lee::AccountId::new([200; 32]),
            });
            self
        }
    }

    /// A live channel at the default posting params.
    fn live(keys: &[SequencerKey], configuration: u16, transfer: u16) -> LiveChannel<'_> {
        LiveChannel {
            accredited_keys: keys,
            configuration_threshold: configuration,
            transfer_threshold: transfer,
            posting_timeframe: system_accounts::DEFAULT_SEQUENCER_POSTING_TIMEFRAME,
            posting_timeout: system_accounts::DEFAULT_SEQUENCER_POSTING_TIMEOUT,
        }
    }

    /// LEZ state holding the config account.
    fn state_with(stakes: impl IntoIterator<Item = Staked>) -> lee::V03State {
        let stakes: Vec<Staked> = stakes.into_iter().collect();
        let sequencer_stake_program_id = programs::sequencer_stake_account_id();

        let config = Account::default().with_actor_state(
            sequencer_stake_program_id,
            SequencerStakeConfig {
                next_serial: 0,
                channel_params: Some(sequencer_stake_core::ChannelParams {
                    minimum_sequencer_stake: MINIMUM,
                    posting_timeframe: system_accounts::DEFAULT_SEQUENCER_POSTING_TIMEFRAME,
                    posting_timeout: system_accounts::DEFAULT_SEQUENCER_POSTING_TIMEOUT,
                    max_block_size: 1 << 20,
                    finality_depth: 5,
                }),
                channel_id: Some([0xC1; 32]),
                salt: [0; 32],
                entries: stakes
                    .iter()
                    .map(|staked| {
                        (
                            staked.key,
                            SequencerEntry {
                                serial: 0,
                                account_id: staked.account_id,
                                total_staked: staked.total,
                                pending_unstake: staked.pending,
                            },
                        )
                    })
                    .collect(),
                params_votes: std::collections::BTreeMap::new(),
                slashed: std::collections::BTreeSet::new(),
            }
            .to_bytes()
            .into(),
        );

        lee::V03State::new()
            .with_public_accounts([(system_accounts::sequencer_stake_config_account_id(), config)])
    }

    /// A distinct valid key per `tag`.
    fn test_key(tag: u8) -> SequencerKey {
        let bytes = Ed25519Key::from_bytes(&[tag; 32]).public_key().to_bytes();
        SequencerKey::new(bytes).expect("a derived public key is a curve point")
    }

    #[test]
    fn no_single_key_reconfigures_a_committee_of_three_or_more() {
        let expected = [
            (1, 1),
            (2, 1),
            (3, 2),
            (4, 3),
            (5, 4),
            (6, 4),
            (7, 5),
            (9, 6),
        ];
        for (committee_size, threshold) in expected {
            assert_eq!(
                channel_config_threshold(committee_size).get(),
                threshold,
                "committee of {committee_size}"
            );
            assert!(
                committee_size < 3 || threshold >= 2,
                "a committee of {committee_size} lets one key rewrite it alone"
            );
        }
    }

    #[test]
    fn a_committee_can_always_eject_one_of_its_own() {
        // The key being removed does not sign its own removal, so the rest of
        // the committee has to clear the bar without it. Slashing needs this.
        for committee_size in 2..=64_usize {
            assert!(
                usize::from(channel_config_threshold(committee_size).get()) < committee_size,
                "a committee of {committee_size} could never eject a member"
            );
        }
    }

    #[test]
    fn candidate_below_minimum_is_not_accredited() {
        let staked = Staked::new(1, MINIMUM - 1);

        assert!(committee_update(&state_with([staked]), &live(&[], 1, 1)).is_none());
    }

    #[test]
    fn candidate_above_minimum_but_missing_live_is_added() {
        let staked = Staked::new(2, MINIMUM);

        assert_eq!(
            committee_update(&state_with([staked]), &live(&[], 1, 1)),
            Some(vec![staked.key])
        );
    }

    #[test]
    fn already_matching_live_committee_is_not_re_submitted() {
        let staked = Staked::new(3, MINIMUM);

        assert!(committee_update(&state_with([staked]), &live(&[staked.key], 1, 1)).is_none());
    }

    #[test]
    fn matching_keys_at_a_stale_threshold_are_re_submitted() {
        let committee = [
            Staked::new(1, MINIMUM),
            Staked::new(2, MINIMUM),
            Staked::new(3, MINIMUM),
        ];
        let mut keys = committee.map(|staked| staked.key);
        keys.sort_unstable();

        assert_eq!(
            committee_update(&state_with(committee), &live(&keys, 1, 2)),
            Some(keys.to_vec())
        );
        assert!(committee_update(&state_with(committee), &live(&keys, 2, 2)).is_none());
    }

    #[test]
    fn matching_keys_at_a_stale_transfer_threshold_are_re_submitted() {
        let committee = [
            Staked::new(1, MINIMUM),
            Staked::new(2, MINIMUM),
            Staked::new(3, MINIMUM),
        ];
        let mut keys = committee.map(|staked| staked.key);
        keys.sort_unstable();

        assert_eq!(
            committee_update(&state_with(committee), &live(&keys, 2, 1)),
            Some(keys.to_vec())
        );
    }

    #[test]
    fn key_below_minimum_but_still_live_is_removed() {
        let exiting = Staked::new(4, MINIMUM).pending(MINIMUM);
        let staying = Staked::new(6, MINIMUM);

        assert_eq!(
            committee_update(
                &state_with([exiting, staying]),
                &live(&[exiting.key, staying.key], 1, 1)
            ),
            Some(vec![staying.key])
        );
    }

    #[test]
    fn a_pending_unstake_discounts_the_stake_backing_a_key() {
        let discounted = Staked::new(5, 2 * MINIMUM).pending(2 * MINIMUM);
        let staying = Staked::new(7, MINIMUM);

        assert_eq!(
            committee_update(
                &state_with([discounted, staying]),
                &live(&[discounted.key, staying.key], 1, 1),
            ),
            Some(vec![staying.key])
        );
    }

    #[test]
    fn an_empty_committee_is_never_submitted() {
        let exiting = Staked::new(4, MINIMUM).pending(MINIMUM);

        assert_eq!(
            committee_update(&state_with([exiting]), &live(&[exiting.key], 1, 1)),
            None
        );
    }

    #[test]
    fn matching_keys_at_stale_posting_params_are_re_submitted() {
        let committee = [
            Staked::new(1, MINIMUM),
            Staked::new(2, MINIMUM),
            Staked::new(3, MINIMUM),
        ];
        let mut keys = committee.map(|staked| staked.key);
        keys.sort_unstable();
        let state = state_with(committee);

        assert!(committee_update(&state, &live(&keys, 2, 2)).is_none());
        let stale_timeframe = LiveChannel {
            posting_timeframe: system_accounts::DEFAULT_SEQUENCER_POSTING_TIMEFRAME + 1,
            ..live(&keys, 2, 2)
        };
        assert_eq!(
            committee_update(&state, &stale_timeframe),
            Some(keys.to_vec())
        );
        let stale_timeout = LiveChannel {
            posting_timeout: system_accounts::DEFAULT_SEQUENCER_POSTING_TIMEOUT + 1,
            ..live(&keys, 2, 2)
        };
        assert_eq!(
            committee_update(&state, &stale_timeout),
            Some(keys.to_vec())
        );
    }

    #[test]
    fn mismatch_keeps_firing_until_live_matches() {
        // A submission that never landed on Bedrock must be retried, not
        // asked for once and forgotten.
        let state = state_with([Staked::new(8, MINIMUM)]);

        assert!(committee_update(&state, &live(&[], 1, 1)).is_some());
        assert!(committee_update(&state, &live(&[], 1, 1)).is_some());
    }

    #[test]
    fn accredited_keys_are_deterministically_sorted() {
        let high = Staked::new(9, MINIMUM);
        let low = Staked::new(1, MINIMUM);

        assert_eq!(
            committee_update(&state_with([high, low]), &live(&[], 1, 1)),
            Some(vec![low.key, high.key])
        );
    }

    #[test]
    fn a_pending_release_is_a_candidate() {
        let staked = Staked::new(5, MINIMUM).pending(MINIMUM);

        assert_eq!(
            finalize_unstake_candidates(&state_with([staked])),
            vec![(
                staked.account_id,
                staked.key,
                lee::AccountId::new([200; 32])
            )]
        );
    }

    #[test]
    fn an_entry_with_no_pending_unstake_is_not_a_candidate() {
        let staked = Staked::new(7, MINIMUM);

        assert!(finalize_unstake_candidates(&state_with([staked])).is_empty());
    }
}
