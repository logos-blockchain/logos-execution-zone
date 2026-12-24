//! Committee approvals of `system_upgrader` changes, collected until a threshold of them lets the
//! producer build the change.

use std::collections::BTreeMap;

use anyhow::{Context as _, Result, ensure};
use common::system_upgrades::ProposalApprovals;
use lee_core::BlockId;
use sequencer_stake_core::{SequencerKey, SequencerStakeConfig};
use system_upgrader_core::{Approval, Proposal, SignedApproval, verify_approval};

/// Distinct proposals one signer's approvals may hold in the pool at once.
const MAX_PROPOSALS_PER_SIGNER: usize = 16;

type ByProposal = BTreeMap<Proposal, BTreeMap<SequencerKey, Approval>>;

/// Verified approvals, by proposal and signer. A signer's newer approval of the same proposal
/// replaces its older one.
#[derive(Debug, Default)]
pub struct SystemApprovals {
    by_proposal: ByProposal,
    /// Changed since the last [`SystemApprovals::take_changed`].
    changed: bool,
}

/// The approvals the head's committee must reach for a change, and every proposal held with its
/// approvals.
#[derive(Debug)]
pub struct SystemProposals {
    pub threshold: usize,
    /// Approvals a `Cancel` must reach.
    pub cancel_threshold: usize,
    pub proposals: Vec<ProposalApprovals>,
}

/// How the pool is persisted, versioned so a later layout can still read this one.
#[derive(borsh::BorshSerialize, borsh::BorshDeserialize)]
enum PersistedApprovals {
    V1(ByProposal),
}

impl SystemApprovals {
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        borsh::to_vec(&PersistedApprovals::V1(self.by_proposal.clone()))
            .expect("approvals serialize")
    }

    /// `None` if `bytes` doesn't decode as a persisted pool.
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let PersistedApprovals::V1(by_proposal) = borsh::from_slice(bytes).ok()?;
        Some(Self {
            by_proposal,
            changed: false,
        })
    }

    /// Whether the pool changed since the last call, so it needs persisting.
    pub const fn take_changed(&mut self) -> bool {
        let changed = self.changed;
        self.changed = false;
        changed
    }

    /// Keeps `signed` if it is a valid approval, by an accredited member of `committee`, of a
    /// change that can still land, still usable at `next_block`.
    pub fn add(
        &mut self,
        signed: SignedApproval,
        committee: &SequencerStakeConfig,
        next_block: BlockId,
    ) -> Result<()> {
        let SignedApproval { proposal, approval } = signed;
        let channel_id = committee
            .channel_id
            .context("the committee config has no channel id")?;
        ensure!(
            usable_at(&proposal, &approval, next_block),
            "the approval expired at block {}, or its change can no longer land",
            approval.valid_until
        );
        ensure!(
            committee.is_accredited_committee_member(&approval.signer),
            "the signer is not an accredited committee member"
        );
        ensure!(
            verify_approval(&approval, channel_id, committee.salt, &proposal),
            "the approval's signature does not verify"
        );
        let approved_already = self
            .by_proposal
            .get(&proposal)
            .is_some_and(|approvals| approvals.contains_key(&approval.signer));
        ensure!(
            approved_already || self.proposals_of(&approval.signer) < MAX_PROPOSALS_PER_SIGNER,
            "the signer already has {MAX_PROPOSALS_PER_SIGNER} proposals pending"
        );
        self.by_proposal
            .entry(proposal)
            .or_default()
            .insert(approval.signer, approval);
        self.changed = true;
        Ok(())
    }

    fn proposals_of(&self, signer: &SequencerKey) -> usize {
        self.by_proposal
            .values()
            .filter(|approvals| approvals.contains_key(signer))
            .count()
    }

    /// Every proposal a threshold of `committee` approves at `block_id`, each with a threshold's
    /// worth of approvals: those that expire last, so the change stays valid longest. Drops the
    /// approvals no longer usable.
    pub fn ready(
        &mut self,
        committee: &SequencerStakeConfig,
        block_id: BlockId,
    ) -> Vec<ProposalApprovals> {
        let before: usize = self.by_proposal.values().map(BTreeMap::len).sum();
        self.by_proposal.retain(|proposal, approvals| {
            approvals.retain(|_, approval| usable_at(proposal, approval, block_id));
            !approvals.is_empty()
        });
        let after: usize = self.by_proposal.values().map(BTreeMap::len).sum();
        self.changed |= after != before;
        let members = committee.accredited_committee_members_count();
        self.by_proposal
            .iter()
            .filter_map(|(proposal, approvals)| {
                let mut usable: Vec<Approval> = approvals
                    .values()
                    .filter(|approval| committee.is_accredited_committee_member(&approval.signer))
                    .cloned()
                    .collect();
                let threshold = proposal.quorum().threshold(members);
                if usable.len() < threshold {
                    return None;
                }
                usable.sort_by_key(|approval| std::cmp::Reverse(approval.valid_until));
                usable.truncate(threshold);
                Some(ProposalApprovals {
                    proposal: *proposal,
                    approvals: usable,
                })
            })
            .collect()
    }

    /// Every proposal held, with the approvals held of it.
    pub fn proposals(&self) -> impl Iterator<Item = (&Proposal, impl Iterator<Item = &Approval>)> {
        self.by_proposal
            .iter()
            .map(|(proposal, approvals)| (proposal, approvals.values()))
    }

    /// Forgets `proposal`, once its change no longer applies.
    pub fn remove(&mut self, proposal: &Proposal) {
        self.changed |= self.by_proposal.remove(proposal).is_some();
    }
}

/// Whether `approval` of `proposal` can still be carried out in block `block_id`: it hasn't
/// expired, and the change can still land.
const fn usable_at(proposal: &Proposal, approval: &Approval, block_id: BlockId) -> bool {
    let in_time = match proposal.landing_deadline() {
        Some(deadline) => block_id < deadline,
        None => true,
    };
    in_time && approval.valid_until >= block_id
}

#[cfg(test)]
mod tests {
    use lee_core::account::AccountId;
    use sequencer_stake_core::{
        ChannelParams, SequencerEntry,
        ed25519_dalek::{Signer as _, SigningKey},
    };
    use system_upgrader_core::{MIN_UPGRADE_DELAY, SystemProgramName, approval_message};

    use super::*;

    const CHANNEL_ID: [u8; 32] = [5; 32];
    const SALT: [u8; 32] = [6; 32];
    const ACTIVATION_HEIGHT: BlockId = MIN_UPGRADE_DELAY + 50;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn sequencer_key(seed: u8) -> SequencerKey {
        SequencerKey::new(key(seed).verifying_key().to_bytes()).unwrap()
    }

    /// Three accredited members (seeds 1 to 3), so two approvals meet the threshold.
    fn committee() -> SequencerStakeConfig {
        committee_of(3)
    }

    /// Accredited members seeded 1 to `size`.
    fn committee_of(size: u8) -> SequencerStakeConfig {
        SequencerStakeConfig {
            next_serial: 0,
            channel_params: Some(ChannelParams {
                minimum_sequencer_stake: 1,
                posting_timeframe: 1,
                posting_timeout: 2,
                max_block_size: 1 << 20,
                finality_depth: 1,
            }),
            channel_id: Some(CHANNEL_ID),
            salt: SALT,
            entries: (1..=size)
                .map(|seed| {
                    (
                        sequencer_key(seed),
                        SequencerEntry {
                            serial: 0,
                            account_id: AccountId::new([seed; 32]),
                            total_staked: 10,
                            pending_unstake: None,
                        },
                    )
                })
                .collect(),
            params_votes: BTreeMap::new(),
            slashed: std::collections::BTreeSet::new(),
        }
    }

    fn proposal() -> Proposal {
        Proposal::Schedule {
            name: SystemProgramName::new(b"clock"),
            first_segment: AccountId::new([9; 32]),
            image_id: [7; 8],
            immutable: false,
            activation_height: ACTIVATION_HEIGHT,
        }
    }

    fn signed_of(proposal: Proposal, seed: u8, valid_until: BlockId) -> SignedApproval {
        SignedApproval {
            proposal,
            approval: Approval {
                signer: sequencer_key(seed),
                valid_until,
                signature: key(seed)
                    .sign(&approval_message(CHANNEL_ID, SALT, &proposal, valid_until))
                    .to_bytes()
                    .to_vec(),
            },
        }
    }

    fn signed(seed: u8, valid_until: BlockId) -> SignedApproval {
        signed_of(proposal(), seed, valid_until)
    }

    fn install_of(index: u8) -> Proposal {
        Proposal::Install {
            name: SystemProgramName::new(&[b'p', index]),
            first_segment: AccountId::new([index; 32]),
            image_id: [7; 8],
            immutable: false,
        }
    }

    #[test]
    fn a_signer_holds_at_most_the_cap_of_proposals() {
        let mut pool = SystemApprovals::default();
        let cap = u8::try_from(MAX_PROPOSALS_PER_SIGNER).unwrap();
        for index in 0..cap {
            pool.add(signed_of(install_of(index), 1, 20), &committee(), 1)
                .unwrap();
        }

        assert!(
            pool.add(signed_of(install_of(cap), 1, 20), &committee(), 1)
                .is_err(),
            "a new proposal past the cap"
        );
        pool.add(signed_of(install_of(0), 1, 30), &committee(), 1)
            .expect("a proposal already held can be approved again");
        pool.add(signed_of(install_of(cap), 2, 20), &committee(), 1)
            .expect("another signer has its own cap");
    }

    #[test]
    fn a_proposal_is_ready_once_a_threshold_approves() {
        let mut pool = SystemApprovals::default();
        pool.add(signed(1, 20), &committee(), 1).unwrap();
        assert!(pool.ready(&committee(), 1).is_empty(), "one of two");

        pool.add(signed(2, 30), &committee(), 1).unwrap();
        let ready = pool.ready(&committee(), 1);
        let [ready] = ready.as_slice() else {
            panic!("expected one ready proposal, got {ready:?}");
        };
        assert_eq!(ready.proposal, proposal());
        assert_eq!(ready.approvals.len(), 2);
    }

    #[test]
    fn a_threshold_of_the_approvals_that_expire_last_is_used() {
        let mut pool = SystemApprovals::default();
        for (seed, valid_until) in [(1, 20), (2, 40), (3, 30)] {
            pool.add(signed(seed, valid_until), &committee(), 1)
                .unwrap();
        }

        let ready = pool.ready(&committee(), 1);
        let signers: Vec<SequencerKey> = ready[0].approvals.iter().map(|a| a.signer).collect();
        assert_eq!(signers, vec![sequencer_key(2), sequencer_key(3)]);
    }

    #[test]
    fn expired_approvals_are_dropped() {
        let mut pool = SystemApprovals::default();
        pool.add(signed(1, 20), &committee(), 1).unwrap();
        pool.add(signed(2, 10), &committee(), 1).unwrap();

        assert!(
            pool.ready(&committee(), 11).is_empty(),
            "one approval expired at 10"
        );
    }

    #[test]
    fn approvals_are_dropped_once_the_schedule_can_no_longer_land() {
        // An approval may outlive the landing deadline; the change can't.
        let late = ACTIVATION_HEIGHT + 10;
        let deadline = ACTIVATION_HEIGHT - MIN_UPGRADE_DELAY;
        let mut pool = SystemApprovals::default();
        pool.add(signed(1, late), &committee(), 1).unwrap();
        pool.add(signed(2, late), &committee(), 1).unwrap();
        assert_eq!(pool.ready(&committee(), deadline - 1).len(), 1);

        assert!(pool.ready(&committee(), deadline).is_empty());
        assert!(
            pool.add(signed(3, late), &committee(), deadline).is_err(),
            "refused at its deadline"
        );
    }

    #[test]
    fn a_cancel_is_ready_with_the_keys_two_thirds_leaves_out() {
        let committee = committee_of(4);
        let cancel = Proposal::Cancel {
            name: SystemProgramName::new(b"clock"),
            first_segment: AccountId::new([9; 32]),
            activation_height: ACTIVATION_HEIGHT,
        };
        let mut pool = SystemApprovals::default();
        pool.add(signed_of(cancel, 4, 20), &committee, 1).unwrap();
        for seed in [1, 2] {
            pool.add(signed(seed, 20), &committee, 1).unwrap();
        }

        let ready = pool.ready(&committee, 1);
        let [ready] = ready.as_slice() else {
            panic!("expected only the cancel ready, got {ready:?}");
        };
        assert_eq!(ready.proposal, cancel);
    }

    #[test]
    fn the_pool_round_trips_through_its_bytes() {
        let mut pool = SystemApprovals::default();
        pool.add(signed(1, 20), &committee(), 1).unwrap();
        pool.add(signed(2, 30), &committee(), 1).unwrap();
        assert!(pool.take_changed());
        assert!(!pool.take_changed(), "taking clears it");

        let mut restored = SystemApprovals::from_bytes(&pool.to_bytes()).unwrap();
        assert_eq!(restored.ready(&committee(), 1), pool.ready(&committee(), 1));
    }

    #[test]
    fn invalid_approvals_are_refused() {
        let mut pool = SystemApprovals::default();
        let outsider = signed(9, 20);
        assert!(
            pool.add(outsider, &committee(), 1).is_err(),
            "not accredited"
        );

        let mut forged = signed(1, 20);
        forged.approval.valid_until = 21;
        assert!(pool.add(forged, &committee(), 1).is_err(), "bad signature");

        let cancel = Proposal::Cancel {
            name: SystemProgramName::new(b"clock"),
            first_segment: AccountId::new([9; 32]),
            activation_height: ACTIVATION_HEIGHT,
        };
        let mut misattributed = signed(1, 20);
        misattributed.proposal = cancel;
        assert!(
            pool.add(misattributed, &committee(), 1).is_err(),
            "another proposal"
        );

        assert!(
            pool.add(signed(1, 20), &committee(), 21).is_err(),
            "already expired"
        );

        let mut regenesis = committee();
        regenesis.salt = [7; 32];
        assert!(
            pool.add(signed(1, 20), &regenesis, 1).is_err(),
            "another genesis on the same channel"
        );
    }
}
