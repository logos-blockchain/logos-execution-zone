//! Core types for the `sequencer_stake` program.

use std::collections::{BTreeMap, BTreeSet};

pub use ed25519_dalek;
pub use lee_core::program::PdaSeed;
use lee_core::{
    BlockId,
    account::{AccountId, Balance},
};
use serde::{Deserialize, Serialize};

const INVALID_KEY: &str = "invalid Ed25519 public key";
const SEQUENCER_STAKE_CONFIG_SEED_DOMAIN: [u8; 32] = *b"/LEZ/v0.3/MinSequencerStake/0000";
/// Names the fault, so a second fault gets its own domain and its own signatures.
pub const SLASH_APPROVAL_DOMAIN: [u8; 32] = *b"/LEZ/v0.3/SlashApproval/NonBlock";
const SLASH_SINK_SEED_DOMAIN: [u8; 32] = *b"/LEZ/v0.3/SlashedStakeSink/00000";
/// Committee approvals of a new key are signed under this domain.
pub const ADMISSION_DOMAIN: [u8; 32] = *b"/LEZ/v0.5/CommitteeAdmission/000";
/// A sequencer key signs under this domain to prove it backs a stake.
pub const POSSESSION_DOMAIN: [u8; 32] = *b"/LEZ/v0.5/SequencerKeyPossession";

/// Most entries the config holds, so an admission's threshold of approvals fits `MAX_GAS_EXEC`.
pub const MAX_ENTRIES: usize = 10;

pub const SEQUENCER_STAKE_NAME: lee_core::program::SystemProgramName =
    lee_core::program::SystemProgramName::new(b"sequencer_stake");

/// Smallest `max_block_size` the program accepts, leaving room for the header and the fee and
/// clock transactions.
pub const MIN_MAX_BLOCK_SIZE: u64 = 4 * 1024;

/// Largest `max_block_size` the program accepts: the most one Bedrock inscription carries.
pub const MAX_MAX_BLOCK_SIZE: u64 = 1_835_008;

/// Smallest `posting_timeout`, and so `posting_timeframe`, the program accepts: a shorter turn
/// passes on before an inscription posted in it can land.
pub const MIN_POSTING_TIMEOUT: u32 = 10;

/// The channel signing public key a stake backs. Holds only a valid Ed25519
/// public key of large order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SequencerKey([u8; 32]);

impl SequencerKey {
    /// `None` if `bytes` is not a valid Ed25519 public key or is of small order.
    #[must_use]
    pub fn new(bytes: [u8; 32]) -> Option<Self> {
        ed25519_dalek::VerifyingKey::from_bytes(&bytes)
            .is_ok_and(|key| !key.is_weak())
            .then_some(Self(bytes))
    }

    #[must_use]
    pub const fn to_bytes(self) -> [u8; 32] {
        self.0
    }
}

impl AsRef<[u8]> for SequencerKey {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Serialize for SequencerKey {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for SequencerKey {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = <[u8; 32]>::deserialize(deserializer)?;
        Self::new(bytes).ok_or_else(|| serde::de::Error::custom(INVALID_KEY))
    }
}

impl borsh::BorshSerialize for SequencerKey {
    fn serialize<W: borsh::io::Write>(&self, writer: &mut W) -> borsh::io::Result<()> {
        borsh::BorshSerialize::serialize(&self.0, writer)
    }
}

impl borsh::BorshDeserialize for SequencerKey {
    fn deserialize_reader<R: borsh::io::Read>(reader: &mut R) -> borsh::io::Result<Self> {
        let bytes = <[u8; 32]>::deserialize_reader(reader)?;
        Self::new(bytes)
            .ok_or_else(|| borsh::io::Error::new(borsh::io::ErrorKind::InvalidData, INVALID_KEY))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, borsh::BorshSerialize, borsh::BorshDeserialize)]
pub enum Message {
    /// Locks `amount` into the stake funds account of `sequencer_key`'s ownership account.
    /// First use initializes the ownership account's actor state for this program. Refused for
    /// a key that was slashed.
    ///
    /// A key with no config entry needs `admission`; a top-up must not carry one.
    Stake {
        sequencer_key: SequencerKey,
        amount: Balance,
        has_record: bool,
        funding: AccountId,
        admission: Option<Admission>,
    },

    /// Records a request to release `amount` to `destination`; no balance
    /// moves yet. Must leave the account at zero or at/above the minimum.
    UnstakeRequest {
        sequencer_key: SequencerKey,
        amount: Balance,
        destination: AccountId,
    },

    /// Unsigned, permissionless: releases the key's pending unstake, as the config records it,
    /// sending the payout asynchronously to the destination.
    ///
    /// Nodes refuse a block that releases a key's whole stake before the config removing the
    /// key is [`ChannelParams::finality_depth`] L1 blocks deep.
    FinalizeUnstake { sequencer_key: SequencerKey },

    /// Burns the key's whole tracked stake, pending unstake included, to the sink and removes
    /// its entry for good: the key cannot stake again.
    ///
    /// Only `approvals` authorize this. The reason for the offence is not checked.
    Slash {
        sequencer_key: SequencerKey,
        /// `MsgId` of the offending inscription, raw to avoid Bedrock types.
        inscription: [u8; 32],
        approvals: Vec<SlashApproval>,
    },

    /// Sets the channel params, the channel id and the genesis salt once, at genesis; rejected
    /// once they are set.
    InitChannelParams {
        params: ChannelParams,
        /// Bedrock `ChannelId`, raw to avoid Bedrock types.
        channel_id: [u8; 32],
        salt: [u8; 32],
    },

    RecordStake {
        sequencer_key: SequencerKey,
        ownership: AccountId,
        amount: Balance,
        has_record: bool,
        admission: Option<Admission>,
    },
    TrackUnstakeRequest {
        sequencer_key: SequencerKey,
        ownership: AccountId,
        amount: Balance,
        destination: AccountId,
    },

    /// Asserts that `approvals` of `payload` meet the committee's threshold, on the rules `Slash`
    /// applies, and bounds the transaction to the earliest `valid_until` among them. Each
    /// signature is over [`committee_approval_message`]. Changes nothing.
    VerifyApprovals {
        /// Tag for what the approvals are for, signed along with the payload, so approvals
        /// of one kind of change can't be reused for another. Must not be
        /// [`SLASH_APPROVAL_DOMAIN`]: a slash approval would then also verify as an approval.
        domain: [u8; 32],
        payload: Vec<u8>,
        approvals: Vec<CommitteeApproval>,
        /// Must be fixed by the kind of change approved, never taken from the change's sender.
        quorum: Quorum,
    },

    /// Sets the standing vote of the key the ownership account backs to `params`; signed by the
    /// ownership account, and only an accredited key may vote.
    ///
    /// `params` replace the channel params in this transaction once [`params_vote_threshold`]
    /// accredited keys vote for them, and every vote is then cleared. A vote for the params in
    /// force is refused, as is one changing `finality_depth`.
    VoteChannelParams {
        sequencer_key: SequencerKey,
        params: ChannelParams,
    },

    RecordChannelParamsVote {
        sequencer_key: SequencerKey,
        ownership: AccountId,
        params: ChannelParams,
    },

    /// Drops the standing vote of the key the ownership account backs, if it has one; signed by
    /// the ownership account.
    WithdrawChannelParamsVote { sequencer_key: SequencerKey },

    DropChannelParamsVote {
        sequencer_key: SequencerKey,
        ownership: AccountId,
    },

    /// Sends the key's pending unstake to `destination` instead; signed by the ownership account.
    ReplaceUnstakeDestination {
        sequencer_key: SequencerKey,
        destination: AccountId,
    },

    TrackUnstakeDestination {
        sequencer_key: SequencerKey,
        ownership: AccountId,
        destination: AccountId,
    },
}

/// What a key with no config entry needs to get one.
#[derive(Clone, Debug, PartialEq, Eq, borsh::BorshSerialize, borsh::BorshDeserialize)]
pub struct Admission {
    /// Ed25519 signature by the sequencer key over [`possession_message`].
    pub possession: Vec<u8>,
    /// Approvals of [`admission_payload`] under [`ADMISSION_DOMAIN`] at
    /// [`slash_approval_threshold`]; empty only in the genesis block.
    pub approvals: Vec<CommitteeApproval>,
}

/// One accredited sequencer's approval of a payload, usable through block `valid_until`.
#[derive(Clone, Debug, PartialEq, Eq, borsh::BorshSerialize, borsh::BorshDeserialize)]
pub struct CommitteeApproval {
    pub signer: SequencerKey,
    pub valid_until: BlockId,
    /// Ed25519 signature over [`committee_approval_message`].
    pub signature: Vec<u8>,
}

/// One accredited sequencer's signature over [`slash_approval_message`].
#[derive(Clone, Debug, PartialEq, Eq, borsh::BorshSerialize, borsh::BorshDeserialize)]
pub struct SlashApproval {
    pub signer: SequencerKey,
    /// Ed25519 signature bytes.
    pub signature: Vec<u8>,
}

/// The sequencer key an ownership account backs.
#[derive(Clone, Debug, PartialEq, Eq, borsh::BorshSerialize, borsh::BorshDeserialize)]
pub struct StakeRecord {
    pub sequencer_key: SequencerKey,
}

impl StakeRecord {
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        borsh::to_vec(self).expect("StakeRecord serialization should not fail")
    }

    /// Returns `None` on malformed input.
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        borsh::from_slice(bytes).ok()
    }
}

/// Recorded at `UnstakeRequest` time, so `FinalizeUnstake` needs no signature of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq, borsh::BorshSerialize, borsh::BorshDeserialize)]
pub struct PendingUnstake {
    pub amount: Balance,
    pub destination: AccountId,
}

/// Chain-wide values genesis sets; two thirds of the accredited keys voting for new values with
/// [`Message::VoteChannelParams`] replace them, all but `finality_depth`.
#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    borsh::BorshSerialize,
    borsh::BorshDeserialize,
    serde::Serialize,
    serde::Deserialize,
)]
pub struct ChannelParams {
    /// Minimum summed stake for a key to be a committee candidate.
    pub minimum_sequencer_stake: Balance,
    /// How long one sequencer's posting turn lasts, in slots.
    pub posting_timeframe: u32,
    /// Idle slots after which a turn nobody posted in passes on. Must stay
    /// above `block_create_timeout`, or a healthy sequencer loses its turn
    /// between its own blocks.
    pub posting_timeout: u32,
    /// Largest block a sequencer builds, in borsh-encoded bytes.
    pub max_block_size: u64,
    /// L1 blocks on top of the config removing a key before its whole stake can be released,
    /// which must exceed Bedrock's `security_param`; fixed at genesis.
    pub finality_depth: u64,
}

/// Minimum stake and per-key standing, stored in this program's config actor state.
#[derive(Debug, Default, Clone, PartialEq, Eq, borsh::BorshSerialize, borsh::BorshDeserialize)]
pub struct SequencerStakeConfig {
    /// `None` until genesis runs [`Message::InitChannelParams`], which is
    /// the only state that message accepts.
    pub channel_params: Option<ChannelParams>,
    /// The Bedrock channel this chain writes to, set by the same message;
    /// scopes a slash approval to this zone.
    pub channel_id: Option<[u8; 32]>,
    /// The genesis salt, set by the same message. Approvals bind it next to the channel id, so a
    /// chain created again on the channel refuses the old chain's approvals.
    pub salt: [u8; 32],
    pub entries: BTreeMap<SequencerKey, SequencerEntry>,
    /// Each key's standing [`Message::VoteChannelParams`] vote.
    pub params_votes: BTreeMap<SequencerKey, ChannelParams>,
    /// Keys a [`Message::Slash`] removed. None may stake again.
    pub slashed: BTreeSet<SequencerKey>,
    /// The serial the next new entry takes.
    pub next_serial: u64,
}

impl SequencerStakeConfig {
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        borsh::to_vec(self).expect("SequencerStakeConfig serialization should not fail")
    }

    /// Returns `None` on malformed input.
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        borsh::from_slice(bytes).ok()
    }

    /// Whether `key` still backs enough stake to stand for the committee, at the
    /// same bar `committee_discovery` uses. No params yet means no committee.
    #[must_use]
    pub fn is_accredited_committee_member(&self, key: &SequencerKey) -> bool {
        let Some(params) = self.channel_params else {
            return false;
        };

        self.entries
            .get(key)
            .is_some_and(|entry| entry.is_accredited(params.minimum_sequencer_stake))
    }

    /// The keys [`Self::is_accredited_committee_member`] accepts, in key order.
    pub fn accredited_committee_members(&self) -> impl Iterator<Item = &SequencerKey> {
        let minimum = self
            .channel_params
            .map(|params| params.minimum_sequencer_stake);
        self.entries
            .iter()
            .filter(move |(_, entry)| minimum.is_some_and(|bar| entry.is_accredited(bar)))
            .map(|(key, _)| key)
    }

    /// How many keys [`Self::is_accredited_committee_member`] accepts.
    #[must_use]
    pub fn accredited_committee_members_count(&self) -> usize {
        self.accredited_committee_members().count()
    }

    /// Drops `key`'s entry together with its standing vote.
    pub fn remove_key(&mut self, key: &SequencerKey) -> Option<SequencerEntry> {
        self.params_votes.remove(key);
        self.entries.remove(key)
    }
}

/// One key's standing. `account_id` makes the ownership account findable — a plain account's id
/// can't be recomputed from the key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, borsh::BorshSerialize, borsh::BorshDeserialize)]
pub struct SequencerEntry {
    pub account_id: AccountId,
    pub total_staked: Balance,
    pub pending_unstake: Option<PendingUnstake>,
    /// Never reused, so a slash approval binds this stake and not a later one of the same key.
    pub serial: u64,
}

impl SequencerEntry {
    /// Stake still backing this key once every pending release has been
    /// finalized. Candidacy and every release check measure this, never the
    /// stake funds account's balance: credits are free, so anyone can push
    /// that balance above `total_staked`.
    #[must_use]
    pub const fn net_stake(&self) -> Balance {
        let pending = match self.pending_unstake {
            Some(pending) => pending.amount,
            None => 0,
        };
        self.total_staked.saturating_sub(pending)
    }

    /// Whether this entry still backs enough stake to stand for the committee.
    #[must_use]
    pub const fn is_accredited(&self, minimum_stake: Balance) -> bool {
        self.net_stake() >= minimum_stake
    }

    /// Whether releasing `amount` is a legal `UnstakeRequest` against this
    /// entry: covered by the stake tracked here, and leaving the key either
    /// fully exited or still at or above `minimum`.
    #[must_use]
    pub const fn allows_unstake_request(&self, amount: Balance, minimum: Balance) -> bool {
        match self.net_stake().checked_sub(amount) {
            None => false,
            Some(remaining) => remaining == 0 || remaining >= minimum,
        }
    }
}

/// How many accredited keys a change verified by [`Message::VerifyApprovals`] needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, borsh::BorshSerialize, borsh::BorshDeserialize)]
pub enum Quorum {
    /// [`slash_approval_threshold`].
    TwoThirds,
    /// As many keys as two thirds leaves out, never fewer than one: the keys that did not
    /// approve a change can stop it.
    Minority,
}

impl Quorum {
    #[must_use]
    pub fn threshold(self, committee_size: usize) -> usize {
        match self {
            Self::TwoThirds => slash_approval_threshold(committee_size),
            Self::Minority => committee_size
                .saturating_sub(slash_approval_threshold(committee_size))
                .max(1),
        }
    }
}

#[must_use]
pub fn sequencer_stake_account_id() -> AccountId {
    AccountId::from_system_program_name(&SEQUENCER_STAKE_NAME)
}

/// Approvals a `Slash` must carry: two thirds of the committee, never fewer
/// than two.
///
/// A `Slash` carries no proof the offence happened, so the signatures are the
/// only thing standing between a key and a peer's stake. One is never enough.
/// Below three sequencers that puts the threshold above the keys that would
/// ever sign, which leaves slashing inert rather than unilateral.
#[must_use]
pub fn slash_approval_threshold(committee_size: usize) -> usize {
    two_thirds_rounded_up(committee_size).max(2)
}

/// Votes that replace the channel params: two thirds of the accredited keys, never fewer than one.
#[must_use]
pub fn params_vote_threshold(committee_size: usize) -> usize {
    two_thirds_rounded_up(committee_size).max(1)
}

/// `n - ⌊n/3⌋`, which equals `⌈2n/3⌉` for every `n` without computing `2n`.
const fn two_thirds_rounded_up(n: usize) -> usize {
    n.saturating_sub(n.checked_div(3).expect("the divisor is not zero"))
}

/// Bytes an approver signs.
///
/// The channel id and the genesis salt keep the approval to one zone, `serial` to the offender's
/// current stake, and the inscription names the offence.
#[must_use]
pub fn slash_approval_message(
    channel_id: [u8; 32],
    salt: [u8; 32],
    sequencer_key: SequencerKey,
    serial: u64,
    inscription: [u8; 32],
) -> Vec<u8> {
    let mut message = Vec::with_capacity(168);
    message.extend_from_slice(&SLASH_APPROVAL_DOMAIN);
    message.extend_from_slice(&channel_id);
    message.extend_from_slice(&salt);
    message.extend_from_slice(&sequencer_key.to_bytes());
    message.extend_from_slice(&serial.to_le_bytes());
    message.extend_from_slice(&inscription);
    message
}

/// Bytes a committee member signs to approve `payload`: the channel id and the genesis salt keep
/// the approval to one zone, and `domain` to one kind of change.
#[must_use]
pub fn committee_approval_message(
    domain: [u8; 32],
    channel_id: [u8; 32],
    salt: [u8; 32],
    payload: &[u8],
    valid_until: BlockId,
) -> Vec<u8> {
    let mut message = domain.to_vec();
    message.extend_from_slice(&channel_id);
    message.extend_from_slice(&salt);
    message.extend_from_slice(payload);
    message.extend_from_slice(&valid_until.to_le_bytes());
    message
}

/// Bytes a sequencer key signs to back the stake of `ownership`. The genesis salt is left out, as
/// founders sign before the chain draws it.
#[must_use]
pub fn possession_message(channel_id: [u8; 32], ownership: AccountId) -> Vec<u8> {
    let mut message = POSSESSION_DOMAIN.to_vec();
    message.extend_from_slice(&channel_id);
    message.extend_from_slice(ownership.value());
    message
}

/// What the committee approves to admit `sequencer_key` staked from `ownership`.
#[must_use]
pub fn admission_payload(sequencer_key: SequencerKey, ownership: AccountId) -> Vec<u8> {
    let mut payload = sequencer_key.to_bytes().to_vec();
    payload.extend_from_slice(ownership.value());
    payload
}

/// Seed of the PDA burned stakes move into. Nothing moves balance out of it.
#[must_use]
pub const fn slash_sink_seed() -> PdaSeed {
    PdaSeed::new(SLASH_SINK_SEED_DOMAIN)
}

#[must_use]
pub fn slash_sink_account_id(program_id: AccountId) -> AccountId {
    AccountId::for_public_pda(&program_id, &slash_sink_seed())
}

/// Seed of the PDA holding the [`SequencerStakeConfig`].
#[must_use]
pub const fn sequencer_stake_config_seed() -> PdaSeed {
    PdaSeed::new(SEQUENCER_STAKE_CONFIG_SEED_DOMAIN)
}

#[must_use]
pub fn sequencer_stake_config_account_id(program_id: AccountId) -> AccountId {
    AccountId::for_public_pda(&program_id, &sequencer_stake_config_seed())
}

#[must_use]
pub const fn stake_funds_seed(ownership_id: &AccountId) -> PdaSeed {
    PdaSeed::new(ownership_id.to_bytes())
}

#[must_use]
pub fn stake_funds_account_id(program_id: AccountId, ownership_id: &AccountId) -> AccountId {
    AccountId::for_public_pda(&program_id, &stake_funds_seed(ownership_id))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROGRAM_ID: AccountId = AccountId::new([9; 32]);
    /// Exactly two thirds of `usize::MAX`, which is a multiple of 3.
    const TWO_THIRDS_OF_MAX: usize = usize::MAX.div_euclid(3).saturating_mul(2);

    fn test_destination() -> AccountId {
        AccountId::new([3; 32])
    }

    /// A distinct valid key per `seed`.
    fn test_key(seed: u8) -> SequencerKey {
        let bytes = ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
            .verifying_key()
            .to_bytes();
        SequencerKey::new(bytes).expect("a derived public key is a curve point")
    }

    #[test]
    fn a_non_curve_point_is_not_a_sequencer_key() {
        let off_curve = [2_u8; 32];
        assert!(SequencerKey::new(off_curve).is_none());

        // A `StakeRecord` is the 32 key bytes alone.
        assert_eq!(StakeRecord::from_bytes(&off_curve), None);
    }

    #[test]
    fn a_small_order_point_is_not_a_sequencer_key() {
        let identity = {
            let mut bytes = [0_u8; 32];
            bytes[0] = 1;
            bytes
        };
        let order_eight: [u8; 32] = [
            0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10,
            0x67, 0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77,
            0x92, 0xac, 0x03, 0x7a,
        ];
        for weak in [identity, order_eight] {
            assert!(ed25519_dalek::VerifyingKey::from_bytes(&weak).is_ok_and(|key| key.is_weak()));
            assert!(SequencerKey::new(weak).is_none());
            assert_eq!(StakeRecord::from_bytes(&weak), None);
        }
    }

    #[test]
    fn stake_record_roundtrip() {
        let record = StakeRecord {
            sequencer_key: test_key(7),
        };
        let bytes = record.to_bytes();
        assert_eq!(StakeRecord::from_bytes(&bytes), Some(record));
    }

    fn test_config() -> SequencerStakeConfig {
        let mut entries = BTreeMap::new();
        entries.insert(
            test_key(1),
            SequencerEntry {
                serial: 0,
                account_id: test_destination(),
                total_staked: 1_000_000,
                pending_unstake: None,
            },
        );
        SequencerStakeConfig {
            next_serial: 0,
            channel_params: Some(ChannelParams {
                minimum_sequencer_stake: 1_000_000,
                posting_timeframe: 300,
                posting_timeout: 25,
                max_block_size: 1 << 20,
                finality_depth: 5,
            }),
            channel_id: Some([0xC1; 32]),
            salt: [0x5A; 32],
            entries,
            params_votes: BTreeMap::from([(
                test_key(2),
                ChannelParams {
                    minimum_sequencer_stake: 2_000_000,
                    posting_timeframe: 600,
                    posting_timeout: 50,
                    max_block_size: 1 << 19,
                    finality_depth: 5,
                },
            )]),
            slashed: BTreeSet::from([test_key(3)]),
        }
    }

    #[test]
    fn sequencer_stake_config_does_not_decode_as_stake_record() {
        let bytes = test_config().to_bytes();
        assert_eq!(StakeRecord::from_bytes(&bytes), None);
    }

    #[test]
    fn stake_record_does_not_decode_as_sequencer_stake_config() {
        // Secondary to the config account's id check, which is what actually
        // keeps an ownership account from being passed as the config.
        let bytes = StakeRecord {
            sequencer_key: test_key(0),
        }
        .to_bytes();
        assert_eq!(SequencerStakeConfig::from_bytes(&bytes), None);
    }

    #[test]
    fn sequencer_stake_config_roundtrip() {
        let config = test_config();
        let bytes = config.to_bytes();
        assert_eq!(SequencerStakeConfig::from_bytes(&bytes), Some(config));
    }

    fn entry(total_staked: u128, pending: u128) -> SequencerEntry {
        SequencerEntry {
            serial: 0,
            account_id: test_destination(),
            total_staked,
            pending_unstake: (pending > 0).then_some(PendingUnstake {
                amount: pending,
                destination: test_destination(),
            }),
        }
    }

    #[test]
    fn net_stake_discounts_what_is_already_pending() {
        assert_eq!(entry(1_000, 0).net_stake(), 1_000);
        assert_eq!(entry(1_000, 400).net_stake(), 600);
        assert_eq!(entry(1_000, 1_000).net_stake(), 0);
    }

    #[test]
    fn unstake_request_may_fully_exit_or_stay_at_the_minimum() {
        let minimum = 1_000;
        let entry = entry(3_000, 0);

        assert!(entry.allows_unstake_request(3_000, minimum), "full exit");
        assert!(
            entry.allows_unstake_request(2_000, minimum),
            "leaves exactly the minimum"
        );
        assert!(
            entry.allows_unstake_request(0, minimum),
            "no-op leaves everything"
        );
    }

    #[test]
    fn unstake_request_may_not_leave_a_nonzero_balance_below_the_minimum() {
        let minimum = 1_000;
        assert!(!entry(3_000, 0).allows_unstake_request(2_500, minimum));
    }

    #[test]
    fn unstake_request_may_not_exceed_the_tracked_stake() {
        // A donation can push the account's balance above `total_staked`; a
        // request sized off that balance is rejected here.
        let minimum = 1_000;
        let donated_balance = 3_001;
        let entry = entry(3_000, 0);

        assert!(!entry.allows_unstake_request(donated_balance, minimum));
        assert!(entry.allows_unstake_request(entry.total_staked, minimum));
    }

    #[test]
    fn unstake_request_is_measured_against_stake_not_already_pending() {
        let minimum = 1_000;
        let entry = entry(3_000, 2_000);

        assert!(
            !entry.allows_unstake_request(3_000, minimum),
            "2000 is already spoken for"
        );
        assert!(
            entry.allows_unstake_request(1_000, minimum),
            "exits what is left"
        );
    }

    #[test]
    fn sequencer_stake_config_account_id_is_deterministic() {
        assert_eq!(
            sequencer_stake_config_account_id(PROGRAM_ID),
            sequencer_stake_config_account_id(PROGRAM_ID)
        );
    }
    #[test]
    fn no_single_key_can_ever_reach_the_threshold() {
        let expected = [
            (0, 2),
            (1, 2),
            (2, 2),
            (3, 2),
            (4, 3),
            (5, 4),
            (6, 4),
            (7, 5),
            (9, 6),
            (usize::MAX, TWO_THIRDS_OF_MAX),
        ];
        for (committee_size, threshold) in expected {
            assert_eq!(
                slash_approval_threshold(committee_size),
                threshold,
                "committee of {committee_size}"
            );
            // The whole security property: a Slash carries no proof of the
            // offence, so one key must never be able to burn a peer's stake.
            assert!(
                threshold >= 2,
                "a committee of {committee_size} lets one key slash alone"
            );
        }
    }

    #[test]
    fn slashing_is_inert_below_three_sequencers() {
        // The offender is a committee member and never approves its own slash,
        // so a threshold above the rest of the committee can never be met.
        for committee_size in 0..=2_usize {
            let could_sign = committee_size.saturating_sub(1);
            assert!(
                slash_approval_threshold(committee_size) > could_sign,
                "a committee of {committee_size} can still be slashed"
            );
        }
    }

    #[test]
    fn every_honest_key_suffices_from_three_sequencers_up() {
        // Liveness: the non-offenders can always clear the bar on their own.
        for committee_size in 3..=32_usize {
            assert!(
                slash_approval_threshold(committee_size) < committee_size,
                "a committee of {committee_size} could never slash anyone"
            );
        }
    }
    #[test]
    fn params_change_at_two_thirds_of_the_committee() {
        let expected = [
            (0, 1),
            (1, 1),
            (2, 2),
            (3, 2),
            (4, 3),
            (5, 4),
            (6, 4),
            (7, 5),
            (9, 6),
            (usize::MAX, TWO_THIRDS_OF_MAX),
        ];
        for (committee_size, threshold) in expected {
            assert_eq!(
                params_vote_threshold(committee_size),
                threshold,
                "committee of {committee_size}"
            );
        }
    }

    #[test]
    fn a_key_on_its_way_out_is_neither_an_approver_nor_a_head_to_count() {
        let staying = SequencerKey::new(
            ed25519_dalek::SigningKey::from_bytes(&[1; 32])
                .verifying_key()
                .to_bytes(),
        )
        .expect("valid key");
        let leaving = SequencerKey::new(
            ed25519_dalek::SigningKey::from_bytes(&[2; 32])
                .verifying_key()
                .to_bytes(),
        )
        .expect("valid key");
        let config = SequencerStakeConfig {
            next_serial: 0,
            channel_params: Some(ChannelParams {
                minimum_sequencer_stake: 1_000,
                posting_timeframe: 300,
                posting_timeout: 25,
                max_block_size: 1 << 20,
                finality_depth: 5,
            }),
            channel_id: Some([0xC1; 32]),
            salt: [0x5A; 32],
            entries: BTreeMap::from([(staying, entry(1_000, 0)), (leaving, entry(1_000, 1_000))]),
            params_votes: BTreeMap::new(),
            slashed: BTreeSet::new(),
        };

        assert!(config.is_accredited_committee_member(&staying));
        assert!(
            !config.is_accredited_committee_member(&leaving),
            "a fully pending unstake leaves nothing backing the key"
        );
        assert_eq!(
            config.accredited_committee_members_count(),
            1,
            "an exiting key must not raise the threshold its peers have to clear"
        );
    }

    #[test]
    fn the_cancel_quorum_is_what_two_thirds_leaves_out() {
        let thresholds: Vec<(usize, usize)> = (1..=7)
            .map(|size| {
                (
                    Quorum::TwoThirds.threshold(size),
                    Quorum::Minority.threshold(size),
                )
            })
            .collect();

        assert_eq!(
            thresholds,
            vec![(2, 1), (2, 1), (2, 1), (3, 1), (4, 1), (4, 2), (5, 2)]
        );
    }

    /// `system_upgrader` is immutable and sends `VerifyApprovals`, so its encoding and the bytes
    /// approvers sign change only with a new genesis.
    #[test]
    fn verify_approvals_encodings_are_pinned() {
        let signer = test_key(1);
        let message = Message::VerifyApprovals {
            domain: [2; 32],
            payload: vec![3, 4],
            approvals: vec![CommitteeApproval {
                signer,
                valid_until: 5,
                signature: vec![6; 64],
            }],
            quorum: Quorum::Minority,
        };

        let mut expected = vec![7];
        expected.extend_from_slice(&[2; 32]);
        expected.extend_from_slice(&2_u32.to_le_bytes());
        expected.extend_from_slice(&[3, 4]);
        expected.extend_from_slice(&1_u32.to_le_bytes());
        expected.extend_from_slice(&signer.to_bytes());
        expected.extend_from_slice(&5_u64.to_le_bytes());
        expected.extend_from_slice(&64_u32.to_le_bytes());
        expected.extend_from_slice(&[6; 64]);
        expected.push(1);
        assert_eq!(borsh::to_vec(&message).unwrap(), expected);

        let mut signed = vec![2; 32];
        signed.extend_from_slice(&[8; 32]);
        signed.extend_from_slice(&[9; 32]);
        signed.extend_from_slice(&[3, 4]);
        signed.extend_from_slice(&5_u64.to_le_bytes());
        assert_eq!(
            committee_approval_message([2; 32], [8; 32], [9; 32], &[3, 4], 5),
            signed
        );
    }
}
