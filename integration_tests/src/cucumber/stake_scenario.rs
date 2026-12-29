//! Node-level (L3) scenario state backing the sequencer registration Cucumber
//! scenarios.
//!
//! The scenarios run against a deployed LEZ stack: transactions are signed and
//! submitted through the scenario wallet and every assertion reads state back
//! through the sequencer's RPC API. This module owns only the per-scenario
//! bookkeeping — the cast of account ids, the amount vocabulary, message
//! builders and the record of the last submission. Chain access lives in the
//! step helpers.
//!
//! A submission handed to the node is admitted to the mempool first and only
//! executed during block building; a rejected transaction is dropped from the
//! block without any error surfacing through the RPC API. Rejection scenarios
//! therefore assert non-inclusion plus unchanged accounts instead of the
//! in-program rejection message.

use std::{collections::BTreeMap, str::FromStr, time::Duration};

use borsh::BorshSerialize;
use common::HashType;
use lee::{Account, AccountId, program::Program};
use lee_core::{
    account::Actor,
    native_token,
    program::{MessageData, ProgramId},
};
use sequencer_stake_core::SequencerKey;
use test_guest_core::Script;

use crate::cucumber::error::StepError;

/// Deterministic channel signing seeds, fed through the shared
/// `sequencer_signing_key_from_seed` fixture derivation: each scenario runs
/// against a fresh chain, so fixed seeds cannot collide across scenarios.
const SEQUENCER_KEY_SEED: u32 = 0x51;
const SECOND_SEQUENCER_KEY_SEED: u32 = 0x52;

/// The last transaction handed to the sequencer, kept for the inclusion
/// assertions.
pub struct SubmissionRecord {
    /// Transaction hash returned by the mempool admission.
    pub hash: HashType,
    /// Amount the submission attempted to move.
    pub amount: u128,
}

/// Pre-submission snapshot of every account the submission can touch, so
/// balance deltas and atomicity can be asserted against exact pre-states.
pub struct AccountsSnapshot {
    accounts: Vec<(AccountId, Account)>,
}

impl AccountsSnapshot {
    /// Creates a snapshot from `(account id, pre-state)` pairs.
    #[must_use]
    pub const fn new(accounts: Vec<(AccountId, Account)>) -> Self {
        Self { accounts }
    }

    /// Returns the snapshotted accounts.
    #[must_use]
    pub fn accounts(&self) -> &[(AccountId, Account)] {
        &self.accounts
    }

    /// Returns the snapshotted state of one account, or a typed error if the
    /// account was not part of the snapshot.
    pub fn account(&self, account_id: AccountId) -> Result<&Account, StepError> {
        self.accounts
            .iter()
            .find_map(|(id, account)| (*id == account_id).then_some(account))
            .ok_or_else(|| StepError::LogicalError {
                message: format!("account {account_id} is not part of the pre-state snapshot"),
            })
    }
}

/// Scenario-level name for one of the accounts a registration scenario can
/// touch, as written in the feature file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccountRole {
    /// The `sequencer_stake` config account.
    Config,
    /// The account paying the stake.
    Funding,
    /// The ownership account of the scenario's sequencer key.
    Ownership,
    /// The stake funds PDA custodying the stake of the ownership account.
    Funds,
    /// The ownership account of the second staked key.
    SecondOwnership,
}

impl FromStr for AccountRole {
    type Err = StepError;

    fn from_str(role: &str) -> Result<Self, Self::Err> {
        match role.trim() {
            "config" => Ok(Self::Config),
            "funding" => Ok(Self::Funding),
            "ownership" => Ok(Self::Ownership),
            "funds" => Ok(Self::Funds),
            "second ownership" => Ok(Self::SecondOwnership),
            other => Err(StepError::LogicalError {
                message: format!("unknown account role '{other}'"),
            }),
        }
    }
}

/// Per-scenario cast of a registration scenario: one funding account, one
/// ownership account, one sequencer key, plus the observations recorded by
/// earlier steps.
pub struct StakeScenario {
    minimum_stake: u128,
    wait_timeout: Option<Duration>,
    sequencer_key: SequencerKey,
    second_sequencer_key: SequencerKey,
    funding_id: Option<AccountId>,
    ownership_id: Option<AccountId>,
    second_ownership_id: Option<AccountId>,
    off_curve_bytes: Option<[u8; 32]>,
    /// Test programs deployed at runtime, keyed by image id: the header
    /// account each deployment claimed, which is how a deployed program is
    /// addressed.
    deployed_programs: BTreeMap<ProgramId, AccountId>,
    snapshot: Option<AccountsSnapshot>,
    last_submission: Option<SubmissionRecord>,
}

impl StakeScenario {
    /// Creates the scenario cast against the deployed chain's configured
    /// minimum stake.
    #[must_use]
    pub fn new(minimum_stake: u128) -> Self {
        Self {
            minimum_stake,
            wait_timeout: None,
            sequencer_key: sequencer_key_from_seed(SEQUENCER_KEY_SEED),
            second_sequencer_key: sequencer_key_from_seed(SECOND_SEQUENCER_KEY_SEED),
            funding_id: None,
            ownership_id: None,
            second_ownership_id: None,
            off_curve_bytes: None,
            deployed_programs: BTreeMap::new(),
            snapshot: None,
            last_submission: None,
        }
    }

    /// Returns the chain's configured minimum sequencer stake.
    #[must_use]
    pub const fn minimum_stake(&self) -> u128 {
        self.minimum_stake
    }

    /// Stores the upper bound every inclusion and non-inclusion wait gives up
    /// at, as declared by the scenario.
    pub const fn set_wait_timeout(&mut self, timeout: Duration) {
        self.wait_timeout = Some(timeout);
    }

    /// Returns the declared wait bound, or a typed error if the scenario has
    /// not stated one.
    pub fn wait_timeout(&self) -> Result<Duration, StepError> {
        self.wait_timeout.ok_or(StepError::MissingObservation {
            field: "chain wait timeout",
        })
    }

    /// Resolves a scenario-level account role to the account id it currently
    /// denotes, or a typed error if that account has not been set up.
    pub fn account_id(&self, role: AccountRole) -> Result<AccountId, StepError> {
        match role {
            AccountRole::Config => Ok(system_accounts::sequencer_stake_config_account_id()),
            AccountRole::Funding => self.funding_id(),
            AccountRole::Ownership => self.ownership_id(),
            AccountRole::Funds => self.funds_id(),
            AccountRole::SecondOwnership => self.second_ownership_id(),
        }
    }

    /// Returns the stake funds PDA of the ownership account, where a `Stake`
    /// custodies the staked balance.
    pub fn funds_id(&self) -> Result<AccountId, StepError> {
        self.ownership_id()
            .map(|ownership_id| system_accounts::stake_funds_account_id(&ownership_id))
    }

    /// Returns the scenario's sequencer key.
    #[must_use]
    pub const fn sequencer_key(&self) -> SequencerKey {
        self.sequencer_key
    }

    /// Returns the sequencer key staked by the second-registration setup step.
    #[must_use]
    pub const fn second_sequencer_key(&self) -> SequencerKey {
        self.second_sequencer_key
    }

    /// Stores the funding account created by a setup step, replacing any
    /// earlier funding account.
    pub const fn set_funding_id(&mut self, account_id: AccountId) {
        self.funding_id = Some(account_id);
    }

    /// Returns the funding account id, or a typed error before setup.
    pub fn funding_id(&self) -> Result<AccountId, StepError> {
        self.funding_id.ok_or(StepError::MissingObservation {
            field: "funding account",
        })
    }

    /// Stores the ownership account created by a setup step.
    pub const fn set_ownership_id(&mut self, account_id: AccountId) {
        self.ownership_id = Some(account_id);
    }

    /// Returns the ownership account id, or a typed error before setup.
    pub fn ownership_id(&self) -> Result<AccountId, StepError> {
        self.ownership_id.ok_or(StepError::MissingObservation {
            field: "ownership account",
        })
    }

    /// Stores the ownership account of the second staked key.
    pub const fn set_second_ownership_id(&mut self, account_id: AccountId) {
        self.second_ownership_id = Some(account_id);
    }

    /// Returns the ownership account of the second staked key, or a typed
    /// error before that setup step ran.
    pub fn second_ownership_id(&self) -> Result<AccountId, StepError> {
        self.second_ownership_id
            .ok_or(StepError::MissingObservation {
                field: "second staked sequencer key",
            })
    }

    /// Stores the off-curve byte string used by the `SequencerKey` decoding
    /// scenario.
    pub const fn set_off_curve_bytes(&mut self, bytes: [u8; 32]) {
        self.off_curve_bytes = Some(bytes);
    }

    /// Returns the stored off-curve bytes, or a typed error before setup.
    pub fn off_curve_bytes(&self) -> Result<[u8; 32], StepError> {
        self.off_curve_bytes.ok_or(StepError::MissingObservation {
            field: "off-curve key bytes",
        })
    }

    /// Records the account a runtime deployment of `program` claimed.
    pub fn set_deployed_program(&mut self, program: &Program, account_id: AccountId) {
        self.deployed_programs.insert(program.id(), account_id);
    }

    /// Returns the account `program` was deployed at, or a typed error if the
    /// scenario has not deployed it.
    pub fn deployed_program(&self, program: &Program) -> Result<AccountId, StepError> {
        self.deployed_programs
            .get(&program.id())
            .copied()
            .ok_or(StepError::MissingObservation {
                field: "deployed test program",
            })
    }

    /// Stores the pre-submission account snapshot.
    pub fn set_snapshot(&mut self, snapshot: AccountsSnapshot) {
        self.snapshot = Some(snapshot);
    }

    /// Returns the pre-submission snapshot, or a typed error before any
    /// submission.
    pub fn snapshot(&self) -> Result<&AccountsSnapshot, StepError> {
        self.snapshot.as_ref().ok_or(StepError::MissingObservation {
            field: "pre-submission snapshot",
        })
    }

    /// Records the last transaction handed to the sequencer.
    pub const fn record_submission(&mut self, record: SubmissionRecord) {
        self.last_submission = Some(record);
    }

    /// Returns the last submission, or a typed error before any transaction
    /// was submitted.
    pub fn last_submission(&self) -> Result<&SubmissionRecord, StepError> {
        self.last_submission
            .as_ref()
            .ok_or(StepError::MissingObservation {
                field: "stake submission",
            })
    }

    /// Resolves a Gherkin stake-amount expression against the configured
    /// minimum. Plain integers are accepted as a fallback.
    pub fn amount(&self, expression: &str) -> Result<u128, StepError> {
        let minimum = self.minimum_stake;
        let amount = match expression.trim().to_lowercase().as_str() {
            "the minimum stake" => Some(minimum),
            "one below the minimum stake" => minimum.checked_sub(1),
            "twice the minimum stake" => minimum.checked_mul(2),
            "ten times the minimum stake" => minimum.checked_mul(10),
            other => other.parse::<u128>().ok(),
        };
        amount.ok_or_else(|| StepError::InvalidArgument {
            message: format!("unsupported stake amount expression '{expression}'"),
        })
    }
}

/// Borsh mirror of `sequencer_stake_core::Message::Stake` with the
/// `SequencerKey` field widened to raw bytes, so an off-curve key can be
/// serialized into an otherwise well-formed message (case P-24). The variant
/// index and field order match the real message.
#[derive(borsh::BorshSerialize)]
enum RawStakeMessage {
    Stake {
        sequencer_key: [u8; 32],
        amount: u128,
        has_record: bool,
        funding: AccountId,
        admission: Option<sequencer_stake_core::Admission>,
    },
}

/// Derives the sequencer key for a fixed seed through the shared fixture
/// derivation, keeping every test sequencer key on one derivation path.
fn sequencer_key_from_seed(seed: u32) -> SequencerKey {
    let bytes = crate::config::sequencer_signing_key_from_seed(seed)
        .public_key()
        .to_bytes();
    SequencerKey::new(bytes).expect("a channel signing public key is a valid Ed25519 public key")
}

/// Serialized native `Transfer` moving `amount` to `to`.
pub fn transfer_message(to: AccountId, amount: u128) -> Result<MessageData, StepError> {
    Program::serialize_message(native_token::Message::Transfer { to, amount }).map_err(|error| {
        StepError::LogicalError {
            message: format!("failed to serialize the transfer message: {error}"),
        }
    })
}

#[must_use]
pub fn sequencer_secret(sequencer_key: SequencerKey) -> Option<[u8; 32]> {
    [SEQUENCER_KEY_SEED, SECOND_SEQUENCER_KEY_SEED]
        .into_iter()
        .find(|seed| sequencer_key_from_seed(*seed) == sequencer_key)
        .map(|seed| *crate::config::sequencer_signing_key_from_seed(seed).as_bytes())
}

/// `sequencer_stake::Stake` for `sequencer_key`, paid from `funding`;
/// `has_record` says whether the ownership account already holds a stake record.
#[must_use]
pub const fn stake(
    sequencer_key: SequencerKey,
    amount: u128,
    has_record: bool,
    funding: AccountId,
    admission: Option<sequencer_stake_core::Admission>,
) -> sequencer_stake_core::Message {
    sequencer_stake_core::Message::Stake {
        sequencer_key,
        amount,
        has_record,
        funding,
        admission,
    }
}

/// Serialized [`stake`] message.
pub fn stake_message(
    sequencer_key: SequencerKey,
    amount: u128,
    has_record: bool,
    funding: AccountId,
    admission: Option<sequencer_stake_core::Admission>,
) -> Result<MessageData, StepError> {
    Program::serialize_message(stake(sequencer_key, amount, has_record, funding, admission))
        .map_err(|error| StepError::LogicalError {
            message: format!("failed to serialize the Stake message: {error}"),
        })
}

/// Serialized `Script` for the `scripted` test program: relay `message` to the
/// actor `to` as a synchronous send, so `to` sees the scripted actor, not the
/// transaction, as its sender.
pub fn relayed_message<M: BorshSerialize>(
    to: Actor,
    message: &M,
) -> Result<MessageData, StepError> {
    Program::serialize_message(Script::default().send_sync(to, message)).map_err(|error| {
        StepError::LogicalError {
            message: format!("failed to serialize the relaying script: {error}"),
        }
    })
}

/// Serialized `Stake` carrying `key_bytes` in the `SequencerKey` position
/// (case P-24).
pub fn raw_stake_message(
    key_bytes: [u8; 32],
    amount: u128,
    funding: AccountId,
) -> Result<MessageData, StepError> {
    Program::serialize_message(RawStakeMessage::Stake {
        sequencer_key: key_bytes,
        amount,
        has_record: false,
        funding,
        admission: None,
    })
    .map_err(|error| StepError::LogicalError {
        message: format!("failed to serialize the raw Stake message: {error}"),
    })
}

/// Layout guard for [`RawStakeMessage`]: a raw message carrying on-curve key
/// bytes must round-trip into the real `Message::Stake`. Without this positive
/// control, any drift in the `Message` enum would make every raw message fail
/// to decode and case P-24 pass vacuously.
fn assert_raw_stake_layout_matches(amount: u128, funding: AccountId) -> Result<(), StepError> {
    let control_key = sequencer_key_from_seed(SEQUENCER_KEY_SEED);
    let bytes = raw_stake_message(control_key.to_bytes(), amount, funding)?;
    let decoded = borsh::from_slice::<sequencer_stake_core::Message>(&bytes).map_err(|error| {
        StepError::LogicalError {
            message: format!(
                "RawStakeMessage no longer mirrors Message::Stake: an on-curve control key fails \
                 to decode: {error}"
            ),
        }
    })?;
    let expected = sequencer_stake_core::Message::Stake {
        sequencer_key: control_key,
        amount,
        has_record: false,
        funding,
        admission: None,
    };
    if decoded != expected {
        return Err(StepError::LogicalError {
            message: format!(
                "RawStakeMessage no longer mirrors Message::Stake: the on-curve control key \
                 decodes as {decoded:?}"
            ),
        });
    }
    Ok(())
}

/// Whether a message carrying `key_bytes` in the `SequencerKey` position fails
/// to deserialize (the message half of case P-24).
///
/// Guarded by a positive control so the failure is attributable to
/// `key_bytes` rather than to message-layout drift.
pub fn raw_key_message_fails_to_decode(
    key_bytes: [u8; 32],
    amount: u128,
    funding: AccountId,
) -> Result<bool, StepError> {
    assert_raw_stake_layout_matches(amount, funding)?;
    let bytes = raw_stake_message(key_bytes, amount, funding)?;
    Ok(borsh::from_slice::<sequencer_stake_core::Message>(&bytes).is_err())
}
