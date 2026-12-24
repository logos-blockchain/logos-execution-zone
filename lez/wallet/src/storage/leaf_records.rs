//! Which WOTS+ leaf each account, public or private, signs with next. A leaf is spent once its
//! transaction is submitted, so the record is saved before a transaction is sent, never after.
//!
//! Per account: how many transactions were sent at each rotation count, kept for every count so a
//! rollback to an earlier count never reuses a leaf, and whether leaves are taken from the end of
//! the tree (an account this wallet did not create, whose earlier leaves another wallet may have
//! used). Counters only: nothing here is secret.

use std::{
    collections::BTreeMap,
    io::ErrorKind,
    path::{Path, PathBuf},
};

use anyhow::{Context as _, Result};
use lee::AccountId;
use lee_core::signing_key::RotationCount;
use serde::{Deserialize, Serialize};

const LEAVES: u8 = lee::signature::WOTS_LEAVES;

/// An account and the rotation count it signs at: the key a leaf is spent from.
pub type SignerCount = (AccountId, RotationCount);

/// Where an account takes leaves from the end of the tree.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
enum Foreign {
    #[default]
    No,
    /// A restored or imported account: at whatever count it first signs at.
    NextSigned,
    At(u128),
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct AccountLeaves {
    /// Transactions sent at each rotation count.
    spent: BTreeMap<u128, u8>,
    foreign: Foreign,
}

impl AccountLeaves {
    fn attempts(&self, count: RotationCount) -> u8 {
        self.spent.get(&count.0).copied().unwrap_or(0)
    }

    const fn descending(&self, count: RotationCount) -> bool {
        match self.foreign {
            Foreign::No => false,
            Foreign::NextSigned => true,
            Foreign::At(at) => at == count.0,
        }
    }

    fn leaf(&self, count: RotationCount) -> Option<u8> {
        let last = LEAVES.checked_sub(1)?;
        let attempts = self.attempts(count);
        if self.descending(count) {
            last.checked_sub(attempts)
        } else {
            (attempts <= last).then_some(attempts)
        }
    }

    fn spend(&mut self, count: RotationCount) {
        if self.foreign == Foreign::NextSigned {
            self.foreign = Foreign::At(count.0);
        }
        let attempts = self.spent.entry(count.0).or_insert(0);
        *attempts = attempts.saturating_add(1);
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum LeafError {
    #[error(
        "Account {account} sent {LEAVES} transactions at rotation count {}, one per one-time key, and \
         none was included: rotate its key manually",
        count.0
    )]
    Exhausted {
        account: AccountId,
        count: RotationCount,
    },
}

pub struct LeafRecords {
    path: PathBuf,
    records: BTreeMap<AccountId, AccountLeaves>,
}

impl LeafRecords {
    pub fn open(path: PathBuf) -> Result<Self> {
        let records = match std::fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .with_context(|| format!("Failed to parse {}", path.display()))?,
            Err(error) if error.kind() == ErrorKind::NotFound => BTreeMap::new(),
            Err(error) => {
                return Err(error).with_context(|| format!("Failed to read {}", path.display()));
            }
        };
        Ok(Self { path, records })
    }

    /// Whether a signature by `account` was already sent at `count`.
    #[must_use]
    pub fn sent_at(&self, account: AccountId, count: RotationCount) -> bool {
        self.records
            .get(&account)
            .is_some_and(|leaves| leaves.attempts(count) > 0)
    }

    /// The leaf `account`'s next signature at `count` uses.
    pub fn next_leaf(&self, account: AccountId, count: RotationCount) -> Result<u8, LeafError> {
        self.records
            .get(&account)
            .map_or(Some(0), |leaves| leaves.leaf(count))
            .ok_or(LeafError::Exhausted { account, count })
    }

    /// Spends the next leaf of each `(account, count)` and saves, before the signatures are sent.
    pub fn spend(&mut self, signers: &[SignerCount]) -> Result<()> {
        for &(account, count) in signers {
            self.records.entry(account).or_default().spend(count);
        }
        self.save()
    }

    /// Marks an account this wallet did not create: it takes leaves from the end of the tree at
    /// `count`, or at whatever count it next signs at, unless it already has a record.
    pub fn mark_foreign(&mut self, account: AccountId, count: Option<RotationCount>) -> Result<()> {
        if self.records.contains_key(&account) {
            return Ok(());
        }
        self.records.insert(
            account,
            AccountLeaves {
                spent: BTreeMap::new(),
                foreign: count.map_or(Foreign::NextSigned, |count| Foreign::At(count.0)),
            },
        );
        self.save()
    }

    /// Written to a temporary file, then renamed over the old one, so a crash leaves either.
    fn save(&self) -> Result<()> {
        let bytes = serde_json::to_vec(&self.records)?;
        let temporary = temporary_path(&self.path);
        std::fs::write(&temporary, bytes)
            .with_context(|| format!("Failed to write {}", temporary.display()))?;
        std::fs::File::open(&temporary)?.sync_all()?;
        std::fs::rename(&temporary, &self.path)
            .with_context(|| format!("Failed to replace {}", self.path.display()))
    }
}

fn temporary_path(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".tmp");
    path.with_file_name(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACCOUNT: AccountId = AccountId::new([1; 32]);

    fn records() -> (LeafRecords, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        (
            LeafRecords::open(dir.path().join("wallet.leaves")).unwrap(),
            dir,
        )
    }

    #[test]
    fn leaves_are_taken_in_order_and_start_over_at_a_new_count() {
        let (mut records, _dir) = records();
        assert_eq!(records.next_leaf(ACCOUNT, RotationCount(4)), Ok(0));
        assert!(!records.sent_at(ACCOUNT, RotationCount(4)));

        records.spend(&[(ACCOUNT, RotationCount(4))]).unwrap();
        assert!(records.sent_at(ACCOUNT, RotationCount(4)));
        assert_eq!(records.next_leaf(ACCOUNT, RotationCount(4)), Ok(1));

        assert_eq!(records.next_leaf(ACCOUNT, RotationCount(5)), Ok(0));
        assert!(!records.sent_at(ACCOUNT, RotationCount(5)));
    }

    #[test]
    fn a_count_runs_out_after_every_leaf_is_spent() {
        let (mut records, _dir) = records();
        for _ in 0..LEAVES {
            records.spend(&[(ACCOUNT, RotationCount(0))]).unwrap();
        }
        assert_eq!(
            records.next_leaf(ACCOUNT, RotationCount(0)),
            Err(LeafError::Exhausted {
                account: ACCOUNT,
                count: RotationCount(0)
            })
        );
    }

    #[test]
    fn a_foreign_account_counts_down_at_its_first_count_only() {
        let (mut records, _dir) = records();
        records.mark_foreign(ACCOUNT, None).unwrap();
        assert_eq!(records.next_leaf(ACCOUNT, RotationCount(9)), Ok(LEAVES - 1));
        records.spend(&[(ACCOUNT, RotationCount(9))]).unwrap();
        assert_eq!(records.next_leaf(ACCOUNT, RotationCount(9)), Ok(LEAVES - 2));

        // A later count has nothing a lost wallet could have used.
        assert_eq!(records.next_leaf(ACCOUNT, RotationCount(10)), Ok(0));
    }

    #[test]
    fn marking_a_known_account_foreign_keeps_its_record() {
        let (mut records, _dir) = records();
        records.spend(&[(ACCOUNT, RotationCount(2))]).unwrap();
        records
            .mark_foreign(ACCOUNT, Some(RotationCount(2)))
            .unwrap();
        assert_eq!(records.next_leaf(ACCOUNT, RotationCount(2)), Ok(1));
    }

    #[test]
    fn a_foreign_account_marked_at_a_count_counts_down_there_only() {
        let (mut records, _dir) = records();
        records
            .mark_foreign(ACCOUNT, Some(RotationCount(4)))
            .unwrap();
        assert_eq!(records.next_leaf(ACCOUNT, RotationCount(4)), Ok(LEAVES - 1));
        assert_eq!(records.next_leaf(ACCOUNT, RotationCount(5)), Ok(0));
    }

    #[test]
    fn a_rollback_to_an_earlier_count_takes_its_next_unspent_leaf() {
        let (mut records, _dir) = records();
        records.spend(&[(ACCOUNT, RotationCount(4))]).unwrap();
        records.spend(&[(ACCOUNT, RotationCount(5))]).unwrap();
        assert!(records.sent_at(ACCOUNT, RotationCount(4)));
        assert_eq!(records.next_leaf(ACCOUNT, RotationCount(4)), Ok(1));
    }

    #[test]
    fn a_foreign_account_still_counts_down_after_a_rollback_to_its_first_count() {
        let (mut records, _dir) = records();
        records.mark_foreign(ACCOUNT, None).unwrap();
        records.spend(&[(ACCOUNT, RotationCount(9))]).unwrap();
        records.spend(&[(ACCOUNT, RotationCount(10))]).unwrap();
        assert_eq!(records.next_leaf(ACCOUNT, RotationCount(10)), Ok(1));
        assert_eq!(records.next_leaf(ACCOUNT, RotationCount(9)), Ok(LEAVES - 2));
    }

    #[test]
    fn records_survive_reopening() {
        let (mut records, dir) = records();
        records.spend(&[(ACCOUNT, RotationCount(3))]).unwrap();
        let reopened = LeafRecords::open(dir.path().join("wallet.leaves")).unwrap();
        assert_eq!(reopened.next_leaf(ACCOUNT, RotationCount(3)), Ok(1));
    }
}
