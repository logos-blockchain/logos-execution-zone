//! Reads of the stored chain that take more than one lookup.

use common::{HashType, block::Block};
use kameo::actor::ActorRef;
use lee::AccountId;
use lee_core::BlockId;
use sequencer_core::storage::{
    CoreStorage,
    blocks::{AccountBlockKey, AccountBlockRecord, BlockIdByTransactionRecord, BlockRecord},
};
use sequencer_storage_actor::{
    encoding::BigEndian,
    protocol::{Get, GetRange, GetRangeBack, RangeStart},
};

use crate::{
    Result,
    error::Error,
    protocol::{AccountTransactionsCursor, AccountTransactionsPage, MAX_ACCOUNT_TRANSACTIONS_PAGE},
};

/// How many blocks of an account one read of the store returns.
const ACCOUNT_BLOCKS_PAGE: usize = 64;

/// Ids of the stored blocks affecting an account, read a page at a time from a block on.
struct AccountBlocks {
    account_id: AccountId,
    newest_first: bool,
    next_start: Option<RangeStart<AccountBlockRecord>>,
    read: std::collections::VecDeque<BlockId>,
}

impl AccountBlocks {
    fn new(account_id: AccountId, from: Option<BlockId>, newest_first: bool) -> Self {
        let from = from.unwrap_or(if newest_first { BlockId::MAX } else { 0 });
        Self {
            account_id,
            newest_first,
            next_start: Some(RangeStart::At(AccountBlockKey::new(account_id, from))),
            read: std::collections::VecDeque::new(),
        }
    }

    async fn next<S: CoreStorage>(&mut self, storage_ref: &ActorRef<S>) -> Result<Option<BlockId>> {
        if self.read.is_empty()
            && let Some(start) = self.next_start.take()
        {
            let entries = if self.newest_first {
                storage_ref
                    .ask(GetRangeBack {
                        start,
                        end: Some(AccountBlockKey::new(self.account_id, 0)),
                        limit: ACCOUNT_BLOCKS_PAGE,
                    })
                    .await?
            } else {
                storage_ref
                    .ask(GetRange {
                        start,
                        end: Some(AccountBlockKey::new(self.account_id, BlockId::MAX)),
                        limit: ACCOUNT_BLOCKS_PAGE,
                    })
                    .await?
            };
            if entries.len() == ACCOUNT_BLOCKS_PAGE {
                self.next_start = entries
                    .last()
                    .map(|(key, _entry)| RangeStart::After(key.clone()));
            }
            self.read
                .extend(entries.into_iter().map(|(_key, entry)| entry.block_id));
        }
        Ok(self.read.pop_front())
    }

    async fn any<S: CoreStorage>(storage_ref: &ActorRef<S>, account_id: AccountId) -> Result<bool> {
        Ok(Self::new(account_id, None, false)
            .next(storage_ref)
            .await?
            .is_some())
    }
}

/// The stored block holding the transaction `hash`, and the position of the transaction in it.
pub async fn block_with_transaction<S: CoreStorage>(
    storage_ref: &ActorRef<S>,
    hash: HashType,
) -> Result<Option<(Block, usize)>> {
    let Some(index) = storage_ref
        .ask(Get::<BlockIdByTransactionRecord>::new(hash))
        .await?
    else {
        return Ok(None);
    };
    let block = stored_block(storage_ref, index.block_id).await?.block;
    Ok(block
        .body
        .transactions
        .iter()
        .position(|transaction| transaction.hash() == hash)
        .map(|position| (block, position)))
}

/// Up to `limit`, capped at [`MAX_ACCOUNT_TRANSACTIONS_PAGE`], of the stored transactions affecting
/// `account_id`, from `cursor` on, latest first if `newest_first`. `None` when no stored block
/// affects the account.
pub async fn account_transactions<S: CoreStorage>(
    storage_ref: &ActorRef<S>,
    account_id: AccountId,
    cursor: Option<AccountTransactionsCursor>,
    limit: u64,
    newest_first: bool,
) -> Result<Option<AccountTransactionsPage>> {
    let limit = usize::try_from(limit.min(MAX_ACCOUNT_TRANSACTIONS_PAGE)).unwrap_or(usize::MAX);
    let mut page = AccountTransactionsPage {
        transactions: Vec::new(),
        next_cursor: None,
    };
    // The cursor block may be gone since, replaced at its height.
    let mut blocks =
        AccountBlocks::new(account_id, cursor.map(|cursor| cursor.entry), newest_first);
    let mut read_any = false;
    while limit > 0
        && let Some(block_id) = blocks.next(storage_ref).await?
    {
        read_any = true;
        let skip = cursor
            .filter(|cursor| cursor.entry == block_id)
            .map_or(0, |cursor| cursor.tx);
        // Gone since the index read, as a reorg can shorten the head.
        let Some(record) = storage_ref
            .ask(Get::<BlockRecord>::new(BigEndian::new(&block_id)))
            .await?
        else {
            continue;
        };
        let mut affecting: Vec<_> = record
            .block
            .body
            .transactions
            .into_iter()
            .filter(|transaction| {
                transaction
                    .affected_public_account_ids()
                    .contains(&account_id)
            })
            .collect();
        if newest_first {
            affecting.reverse();
        }

        let mut unread = affecting
            .into_iter()
            .skip(usize::try_from(skip).unwrap_or(usize::MAX));
        let mut read = skip;
        while page.transactions.len() < limit
            && let Some(transaction) = unread.next()
        {
            page.transactions.push(transaction);
            read = read.saturating_add(1);
        }

        if page.transactions.len() >= limit {
            page.next_cursor = if unread.next().is_some() {
                Some(AccountTransactionsCursor {
                    entry: block_id,
                    tx: read,
                })
            } else {
                blocks
                    .next(storage_ref)
                    .await?
                    .map(|following| AccountTransactionsCursor {
                        entry: following,
                        tx: 0,
                    })
            };
            break;
        }
    }
    if !read_any && !AccountBlocks::any(storage_ref, account_id).await? {
        return Ok(None);
    }
    Ok(Some(page))
}

async fn stored_block<S: CoreStorage>(
    storage_ref: &ActorRef<S>,
    block_id: u64,
) -> Result<BlockRecord> {
    storage_ref
        .ask(Get::<BlockRecord>::new(BigEndian::new(&block_id)))
        .await?
        .ok_or_else(|| {
            Error::StorageInconsistency(format!("Index points to the absent block {block_id}"))
        })
}
