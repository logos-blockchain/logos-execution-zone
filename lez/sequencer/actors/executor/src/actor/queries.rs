//! Reads of the stored chain that take more than one lookup.

use common::{HashType, block::Block};
use kameo::actor::ActorRef;
use lee::AccountId;
use lee_core::BlockId;
use sequencer_core::storage::{
    CoreStorage,
    blocks::{
        AccountBlockKey, AccountBlockRecord, BlockEventsRecord, BlockIdByTransactionRecord,
        BlockRecord,
    },
};
use sequencer_storage_actor::{encoding::BigEndian, protocol::Get, utils::Pages};

use crate::{
    Result,
    error::Error,
    protocol::{AccountTransactionsCursor, AccountTransactionsPage, MAX_ACCOUNT_TRANSACTIONS_PAGE},
};

/// How many blocks of an account one read of the store returns.
const ACCOUNT_BLOCKS_PAGE: usize = 64;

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
    let mut block_ids = account_block_ids(storage_ref, account_id).await?;
    if block_ids.is_empty() {
        return Ok(None);
    }
    if newest_first {
        block_ids.reverse();
    }

    let mut page = AccountTransactionsPage {
        transactions: Vec::new(),
        next_cursor: None,
    };
    if limit == 0 {
        return Ok(Some(page));
    }

    // The cursor block may be gone since, replaced at its height.
    let first = cursor.map_or(0, |cursor| {
        block_ids.partition_point(|block_id| {
            if newest_first {
                *block_id > cursor.entry
            } else {
                *block_id < cursor.entry
            }
        })
    });
    let mut blocks = block_ids.iter().copied().skip(first).peekable();
    while let Some(block_id) = blocks.next() {
        let skip = cursor
            .filter(|cursor| cursor.entry == block_id)
            .map_or(0, |cursor| cursor.tx);
        let mut affecting: Vec<_> = stored_block(storage_ref, block_id)
            .await?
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
                blocks.peek().map(|&following| AccountTransactionsCursor {
                    entry: following,
                    tx: 0,
                })
            };
            break;
        }
    }
    Ok(Some(page))
}

/// Ids of the stored blocks affecting `account_id`, lowest first.
async fn account_block_ids<S: CoreStorage>(
    storage_ref: &ActorRef<S>,
    account_id: AccountId,
) -> Result<Vec<BlockId>> {
    let mut block_ids = Vec::new();
    let mut pages = Pages::<_, AccountBlockRecord>::new(
        storage_ref,
        Some(AccountBlockKey::new(account_id, 0)),
        Some(AccountBlockKey::new(account_id, BlockId::MAX)),
        ACCOUNT_BLOCKS_PAGE,
    );
    while let Some(entries) = pages.next().await? {
        block_ids.extend(entries.into_iter().map(|(_key, entry)| entry.block_id));
    }
    Ok(block_ids)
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

pub async fn events_at_block<S: CoreStorage>(
    storage_ref: &ActorRef<S>,
    block_id: u64,
) -> Result<BlockEventsRecord> {
    storage_ref
        .ask(Get::<BlockEventsRecord>::new(BigEndian::new(&block_id)))
        .await?
        .ok_or_else(|| {
            Error::StorageInconsistency(format!("Index points to the absent block {block_id}"))
        })
}
