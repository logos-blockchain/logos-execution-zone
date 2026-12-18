use leptos::prelude::*;
#[cfg(feature = "ssr")]
use sequencer_service_rpc::{RpcClient as _, SequencerClient};
use serde::{Deserialize, Serialize};

use crate::types::{
    AccountId, AccountSummary, AccountTransactionsCursor, AccountTransactionsPage, Block, BlockId,
    HashType, SyncStatus, Transaction, TransactionReceipt,
};

/// Most blocks one page of the recent-blocks list may ask for; within what the sequencer serves
/// in one range read.
#[cfg(feature = "ssr")]
const MAX_BLOCKS_PAGE: u64 = 100;

/// Search results structure.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SearchResults {
    pub blocks: Vec<Block>,
    pub transactions: Vec<Transaction>,
    pub accounts: Vec<(AccountId, AccountSummary)>,
}

/// Spelled out, as `ServerFnError::ServerError` leaves the error type to inference, which `?`
/// cannot settle.
#[cfg(feature = "ssr")]
fn server_error(msg: impl Into<String>) -> ServerFnError {
    ServerFnError::ServerError(msg.into())
}

#[cfg(feature = "ssr")]
#[expect(
    clippy::needless_pass_by_value,
    reason = "Passed to `map_err`, which hands over the error by value"
)]
fn rpc_error(err: sequencer_service_rpc::ClientError) -> ServerFnError {
    server_error(format!("RPC error: {err}"))
}

/// The up to `limit` block ids ending at `last`, capped at [`MAX_BLOCKS_PAGE`].
#[cfg(feature = "ssr")]
fn page_range(last: BlockId, limit: u64) -> Option<std::ops::RangeInclusive<BlockId>> {
    if last == 0 || limit == 0 {
        return None;
    }
    let limit = limit.min(MAX_BLOCKS_PAGE);
    Some(last.saturating_sub(limit.saturating_sub(1)).max(1)..=last)
}

/// Get an account's balance, nonce, and per-actor-state sizes.
///
/// Not the whole account, whose reply grows with its actor states: anyone can write enough of
/// them to push it past the RPC size cap for good.
#[server]
pub async fn get_account_summary(account_id: AccountId) -> Result<AccountSummary, ServerFnError> {
    let summary = expect_context::<SequencerClient>()
        .get_account_summary(account_id.into(), None)
        .await
        .map_err(rpc_error)?;
    // An account nothing touched yet reads as empty.
    Ok(summary.map_or(
        AccountSummary {
            nonce: 0,
            balance: Some(0),
            actor_states: Vec::new(),
        },
        Into::into,
    ))
}

/// Search for a block, transaction, or account by query string
#[server]
pub async fn search(query: String) -> Result<SearchResults, ServerFnError> {
    use std::str::FromStr as _;

    let mut blocks = Vec::new();
    let mut transactions = Vec::new();
    let mut accounts = Vec::new();

    if let Ok(hash) = HashType::from_str(&query) {
        if let Ok(block) = get_block_by_hash(hash).await {
            blocks.push(block);
        }
        if let Ok(tx) = get_transaction(hash).await {
            transactions.push(tx);
        }
    }

    if let Ok(account_id) = AccountId::from_str(&query)
        && let Ok(account) = get_account_summary(account_id).await
    {
        accounts.push((account_id, account));
    }

    if let Ok(block_id) = query.parse::<u64>()
        && let Ok(block) = get_block_by_id(block_id).await
    {
        blocks.push(block);
    }

    Ok(SearchResults {
        blocks,
        transactions,
        accounts,
    })
}

/// Get block by ID
#[server]
pub async fn get_block_by_id(block_id: BlockId) -> Result<Block, ServerFnError> {
    expect_context::<SequencerClient>()
        .get_block(block_id)
        .await
        .map_err(rpc_error)?
        .map(Into::into)
        .ok_or_else(|| server_error("Block not found"))
}

/// Get block by hash
#[server]
pub async fn get_block_by_hash(block_hash: HashType) -> Result<Block, ServerFnError> {
    expect_context::<SequencerClient>()
        .get_block_by_hash(block_hash.into())
        .await
        .map_err(rpc_error)?
        .map(Into::into)
        .ok_or_else(|| server_error("Block not found"))
}

/// Get transaction by hash
#[server]
pub async fn get_transaction(tx_hash: HashType) -> Result<Transaction, ServerFnError> {
    expect_context::<SequencerClient>()
        .get_transaction(tx_hash.into())
        .await
        .map_err(rpc_error)?
        .map(|(tx, _block_id)| tx.into())
        .ok_or_else(|| server_error("Transaction not found"))
}

/// Get a transaction's receipt by its hash; `None` for a block's fee and clock transactions.
#[server]
pub async fn get_transaction_receipt(
    tx_hash: HashType,
) -> Result<Option<TransactionReceipt>, ServerFnError> {
    Ok(expect_context::<SequencerClient>()
        .get_transaction_receipt(tx_hash.into())
        .await
        .map_err(rpc_error)?
        .map(Into::into))
}

/// Get up to `limit` blocks before `before` (or from the tip), newest first.
#[server]
pub async fn get_blocks(before: Option<BlockId>, limit: u64) -> Result<Vec<Block>, ServerFnError> {
    let client = expect_context::<SequencerClient>();
    let last = match before {
        Some(before) => before.saturating_sub(1),
        // Not `getLastBlockId`, which fails while the sequencer is still bootstrapping.
        None => match get_sync_status().await? {
            SyncStatus::Syncing { height, .. } => height.unwrap_or(0),
            SyncStatus::Synced { height } => height,
        },
    };
    let Some(range) = page_range(last, limit) else {
        return Ok(Vec::new());
    };

    // A response may hold fewer blocks than asked, so each request starts after the last received.
    let mut blocks: Vec<Block> = Vec::new();
    let mut start = *range.start();
    while start <= *range.end() {
        let response = client
            .get_block_range(start, *range.end())
            .await
            .map_err(rpc_error)?;
        if response.is_empty() {
            break;
        }
        start =
            start.saturating_add(u64::try_from(response.len()).expect("usize should fit in u64"));
        blocks.extend(response.into_iter().map(Into::into));
    }
    blocks.reverse();
    Ok(blocks)
}

/// Get a page of an account's transactions, newest first; `cursor` is the page before's
/// `next_cursor`.
#[server]
pub async fn get_transactions_by_account(
    account_id: AccountId,
    cursor: Option<AccountTransactionsCursor>,
    limit: u64,
) -> Result<AccountTransactionsPage, ServerFnError> {
    Ok(expect_context::<SequencerClient>()
        .get_transactions_by_account(account_id.into(), cursor.map(Into::into), limit, true)
        .await
        .map_err(rpc_error)?
        .into())
}

/// How far the sequencer has followed the channel.
#[server]
pub async fn get_sync_status() -> Result<SyncStatus, ServerFnError> {
    use sequencer_service_protocol::SequencerStatus;
    Ok(
        match expect_context::<SequencerClient>()
            .get_sequencer_status()
            .await
            .map_err(rpc_error)?
        {
            SequencerStatus::Bootstrapping {
                target_slot,
                replayed_up_to_slot,
                height,
            } => SyncStatus::Syncing {
                height,
                replayed_up_to_slot,
                target_slot,
            },
            SequencerStatus::Online {
                height,
                is_our_turn: _,
            } => SyncStatus::Synced { height },
        },
    )
}

#[cfg(test)]
#[cfg(feature = "ssr")]
mod tests {
    use super::{MAX_BLOCKS_PAGE, page_range};

    #[test]
    fn page_range_ends_at_last_and_stays_in_bounds() {
        assert_eq!(page_range(0, 10), None, "empty chain");
        assert_eq!(page_range(5, 0), None, "empty page");
        assert_eq!(page_range(20, 10), Some(11..=20));
        assert_eq!(page_range(5, 10), Some(1..=5), "block ids start at 1");
        assert_eq!(
            page_range(u64::MAX, u64::MAX).map(Iterator::count),
            usize::try_from(MAX_BLOCKS_PAGE).ok(),
            "capped at one page"
        );
    }
}
