use leptos::prelude::*;
use serde::{Deserialize, Serialize};

use crate::types::{
    AccountId, AccountSummary, Block, BlockId, HashType, SyncStatus, Transaction,
    TransactionReceipt,
};

/// Search results structure.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SearchResults {
    pub blocks: Vec<Block>,
    pub transactions: Vec<Transaction>,
    pub accounts: Vec<(AccountId, AccountSummary)>,
}

/// The read-only sequencer the explorer runs alongside it.
#[cfg(feature = "ssr")]
pub type Sequencer = std::sync::Arc<sequencer_service::SequencerHandle>;

/// Spelled out, as `ServerFnError::ServerError` leaves the error type to inference, which `?`
/// cannot settle.
#[cfg(feature = "ssr")]
fn server_error(msg: impl Into<String>) -> ServerFnError {
    ServerFnError::ServerError(msg.into())
}

/// Asks the sequencer's executor `msg`.
#[cfg(feature = "ssr")]
macro_rules! ask {
    ($msg:expr) => {
        expect_context::<Sequencer>()
            .executor_ref()
            .ask($msg)
            .send()
            .await
            .map_err(|e| server_error(format!("Sequencer error: {e}")))
    };
}

/// Get an account's balance, nonce, and per-actor-state sizes.
///
/// Deliberately not the whole account: actor state contents are unbounded and any third
/// party can add to them. Everything this explorer renders is covered here.
#[server]
pub async fn get_account_summary(account_id: AccountId) -> Result<AccountSummary, ServerFnError> {
    use sequencer_executor_actor::protocol::GetAccount;
    let account = ask!(GetAccount {
        account_id: account_id.into()
    })?;
    Ok(account.unwrap_or_default().into())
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
    use sequencer_executor_actor::protocol::GetBlock;
    ask!(GetBlock { block_id })?
        .map(Into::into)
        .ok_or_else(|| server_error("Block not found"))
}

/// Get block by hash
#[server]
pub async fn get_block_by_hash(block_hash: HashType) -> Result<Block, ServerFnError> {
    use sequencer_executor_actor::protocol::GetBlockByHash;
    let block_id = ask!(GetBlockByHash {
        block_hash: block_hash.into()
    })?
    .ok_or_else(|| server_error("Block not found"))?;
    get_block_by_id(block_id).await
}

/// Get transaction by hash
#[server]
pub async fn get_transaction(tx_hash: HashType) -> Result<Transaction, ServerFnError> {
    use sequencer_executor_actor::protocol::GetTransaction;
    ask!(GetTransaction {
        tx_hash: tx_hash.into()
    })?
    .map(|(tx, _block_id)| tx.into())
    .ok_or_else(|| server_error("Transaction not found"))
}

/// Get a transaction's receipt by its hash; `None` for a block's fee and clock transactions.
#[server]
pub async fn get_transaction_receipt(
    tx_hash: HashType,
) -> Result<Option<TransactionReceipt>, ServerFnError> {
    use sequencer_executor_actor::protocol::GetTransactionReceipt;
    Ok(ask!(GetTransactionReceipt {
        tx_hash: tx_hash.into()
    })?
    .map(Into::into))
}

/// The up to `limit` block ids ending at `last`, capped at what one range read serves.
#[cfg(feature = "ssr")]
fn page_range(last: BlockId, limit: u64) -> Option<std::ops::RangeInclusive<BlockId>> {
    use sequencer_executor_actor::protocol::MAX_BLOCK_RANGE_LEN;

    if last == 0 || limit == 0 {
        return None;
    }
    let limit = limit.min(u64::try_from(MAX_BLOCK_RANGE_LEN).expect("range length fits in u64"));
    Some(last.saturating_sub(limit.saturating_sub(1)).max(1)..=last)
}

/// Get up to `limit` blocks before `before` (or from the tip), newest first.
#[server]
pub async fn get_blocks(before: Option<BlockId>, limit: u64) -> Result<Vec<Block>, ServerFnError> {
    use sequencer_executor_actor::protocol::{ExecutorStatus, GetBlockRange, GetStatus};

    let last = match before {
        Some(before) => before.saturating_sub(1),
        // Not `GetLastBlockId`, which fails while the sequencer is still bootstrapping.
        None => match ask!(GetStatus)? {
            ExecutorStatus::Bootstrapping { height, .. } => height.unwrap_or(0),
            ExecutorStatus::Online { height, .. } => height,
        },
    };
    let Some(range) = page_range(last, limit) else {
        return Ok(Vec::new());
    };

    let mut blocks: Vec<Block> = ask!(GetBlockRange {
        range: range
            .try_into()
            .expect("a range of at most MAX_BLOCK_RANGE_LEN going forward")
    })?
    .into_iter()
    .map(Into::into)
    .collect();
    blocks.reverse();
    Ok(blocks)
}

/// Get transactions by account
#[server]
pub async fn get_transactions_by_account(
    account_id: AccountId,
    offset: u64,
    limit: u64,
) -> Result<Vec<Transaction>, ServerFnError> {
    use sequencer_executor_actor::protocol::GetAccountTransactions;
    Ok(ask!(GetAccountTransactions {
        account_id: account_id.into(),
        offset,
        limit,
    })?
    .unwrap_or_default()
    .into_iter()
    .map(Into::into)
    .collect())
}

/// How far the sequencer has followed the channel.
#[server]
pub async fn get_sync_status() -> Result<SyncStatus, ServerFnError> {
    use sequencer_executor_actor::protocol::{ExecutorStatus, GetStatus, Slot};
    Ok(match ask!(GetStatus)? {
        ExecutorStatus::Bootstrapping {
            target,
            replayed_up_to,
            height,
        } => SyncStatus::Syncing {
            height,
            replayed_up_to_slot: replayed_up_to.map(Slot::into_inner),
            target_slot: target.map(Slot::into_inner),
        },
        ExecutorStatus::Online {
            height,
            is_our_turn: _,
        } => SyncStatus::Synced { height },
    })
}

#[cfg(all(test, feature = "ssr"))]
mod tests {
    use sequencer_executor_actor::protocol::MAX_BLOCK_RANGE_LEN;

    use super::page_range;

    #[test]
    fn page_range_ends_at_last_and_stays_in_bounds() {
        assert_eq!(page_range(0, 10), None, "empty chain");
        assert_eq!(page_range(5, 0), None, "empty page");
        assert_eq!(page_range(20, 10), Some(11..=20));
        assert_eq!(page_range(5, 10), Some(1..=5), "block ids start at 1");
        assert_eq!(
            page_range(u64::MAX, u64::MAX).map(Iterator::count),
            Some(MAX_BLOCK_RANGE_LEN),
            "capped at one range read"
        );
    }
}
