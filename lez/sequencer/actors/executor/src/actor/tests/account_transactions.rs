//! Reading an account's transactions a page at a time.

use common::{
    block::{Block, HashableBlockData},
    transaction::{LeeTransaction, clock_invocation},
};
use kameo::actor::{ActorRef, Spawn as _};
use lee::AccountId;
use lee_core::BlockId;
use sequencer_core::storage::blocks::{AccountBlockKey, AccountBlockRecord};
use sequencer_storage_actor::mock::{MockStorageActor, StoredValues};
use tokio::test;

use super::{stored_chain::store_block, test_transaction};
use crate::{
    actor::queries::account_transactions,
    protocol::{AccountTransactionsCursor, AccountTransactionsPage, MAX_ACCOUNT_TRANSACTIONS_PAGE},
};

/// The account every clock transaction affects.
fn clock_account() -> AccountId {
    clock_invocation(0, 0).message.execution.root.to.account_id
}

/// A distinct transaction affecting [`clock_account`].
fn clock_transaction(number: u64) -> LeeTransaction {
    LeeTransaction::Public(clock_invocation(number, number))
}

/// A store holding each of `blocks` with `transactions`, indexed for [`clock_account`].
fn store_of(blocks: Vec<(BlockId, Vec<LeeTransaction>)>) -> ActorRef<MockStorageActor> {
    let values = StoredValues::default();
    let account_id = clock_account();
    for (block_id, transactions) in blocks {
        store_block(&values, block_with(block_id, transactions));
        values
            .store(
                &AccountBlockKey::new(account_id, block_id),
                &AccountBlockRecord {
                    account_id,
                    block_id,
                },
            )
            .expect("Failed to store the index entry");
    }
    MockStorageActor::spawn(MockStorageActor::with_values(values))
}

fn block_with(block_id: BlockId, transactions: Vec<LeeTransaction>) -> Block {
    HashableBlockData {
        receipts: Vec::new(),
        block_id,
        prev_block_hash: common::HashType([0; 32]),
        timestamp: 0,
        transactions,
    }
    .into_pending_block()
}

async fn page_of(
    storage_ref: &ActorRef<MockStorageActor>,
    cursor: Option<AccountTransactionsCursor>,
    limit: u64,
    newest_first: bool,
) -> AccountTransactionsPage {
    account_transactions(storage_ref, clock_account(), cursor, limit, newest_first)
        .await
        .expect("Failed to read the account's transactions")
        .expect("the account is indexed")
}

#[test]
async fn an_account_no_block_affects_has_no_transactions() {
    let storage_ref = store_of(Vec::new());

    let page = account_transactions(&storage_ref, clock_account(), None, 10, false)
        .await
        .expect("Failed to read the account's transactions");
    assert_eq!(page, None);
}

#[test]
async fn each_page_cursor_leads_to_the_next_page_in_either_direction() {
    let oldest_first: Vec<_> = (1..=4).map(clock_transaction).collect();
    let storage_ref = store_of(
        oldest_first
            .iter()
            .zip(1..)
            .map(|(transaction, block_id)| {
                (block_id, vec![transaction.clone(), test_transaction()])
            })
            .collect(),
    );
    let mut latest_first = oldest_first.clone();
    latest_first.reverse();

    for (newest_first, expected) in [(false, oldest_first), (true, latest_first)] {
        let first = page_of(&storage_ref, None, 2, newest_first).await;
        assert_eq!(first.transactions, expected[..2]);
        assert!(first.next_cursor.is_some());

        let second = page_of(&storage_ref, first.next_cursor, 2, newest_first).await;
        assert_eq!(second.transactions, expected[2..]);
        assert_eq!(second.next_cursor, None);
    }
}

#[test]
async fn a_page_ending_inside_a_block_is_resumed_there() {
    let transactions: Vec<_> = (1..=3).map(clock_transaction).collect();
    let storage_ref = store_of(vec![(7, transactions.clone())]);

    let first = page_of(&storage_ref, None, 2, true).await;
    assert_eq!(
        first.transactions,
        [transactions[2].clone(), transactions[1].clone()]
    );
    assert_eq!(
        first.next_cursor,
        Some(AccountTransactionsCursor { entry: 7, tx: 2 })
    );

    let rest = page_of(&storage_ref, first.next_cursor, 2, true).await;
    assert_eq!(rest.transactions, [transactions[0].clone()]);
    assert_eq!(rest.next_cursor, None);
}

#[test]
async fn a_page_is_empty_at_limit_zero_and_capped_above_the_page() {
    let page = usize::try_from(MAX_ACCOUNT_TRANSACTIONS_PAGE).unwrap();
    let storage_ref = store_of(vec![(2, vec![clock_transaction(1); page + 1])]);

    let empty = page_of(&storage_ref, None, 0, false).await;
    assert!(empty.transactions.is_empty());
    // No cursor, or a reader following it would never get past this page.
    assert_eq!(empty.next_cursor, None);

    let capped = page_of(&storage_ref, None, u64::MAX, false).await;
    assert_eq!(capped.transactions.len(), page);
    assert_eq!(
        capped.next_cursor,
        Some(AccountTransactionsCursor {
            entry: 2,
            tx: MAX_ACCOUNT_TRANSACTIONS_PAGE
        })
    );
}

#[test]
async fn a_cursor_into_a_block_since_replaced_goes_on_from_the_next_block() {
    let storage_ref = store_of(vec![
        (1, vec![clock_transaction(1)]),
        (3, vec![clock_transaction(3)]),
    ]);
    let cursor = Some(AccountTransactionsCursor { entry: 2, tx: 1 });

    let oldest_first = page_of(&storage_ref, cursor, 10, false).await;
    assert_eq!(oldest_first.transactions, [clock_transaction(3)]);

    let latest_first = page_of(&storage_ref, cursor, 10, true).await;
    assert_eq!(latest_first.transactions, [clock_transaction(1)]);
}

#[test]
async fn pages_span_more_blocks_than_one_index_read_in_either_direction() {
    let oldest_first: Vec<_> = (1..=150).map(clock_transaction).collect();
    let storage_ref = store_of(
        oldest_first
            .iter()
            .zip(1..)
            .map(|(transaction, block_id)| (block_id, vec![transaction.clone()]))
            .collect(),
    );
    let mut latest_first = oldest_first.clone();
    latest_first.reverse();

    for (newest_first, expected) in [(false, oldest_first), (true, latest_first)] {
        let mut read = Vec::new();
        let mut cursor = None;
        loop {
            let page = page_of(
                &storage_ref,
                cursor,
                MAX_ACCOUNT_TRANSACTIONS_PAGE,
                newest_first,
            )
            .await;
            read.extend(page.transactions);
            cursor = page.next_cursor;
            if cursor.is_none() {
                break;
            }
        }
        assert_eq!(read, expected);
    }
}

#[test]
async fn a_page_ending_at_an_index_read_boundary_goes_on_from_the_next_block() {
    let oldest_first: Vec<_> = (1..=130).map(clock_transaction).collect();
    let storage_ref = store_of(
        oldest_first
            .iter()
            .zip(1..)
            .map(|(transaction, block_id)| (block_id, vec![transaction.clone()]))
            .collect(),
    );
    let mut latest_first = oldest_first.clone();
    latest_first.reverse();

    for (newest_first, expected) in [(false, oldest_first), (true, latest_first)] {
        let first = page_of(&storage_ref, None, 64, newest_first).await;
        assert_eq!(first.transactions, expected[..64]);
        let second = page_of(&storage_ref, first.next_cursor, 64, newest_first).await;
        assert_eq!(second.transactions, expected[64..128]);
        let third = page_of(&storage_ref, second.next_cursor, 64, newest_first).await;
        assert_eq!(third.transactions, expected[128..]);
        assert_eq!(third.next_cursor, None);
    }
}
