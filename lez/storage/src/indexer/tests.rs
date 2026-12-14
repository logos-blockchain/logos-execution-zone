use common::{test_utils::produce_dummy_block, transaction::TxEvents};
use lee::{Account, AccountId, test_utils::TestSigner};
use tempfile::tempdir;

use super::*;

const INITIAL_ACC1_BALANCE: u128 = 10_000_000_000_000;
const INITIAL_ACC2_BALANCE: u128 = 20_000_000_000_000;

fn genesis_block() -> Block {
    produce_dummy_block(1, None, vec![])
}

/// `settled_block` with the dummy producers' optional previous hash.
fn settled_block_opt(
    id: u64,
    prev_hash: Option<common::HashType>,
    transactions: Vec<common::transaction::LeeTransaction>,
    state: &lee::V03State,
) -> Block {
    settled_block(id, prev_hash.unwrap_or_default(), transactions, state)
}

/// A block whose forced fee transaction carries the summary its user
/// transactions actually settle to (see `chain_state::apply::derive_block_summary`).
fn settled_block(
    id: u64,
    prev_hash: common::HashType,
    mut transactions: Vec<common::transaction::LeeTransaction>,
    state: &lee::V03State,
) -> Block {
    use common::transaction::{FeePayee, LeeTransaction, clock_invocation, fee_invocation};
    let timestamp = id.saturating_mul(100);
    let (summary, payout, receipts) = if id == lee::GENESIS_BLOCK_ID {
        // Genesis transactions are fee-exempt
        let summary = fee_core::BlockFeeSummary::default();
        let payout = chain_state::apply::opening_fee_state(state).apply_block(&summary);
        let receipts = vec![common::block::TransactionReceipt::EXEMPT; transactions.len()];
        (summary, payout, receipts)
    } else {
        chain_state::apply::derive_block_summary(state, &transactions, id, timestamp)
            .expect("test transactions settle")
    };
    let producer = common::test_utils::producer_account_for_testing();
    transactions.push(LeeTransaction::Public(fee_invocation(
        summary,
        payout,
        FeePayee::Present(producer),
    )));
    transactions.push(LeeTransaction::Public(clock_invocation(id, timestamp)));
    common::block::HashableBlockData {
        block_id: id,
        prev_block_hash: prev_hash,
        timestamp,
        transactions,
        receipts,
    }
    .into_pending_block()
}

fn acc1_signer() -> TestSigner {
    TestSigner::new(1)
}

fn acc2_signer() -> TestSigner {
    TestSigner::new(2)
}

fn acc1() -> AccountId {
    acc1_signer().account_id()
}

fn acc2() -> AccountId {
    acc2_signer().account_id()
}

fn initial_state() -> lee::V03State {
    let mut public_accounts = [
        (acc1(), INITIAL_ACC1_BALANCE),
        (acc2(), INITIAL_ACC2_BALANCE),
    ]
    .into_iter()
    .map(|(id, balance)| (id, Account::funded(balance)))
    .collect::<Vec<_>>();

    // push clock system account
    public_accounts.push((
        system_accounts::clock_account_id(),
        system_accounts::clock_account(),
    ));

    // push fee system accounts
    public_accounts.push((
        system_accounts::fee_state_account_id(),
        system_accounts::fee_state_account(),
    ));
    for fee_id in [
        system_accounts::fee_escrow_account_id(),
        system_accounts::fee_inbox_account_id(),
    ] {
        public_accounts.push((fee_id, Account::default()));
    }

    // simulate the producer's stake so charged blocks
    // can credit its reward account
    public_accounts.push(common::test_utils::producer_seed());

    lee::V03State::new()
        .with_public_accounts(public_accounts)
        .with_programs_at([
            (programs::clock_account_id(), programs::clock(), true),
            (programs::fee_account_id(), programs::fee(), true),
        ])
}

#[test]
fn start_db() {
    let initial_state = initial_state();
    let temp_dir = tempdir().unwrap();
    let temdir_path = temp_dir.path();

    let dbio = RocksDBIO::open_or_create(temdir_path, &initial_state, DEFAULT_BREAKPOINT_INTERVAL)
        .unwrap();

    let last_id = dbio.get_meta_last_block_id_in_db().unwrap();
    let first_id = dbio.get_meta_first_block_id_in_db().unwrap();
    let is_first_set = dbio.get_meta_is_first_block_set().unwrap();
    let last_observed_l1_header = dbio.get_meta_last_observed_l1_lib_header_in_db().unwrap();
    let last_block = dbio.get_block(1).unwrap();
    let breakpoint = dbio.get_breakpoint(0).unwrap();
    let final_state = dbio.final_state().unwrap();

    assert_eq!(last_id, None);
    assert_eq!(first_id, None);
    assert_eq!(last_observed_l1_header, None);
    assert!(!is_first_set);
    assert!(last_block.is_none());
    assert_eq!(
        breakpoint.get_account_by_id(acc1()),
        final_state.get_account_by_id(acc1())
    );
    assert_eq!(
        breakpoint.get_account_by_id(acc2()),
        final_state.get_account_by_id(acc2())
    );
}

#[test]
fn one_block_insertion() {
    let initial_state = initial_state();
    let temp_dir = tempdir().unwrap();
    let temdir_path = temp_dir.path();

    let dbio = RocksDBIO::open_or_create(temdir_path, &initial_state, DEFAULT_BREAKPOINT_INTERVAL)
        .unwrap();

    let genesis_block = genesis_block();
    dbio.put_block(&genesis_block, [0; 32], 0, &initial_state, &[])
        .unwrap();
    let mut build_state = initial_state.clone();
    chain_state::apply::apply_block_to_state(&genesis_block, &mut build_state)
        .expect("genesis applies");

    let prev_hash = genesis_block.header.hash;
    let from = acc1();
    let to = acc2();
    let signer = acc1_signer();

    let transfer_tx = common::test_utils::create_transaction_native_token_transfer_in(
        &build_state.zone(),
        from,
        0,
        to,
        1,
        &signer,
    );
    let block = settled_block(2, prev_hash, vec![transfer_tx], &build_state);
    chain_state::apply::apply_block_to_state(&block, &mut build_state).expect("block applies");

    dbio.put_block(&block, [1; 32], 0, &initial_state, &[])
        .unwrap();

    let last_id = dbio.get_meta_last_block_id_in_db().unwrap().unwrap();
    let first_id = dbio.get_meta_first_block_id_in_db().unwrap();
    let last_observed_l1_header = dbio
        .get_meta_last_observed_l1_lib_header_in_db()
        .unwrap()
        .unwrap();
    let is_first_set = dbio.get_meta_is_first_block_set().unwrap();
    let last_block = dbio.get_block(last_id).unwrap().unwrap();
    let breakpoint = dbio.get_breakpoint(0).unwrap();
    let final_state = dbio.final_state().unwrap();

    assert_eq!(last_id, 2);
    assert_eq!(first_id, Some(1));
    assert_eq!(last_observed_l1_header, [1; 32]);
    assert!(is_first_set);
    assert_eq!(last_block.header.hash, block.header.hash);
    // The recipient gains exactly the transferred amount; the sender also
    // pays a real fee on top of it.
    assert_eq!(
        final_state
            .get_account_by_id(acc2())
            .data
            .native_balance()
            .unwrap()
            - breakpoint
                .get_account_by_id(acc2())
                .data
                .native_balance()
                .unwrap(),
        1
    );
    assert!(
        breakpoint
            .get_account_by_id(acc1())
            .data
            .native_balance()
            .unwrap()
            - final_state
                .get_account_by_id(acc1())
                .data
                .native_balance()
                .unwrap()
            > 1
    );
}

#[test]
fn put_block_records_tip_inscription_slot() {
    let initial_state = initial_state();
    let temp_dir = tempdir().unwrap();
    let dbio =
        RocksDBIO::open_or_create(temp_dir.path(), &initial_state, DEFAULT_BREAKPOINT_INTERVAL)
            .unwrap();

    assert_eq!(dbio.get_meta_tip_slot_in_db().unwrap(), None);

    let genesis_block = genesis_block();
    dbio.put_block(&genesis_block, [0; 32], 1_000, &initial_state, &[])
        .unwrap();
    assert_eq!(dbio.get_meta_tip_slot_in_db().unwrap(), Some(1_000));

    let block = produce_dummy_block(2, Some(genesis_block.header.hash), vec![]);
    dbio.put_block(&block, [1; 32], 1_005, &initial_state, &[])
        .unwrap();
    assert_eq!(dbio.get_meta_tip_slot_in_db().unwrap(), Some(1_005));

    // Re-inserting a block at/below the tip must not move the tip slot.
    dbio.put_block(&genesis_block, [0; 32], 1_010, &initial_state, &[])
        .unwrap();
    assert_eq!(dbio.get_meta_tip_slot_in_db().unwrap(), Some(1_005));
}

#[test]
fn put_block_stores_breakpoint_in_same_batch() {
    let initial_state = initial_state();
    let temp_dir = tempdir().unwrap();
    let dbio =
        RocksDBIO::open_or_create(temp_dir.path(), &initial_state, DEFAULT_BREAKPOINT_INTERVAL)
            .unwrap();

    // Chain blocks 1..=DEFAULT_BREAKPOINT_INTERVAL. The snapshot is scheduled internally
    // by put_block at the boundary block; every call passes the same recognizable
    // marker state (the initial one), proving it's stored verbatim rather than
    // recomputed. put_block never settles, so dummy (unsettleable) blocks keep
    // this test off the zkVM entirely.
    let mut prev_hash = None;
    for i in 1..=DEFAULT_BREAKPOINT_INTERVAL.get() {
        let block = produce_dummy_block(i, prev_hash, vec![]);
        prev_hash = Some(block.header.hash);
        dbio.put_block(
            &block,
            [u8::try_from(i).unwrap(); 32],
            0,
            &initial_state,
            &[],
        )
        .unwrap();
    }

    let bp1 = dbio.get_breakpoint(1).unwrap();
    assert_eq!(
        bp1.get_account_by_id(acc1()).data.native_balance().unwrap(),
        INITIAL_ACC1_BALANCE
    );
    assert_eq!(
        bp1.get_account_by_id(acc2()).data.native_balance().unwrap(),
        INITIAL_ACC2_BALANCE
    );
    // Only the boundary block schedules a write: breakpoint 0 must be the only other one.
    assert_eq!(
        dbio.get_breakpoint(0)
            .unwrap()
            .get_account_by_id(acc1())
            .data
            .native_balance()
            .unwrap(),
        INITIAL_ACC1_BALANCE
    );
}

#[test]
fn state_replay_falls_back_over_missing_breakpoints() {
    let initial_state = initial_state();
    let temp_dir = tempdir().unwrap();
    let dbio =
        RocksDBIO::open_or_create(temp_dir.path(), &initial_state, DEFAULT_BREAKPOINT_INTERVAL)
            .unwrap();

    let from = acc1();
    let to = acc2();
    let signer = acc1_signer();

    let mut build_state = initial_state.clone();
    for i in 1..=DEFAULT_BREAKPOINT_INTERVAL.get() + 1 {
        let prev_hash = dbio.get_meta_last_block_id_in_db().unwrap().map(|last_id| {
            let last_block = dbio.get_block(last_id).unwrap().unwrap();
            last_block.header.hash
        });
        let transfer_tx = common::test_utils::create_transaction_native_token_transfer_in(
            &build_state.zone(),
            from,
            (i - 1).into(),
            to,
            1,
            &signer,
        );
        let block = settled_block_opt(i, prev_hash, vec![transfer_tx], &build_state);
        let events =
            chain_state::apply::apply_block_to_state(&block, &mut build_state).expect("builds");
        dbio.put_block(&block, [0; 32], 0, &initial_state, &events)
            .unwrap();
    }

    // Simulate a store whose boundary snapshot was lost (#605).
    dbio.delete_breakpoint(1).unwrap();
    assert!(dbio.get_breakpoint_opt(1).unwrap().is_none());
    let final_state = dbio.final_state().unwrap();
    // The recipient gains exactly one unit per block; the sender additionally
    // pays a real fee per charged transfer (none in the genesis block, whose
    // transactions are exempt).
    assert_eq!(
        final_state
            .get_account_by_id(acc2())
            .data
            .native_balance()
            .unwrap()
            - INITIAL_ACC2_BALANCE,
        u128::from(DEFAULT_BREAKPOINT_INTERVAL.get()) + 1
    );
    assert!(
        INITIAL_ACC1_BALANCE
            - final_state
                .get_account_by_id(acc1())
                .data
                .native_balance()
                .unwrap()
            > u128::from(DEFAULT_BREAKPOINT_INTERVAL.get()) + 1
    );
}

#[test]
fn simple_maps() {
    let initial_state = initial_state();
    let temp_dir = tempdir().unwrap();
    let temdir_path = temp_dir.path();

    let dbio = RocksDBIO::open_or_create(temdir_path, &initial_state, DEFAULT_BREAKPOINT_INTERVAL)
        .unwrap();

    let from = acc1();
    let to = acc2();
    let signer = acc1_signer();

    let transfer_tx = common::test_utils::create_transaction_native_token_transfer_in(
        &initial_state.zone(),
        from,
        0,
        to,
        1,
        &signer,
    );
    let block = produce_dummy_block(1, None, vec![transfer_tx]);
    let mut build_state = initial_state.clone();
    chain_state::apply::apply_block_to_state(&block, &mut build_state).expect("genesis applies");

    let control_hash1 = block.header.hash;

    dbio.put_block(&block, [1; 32], 0, &initial_state, &[])
        .unwrap();

    let last_id = dbio.get_meta_last_block_id_in_db().unwrap().unwrap();
    let last_block = dbio.get_block(last_id).unwrap().unwrap();

    let prev_hash = last_block.header.hash;
    let transfer_tx = common::test_utils::create_transaction_native_token_transfer_in(
        &build_state.zone(),
        from,
        1,
        to,
        1,
        &signer,
    );
    let block = settled_block(2, prev_hash, vec![transfer_tx], &build_state);
    chain_state::apply::apply_block_to_state(&block, &mut build_state).expect("block applies");

    let control_hash2 = block.header.hash;

    dbio.put_block(&block, [2; 32], 0, &initial_state, &[])
        .unwrap();

    let last_id = dbio.get_meta_last_block_id_in_db().unwrap().unwrap();
    let last_block = dbio.get_block(last_id).unwrap().unwrap();

    let prev_hash = last_block.header.hash;
    let transfer_tx = common::test_utils::create_transaction_native_token_transfer_in(
        &build_state.zone(),
        from,
        2,
        to,
        1,
        &signer,
    );

    let control_tx_hash1 = transfer_tx.hash();

    let block = settled_block(3, prev_hash, vec![transfer_tx], &build_state);
    let events =
        chain_state::apply::apply_block_to_state(&block, &mut build_state).expect("block applies");
    dbio.put_block(&block, [3; 32], 0, &initial_state, &events)
        .unwrap();

    let last_id = dbio.get_meta_last_block_id_in_db().unwrap().unwrap();
    let last_block = dbio.get_block(last_id).unwrap().unwrap();

    let prev_hash = last_block.header.hash;
    let transfer_tx = common::test_utils::create_transaction_native_token_transfer_in(
        &build_state.zone(),
        from,
        3,
        to,
        1,
        &signer,
    );

    let control_tx_hash2 = transfer_tx.hash();

    let block = settled_block(4, prev_hash, vec![transfer_tx], &build_state);
    let events =
        chain_state::apply::apply_block_to_state(&block, &mut build_state).expect("block applies");
    dbio.put_block(&block, [4; 32], 0, &initial_state, &events)
        .unwrap();

    let control_block_id1 = dbio.get_block_id_by_hash(control_hash1.0).unwrap().unwrap();
    let control_block_id2 = dbio.get_block_id_by_hash(control_hash2.0).unwrap().unwrap();
    let control_block_id3 = dbio
        .get_block_id_by_tx_hash(control_tx_hash1.0)
        .unwrap()
        .unwrap();
    let control_block_id4 = dbio
        .get_block_id_by_tx_hash(control_tx_hash2.0)
        .unwrap()
        .unwrap();

    assert_eq!(control_block_id1, 1);
    assert_eq!(control_block_id2, 2);
    assert_eq!(control_block_id3, 3);
    assert_eq!(control_block_id4, 4);
}

#[test]
fn block_batch() {
    let initial_state = initial_state();
    let temp_dir = tempdir().unwrap();
    let temdir_path = temp_dir.path();

    let mut block_res = vec![];

    let dbio = RocksDBIO::open_or_create(temdir_path, &initial_state, DEFAULT_BREAKPOINT_INTERVAL)
        .unwrap();

    let from = acc1();
    let to = acc2();
    let signer = acc1_signer();

    let transfer_tx = common::test_utils::create_transaction_native_token_transfer_in(
        &initial_state.zone(),
        from,
        0,
        to,
        1,
        &signer,
    );
    let block = produce_dummy_block(1, None, vec![transfer_tx]);
    let mut build_state = initial_state.clone();
    chain_state::apply::apply_block_to_state(&block, &mut build_state).expect("genesis applies");

    block_res.push(block.clone());
    dbio.put_block(&block, [1; 32], 0, &initial_state, &[])
        .unwrap();

    let last_id = dbio.get_meta_last_block_id_in_db().unwrap().unwrap();
    let last_block = dbio.get_block(last_id).unwrap().unwrap();

    let prev_hash = last_block.header.hash;
    let transfer_tx = common::test_utils::create_transaction_native_token_transfer_in(
        &build_state.zone(),
        from,
        1,
        to,
        1,
        &signer,
    );
    let block = settled_block(2, prev_hash, vec![transfer_tx], &build_state);
    chain_state::apply::apply_block_to_state(&block, &mut build_state).expect("block applies");

    block_res.push(block.clone());
    dbio.put_block(&block, [2; 32], 0, &initial_state, &[])
        .unwrap();

    let last_id = dbio.get_meta_last_block_id_in_db().unwrap().unwrap();
    let last_block = dbio.get_block(last_id).unwrap().unwrap();

    let prev_hash = last_block.header.hash;
    let transfer_tx = common::test_utils::create_transaction_native_token_transfer_in(
        &build_state.zone(),
        from,
        2,
        to,
        1,
        &signer,
    );

    let block = settled_block(3, prev_hash, vec![transfer_tx], &build_state);
    chain_state::apply::apply_block_to_state(&block, &mut build_state).expect("block applies");
    block_res.push(block.clone());
    dbio.put_block(&block, [3; 32], 0, &initial_state, &[])
        .unwrap();

    let last_id = dbio.get_meta_last_block_id_in_db().unwrap().unwrap();
    let last_block = dbio.get_block(last_id).unwrap().unwrap();

    let prev_hash = last_block.header.hash;
    let transfer_tx = common::test_utils::create_transaction_native_token_transfer_in(
        &build_state.zone(),
        from,
        3,
        to,
        1,
        &signer,
    );

    let block = settled_block(4, prev_hash, vec![transfer_tx], &build_state);
    chain_state::apply::apply_block_to_state(&block, &mut build_state).expect("block applies");
    block_res.push(block.clone());
    dbio.put_block(&block, [4; 32], 0, &initial_state, &[])
        .unwrap();

    let block_hashes_mem: Vec<[u8; 32]> =
        block_res.into_iter().map(|bl| bl.header.hash.0).collect();

    // Get blocks before ID 5 (i.e., starting from 4 going backwards), limit 4
    // This should return blocks 4, 3, 2, 1 in descending order
    let mut batch_res = dbio.get_block_batch(Some(5), 4).unwrap();
    batch_res.reverse(); // Reverse to match ascending order for comparison

    let block_hashes_db: Vec<[u8; 32]> = batch_res.into_iter().map(|bl| bl.header.hash.0).collect();

    assert_eq!(block_hashes_mem, block_hashes_db);

    let block_hashes_mem_limited = &block_hashes_mem[1..];

    // Get blocks before ID 5, limit 3
    // This should return blocks 4, 3, 2 in descending order
    let mut batch_res_limited = dbio.get_block_batch(Some(5), 3).unwrap();
    batch_res_limited.reverse(); // Reverse to match ascending order for comparison

    let block_hashes_db_limited: Vec<[u8; 32]> = batch_res_limited
        .into_iter()
        .map(|bl| bl.header.hash.0)
        .collect();

    assert_eq!(block_hashes_mem_limited, block_hashes_db_limited.as_slice());

    let block_batch_seq = dbio.get_block_batch_seq(1..=5).unwrap();
    let block_batch_ids = block_batch_seq
        .into_iter()
        .map(|block| block.header.block_id)
        .collect::<Vec<_>>();

    assert_eq!(block_batch_ids, vec![1, 2, 3, 4]);
}

#[test]
fn account_map() {
    let initial_state = initial_state();
    let temp_dir = tempdir().unwrap();
    let temdir_path = temp_dir.path();

    let dbio = RocksDBIO::open_or_create(temdir_path, &initial_state, DEFAULT_BREAKPOINT_INTERVAL)
        .unwrap();

    let from = acc1();
    let to = acc2();
    let signer = acc1_signer();

    let mut tx_hash_res = vec![];

    let transfer_tx1 = common::test_utils::create_transaction_native_token_transfer_in(
        &initial_state.zone(),
        from,
        0,
        to,
        1,
        &signer,
    );
    let transfer_tx2 = common::test_utils::create_transaction_native_token_transfer_in(
        &initial_state.zone(),
        from,
        1,
        to,
        1,
        &signer,
    );
    tx_hash_res.push(transfer_tx1.hash().0);
    tx_hash_res.push(transfer_tx2.hash().0);

    let block = produce_dummy_block(1, None, vec![transfer_tx1, transfer_tx2]);
    let mut build_state = initial_state.clone();
    chain_state::apply::apply_block_to_state(&block, &mut build_state).expect("genesis applies");

    dbio.put_block(&block, [1; 32], 0, &initial_state, &[])
        .unwrap();

    let last_id = dbio.get_meta_last_block_id_in_db().unwrap().unwrap();
    let last_block = dbio.get_block(last_id).unwrap().unwrap();

    let prev_hash = last_block.header.hash;
    let transfer_tx1 = common::test_utils::create_transaction_native_token_transfer_in(
        &build_state.zone(),
        from,
        2,
        to,
        1,
        &signer,
    );
    let transfer_tx2 = common::test_utils::create_transaction_native_token_transfer_in(
        &build_state.zone(),
        from,
        3,
        to,
        1,
        &signer,
    );
    tx_hash_res.push(transfer_tx1.hash().0);
    tx_hash_res.push(transfer_tx2.hash().0);

    let block = settled_block(2, prev_hash, vec![transfer_tx1, transfer_tx2], &build_state);
    chain_state::apply::apply_block_to_state(&block, &mut build_state).expect("block applies");

    dbio.put_block(&block, [2; 32], 0, &initial_state, &[])
        .unwrap();

    let last_id = dbio.get_meta_last_block_id_in_db().unwrap().unwrap();
    let last_block = dbio.get_block(last_id).unwrap().unwrap();

    let prev_hash = last_block.header.hash;
    let transfer_tx1 = common::test_utils::create_transaction_native_token_transfer_in(
        &build_state.zone(),
        from,
        4,
        to,
        1,
        &signer,
    );
    let transfer_tx2 = common::test_utils::create_transaction_native_token_transfer_in(
        &build_state.zone(),
        from,
        5,
        to,
        1,
        &signer,
    );
    tx_hash_res.push(transfer_tx1.hash().0);
    tx_hash_res.push(transfer_tx2.hash().0);

    let block = settled_block(3, prev_hash, vec![transfer_tx1, transfer_tx2], &build_state);
    chain_state::apply::apply_block_to_state(&block, &mut build_state).expect("block applies");

    dbio.put_block(&block, [3; 32], 0, &initial_state, &[])
        .unwrap();

    let last_id = dbio.get_meta_last_block_id_in_db().unwrap().unwrap();
    let last_block = dbio.get_block(last_id).unwrap().unwrap();

    let prev_hash = last_block.header.hash;
    let transfer_tx = common::test_utils::create_transaction_native_token_transfer_in(
        &build_state.zone(),
        from,
        6,
        to,
        1,
        &signer,
    );
    tx_hash_res.push(transfer_tx.hash().0);

    let block = settled_block(4, prev_hash, vec![transfer_tx], &build_state);
    chain_state::apply::apply_block_to_state(&block, &mut build_state).expect("block applies");

    dbio.put_block(&block, [4; 32], 0, &initial_state, &[])
        .unwrap();

    let acc1_tx = dbio.get_acc_transactions(*acc1().value(), 0, 7).unwrap();
    let acc1_tx_hashes: Vec<[u8; 32]> = acc1_tx.into_iter().map(|tx| tx.hash().0).collect();

    assert_eq!(acc1_tx_hashes, tx_hash_res);

    let acc1_tx_limited = dbio.get_acc_transactions(*acc1().value(), 1, 4).unwrap();
    let acc1_tx_limited_hashes: Vec<[u8; 32]> =
        acc1_tx_limited.into_iter().map(|tx| tx.hash().0).collect();

    assert_eq!(acc1_tx_limited_hashes.as_slice(), &tx_hash_res[1..5]);
}

#[test]
fn reopen_preserves_seeded_breakpoint() {
    let initial_state = initial_state();
    let temp_dir = tempdir().unwrap();
    {
        let dbio =
            RocksDBIO::open_or_create(temp_dir.path(), &initial_state, DEFAULT_BREAKPOINT_INTERVAL)
                .unwrap();
        assert!(dbio.get_breakpoint_opt(0).unwrap().is_some());
    } // drop releases the RocksDB lock
    let dbio =
        RocksDBIO::open_or_create(temp_dir.path(), &initial_state, DEFAULT_BREAKPOINT_INTERVAL)
            .unwrap();
    assert!(dbio.get_breakpoint_opt(0).unwrap().is_some());
}

#[test]
fn a_new_store_records_its_breakpoint_interval() {
    let initial_state = initial_state();
    let temp_dir = tempdir().unwrap();
    let interval = NonZero::new(10).unwrap();

    let dbio = RocksDBIO::open_or_create(temp_dir.path(), &initial_state, interval).unwrap();

    assert_eq!(dbio.breakpoint_interval(), interval);
    assert_eq!(dbio.get_meta_breakpoint_interval().unwrap(), Some(10));
}

#[test]
fn a_store_reopens_only_with_its_own_breakpoint_interval() {
    let initial_state = initial_state();
    let temp_dir = tempdir().unwrap();
    let ten = NonZero::new(10).unwrap();
    drop(RocksDBIO::open_or_create(temp_dir.path(), &initial_state, ten).unwrap());

    let refused =
        RocksDBIO::open_or_create(temp_dir.path(), &initial_state, DEFAULT_BREAKPOINT_INTERVAL);
    assert!(
        matches!(refused, Err(DbError::DbInteractionError { .. })),
        "a store created with 10 blocks between breakpoints opened with 100"
    );

    let dbio = RocksDBIO::open_or_create(temp_dir.path(), &initial_state, ten).unwrap();
    assert_eq!(dbio.breakpoint_interval(), ten);
}

#[test]
fn a_store_without_a_recorded_interval_has_the_default_one() {
    let initial_state = initial_state();
    let temp_dir = tempdir().unwrap();
    {
        // A store written before the interval was recorded.
        let dbio =
            RocksDBIO::open_or_create(temp_dir.path(), &initial_state, DEFAULT_BREAKPOINT_INTERVAL)
                .unwrap();
        dbio.del::<BreakpointIntervalCell>(()).unwrap();
    }

    assert!(
        RocksDBIO::open_or_create(temp_dir.path(), &initial_state, NonZero::new(10).unwrap())
            .is_err()
    );
    let dbio =
        RocksDBIO::open_or_create(temp_dir.path(), &initial_state, DEFAULT_BREAKPOINT_INTERVAL)
            .unwrap();
    assert_eq!(
        dbio.get_meta_breakpoint_interval().unwrap(),
        Some(DEFAULT_BREAKPOINT_INTERVAL.get())
    );
}

#[test]
fn state_at_every_block_replays_from_the_configured_breakpoints() {
    const INTERVAL: u64 = 3;
    const CLOSED_INTERVALS: u64 = 3;
    const BLOCKS: u64 = CLOSED_INTERVALS * INTERVAL + 1;

    let initial_state = initial_state();
    let temp_dir = tempdir().unwrap();
    let dbio = RocksDBIO::open_or_create(
        temp_dir.path(),
        &initial_state,
        NonZero::new(INTERVAL).unwrap(),
    )
    .unwrap();

    let signer = acc1_signer();
    let mut build_state = initial_state;
    let mut expected = vec![];
    let mut prev_hash = None;
    for i in 1..=BLOCKS {
        let transfer_tx = common::test_utils::create_transaction_native_token_transfer_in(
            &build_state.zone(),
            acc1(),
            (i - 1).into(),
            acc2(),
            1,
            &signer,
        );
        let block = settled_block_opt(i, prev_hash, vec![transfer_tx], &build_state);
        prev_hash = Some(block.header.hash);
        let events =
            chain_state::apply::apply_block_to_state(&block, &mut build_state).expect("builds");
        dbio.put_block(&block, [0; 32], 0, &build_state, &events)
            .unwrap();
        expected.push(build_state.get_account_by_id(acc2()));
    }

    // One snapshot per closed interval, each the state after its boundary block.
    for br_id in 1..=CLOSED_INTERVALS {
        assert_eq!(
            dbio.get_breakpoint(br_id)
                .unwrap()
                .get_account_by_id(acc2()),
            expected[usize::try_from(br_id * INTERVAL - 1).unwrap()]
        );
    }
    assert!(
        dbio.get_breakpoint_opt(CLOSED_INTERVALS + 1)
            .unwrap()
            .is_none()
    );

    for (block_id, account) in (1..=BLOCKS).zip(&expected) {
        assert_eq!(
            &dbio
                .calculate_state_for_id(block_id)
                .unwrap()
                .get_account_by_id(acc2()),
            account,
            "state at block {block_id}"
        );
    }
}

fn tx_events_fixture(tx_index: u32, tx_hash: [u8; 32]) -> TxEvents {
    TxEvents {
        tx_index,
        tx_hash: tx_hash.into(),
        events: vec![
            lee_core::program::TransactionEvent {
                account_id: lee_core::account::AccountId::new([7; 32]),
                event: lee_core::program::ProgramEvent {
                    selector: [1; 8],
                    data: vec![1, 2, 3],
                },
            },
            lee_core::program::TransactionEvent {
                account_id: lee_core::account::AccountId::new([9; 32]),
                event: lee_core::program::ProgramEvent {
                    selector: [2; 8],
                    data: vec![],
                },
            },
        ],
    }
}

#[test]
fn put_block_stores_events_in_same_batch() {
    let initial_state = initial_state();
    let temp_dir = tempdir().unwrap();
    let dbio =
        RocksDBIO::open_or_create(temp_dir.path(), &initial_state, DEFAULT_BREAKPOINT_INTERVAL)
            .unwrap();

    let block = genesis_block();
    let events = vec![
        tx_events_fixture(0, [11; 32]),
        tx_events_fixture(3, [12; 32]),
    ];

    dbio.put_block(&block, [0; 32], 0, &initial_state, &events)
        .unwrap();

    // One put_block call makes both the block and its events readable.
    assert!(dbio.get_block(1).unwrap().is_some());
    assert_eq!(dbio.get_block_events(1).unwrap(), Some(events));
}

#[test]
fn block_without_events_writes_no_row() {
    let initial_state = initial_state();
    let temp_dir = tempdir().unwrap();
    let dbio =
        RocksDBIO::open_or_create(temp_dir.path(), &initial_state, DEFAULT_BREAKPOINT_INTERVAL)
            .unwrap();

    dbio.put_block(&genesis_block(), [0; 32], 0, &initial_state, &[])
        .unwrap();

    assert!(dbio.get_block(1).unwrap().is_some());
    assert_eq!(dbio.get_block_events(1).unwrap(), None);
}

#[test]
fn get_block_events_is_none_for_unknown_block() {
    let initial_state = initial_state();
    let temp_dir = tempdir().unwrap();
    let dbio =
        RocksDBIO::open_or_create(temp_dir.path(), &initial_state, DEFAULT_BREAKPOINT_INTERVAL)
            .unwrap();

    assert_eq!(dbio.get_block_events(999).unwrap(), None);
}

#[test]
fn get_block_events_range_skips_blocks_without_events() {
    let initial_state = initial_state();
    let temp_dir = tempdir().unwrap();
    let dbio =
        RocksDBIO::open_or_create(temp_dir.path(), &initial_state, DEFAULT_BREAKPOINT_INTERVAL)
            .unwrap();

    let mut prev_hash = None;
    let mut expected = vec![];
    for block_id in 1..=4_u64 {
        let block = produce_dummy_block(block_id, prev_hash, vec![]);
        prev_hash = Some(block.header.hash);

        // Only odd blocks emit.
        let events = if block_id.is_multiple_of(2) {
            vec![]
        } else {
            vec![tx_events_fixture(0, [u8::try_from(block_id).unwrap(); 32])]
        };
        if !events.is_empty() {
            expected.push((block_id, events.clone()));
        }
        dbio.put_block(&block, [0; 32], 0, &initial_state, &events)
            .unwrap();
    }

    assert_eq!(dbio.get_block_events_range(1, 4).unwrap(), expected);
    assert_eq!(
        dbio.get_block_events_range(2, 2).unwrap(),
        Vec::<(u64, Vec<TxEvents>)>::new()
    );
    assert_eq!(dbio.get_block_events_range(3, 3).unwrap(), expected[1..]);
}
