//! Lookups against a scripted local JSON-RPC endpoint: the real HTTP client, decoder and error
//! mapping, with no live sequencer and no funds.

use std::{
    collections::BTreeMap,
    io::{BufRead as _, BufReader, Read as _, Write as _},
    net::{TcpListener, TcpStream},
    thread,
};

use common::{
    HashType,
    block::{FeeReceipt, TransactionReceipt},
    transaction::LeeTransaction,
};
use lee::{AccountId, Actor, PublicTransaction};
use lee_core::account::Nonce;
use sequencer_service_rpc::SequencerClientBuilder;
use wallet::WalletCore;

use super::*;
use crate::{
    primitives::types::{FfiU128, transaction::tests::net_allocations},
    wallet::lifecycle::WalletWrapper,
};

const HUGE: u128 = u128::MAX - 5;
const ABOVE_U64: u128 = (u64::MAX as u128) + 1;

/// What the scripted endpoint answers each request with.
#[derive(Clone)]
enum Reply {
    /// A JSON-RPC success whose `result` is this raw JSON text.
    Result(String),
    /// A JSON-RPC error object.
    RpcError(i32, &'static str),
    /// An HTTP status other than 200, with an empty body.
    Status(u16),
    /// A 200 whose body is this text verbatim.
    Raw(&'static str),
}

/// A disposable wallet in a temporary directory, pointed at `url`. Holds no funds and is never
/// used to sign; its directory is deleted with the guard.
struct TestWallet {
    handle: *mut WalletHandle,
    _dir: tempfile::TempDir,
}

impl TestWallet {
    fn at(url: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let (core, _mnemonic) = WalletCore::new_init_storage_with_client(
            dir.path().join("wallet_config.json"),
            dir.path().join("storage.json"),
            None,
            "test-only",
            client(url),
        )
        .unwrap();
        let wrapper = Box::new(WalletWrapper {
            core: std::sync::Mutex::new(core),
        });
        Self {
            handle: Box::into_raw(wrapper).cast(),
            _dir: dir,
        }
    }
}

impl Drop for TestWallet {
    fn drop(&mut self) {
        drop(unsafe { Box::from_raw(self.handle.cast::<WalletWrapper>()) });
    }
}

// ---- fixtures ----

fn public_transaction(tag: u8) -> LeeTransaction {
    let actor = |account: u8, program: u8| Actor {
        account_id: AccountId::new([account; 32]),
        program_account_id: AccountId::new([program; 32]),
    };
    LeeTransaction::Public(PublicTransaction {
        message: lee::public_transaction::Message::new_preserialized(
            actor(4, 7),
            vec![tag],
            lee::test_utils::signed_by([actor(5, 6)], [AccountId::new([9; 32])]),
            BTreeMap::from([(AccountId::new([9; 32]), Nonce(10))]),
            None,
        ),
        witness_set: lee::public_transaction::WitnessSet::from_raw_parts(vec![]),
    })
}

/// Serves `replies` (one per connection, in order) on a fresh local port.
fn serve(replies: Vec<Reply>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for reply in replies {
            let Ok((stream, _)) = listener.accept() else {
                return;
            };
            answer(stream, &reply);
        }
    });
    format!("http://{addr}")
}

fn answer(mut stream: TcpStream, reply: &Reply) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut content_length = 0_usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
            break;
        }
        if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            content_length = value.trim().parse().unwrap();
        }
    }
    let mut request = vec![0; content_length];
    reader.read_exact(&mut request).unwrap();
    let request: serde_json::Value = serde_json::from_slice(&request).unwrap();
    let id = request["id"].to_string();

    let (status, body) = match reply {
        Reply::Result(result) => (
            200,
            format!(r#"{{"jsonrpc":"2.0","id":{id},"result":{result}}}"#),
        ),
        Reply::RpcError(code, message) => (
            200,
            format!(
                r#"{{"jsonrpc":"2.0","id":{id},"error":{{"code":{code},"message":"{message}"}}}}"#
            ),
        ),
        Reply::Status(status) => (*status, String::new()),
        Reply::Raw(text) => (200, (*text).to_owned()),
    };
    let response = format!(
        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(response.as_bytes()).unwrap();
}

fn client(url: &str) -> WalletClient {
    WalletClient::Http(SequencerClientBuilder::default().build(url).unwrap())
}

/// A URL on which nothing listens: the port was bound and released.
fn dead_url() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    format!("http://{addr}")
}

fn receipt_json(receipt: &TransactionReceipt) -> String {
    // `to_string`, not `to_value`: a `serde_json::Value` cannot hold a u128 above u64::MAX.
    serde_json::to_string(receipt).unwrap()
}

fn receipt_lookup(reply: Reply) -> Result<FfiTransactionReceiptLookup, FfiOperationError> {
    let url = serve(vec![reply]);
    block_on(lookup_receipt(&client(&url), HashType([1; 32])))
}

fn u128_of(value: FfiU128) -> u128 {
    u128::from_le_bytes(value.data)
}

// ---- receipt classification and decoding ----

#[test]
fn applied_receipt_keeps_exact_u128_fees() {
    let receipt = TransactionReceipt {
        success: true,
        fee: FeeReceipt {
            gas_exec: u64::MAX,
            gas_stor: 7,
            fee_base: HUGE,
            tip: ABOVE_U64,
            refund: 3,
        },
    };
    let lookup = receipt_lookup(Reply::Result(receipt_json(&receipt))).unwrap();
    assert_eq!(lookup.status, FfiReceiptStatus::Applied);
    assert!(!lookup.fee_exempt);
    assert!(lookup.receipt.success);
    assert_eq!(lookup.receipt.fee.gas_exec, u64::MAX);
    assert_eq!(lookup.receipt.fee.gas_stor, 7);
    assert_eq!(u128_of(lookup.receipt.fee.fee_base), HUGE);
    assert_eq!(u128_of(lookup.receipt.fee.tip), ABOVE_U64);
    assert_eq!(u128_of(lookup.receipt.fee.refund), 3);
}

#[test]
fn reverted_receipt_reports_the_fee_it_still_charged() {
    let receipt = TransactionReceipt {
        success: false,
        fee: FeeReceipt {
            gas_exec: 10,
            gas_stor: 20,
            fee_base: 1_000,
            tip: 5,
            refund: 0,
        },
    };
    let lookup = receipt_lookup(Reply::Result(receipt_json(&receipt))).unwrap();
    assert_eq!(lookup.status, FfiReceiptStatus::Reverted);
    assert!(!lookup.fee_exempt);
    assert!(!lookup.receipt.success);
    assert_eq!(u128_of(lookup.receipt.fee.fee_base), 1_000);
    assert_eq!(u128_of(lookup.receipt.fee.tip), 5);
}

#[test]
fn exempt_receipt_is_flagged() {
    let lookup = receipt_lookup(Reply::Result(receipt_json(&TransactionReceipt::EXEMPT))).unwrap();
    assert_eq!(lookup.status, FfiReceiptStatus::Applied);
    assert!(lookup.fee_exempt);
}

#[test]
fn reverted_with_zero_fees_is_both_reverted_and_exempt() {
    let receipt = TransactionReceipt {
        success: false,
        ..TransactionReceipt::EXEMPT
    };
    let lookup = receipt_lookup(Reply::Result(receipt_json(&receipt))).unwrap();
    assert_eq!(lookup.status, FfiReceiptStatus::Reverted);
    assert!(lookup.fee_exempt);
}

#[test]
fn a_single_nonzero_fee_field_is_not_exempt() {
    for fee in [
        FeeReceipt {
            gas_exec: 1,
            ..TransactionReceipt::EXEMPT.fee
        },
        FeeReceipt {
            gas_stor: 1,
            ..TransactionReceipt::EXEMPT.fee
        },
        FeeReceipt {
            fee_base: 1,
            ..TransactionReceipt::EXEMPT.fee
        },
        FeeReceipt {
            tip: 1,
            ..TransactionReceipt::EXEMPT.fee
        },
        FeeReceipt {
            refund: 1,
            ..TransactionReceipt::EXEMPT.fee
        },
    ] {
        let lookup =
            FfiTransactionReceiptLookup::from(Some(TransactionReceipt { success: true, fee }));
        assert!(!lookup.fee_exempt);
    }
}

#[test]
fn absent_receipt_is_unknown_and_zeroed() {
    let lookup = receipt_lookup(Reply::Result("null".to_owned())).unwrap();
    assert_eq!(lookup.status, FfiReceiptStatus::Unknown);
    assert!(!lookup.fee_exempt);
    assert!(!lookup.receipt.success);
    assert_eq!(lookup.receipt.fee.gas_exec, 0);
    assert_eq!(u128_of(lookup.receipt.fee.fee_base), 0);
}

#[test]
fn malformed_receipts_are_decoding_failures() {
    for result in [
        r#"{"success":"yes","fee":{"gas_exec":0,"gas_stor":0,"fee_base":0,"tip":0,"refund":0}}"#,
        r#"{"success":true}"#,
        r#"{"success":true,"fee":{"gas_exec":0,"gas_stor":0,"fee_base":"1","tip":0,"refund":0}}"#,
        r#"{"success":true,"fee":{"gas_exec":0,"gas_stor":0,"fee_base":1.5,"tip":0,"refund":0}}"#,
        r#"{"success":true,"fee":{"gas_exec":0,"gas_stor":0,"fee_base":-1,"tip":0,"refund":0}}"#,
        // 2^128: one past u128::MAX must fail, not wrap.
        r#"{"success":true,"fee":{"gas_exec":0,"gas_stor":0,"fee_base":340282366920938463463374607431768211456,"tip":0,"refund":0}}"#,
        // 2^64 in a u64 field.
        r#"{"success":true,"fee":{"gas_exec":18446744073709551616,"gas_stor":0,"fee_base":0,"tip":0,"refund":0}}"#,
        "[]",
        "42",
    ] {
        assert_eq!(
            receipt_lookup(Reply::Result(result.to_owned())).err(),
            Some(FfiOperationError::SerializationError),
            "{result}"
        );
    }
}

#[test]
fn a_reply_that_is_not_json_rpc_is_not_an_absent_record() {
    let code = receipt_lookup(Reply::Raw("<html>gateway</html>")).err();
    assert!(
        matches!(
            code,
            Some(FfiOperationError::SerializationError | FfiOperationError::NetworkError)
        ),
        "{code:?}"
    );
}

// ---- transport and server failures ----

#[test]
fn rpc_error_is_a_query_error() {
    assert_eq!(
        receipt_lookup(Reply::RpcError(-32000, "boom")).err(),
        Some(FfiOperationError::QueryError)
    );
}

#[test]
fn http_failure_status_is_a_network_error() {
    for status in [500, 502, 503, 404] {
        assert_eq!(
            receipt_lookup(Reply::Status(status)).err(),
            Some(FfiOperationError::NetworkError),
            "{status}"
        );
    }
}

#[test]
fn unreachable_sequencer_is_a_network_error() {
    let client = client(&dead_url());
    assert_eq!(
        block_on(lookup_receipt(&client, HashType([1; 32]))).err(),
        Some(FfiOperationError::NetworkError)
    );
    assert_eq!(
        block_on(lookup_transaction(&client, HashType([1; 32]))).err(),
        Some(FfiOperationError::NetworkError)
    );
}

// ---- transaction lookup ----

#[test]
fn found_transaction_carries_its_block() {
    let tx = public_transaction(1);
    let hash = tx.hash();
    let url = serve(vec![Reply::Result(
        serde_json::to_string(&(&tx, 77_u64)).unwrap(),
    )]);
    let (found, block_id) = block_on(lookup_transaction(&client(&url), hash))
        .unwrap()
        .unwrap();
    assert_eq!(found, tx);
    assert_eq!(block_id, 77);
}

#[test]
fn unknown_transaction_is_not_found() {
    let url = serve(vec![Reply::Result("null".to_owned())]);
    assert!(
        block_on(lookup_transaction(&client(&url), HashType([3; 32])))
            .unwrap()
            .is_none()
    );
}

#[test]
fn a_transaction_for_another_hash_is_refused() {
    let tx = public_transaction(1);
    let url = serve(vec![Reply::Result(
        serde_json::to_string(&(&tx, 77_u64)).unwrap(),
    )]);
    assert_eq!(
        block_on(lookup_transaction(&client(&url), HashType([3; 32]))).err(),
        Some(FfiOperationError::InconsistentResponse)
    );
}

#[test]
fn a_bootstrapping_sequencer_is_not_ready() {
    assert_eq!(
        receipt_lookup(Reply::RpcError(-31902, "Sequencer is not online yet")).err(),
        Some(FfiOperationError::SequencerNotReady)
    );
}

#[test]
fn malformed_transactions_are_decoding_failures() {
    for result in ["\"not base64!\"", "[\"AAAA\", 1]", "[1, 2]", "{}"] {
        let url = serve(vec![Reply::Result(result.to_owned())]);
        assert_eq!(
            block_on(lookup_transaction(&client(&url), HashType([3; 32]))).err(),
            Some(FfiOperationError::SerializationError),
            "{result}"
        );
    }
}

// ---- memory ownership ----

#[test]
fn freeing_a_found_lookup_releases_everything_and_is_idempotent() {
    let tx = public_transaction(2);
    let leaked = net_allocations(|| {
        let mut lookup = FfiTransactionLookup::from(Some((tx.clone(), 5)));
        assert!(lookup.found);
        assert!(!lookup.transaction.is_null());
        unsafe {
            wallet_ffi_free_transaction_lookup(&raw mut lookup);
        }
        assert!(!lookup.found);
        assert!(lookup.transaction.is_null());
        assert_eq!(lookup.block_id, 0);
        unsafe {
            wallet_ffi_free_transaction_lookup(&raw mut lookup);
        }
    });
    assert_eq!(leaked, 0);
}

#[test]
fn freeing_not_found_and_null_is_a_no_op() {
    let mut lookup = FfiTransactionLookup::not_found();
    unsafe {
        wallet_ffi_free_transaction_lookup(&raw mut lookup);
        wallet_ffi_free_transaction_lookup(std::ptr::null_mut());
    }
    assert!(lookup.transaction.is_null());
}

// ---- the C entry points ----

#[test]
fn null_pointers_are_refused() {
    let mut receipt = FfiTransactionReceiptLookup::from(Some(TransactionReceipt::EXEMPT));
    let mut tx = FfiTransactionLookup {
        found: true,
        block_id: 9,
        transaction: std::ptr::null_mut(),
    };
    unsafe {
        assert_eq!(
            wallet_ffi_get_transaction_receipt(
                std::ptr::null_mut(),
                FfiBytes32 { data: [1; 32] },
                &raw mut receipt
            ),
            FfiOperationError::NullPointer
        );
        assert_eq!(
            wallet_ffi_get_transaction(
                std::ptr::null_mut(),
                FfiBytes32 { data: [1; 32] },
                &raw mut tx
            ),
            FfiOperationError::NullPointer
        );
    }
    // A stale value is never left behind to be mistaken for a result.
    assert_eq!(receipt.status, FfiReceiptStatus::Unknown);
    assert!(!tx.found);
    assert_eq!(tx.block_id, 0);

    let wallet = TestWallet::at(&dead_url());
    unsafe {
        assert_eq!(
            wallet_ffi_get_transaction_receipt(
                wallet.handle,
                FfiBytes32 { data: [1; 32] },
                std::ptr::null_mut()
            ),
            FfiOperationError::NullPointer
        );
        assert_eq!(
            wallet_ffi_get_transaction(
                wallet.handle,
                FfiBytes32 { data: [1; 32] },
                std::ptr::null_mut()
            ),
            FfiOperationError::NullPointer
        );
    }
}

#[test]
fn entry_points_report_found_unknown_and_unreachable() {
    let tx = public_transaction(3);
    let hash = FfiBytes32 { data: tx.hash().0 };
    let reverted = TransactionReceipt {
        success: false,
        fee: FeeReceipt {
            gas_exec: 1,
            gas_stor: 2,
            fee_base: HUGE,
            tip: 4,
            refund: 5,
        },
    };
    let url = serve(vec![
        Reply::Result(serde_json::to_string(&(&tx, 12_u64)).unwrap()),
        Reply::Result(receipt_json(&reverted)),
        Reply::Result("null".to_owned()),
        Reply::Result("null".to_owned()),
    ]);
    let wallet = TestWallet::at(&url);

    let mut lookup = FfiTransactionLookup::not_found();
    let mut receipt = FfiTransactionReceiptLookup::unknown();
    unsafe {
        assert_eq!(
            wallet_ffi_get_transaction(wallet.handle, hash, &raw mut lookup),
            FfiOperationError::Success
        );
        assert!(lookup.found);
        assert_eq!(lookup.block_id, 12);
        assert!(!lookup.transaction.is_null());
        wallet_ffi_free_transaction_lookup(&raw mut lookup);

        assert_eq!(
            wallet_ffi_get_transaction_receipt(wallet.handle, hash, &raw mut receipt),
            FfiOperationError::Success
        );
        assert_eq!(receipt.status, FfiReceiptStatus::Reverted);
        assert_eq!(u128_of(receipt.receipt.fee.fee_base), HUGE);

        assert_eq!(
            wallet_ffi_get_transaction(wallet.handle, hash, &raw mut lookup),
            FfiOperationError::Success
        );
        assert!(!lookup.found);
        assert!(lookup.transaction.is_null());
        wallet_ffi_free_transaction_lookup(&raw mut lookup);

        assert_eq!(
            wallet_ffi_get_transaction_receipt(wallet.handle, hash, &raw mut receipt),
            FfiOperationError::Success
        );
        assert_eq!(receipt.status, FfiReceiptStatus::Unknown);
    }

    let dead = TestWallet::at(&dead_url());
    unsafe {
        assert_eq!(
            wallet_ffi_get_transaction_receipt(dead.handle, hash, &raw mut receipt),
            FfiOperationError::NetworkError
        );
        assert_eq!(receipt.status, FfiReceiptStatus::Unknown);
        assert_eq!(
            wallet_ffi_get_transaction(dead.handle, hash, &raw mut lookup),
            FfiOperationError::NetworkError
        );
        assert!(!lookup.found);
    }
}
