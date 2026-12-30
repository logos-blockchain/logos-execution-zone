//! T32-U2 acceptance tests against a scripted local JSON-RPC endpoint that answers by method:
//! the real HTTP client, decoder, error mapping and C entry points, with no live sequencer, no
//! funds and only disposable test wallets. Ids name the cases of the T32-U2 contract.

use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    fmt::Write as _,
    io::{BufRead as _, BufReader, Read as _, Write as _},
    net::{TcpListener, TcpStream},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

use common::{
    HashType,
    block::{BedrockStatus, Block, FeeReceipt, HashableBlockData, TransactionReceipt},
    test_utils::produce_dummy_block,
    transaction::{LeeTransaction, clock_invocation, is_system_injection},
};
use lee::{AccountId, Actor, PublicTransaction};
use lee_core::account::Nonce;
use sequencer_service_rpc::SequencerClientBuilder;
use wallet::{WalletCore, config::WalletConfig};

use super::*;
use crate::{
    primitives::types::{FfiU128, transaction::tests::net_allocations},
    wallet::{
        lifecycle::WalletWrapper, lookup::FfiReceiptStatus, sync::wallet_ffi_get_last_synced_block,
    },
};

const ZONE: [u8; 32] = [0x5a; 32];
const OTHER_ZONE: [u8; 32] = [0x6b; 32];
const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// One scripted answer.
#[derive(Clone)]
enum Reply {
    /// A JSON-RPC success whose `result` is this raw JSON text.
    Result(String),
    /// A JSON-RPC error object with this code.
    RpcError(i32),
    /// An HTTP status other than 200, with an empty body.
    Status(u16),
    /// The answer, after a pause.
    Delay(u64, Box<Self>),
}

/// Answers each method from its own queue; the last answer in a queue repeats.
struct Endpoint {
    url: String,
    calls: Arc<Mutex<Vec<String>>>,
}

impl Endpoint {
    fn serve(script: Vec<(&'static str, Vec<Reply>)>) -> Self {
        let queues: HashMap<String, VecDeque<Reply>> = script
            .into_iter()
            .map(|(method, replies)| (method.to_owned(), replies.into()))
            .collect();
        let queues = Arc::new(Mutex::new(queues));
        let calls = Arc::new(Mutex::new(Vec::new()));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let thread_calls = Arc::clone(&calls);
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { return };
                let queues = Arc::clone(&queues);
                let recorded = Arc::clone(&thread_calls);
                thread::spawn(move || answer(stream, &queues, &recorded));
            }
        });
        Self { url, calls }
    }

    /// `script` plus a `getZoneId` that answers `zone`.
    fn in_zone(zone: [u8; 32], mut script: Vec<(&'static str, Vec<Reply>)>) -> Self {
        script.push(("getZoneId", vec![Reply::Result(zone_json(zone))]));
        Self::serve(script)
    }

    fn calls_to(&self, method: &str) -> usize {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|called| *called == method)
            .count()
    }
}

/// A disposable wallet in a temporary directory: a config naming an endpoint and pinning a
/// zone, fresh keys never used to sign, deleted with the guard.
struct TestWallet {
    handle: *mut WalletHandle,
    _dir: tempfile::TempDir,
}

// The handle is only used from one thread at a time in these tests; the wallet behind it is a
// `Mutex`.
unsafe impl Send for TestWallet {}

impl TestWallet {
    /// A wallet whose config names `config_url` and pins `zone`, and whose client talks to `url`.
    fn with(url: &str, config_url: &str, zone: Option<[u8; 32]>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("wallet_config.json");
        let mut config = serde_json::to_value(WalletConfig::default()).unwrap();
        config["sequencer"]["sequencer_addr"] = serde_json::Value::String(config_url.to_owned());
        if let Some(zone) = zone {
            config["zone_id"] = serde_json::Value::String(hex(&zone));
        }
        std::fs::write(&config_path, serde_json::to_vec(&config).unwrap()).unwrap();
        let (core, _mnemonic) = WalletCore::new_init_storage_with_client(
            config_path,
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

    fn at(endpoint: &Endpoint, zone: Option<[u8; 32]>) -> Self {
        Self::with(&endpoint.url, &endpoint.url, zone)
    }

    fn head(&self, deadline_ms: u64) -> (FfiOperationError, FfiChainHead) {
        let mut out = FfiChainHead::empty();
        let code = unsafe { wallet_ffi_get_chain_head(self.handle, deadline_ms, &raw mut out) };
        (code, out)
    }

    fn header(&self, id: u64) -> (FfiOperationError, FfiBlockHeaderLookup) {
        let mut out = FfiBlockHeaderLookup::not_found();
        let code = unsafe { wallet_ffi_get_block_header(self.handle, id, 0, &raw mut out) };
        (code, out)
    }

    fn block(&self, id: u64) -> (FfiOperationError, FfiBlockLookup) {
        let mut out = FfiBlockLookup::not_found();
        let code = unsafe { wallet_ffi_get_block(self.handle, id, 0, &raw mut out) };
        (code, out)
    }

    fn inclusion(&self, hash: HashType) -> (FfiOperationError, FfiTransactionInclusion) {
        let mut out = FfiTransactionInclusion::not_found();
        let code = unsafe {
            wallet_ffi_get_transaction_inclusion(
                self.handle,
                FfiBytes32 { data: hash.0 },
                0,
                &raw mut out,
            )
        };
        (code, out)
    }
}

impl Drop for TestWallet {
    fn drop(&mut self) {
        drop(unsafe { Box::from_raw(self.handle.cast::<WalletWrapper>()) });
    }
}

fn answer(
    mut stream: TcpStream,
    queues: &Mutex<HashMap<String, VecDeque<Reply>>>,
    calls: &Mutex<Vec<String>>,
) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut content_length = 0_usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
            break;
        }
        if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            content_length = value.trim().parse().unwrap();
        }
    }
    let mut request = vec![0; content_length];
    if reader.read_exact(&mut request).is_err() {
        return;
    }
    let request: serde_json::Value = serde_json::from_slice(&request).unwrap();
    let id = request["id"].to_string();
    let method = request["method"].as_str().unwrap().to_owned();
    calls.lock().unwrap().push(method.clone());
    let reply = {
        let mut queues = queues.lock().unwrap();
        match queues.get_mut(&method) {
            Some(queue) if queue.len() > 1 => queue.pop_front().unwrap(),
            Some(queue) => queue.front().cloned().unwrap(),
            None => Reply::RpcError(-32601),
        }
    };
    let mut reply = reply;
    while let Reply::Delay(ms, inner) = reply {
        thread::sleep(Duration::from_millis(ms));
        reply = *inner;
    }
    let (status, body) = match reply {
        Reply::Result(result) => (
            200,
            format!(r#"{{"jsonrpc":"2.0","id":{id},"result":{result}}}"#),
        ),
        Reply::RpcError(code) => (
            200,
            format!(
                r#"{{"jsonrpc":"2.0","id":{id},"error":{{"code":{code},"message":"scripted"}}}}"#
            ),
        ),
        Reply::Status(status) => (status, String::new()),
        Reply::Delay(..) => unreachable!("delays are unwrapped above"),
    };
    let response = format!(
        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ignored = stream.write_all(response.as_bytes());
}

fn client(url: &str) -> WalletClient {
    WalletClient::Http(SequencerClientBuilder::default().build(url).unwrap())
}

fn dead_url() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    format!("http://{addr}")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, byte| {
        write!(out, "{byte:02x}").unwrap();
        out
    })
}

fn zone_json(zone: [u8; 32]) -> String {
    format!("\"{}\"", hex(&zone))
}

/// Standard padded base64, as the block's JSON form uses.
#[expect(
    clippy::arithmetic_side_effects,
    clippy::big_endian_bytes,
    reason = "Test-only base64 over short, well-formed input"
)]
fn base64_decode(text: &str) -> Vec<u8> {
    let values: Vec<u32> = text
        .bytes()
        .filter(|byte| *byte != b'=')
        .map(|byte| u32::try_from(BASE64.iter().position(|c| *c == byte).unwrap()).unwrap())
        .collect();
    let mut bytes = Vec::new();
    for chunk in values.chunks(4) {
        let mut word = 0_u32;
        for (index, value) in chunk.iter().enumerate() {
            word |= value << (18 - 6 * index);
        }
        let word = word.to_be_bytes();
        bytes.extend_from_slice(&word[1..chunk.len()]);
    }
    bytes
}

#[expect(
    clippy::arithmetic_side_effects,
    clippy::big_endian_bytes,
    reason = "Test-only base64 over short, well-formed input"
)]
fn base64_encode(bytes: &[u8]) -> String {
    let mut text = String::new();
    for chunk in bytes.chunks(3) {
        let mut word = [0_u8; 4];
        word[1..=chunk.len()].copy_from_slice(chunk);
        let word = u32::from_be_bytes(word);
        for index in 0..4 {
            if index <= chunk.len() {
                let value = (word >> (18 - 6 * index)) & 0x3f;
                text.push(char::from(BASE64[usize::try_from(value).unwrap()]));
            } else {
                text.push('=');
            }
        }
    }
    text
}

fn block_json(block: &Block) -> String {
    serde_json::to_string(block).unwrap()
}

fn found(block: &Block) -> Reply {
    Reply::Result(block_json(block))
}

fn absent() -> Reply {
    Reply::Result("null".to_owned())
}

fn tx_json(tx: &LeeTransaction, block_id: u64) -> Reply {
    Reply::Result(serde_json::to_string(&(tx, block_id)).unwrap())
}

fn actor(account: u8, program: AccountId) -> Actor {
    Actor {
        account_id: AccountId::new([account; 32]),
        program_account_id: program,
    }
}

fn user_tx(tag: u8) -> LeeTransaction {
    let program = AccountId::new([7; 32]);
    LeeTransaction::Public(PublicTransaction {
        message: lee::public_transaction::Message::new_preserialized(
            actor(4, program),
            vec![tag],
            lee::test_utils::signed_by(
                [actor(5, AccountId::new([6; 32]))],
                [AccountId::new([9; 32])],
            ),
            BTreeMap::from([(AccountId::new([9; 32]), Nonce(10))]),
            None,
        ),
        witness_set: lee::public_transaction::WitnessSet::from_raw_parts(vec![]),
    })
}

/// An unsigned public transaction to `program`, carrying `message`: the shape of the
/// sequencer's injected transactions.
fn injected_tx(program: AccountId, message: Vec<u8>) -> LeeTransaction {
    LeeTransaction::Public(PublicTransaction::new(
        lee::public_transaction::Message::new_preserialized(
            actor(3, program),
            message,
            [],
            BTreeMap::new(),
            None,
        ),
        lee::public_transaction::WitnessSet::from_raw_parts(vec![]),
    ))
}

fn upgrade_tx() -> LeeTransaction {
    injected_tx(programs::system_upgrader_account_id(), vec![0])
}

/// A bridge `Deposit` in the injection shape, borsh-encoded by hand: variant 0, the L1 op id,
/// the recipient and a `u64` amount.
fn deposit_tx() -> LeeTransaction {
    let mut message = vec![0_u8];
    message.extend_from_slice(&[1; 32]);
    message.extend_from_slice(&[2; 32]);
    message.extend_from_slice(&10_u64.to_le_bytes());
    let tx = injected_tx(programs::bridge_account_id(), message);
    assert!(
        is_system_injection(&tx),
        "fixture must be a deposit injection"
    );
    tx
}

fn receipt(success: bool, fee_base: u128) -> TransactionReceipt {
    TransactionReceipt {
        success,
        fee: FeeReceipt {
            gas_exec: 11,
            gas_stor: 22,
            fee_base,
            tip: 3,
            refund: 4,
        },
    }
}

/// A valid block: `users` with `receipts`, then the fee and clock transactions.
fn block(id: u64, users: Vec<LeeTransaction>, receipts: Vec<TransactionReceipt>) -> Block {
    let mut data = HashableBlockData::from(produce_dummy_block(id, Some(HashType([1; 32])), users));
    data.receipts = receipts;
    data.into_pending_block()
}

fn simple_block(id: u64) -> Block {
    block(id, vec![user_tx(1)], vec![receipt(true, 5)])
}

/// `data` hashed afresh, so only the layout rules can refuse it.
fn rehashed(data: HashableBlockData) -> Block {
    data.into_pending_block()
}

fn genesis(receipts_exempt: bool, prev: HashType) -> Block {
    let users = vec![user_tx(1), user_tx(2)];
    let fee = produce_dummy_block(1, None, vec![]).body.transactions[0].clone();
    let mut transactions = users;
    transactions.push(fee);
    transactions.push(LeeTransaction::Public(clock_invocation(1, 0)));
    let exempt = if receipts_exempt {
        TransactionReceipt::EXEMPT
    } else {
        receipt(true, 1)
    };
    rehashed(HashableBlockData {
        block_id: 1,
        prev_block_hash: prev,
        timestamp: 0,
        transactions,
        receipts: vec![exempt; 2],
    })
}

fn u128_of(value: FfiU128) -> u128 {
    u128::from_le_bytes(value.data)
}

fn head_at(endpoint: &Endpoint) -> Result<HeadOutcome, Failure> {
    block_on(chain_head(&client(&endpoint.url)))
}

fn block_from(
    endpoint: &Endpoint,
    id: u64,
) -> Result<Option<(Block, Vec<FfiTransactionRole>)>, Failure> {
    block_on(block_at(&client(&endpoint.url), id))
}

fn inclusion_at(endpoint: &Endpoint, hash: HashType) -> Result<InclusionOutcome, Failure> {
    block_on(inclusion(&client(&endpoint.url), hash))
}

fn violation(block: &Block, id: u64) -> FfiChainViolation {
    verify_block(block, id).expect_err("the block must be refused")
}

#[test]
fn h1_an_empty_chain_has_no_head() {
    let endpoint = Endpoint::in_zone(
        ZONE,
        vec![("getLastBlockId", vec![Reply::Result("0".into())])],
    );
    let (code, head) = TestWallet::at(&endpoint, Some(ZONE)).head(0);
    assert_eq!(code, FfiOperationError::Success);
    assert_eq!(head.status, FfiChainHeadStatus::Empty);
    assert_eq!(endpoint.calls_to("getBlock"), 0);
}

#[test]
fn h2_the_head_is_its_verified_block() {
    let head_block = simple_block(7);
    let endpoint = Endpoint::in_zone(
        ZONE,
        vec![
            ("getLastBlockId", vec![Reply::Result("7".into())]),
            ("getBlock", vec![found(&head_block)]),
        ],
    );
    let (code, head) = TestWallet::at(&endpoint, Some(ZONE)).head(0);
    assert_eq!(code, FfiOperationError::Success);
    assert_eq!(head.status, FfiChainHeadStatus::Present);
    assert_eq!(head.head.header.block_id, 7);
    assert_eq!(head.head.header.hash.data, head_block.header.hash.0);
    assert_eq!(head.head.header.prev_block_hash.data, [1; 32]);
    assert_eq!(head.head.header.timestamp, 700);
    assert_eq!(head.head.transaction_count, 3);
    assert_eq!(head.head.receipt_count, 1);
    assert!(matches!(
        head.head.bedrock_status,
        FfiBedrockStatus::Pending
    ));
    assert_eq!(head.provenance.endpoint_zone_id.data, ZONE);
    assert_eq!(
        head.provenance.endpoint_zone_verification,
        FfiZoneVerification::Configured
    );
    assert_eq!(head.provenance.endpoint_kind, FfiEndpointKind::Http);
    assert_eq!(head.violation, FfiChainViolation::None);
}

#[test]
fn h3_a_head_that_rewinds_once_is_read_again() {
    let endpoint = Endpoint::serve(vec![
        (
            "getLastBlockId",
            vec![Reply::Result("7".into()), Reply::Result("6".into())],
        ),
        ("getBlock", vec![absent(), found(&simple_block(6))]),
    ]);
    let Ok(HeadOutcome::Present(head)) = head_at(&endpoint) else {
        panic!("the head should settle at 6");
    };
    assert_eq!(head.header.block_id, 6);
    assert_eq!(endpoint.calls_to("getLastBlockId"), 2);
}

#[test]
fn h4_a_head_that_keeps_rewinding_is_unsettled_not_inconsistent() {
    let endpoint = Endpoint::serve(vec![
        ("getLastBlockId", vec![Reply::Result("7".into())]),
        ("getBlock", vec![absent()]),
    ]);
    assert!(matches!(head_at(&endpoint), Ok(HeadOutcome::Unsettled)));
    assert_eq!(endpoint.calls_to("getLastBlockId"), 3);

    let endpoint_2 = Endpoint::in_zone(
        ZONE,
        vec![
            ("getLastBlockId", vec![Reply::Result("7".into())]),
            ("getBlock", vec![absent()]),
        ],
    );
    let (code, head) = TestWallet::at(&endpoint_2, Some(ZONE)).head(0);
    assert_eq!(code, FfiOperationError::Success);
    assert_eq!(head.status, FfiChainHeadStatus::Unsettled);
    assert_eq!(head.violation, FfiChainViolation::None);
}

#[test]
fn h5_a_head_block_with_another_id_is_inconsistent() {
    let endpoint = Endpoint::in_zone(
        ZONE,
        vec![
            ("getLastBlockId", vec![Reply::Result("8".into())]),
            ("getBlock", vec![found(&simple_block(7))]),
        ],
    );
    let (code, head) = TestWallet::at(&endpoint, Some(ZONE)).head(0);
    assert_eq!(code, FfiOperationError::InconsistentResponse);
    assert_eq!(head.violation, FfiChainViolation::BlockIdMismatch);
    assert_eq!(head.status, FfiChainHeadStatus::Empty);
}

#[test]
fn h6_a_bootstrapping_sequencer_is_not_ready() {
    let endpoint = Endpoint::in_zone(
        ZONE,
        vec![("getLastBlockId", vec![Reply::RpcError(-31902)])],
    );
    assert_eq!(
        TestWallet::at(&endpoint, Some(ZONE)).head(0).0,
        FfiOperationError::SequencerNotReady
    );
    // The zone is read from the head state too, so a bootstrapping sequencer cannot vouch for
    // it even when the block itself is stored.
    let endpoint_2 = Endpoint::serve(vec![
        ("getBlock", vec![found(&simple_block(3))]),
        ("getZoneId", vec![Reply::RpcError(-31902)]),
    ]);
    assert_eq!(
        TestWallet::at(&endpoint_2, Some(ZONE)).header(3).0,
        FfiOperationError::SequencerNotReady
    );
}

#[test]
fn h7_transport_failures_are_network_errors() {
    let dead = dead_url();
    assert_eq!(
        TestWallet::with(&dead, &dead, Some(ZONE)).head(0).0,
        FfiOperationError::NetworkError
    );
    let endpoint = Endpoint::in_zone(ZONE, vec![("getLastBlockId", vec![Reply::Status(503)])]);
    assert_eq!(
        TestWallet::at(&endpoint, Some(ZONE)).head(0).0,
        FfiOperationError::NetworkError
    );
}

#[test]
fn h8_a_null_head_reports_an_empty_chain() {
    let endpoint = Endpoint::in_zone(ZONE, vec![("getLastBlockId", vec![absent()])]);
    let (code, head) = TestWallet::at(&endpoint, Some(ZONE)).head(0);
    assert_eq!(code, FfiOperationError::Success);
    assert_eq!(head.status, FfiChainHeadStatus::Empty);
}

#[test]
fn h9_the_largest_block_id_is_exact() {
    let top = simple_block(u64::MAX);
    let endpoint = Endpoint::in_zone(
        ZONE,
        vec![
            ("getLastBlockId", vec![Reply::Result(u64::MAX.to_string())]),
            ("getBlock", vec![found(&top)]),
        ],
    );
    let (code, head) = TestWallet::at(&endpoint, Some(ZONE)).head(0);
    assert_eq!(code, FfiOperationError::Success);
    assert_eq!(head.head.header.block_id, u64::MAX);
}

#[test]
fn b1_roles_follow_the_block_layout() {
    let full = block(
        9,
        vec![user_tx(1), deposit_tx(), user_tx(2), upgrade_tx()],
        vec![
            receipt(true, 5),
            TransactionReceipt::EXEMPT,
            receipt(false, 6),
            TransactionReceipt::EXEMPT,
        ],
    );
    let endpoint = Endpoint::serve(vec![("getBlock", vec![found(&full)])]);
    let (_, roles) = block_from(&endpoint, 9).unwrap().unwrap();
    assert_eq!(
        roles,
        [
            FfiTransactionRole::User,
            FfiTransactionRole::BridgeDeposit,
            FfiTransactionRole::User,
            FfiTransactionRole::SystemUpgrade,
            FfiTransactionRole::Fee,
            FfiTransactionRole::Clock,
        ]
    );

    let endpoint_2 = Endpoint::in_zone(ZONE, vec![("getBlock", vec![found(&full)])]);
    let wallet = TestWallet::at(&endpoint_2, Some(ZONE));
    let (code, mut lookup) = wallet.block(9);
    assert_eq!(code, FfiOperationError::Success);
    assert!(lookup.found);
    assert_eq!(lookup.roles.len, 6);
    let block = unsafe { &*lookup.block };
    assert_eq!(block.body.len, 6);
    assert_eq!(block.receipts.len, 4);
    assert_eq!(block.header.block_id, 9);
    unsafe {
        wallet_ffi_free_block_lookup(&raw mut lookup);
    }
}

#[test]
fn b2_an_absent_block_is_not_found() {
    let endpoint = Endpoint::in_zone(ZONE, vec![("getBlock", vec![absent()])]);
    let wallet = TestWallet::at(&endpoint, Some(ZONE));
    let (code, header) = wallet.header(4);
    assert_eq!(code, FfiOperationError::Success);
    assert!(!header.found);
    assert_eq!(
        header.provenance.endpoint_zone_verification,
        FfiZoneVerification::Configured
    );
    let (code_2, mut lookup) = wallet.block(4);
    assert_eq!(code_2, FfiOperationError::Success);
    assert!(!lookup.found);
    assert!(lookup.block.is_null());
    unsafe {
        wallet_ffi_free_block_lookup(&raw mut lookup);
    }
}

#[test]
fn b3_b4_tampered_blocks_do_not_hash() {
    let mut header_changed = simple_block(5);
    header_changed.header.timestamp = 1;
    assert_eq!(
        violation(&header_changed, 5),
        FfiChainViolation::HashMismatch
    );

    let mut body_changed = simple_block(5);
    body_changed.body.transactions[0] = user_tx(2);
    assert_eq!(violation(&body_changed, 5), FfiChainViolation::HashMismatch);

    let mut receipt_changed = simple_block(5);
    receipt_changed.body.receipts[0].fee.fee_base = 6;
    assert_eq!(
        violation(&receipt_changed, 5),
        FfiChainViolation::HashMismatch
    );
}

#[test]
fn b5_b6_receipts_and_trailing_transactions_are_counted() {
    let mut data = HashableBlockData::from(simple_block(5));
    data.receipts.push(receipt(true, 1));
    assert_eq!(
        violation(&rehashed(data), 5),
        FfiChainViolation::ReceiptCount
    );

    let mut data_2 = HashableBlockData::from(simple_block(5));
    data_2.receipts.clear();
    assert_eq!(
        violation(&rehashed(data_2), 5),
        FfiChainViolation::ReceiptCount
    );

    let mut data_3 = HashableBlockData::from(simple_block(5));
    data_3.transactions.truncate(1);
    data_3.receipts.clear();
    assert_eq!(
        violation(&rehashed(data_3), 5),
        FfiChainViolation::TooFewTransactions
    );
}

#[test]
fn b7_genesis_must_be_shaped_like_genesis() {
    assert!(verify_block(&genesis(true, HashType([0; 32])), 1).is_ok());
    assert_eq!(
        verify_block(&genesis(true, HashType([0; 32])), 1).unwrap()[..2],
        [FfiTransactionRole::Genesis, FfiTransactionRole::Genesis]
    );
    assert_eq!(
        violation(&genesis(true, HashType([3; 32])), 1),
        FfiChainViolation::GenesisShape
    );
    assert_eq!(
        violation(&genesis(false, HashType([0; 32])), 1),
        FfiChainViolation::GenesisShape
    );
    // A dummy block 1 has a nonzero timestamp: not genesis.
    assert_eq!(
        violation(&simple_block(1), 1),
        FfiChainViolation::GenesisShape
    );
}

#[test]
fn b8_b9_undecodable_blocks_are_decoding_failures() {
    // The block's JSON form is its borsh bytes in base64; its status is the last byte.
    let json = block_json(&simple_block(5));
    let mut bytes = base64_decode(json.trim_matches('"'));
    assert_eq!(
        base64_encode(&bytes),
        json.trim_matches('"'),
        "helper round trip"
    );
    *bytes.last_mut().unwrap() = 7;
    let bad_status = format!("\"{}\"", base64_encode(&bytes));
    for result in [
        "\"not base64!\"".to_owned(),
        "\"AAAA\"".to_owned(),
        "42".to_owned(),
        "{}".to_owned(),
        bad_status,
    ] {
        let endpoint = Endpoint::serve(vec![("getBlock", vec![Reply::Result(result.clone())])]);
        assert_eq!(
            block_from(&endpoint, 5).err(),
            Some(Failure::Code(FfiOperationError::SerializationError)),
            "{result}"
        );
    }
}

#[test]
fn b10_b11_reported_status_passes_through_and_is_not_hashed() {
    for (status, check) in [
        (BedrockStatus::Pending, 0_u8),
        (BedrockStatus::Safe, 1),
        (BedrockStatus::Finalized, 2),
    ] {
        let mut reported = simple_block(5);
        reported.bedrock_status = status;
        // The status is outside the hash: any status verifies (documented, not provable).
        assert!(verify_block(&reported, 5).is_ok());
        let endpoint = Endpoint::in_zone(ZONE, vec![("getBlock", vec![found(&reported)])]);
        let (code, header) = TestWallet::at(&endpoint, Some(ZONE)).header(5);
        assert_eq!(code, FfiOperationError::Success);
        let got = match header.view.bedrock_status {
            FfiBedrockStatus::Pending => 0,
            FfiBedrockStatus::Safe => 1,
            FfiBedrockStatus::Finalized => 2,
        };
        assert_eq!(got, check);
    }
}

#[test]
fn b12_a_block_near_the_size_limit_is_served_whole() {
    let big = block(
        5,
        vec![user_tx_with(vec![7; 1_500_000])],
        vec![receipt(true, 5)],
    );
    let endpoint = Endpoint::in_zone(ZONE, vec![("getBlock", vec![found(&big)])]);
    let (code, header) = TestWallet::at(&endpoint, Some(ZONE)).header(5);
    assert_eq!(code, FfiOperationError::Success);
    assert!(header.found);
}

fn user_tx_with(message: Vec<u8>) -> LeeTransaction {
    let program = AccountId::new([7; 32]);
    LeeTransaction::Public(PublicTransaction {
        message: lee::public_transaction::Message::new_preserialized(
            actor(4, program),
            message,
            lee::test_utils::signed_by(
                [actor(5, AccountId::new([6; 32]))],
                [AccountId::new([9; 32])],
            ),
            BTreeMap::from([(AccountId::new([9; 32]), Nonce(10))]),
            None,
        ),
        witness_set: lee::public_transaction::WitnessSet::from_raw_parts(vec![]),
    })
}

#[test]
fn b13_receipt_fees_stay_exact() {
    let fees = block(5, vec![user_tx(1)], vec![receipt(false, u128::MAX - 1)]);
    let endpoint = Endpoint::in_zone(ZONE, vec![("getBlock", vec![found(&fees)])]);
    let (code, mut lookup) = TestWallet::at(&endpoint, Some(ZONE)).block(5);
    assert_eq!(code, FfiOperationError::Success);
    let receipts = unsafe { &*lookup.block }.receipts.entries;
    assert_eq!(u128_of(unsafe { *receipts }.fee.fee_base), u128::MAX - 1);
    unsafe {
        wallet_ffi_free_block_lookup(&raw mut lookup);
    }
}

fn with_users(users: Vec<LeeTransaction>, receipts: Vec<TransactionReceipt>) -> Block {
    block(9, users, receipts)
}

#[test]
fn s1_the_clock_transaction_must_match_the_header() {
    let mut data = HashableBlockData::from(simple_block(9));
    data.timestamp = 901;
    assert_eq!(
        violation(&rehashed(data), 9),
        FfiChainViolation::ClockTransaction
    );

    let mut data_2 = HashableBlockData::from(simple_block(9));
    let last = data_2.transactions.len() - 1;
    data_2.transactions[last] = LeeTransaction::Public(clock_invocation(8, 900));
    assert_eq!(
        violation(&rehashed(data_2), 9),
        FfiChainViolation::ClockTransaction
    );

    let mut data_3 = HashableBlockData::from(simple_block(9));
    let last_2 = data_3.transactions.len() - 1;
    data_3.transactions[last_2] = user_tx(3);
    assert_eq!(
        violation(&rehashed(data_3), 9),
        FfiChainViolation::ClockTransaction
    );
}

#[test]
fn s2_the_fee_transaction_must_be_second_to_last() {
    let mut data = HashableBlockData::from(simple_block(9));
    let fee = data.transactions.len() - 2;
    data.transactions[fee] = user_tx(3);
    assert_eq!(
        violation(&rehashed(data), 9),
        FfiChainViolation::FeeTransaction
    );

    // The fee transaction moved in front, a user transaction in its place.
    let mut data_2 = HashableBlockData::from(simple_block(9));
    data_2.transactions.swap(0, 1);
    assert_eq!(
        violation(&rehashed(data_2), 9),
        FfiChainViolation::FeeTransaction
    );

    // A fee-shaped message to another program is not a fee transaction.
    let mut data_3 = HashableBlockData::from(simple_block(9));
    let fee_2 = data_3.transactions.len() - 2;
    let LeeTransaction::Public(real) = &data_3.transactions[fee_2] else {
        panic!("the dummy fee_2 transaction is public")
    };
    let redirected = injected_tx(
        AccountId::new([8; 32]),
        real.message().execution.root.message.clone(),
    );
    data_3.transactions[fee_2] = redirected;
    assert_eq!(
        violation(&rehashed(data_3), 9),
        FfiChainViolation::FeeTransaction
    );
}

#[test]
fn s3_a_system_upgrade_sits_only_directly_before_the_fee() {
    let misplaced = with_users(
        vec![upgrade_tx(), user_tx(1)],
        vec![TransactionReceipt::EXEMPT, receipt(true, 5)],
    );
    assert_eq!(
        violation(&misplaced, 9),
        FfiChainViolation::SystemUpgradePlacement
    );

    let twice = with_users(
        vec![upgrade_tx(), upgrade_tx()],
        vec![TransactionReceipt::EXEMPT, TransactionReceipt::EXEMPT],
    );
    assert_eq!(
        violation(&twice, 9),
        FfiChainViolation::SystemUpgradePlacement
    );

    let alone = with_users(vec![upgrade_tx()], vec![TransactionReceipt::EXEMPT]);
    assert_eq!(
        verify_block(&alone, 9).unwrap(),
        [
            FfiTransactionRole::SystemUpgrade,
            FfiTransactionRole::Fee,
            FfiTransactionRole::Clock
        ]
    );
}

#[test]
fn s4_injected_transactions_carry_the_exempt_receipt() {
    let charged_upgrade = with_users(vec![upgrade_tx()], vec![receipt(true, 5)]);
    assert_eq!(
        violation(&charged_upgrade, 9),
        FfiChainViolation::SystemInjectionReceipt
    );

    let charged_deposit = with_users(vec![deposit_tx()], vec![receipt(true, 5)]);
    assert_eq!(
        violation(&charged_deposit, 9),
        FfiChainViolation::SystemInjectionReceipt
    );

    let failed_deposit = with_users(
        vec![deposit_tx()],
        vec![TransactionReceipt {
            success: false,
            ..TransactionReceipt::EXEMPT
        }],
    );
    assert_eq!(
        violation(&failed_deposit, 9),
        FfiChainViolation::SystemInjectionReceipt
    );
}

#[test]
fn s5_an_empty_block_has_only_the_fee_and_clock_transactions() {
    let empty = with_users(vec![], vec![]);
    assert_eq!(
        verify_block(&empty, 9).unwrap(),
        [FfiTransactionRole::Fee, FfiTransactionRole::Clock]
    );
}

#[test]
fn z1_a_configured_zone_is_verified() {
    let endpoint = Endpoint::in_zone(ZONE, vec![("getBlock", vec![found(&simple_block(3))])]);
    let (code, header) = TestWallet::at(&endpoint, Some(ZONE)).header(3);
    assert_eq!(code, FfiOperationError::Success);
    assert_eq!(
        header.provenance.endpoint_zone_verification,
        FfiZoneVerification::Configured
    );
}

#[test]
fn z6_an_endpoint_zone_transition_never_binds_a_block_to_a_zone() {
    // The endpoint reports the wallet's zone, then switches. The block it serves alongside the
    // first report may come from either zone: the reports are separate reads, and nothing in a
    // pinned block commits to a zone.
    let switching_block = simple_block(3);
    let endpoint = Endpoint::serve(vec![
        (
            "getZoneId",
            vec![
                Reply::Result(zone_json(ZONE)),
                Reply::Result(zone_json(OTHER_ZONE)),
            ],
        ),
        ("getBlock", vec![found(&switching_block)]),
    ]);
    let wallet = TestWallet::at(&endpoint, Some(ZONE));

    let (code, before) = wallet.header(3);
    assert_eq!(code, FfiOperationError::Success);
    assert!(before.found);
    // The endpoint's report verified ...
    assert_eq!(before.provenance.endpoint_zone_id.data, ZONE);
    assert_eq!(
        before.provenance.endpoint_zone_verification,
        FfiZoneVerification::Configured
    );
    // ... but the block is not thereby bound to that zone.
    assert_eq!(
        before.provenance.block_zone_binding,
        FfiZoneBinding::Unbound
    );

    let (code_after, after) = wallet.header(3);
    assert_eq!(code_after, FfiOperationError::InconsistentResponse);
    assert_eq!(after.violation, FfiChainViolation::ZoneMismatch);
    assert!(!after.found);
    assert_eq!(after.provenance.block_zone_binding, FfiZoneBinding::Unbound);
}

#[test]
fn z7_no_lookup_reports_a_bound_block() {
    let placed = block(12, vec![user_tx(2)], vec![receipt(true, 5)]);
    let target = placed.body.transactions[0].clone();
    let endpoint = Endpoint::in_zone(
        ZONE,
        vec![
            ("getLastBlockId", vec![Reply::Result("12".into())]),
            ("getBlock", vec![found(&placed)]),
            ("getTransaction", vec![tx_json(&target, 12)]),
        ],
    );
    let wallet = TestWallet::at(&endpoint, Some(ZONE));
    let (_, head) = wallet.head(0);
    let (_, header) = wallet.header(12);
    let (_, mut whole) = wallet.block(12);
    let (_, inclusion) = wallet.inclusion(target.hash());
    for provenance in [
        head.provenance,
        header.provenance,
        whole.provenance,
        inclusion.provenance,
    ] {
        assert_eq!(
            provenance.endpoint_zone_verification,
            FfiZoneVerification::Configured
        );
        assert_eq!(provenance.block_zone_binding, FfiZoneBinding::Unbound);
    }
    unsafe {
        wallet_ffi_free_block_lookup(&raw mut whole);
    }
}

#[test]
fn z2_an_endpoint_serving_another_zone_is_refused() {
    let endpoint = Endpoint::in_zone(
        OTHER_ZONE,
        vec![("getBlock", vec![found(&simple_block(3))])],
    );
    let (code, header) = TestWallet::at(&endpoint, Some(ZONE)).header(3);
    assert_eq!(code, FfiOperationError::InconsistentResponse);
    assert_eq!(header.violation, FfiChainViolation::ZoneMismatch);
    assert!(!header.found);
}

#[test]
fn z3_z4_without_a_configured_zone_the_resolved_one_is_used() {
    let endpoint = Endpoint::in_zone(ZONE, vec![("getBlock", vec![found(&simple_block(3))])]);
    let wallet = TestWallet::at(&endpoint, None);
    let (code, header) = wallet.header(3);
    assert_eq!(code, FfiOperationError::Success);
    assert_eq!(
        header.provenance.endpoint_zone_verification,
        FfiZoneVerification::Unverified
    );
    assert_eq!(header.provenance.endpoint_zone_id.data, ZONE);

    // Once the wallet has resolved its signing zone, answers are checked against it.
    let resolving = unsafe { &*wallet.handle.cast::<WalletWrapper>() }
        .core
        .lock()
        .unwrap();
    block_on(resolving.zone()).unwrap();
    drop(resolving);
    let (code_2, header_2) = wallet.header(3);
    assert_eq!(code_2, FfiOperationError::Success);
    assert_eq!(
        header_2.provenance.endpoint_zone_verification,
        FfiZoneVerification::WalletResolved
    );

    let other = Endpoint::in_zone(
        OTHER_ZONE,
        vec![("getBlock", vec![found(&simple_block(3))])],
    );
    let switched = TestWallet::with(&other.url, &other.url, None);
    let resolving_2 = unsafe { &*switched.handle.cast::<WalletWrapper>() }
        .core
        .lock()
        .unwrap();
    block_on(resolving_2.zone()).unwrap();
    drop(resolving_2);
    assert_eq!(
        switched.header(3).1.provenance.endpoint_zone_verification,
        FfiZoneVerification::WalletResolved
    );
}

#[test]
fn z5_endpoint_ids_ignore_credentials_and_distinguish_endpoints() {
    let endpoint = Endpoint::in_zone(ZONE, vec![("getBlock", vec![absent()])]);
    let plain = TestWallet::with(&endpoint.url, "http://sequencer.example:3040/", Some(ZONE));
    let with_credentials = TestWallet::with(
        &endpoint.url,
        "http://alice:secret@sequencer.example:3040/#fragment",
        Some(ZONE),
    );
    let other = TestWallet::with(&endpoint.url, "http://other.example:3040/", Some(ZONE));
    let id = |wallet: &TestWallet| wallet.header(1).1.provenance.endpoint_id.data;
    assert_eq!(id(&plain), id(&with_credentials));
    assert_ne!(id(&plain), id(&other));
    assert_eq!(id(&plain), endpoint_id("http://sequencer.example:3040/"));
    assert_ne!(embedded_endpoint_id(), id(&plain));
}

#[test]
fn d1_a_slow_endpoint_is_cut_off_at_the_deadline() {
    let endpoint = Endpoint::in_zone(
        ZONE,
        vec![(
            "getLastBlockId",
            vec![Reply::Delay(5_000, Box::new(Reply::Result("1".into())))],
        )],
    );
    let wallet = TestWallet::at(&endpoint, Some(ZONE));
    let started = Instant::now();
    let (code, head) = wallet.head(300);
    assert_eq!(code, FfiOperationError::NetworkError);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(head.status, FfiChainHeadStatus::Empty);
}

#[test]
fn d2_the_deadline_covers_retries_end_to_end() {
    // Each attempt alone fits the deadline; three of them do not.
    let endpoint = Endpoint::in_zone(
        ZONE,
        vec![
            (
                "getLastBlockId",
                vec![Reply::Delay(200, Box::new(Reply::Result("7".into())))],
            ),
            ("getBlock", vec![Reply::Delay(200, Box::new(absent()))]),
        ],
    );
    let wallet = TestWallet::at(&endpoint, Some(ZONE));
    let started = Instant::now();
    assert_eq!(wallet.head(700).0, FfiOperationError::NetworkError);
    assert!(
        started.elapsed() < Duration::from_millis(1_500),
        "{:?}",
        started.elapsed()
    );
}

#[test]
fn d3_deadlines_are_bounded_and_default() {
    let endpoint = Endpoint::in_zone(
        ZONE,
        vec![("getLastBlockId", vec![Reply::Result("0".into())])],
    );
    let wallet = TestWallet::at(&endpoint, Some(ZONE));
    assert_eq!(
        wallet.head(WALLET_FFI_CHAIN_MAX_DEADLINE_MS + 1).0,
        FfiOperationError::InvalidArgument
    );
    assert_eq!(endpoint.calls_to("getLastBlockId"), 0);
    assert_eq!(wallet.head(0).0, FfiOperationError::Success);
    assert_eq!(
        wallet.head(WALLET_FFI_CHAIN_MAX_DEADLINE_MS).0,
        FfiOperationError::Success
    );
}

#[test]
fn i1_i2_a_user_transaction_is_placed_with_its_own_receipt() {
    let target = user_tx(2);
    let placed = block(
        12,
        vec![user_tx(1), target.clone()],
        vec![receipt(true, 5), receipt(false, u128::MAX - 2)],
    );
    let endpoint = Endpoint::in_zone(
        ZONE,
        vec![
            ("getTransaction", vec![tx_json(&target, 12)]),
            ("getBlock", vec![found(&placed)]),
        ],
    );
    let (code, inclusion) = TestWallet::at(&endpoint, Some(ZONE)).inclusion(target.hash());
    assert_eq!(code, FfiOperationError::Success);
    assert_eq!(inclusion.status, FfiInclusionStatus::Found);
    assert_eq!(inclusion.block_id, 12);
    assert_eq!(inclusion.block_hash.data, placed.header.hash.0);
    assert_eq!(inclusion.position, 1);
    assert_eq!(inclusion.role, FfiTransactionRole::User);
    assert_eq!(inclusion.receipt.status, FfiReceiptStatus::Reverted);
    assert_eq!(
        u128_of(inclusion.receipt.receipt.fee.fee_base),
        u128::MAX - 2
    );
    assert_eq!(endpoint.calls_to("getTransactionReceipt"), 0);
}

#[test]
fn i3_i4_system_transactions_get_their_roles() {
    let placed = block(12, vec![upgrade_tx()], vec![TransactionReceipt::EXEMPT]);
    for (position, role, receipt_status) in [
        (
            0,
            FfiTransactionRole::SystemUpgrade,
            FfiReceiptStatus::Applied,
        ),
        (1, FfiTransactionRole::Fee, FfiReceiptStatus::Unknown),
        (2, FfiTransactionRole::Clock, FfiReceiptStatus::Unknown),
    ] {
        let tx = placed.body.transactions[position].clone();
        let endpoint = Endpoint::in_zone(
            ZONE,
            vec![
                ("getTransaction", vec![tx_json(&tx, 12)]),
                ("getBlock", vec![found(&placed)]),
            ],
        );
        let (code, inclusion) = TestWallet::at(&endpoint, Some(ZONE)).inclusion(tx.hash());
        assert_eq!(code, FfiOperationError::Success);
        assert_eq!(inclusion.role, role);
        assert_eq!(inclusion.receipt.status, receipt_status);
    }
}

#[test]
fn i5_an_unknown_transaction_is_not_found() {
    let endpoint = Endpoint::in_zone(ZONE, vec![("getTransaction", vec![absent()])]);
    let (code, inclusion) = TestWallet::at(&endpoint, Some(ZONE)).inclusion(HashType([4; 32]));
    assert_eq!(code, FfiOperationError::Success);
    assert_eq!(inclusion.status, FfiInclusionStatus::NotFound);
    assert_eq!(endpoint.calls_to("getBlock"), 0);
}

#[test]
fn i6_a_transaction_that_moves_once_is_found_where_it_landed() {
    let target = user_tx(2);
    let landed = block(10, vec![target.clone()], vec![receipt(true, 5)]);
    let endpoint = Endpoint::serve(vec![
        (
            "getTransaction",
            vec![tx_json(&target, 9), tx_json(&target, 10)],
        ),
        ("getBlock", vec![found(&simple_block(9)), found(&landed)]),
    ]);
    let Ok(InclusionOutcome::Found {
        block, position, ..
    }) = inclusion_at(&endpoint, target.hash())
    else {
        panic!("the transaction should be found in block 10");
    };
    assert_eq!(block.header.block_id, 10);
    assert_eq!(position, 0);
}

#[test]
fn i7_exhausted_races_are_unsettled_not_absent_or_corrupt() {
    let target = user_tx(2);
    // Seen in block 9, which no longer holds it; then no longer known at all.
    let vanished = Endpoint::serve(vec![
        ("getTransaction", vec![tx_json(&target, 9), absent()]),
        ("getBlock", vec![found(&simple_block(9))]),
    ]);
    assert!(matches!(
        inclusion_at(&vanished, target.hash()),
        Ok(InclusionOutcome::Unsettled)
    ));

    // Named in a block that is gone, every time.
    let gone = Endpoint::serve(vec![
        ("getTransaction", vec![tx_json(&target, 9)]),
        ("getBlock", vec![absent()]),
    ]);
    assert!(matches!(
        inclusion_at(&gone, target.hash()),
        Ok(InclusionOutcome::Unsettled)
    ));
    assert_eq!(gone.calls_to("getTransaction"), 3);

    let endpoint = Endpoint::in_zone(
        ZONE,
        vec![
            ("getTransaction", vec![tx_json(&target, 9)]),
            ("getBlock", vec![absent()]),
        ],
    );
    let (code, inclusion) = TestWallet::at(&endpoint, Some(ZONE)).inclusion(target.hash());
    assert_eq!(code, FfiOperationError::Success);
    assert_eq!(inclusion.status, FfiInclusionStatus::Unsettled);
    assert_eq!(inclusion.violation, FfiChainViolation::None);
}

#[test]
fn i8_a_transaction_for_another_hash_is_inconsistent() {
    let endpoint = Endpoint::in_zone(
        ZONE,
        vec![("getTransaction", vec![tx_json(&user_tx(1), 9)])],
    );
    let (code, inclusion) = TestWallet::at(&endpoint, Some(ZONE)).inclusion(HashType([4; 32]));
    assert_eq!(code, FfiOperationError::InconsistentResponse);
    assert_eq!(
        inclusion.violation,
        FfiChainViolation::TransactionHashMismatch
    );
    assert_eq!(inclusion.status, FfiInclusionStatus::NotFound);
}

#[test]
fn i8b_a_tampered_block_behind_an_inclusion_is_inconsistent() {
    let target = user_tx(2);
    let mut tampered = block(9, vec![target.clone()], vec![receipt(true, 5)]);
    tampered.body.receipts[0].fee.fee_base = 1;
    let endpoint = Endpoint::in_zone(
        ZONE,
        vec![
            ("getTransaction", vec![tx_json(&target, 9)]),
            ("getBlock", vec![found(&tampered)]),
        ],
    );
    let (code, inclusion) = TestWallet::at(&endpoint, Some(ZONE)).inclusion(target.hash());
    assert_eq!(code, FfiOperationError::InconsistentResponse);
    assert_eq!(inclusion.violation, FfiChainViolation::HashMismatch);
}

#[test]
fn i9_identical_fee_transactions_are_placed_in_the_block_the_sequencer_names() {
    let first = simple_block(5);
    let second = simple_block(6);
    let fee = first.body.transactions[1].clone();
    assert_eq!(
        fee.hash(),
        second.body.transactions[1].hash(),
        "fixture: same fee tx"
    );
    let endpoint = Endpoint::serve(vec![
        ("getTransaction", vec![tx_json(&fee, 6)]),
        ("getBlock", vec![found(&second)]),
    ]);
    let Ok(InclusionOutcome::Found { block, role, .. }) = inclusion_at(&endpoint, fee.hash())
    else {
        panic!("the fee transaction should be found");
    };
    assert_eq!(block.header.block_id, 6);
    assert_eq!(role, FfiTransactionRole::Fee);
}

#[test]
fn m1_freeing_a_block_lookup_releases_everything_and_is_idempotent() {
    let full = block(
        9,
        vec![user_tx(1), upgrade_tx()],
        vec![receipt(true, 5), TransactionReceipt::EXEMPT],
    );
    let roles = verify_block(&full, 9).unwrap();
    let leaked = net_allocations(|| {
        let mut lookup = FfiBlockLookup::not_found();
        lookup.found = true;
        lookup.block = Box::into_raw(Box::new(FfiBlock::from(full.clone())));
        lookup.roles = roles.clone().into();
        unsafe {
            wallet_ffi_free_block_lookup(&raw mut lookup);
        }
        assert!(!lookup.found);
        assert!(lookup.block.is_null());
        assert_eq!(lookup.roles.len, 0);
        unsafe {
            wallet_ffi_free_block_lookup(&raw mut lookup);
        }
        unsafe {
            wallet_ffi_free_block_lookup(std::ptr::null_mut());
        }
    });
    assert_eq!(leaked, 0);
}

#[test]
fn m3_outputs_are_reset_and_null_pointers_refused() {
    let endpoint = Endpoint::in_zone(
        OTHER_ZONE,
        vec![("getBlock", vec![found(&simple_block(3))])],
    );
    let wallet = TestWallet::at(&endpoint, Some(ZONE));

    let mut lookup = FfiBlockLookup::not_found();
    lookup.found = true;
    let code = unsafe { wallet_ffi_get_block(wallet.handle, 3, 0, &raw mut lookup) };
    assert_eq!(code, FfiOperationError::InconsistentResponse);
    assert!(!lookup.found);
    assert!(lookup.block.is_null());
    assert_eq!(lookup.violation, FfiChainViolation::ZoneMismatch);

    let mut header = FfiBlockHeaderLookup::not_found();
    header.found = true;
    let code_2 =
        unsafe { wallet_ffi_get_block_header(std::ptr::null_mut(), 3, 0, &raw mut header) };
    assert_eq!(code_2, FfiOperationError::NullPointer);
    assert!(!header.found);

    unsafe {
        assert_eq!(
            wallet_ffi_get_chain_head(wallet.handle, 0, std::ptr::null_mut()),
            FfiOperationError::NullPointer
        );
        assert_eq!(
            wallet_ffi_get_block_header(wallet.handle, 3, 0, std::ptr::null_mut()),
            FfiOperationError::NullPointer
        );
        assert_eq!(
            wallet_ffi_get_block(wallet.handle, 3, 0, std::ptr::null_mut()),
            FfiOperationError::NullPointer
        );
        assert_eq!(
            wallet_ffi_get_transaction_inclusion(
                wallet.handle,
                FfiBytes32 { data: [0; 32] },
                0,
                std::ptr::null_mut()
            ),
            FfiOperationError::NullPointer
        );
    }
}

#[test]
fn c2_the_wallet_lock_is_free_while_a_lookup_waits() {
    let endpoint = Endpoint::in_zone(
        ZONE,
        vec![(
            "getLastBlockId",
            vec![Reply::Delay(1_500, Box::new(Reply::Result("0".into())))],
        )],
    );
    let wallet = Arc::new(Mutex::new(TestWallet::at(&endpoint, Some(ZONE))));
    let handle = wallet.lock().unwrap().handle as usize;
    let slow = thread::spawn(move || {
        let mut out = FfiChainHead::empty();
        unsafe { wallet_ffi_get_chain_head(handle as *mut WalletHandle, 0, &raw mut out) }
    });
    thread::sleep(Duration::from_millis(300));
    let started = Instant::now();
    let mut synced = 0_u64;
    let code =
        unsafe { wallet_ffi_get_last_synced_block(handle as *mut WalletHandle, &raw mut synced) };
    assert_eq!(code, FfiOperationError::Success);
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(slow.join().unwrap(), FfiOperationError::Success);
    drop(wallet);
}
