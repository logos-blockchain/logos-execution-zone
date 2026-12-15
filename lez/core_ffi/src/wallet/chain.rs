//! Read-only block and chain-head discovery at the wallet's sequencer (T32-U2).
//!
//! Four lookups: the chain head, a block's header, a whole block, and where a transaction sits
//! in a block. Like the T32.2 lookups they sign nothing, read no keys or wallet storage, never
//! move the wallet's sync cursor, and do not hold the wallet lock over the network.
//!
//! Every block is checked before it is returned: its id, its hash, and the block layout the
//! pinned protocol enforces (user transactions, then at most one `system_upgrader` transaction,
//! then the fee and clock transactions, one receipt per non-trailing transaction). A reply that
//! fails a check is an [`FfiOperationError::InconsistentResponse`] with the
//! [`FfiChainViolation`] that names it.
//!
//! The chain can move between the reads one lookup needs (a reorganisation, or a head that
//! rewinds). Such a race is retried, and when retries run out it is reported as `Unsettled`: no
//! claim that a record is absent, and no claim that the sequencer misbehaved.
//!
//! A single timeout covers the asynchronous lookup, zone query and retries.
//! This is not a hard wall-clock bound for the FFI call: session acquisition,
//! synchronous processing and result marshalling may extend its duration.
//!
//! What a block reports as its Bedrock status is the sequencer's claim. It is outside the block
//! hash and unsigned, so nothing here makes it proven finality.
//!
//! Each reply carries its provenance: which endpoint answered, which zone that endpoint reports
//! serving, and whether that report matches the wallet's configured or already resolved zone.
//! That is a statement about the endpoint, queried separately from the block, not about the
//! block: nothing in a pinned block commits to a zone (its hash covers the id, parent,
//! timestamp, transactions and receipts only, and its fee, clock and injected transactions are
//! unsigned), so `block_zone_binding` is always `Unbound`. An endpoint changing zone between the
//! two reads can pair a block of one zone with a verified report of another; consumers must not
//! treat an endpoint's zone report as the block's provenance, for checkpoints or otherwise.

use std::{future::Future, time::Duration};

use common::{
    HashType,
    block::{Block, OwnHasher, TransactionReceipt},
    system_upgrades::is_system_upgrader_tx,
    transaction::{LeeTransaction, clock_invocation, fee_invocation_payee, is_system_injection},
};
use lee_core::{BlockId, GENESIS_BLOCK_ID};
use wallet::WalletSequencerClient;

use crate::{
    error::{FfiOperationError, print_error},
    primitives::types::{
        FfiBlockId, FfiBytes32, FfiVec,
        block::{FfiBedrockStatus, FfiBlock, FfiBlockHeader, primitives_ffi_free_ffi_block},
    },
    wallet::{
        WalletHandle, block_on,
        client::WalletClient,
        lifecycle::get_wallet,
        lookup::{FfiTransactionReceiptLookup, LookupFailure, lookup_transaction, report},
    },
};

/// The deadline a call gets when it passes 0.
pub const WALLET_FFI_CHAIN_DEFAULT_DEADLINE_MS: u64 = 30_000;
/// The longest deadline a call may ask for.
pub const WALLET_FFI_CHAIN_MAX_DEADLINE_MS: u64 = 120_000;
/// How many times one call reads again after the chain moved under it.
const MAX_ATTEMPTS: u32 = 3;

/// Domain separator of [`endpoint_id`].
const ENDPOINT_ID_DOMAIN: &[u8] = b"lez-wallet-endpoint-id-v1\0";

/// What the head lookup found.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FfiChainHeadStatus {
    /// `head` holds a verified block at the head.
    Present = 0,
    /// The sequencer reports an empty chain.
    Empty = 1,
    /// The head moved on every attempt (it rewound between reading its id and its block). No
    /// claim about the chain is made; ask again.
    Unsettled = 2,
}

/// What the inclusion lookup found.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FfiInclusionStatus {
    /// The transaction is in the block described.
    Found = 0,
    /// The sequencer has no transaction with this hash.
    NotFound = 1,
    /// The transaction moved between blocks on every attempt, or vanished after it was seen
    /// moving. No claim is made that it is absent; ask again.
    Unsettled = 2,
}

/// A transaction's place in its block, as the pinned block layout fixes it.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FfiTransactionRole {
    /// A user transaction. Its receipt is the block's receipt at the same position.
    User = 0,
    /// A bridge deposit the sequencer injected. Fee-exempt.
    BridgeDeposit = 1,
    /// The block's one `system_upgrader` transaction, directly before the fee transaction.
    SystemUpgrade = 2,
    /// The block's fee transaction, second to last. Has no receipt.
    Fee = 3,
    /// The block's clock transaction, last. Has no receipt.
    Clock = 4,
    /// A genesis setup transaction, in block 1. Fee-exempt.
    Genesis = 5,
}

/// The endpoint the wallet's client talks to.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FfiEndpointKind {
    Http = 0,
    /// A sequencer running in this process.
    Embedded = 1,
}

/// How the zone an endpoint reports serving compares with the wallet's. Says nothing about which
/// zone a returned block belongs to: see [`FfiZoneBinding`].
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FfiZoneVerification {
    /// The endpoint's zone was not compared with anything: the wallet has no configured zone and
    /// has not resolved one yet.
    Unverified = 0,
    /// The endpoint serves the zone the wallet config pins.
    Configured = 1,
    /// The endpoint serves the zone the wallet resolved earlier (its signing zone).
    WalletResolved = 2,
}

/// Whether a returned block is bound to a zone by the protocol.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FfiZoneBinding {
    /// Nothing in the block commits to a zone, so the endpoint's zone report does not establish
    /// the block's zone. The only value the pinned protocol supports.
    Unbound = 0,
}

/// Why a reply was refused as inconsistent.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FfiChainViolation {
    None = 0,
    /// The block's id is not the id asked for.
    BlockIdMismatch = 1,
    /// The block's contents do not hash to its header hash.
    HashMismatch = 2,
    /// Fewer than the two trailing fee and clock transactions.
    TooFewTransactions = 3,
    /// Not exactly one receipt per transaction before the trailing two.
    ReceiptCount = 4,
    /// The last transaction is not the clock transaction for this block's id and timestamp.
    ClockTransaction = 5,
    /// The second to last transaction is not a fee transaction.
    FeeTransaction = 6,
    /// A `system_upgrader` transaction anywhere but directly before the fee transaction.
    SystemUpgradePlacement = 7,
    /// A sequencer-injected transaction with a receipt other than the fee-exempt one.
    SystemInjectionReceipt = 8,
    /// Block 1 is not shaped like genesis.
    GenesisShape = 9,
    /// The endpoint serves another zone than the wallet's.
    ZoneMismatch = 10,
    /// The sequencer returned a transaction for another hash.
    TransactionHashMismatch = 11,
}

/// Where an answer came from.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FfiChainProvenance {
    pub endpoint_kind: FfiEndpointKind,
    /// SHA-256 of a domain tag and the endpoint URL without credentials or fragment; a fixed
    /// value for an embedded sequencer. Identifies the endpoint without exposing its URL.
    pub endpoint_id: FfiBytes32,
    /// The zone the endpoint reports serving, read in a separate request from the block.
    pub endpoint_zone_id: FfiBytes32,
    /// How that report compares with the wallet's zone. Not the block's provenance.
    pub endpoint_zone_verification: FfiZoneVerification,
    /// Whether the block itself is bound to a zone: always `Unbound` at the pinned protocol.
    pub block_zone_binding: FfiZoneBinding,
}

/// A verified block's header, status and counts. Holds no heap memory.
#[repr(C)]
pub struct FfiBlockHeaderView {
    pub header: FfiBlockHeader,
    /// As the sequencer reports it. Not covered by the block hash and not proven.
    pub bedrock_status: FfiBedrockStatus,
    /// Transactions in the block, the trailing fee and clock transactions included.
    pub transaction_count: u64,
    /// Receipts in the block: `transaction_count - 2`.
    pub receipt_count: u64,
}

/// The chain head. Holds no heap memory.
#[repr(C)]
pub struct FfiChainHead {
    pub status: FfiChainHeadStatus,
    /// Meaningful only when `status` is `Present`; zeroed otherwise.
    pub head: FfiBlockHeaderView,
    pub provenance: FfiChainProvenance,
    /// Set only when the call returns `InconsistentResponse`.
    pub violation: FfiChainViolation,
}

/// A block's header. Holds no heap memory.
#[repr(C)]
pub struct FfiBlockHeaderLookup {
    pub found: bool,
    /// Meaningful only when `found`; zeroed otherwise.
    pub view: FfiBlockHeaderView,
    pub provenance: FfiChainProvenance,
    /// Set only when the call returns `InconsistentResponse`.
    pub violation: FfiChainViolation,
}

/// A whole block. Owns `block` and `roles`; release with `wallet_ffi_free_block_lookup`.
#[repr(C)]
pub struct FfiBlockLookup {
    pub found: bool,
    /// The verified block, or null when not found.
    pub block: *mut FfiBlock,
    /// One role per transaction in `block`, in order; empty when not found.
    pub roles: FfiVec<FfiTransactionRole>,
    pub provenance: FfiChainProvenance,
    /// Set only when the call returns `InconsistentResponse`.
    pub violation: FfiChainViolation,
}

/// Where a transaction sits. Holds no heap memory.
#[repr(C)]
pub struct FfiTransactionInclusion {
    pub status: FfiInclusionStatus,
    /// The rest is meaningful only when `status` is `Found`; zeroed otherwise.
    pub block_id: FfiBlockId,
    pub block_hash: FfiBytes32,
    /// As the sequencer reports it. Not proven.
    pub bedrock_status: FfiBedrockStatus,
    /// Index in the block's transactions.
    pub position: u64,
    pub role: FfiTransactionRole,
    /// The block's own receipt at `position`, classified as T32.2 does; `Unknown` for the fee
    /// and clock transactions, which have none.
    pub receipt: FfiTransactionReceiptLookup,
    pub provenance: FfiChainProvenance,
    /// Set only when the call returns `InconsistentResponse`.
    pub violation: FfiChainViolation,
}

impl FfiChainProvenance {
    const fn empty() -> Self {
        Self {
            endpoint_kind: FfiEndpointKind::Http,
            endpoint_id: FfiBytes32 { data: [0; 32] },
            endpoint_zone_id: FfiBytes32 { data: [0; 32] },
            endpoint_zone_verification: FfiZoneVerification::Unverified,
            block_zone_binding: FfiZoneBinding::Unbound,
        }
    }
}

impl FfiBlockHeaderView {
    const fn empty() -> Self {
        Self {
            header: FfiBlockHeader {
                block_id: 0,
                prev_block_hash: FfiBytes32 { data: [0; 32] },
                hash: FfiBytes32 { data: [0; 32] },
                timestamp: 0,
            },
            bedrock_status: FfiBedrockStatus::Pending,
            transaction_count: 0,
            receipt_count: 0,
        }
    }

    fn of(block: &Block) -> Self {
        Self {
            header: block.header.clone().into(),
            bedrock_status: block.bedrock_status.clone().into(),
            transaction_count: count(block.body.transactions.len()),
            receipt_count: count(block.body.receipts.len()),
        }
    }
}

impl FfiChainHead {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            status: FfiChainHeadStatus::Empty,
            head: FfiBlockHeaderView::empty(),
            provenance: FfiChainProvenance::empty(),
            violation: FfiChainViolation::None,
        }
    }
}

impl FfiBlockHeaderLookup {
    #[must_use]
    pub const fn not_found() -> Self {
        Self {
            found: false,
            view: FfiBlockHeaderView::empty(),
            provenance: FfiChainProvenance::empty(),
            violation: FfiChainViolation::None,
        }
    }
}

impl FfiBlockLookup {
    #[must_use]
    pub fn not_found() -> Self {
        Self {
            found: false,
            block: std::ptr::null_mut(),
            roles: FfiVec::default(),
            provenance: FfiChainProvenance::empty(),
            violation: FfiChainViolation::None,
        }
    }
}

impl FfiTransactionInclusion {
    #[must_use]
    pub fn not_found() -> Self {
        Self {
            status: FfiInclusionStatus::NotFound,
            block_id: 0,
            block_hash: FfiBytes32 { data: [0; 32] },
            bedrock_status: FfiBedrockStatus::Pending,
            position: 0,
            role: FfiTransactionRole::User,
            receipt: FfiTransactionReceiptLookup::unknown(),
            provenance: FfiChainProvenance::empty(),
            violation: FfiChainViolation::None,
        }
    }
}

/// Why a lookup failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Failure {
    /// A failed request, or a bad argument.
    Code(FfiOperationError),
    /// A reply that decoded but broke a rule: `InconsistentResponse`.
    Violation(FfiChainViolation),
}

impl Failure {
    pub(crate) const fn code(self) -> FfiOperationError {
        match self {
            Self::Code(code) => code,
            Self::Violation(_) => FfiOperationError::InconsistentResponse,
        }
    }

    const fn violation(self) -> FfiChainViolation {
        match self {
            Self::Code(_) => FfiChainViolation::None,
            Self::Violation(violation) => violation,
        }
    }
}

impl From<FfiChainViolation> for Failure {
    fn from(value: FfiChainViolation) -> Self {
        print_error(format!(
            "Refused an inconsistent sequencer reply ({value:?})"
        ));
        Self::Violation(value)
    }
}

/// The wallet's zone, as far as the wallet knows it without asking anyone.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct ZoneContext {
    pub configured: Option<[u8; 32]>,
    pub resolved: Option<[u8; 32]>,
}

impl ZoneContext {
    /// Checks the zone an endpoint reports against the wallet's.
    pub(crate) fn verify(self, reported: [u8; 32]) -> Result<FfiZoneVerification, Failure> {
        let (expected, verification) = match (self.configured, self.resolved) {
            (Some(configured), _) => (configured, FfiZoneVerification::Configured),
            (None, Some(resolved)) => (resolved, FfiZoneVerification::WalletResolved),
            (None, None) => return Ok(FfiZoneVerification::Unverified),
        };
        if reported == expected {
            Ok(verification)
        } else {
            Err(FfiChainViolation::ZoneMismatch.into())
        }
    }
}

/// What one call needs from the wallet, read under its lock and then released.
pub(crate) struct Session {
    pub client: WalletClient,
    pub endpoint_kind: FfiEndpointKind,
    pub endpoint_id: [u8; 32],
    pub zone: ZoneContext,
}

/// What [`chain_head`] found.
pub(crate) enum HeadOutcome {
    Present(Block),
    Empty,
    Unsettled,
}

/// What [`inclusion`] found.
pub(crate) enum InclusionOutcome {
    Found {
        block: Block,
        position: usize,
        role: FfiTransactionRole,
    },
    NotFound,
    Unsettled,
}

fn count(len: usize) -> u64 {
    u64::try_from(len).expect("a block's transaction count fits u64")
}

/// Checks `block` against `expected_id` and the pinned block layout, returning each
/// transaction's role.
///
/// The rules are those every sequencer applies before accepting a block
/// (`chain_state::apply::validate_against_tip` and `apply_judged_block_to_state`), minus the
/// ones that need chain state: the hash recomputes, at most one `system_upgrader` transaction
/// sits directly before the fee transaction, the fee and clock transactions close the block,
/// there is one receipt per transaction before them, sequencer injections carry the exempt
/// receipt, and block 1 is shaped like genesis.
///
/// # Errors
/// The first rule the block breaks.
pub(crate) fn verify_block(
    block: &Block,
    expected_id: BlockId,
) -> Result<Vec<FfiTransactionRole>, FfiChainViolation> {
    let header = &block.header;
    if header.block_id != expected_id {
        return Err(FfiChainViolation::BlockIdMismatch);
    }
    if block.recompute_hash() != header.hash {
        return Err(FfiChainViolation::HashMismatch);
    }

    let transactions = &block.body.transactions;
    let receipts = &block.body.receipts;
    let Some(user_count) = transactions.len().checked_sub(2) else {
        return Err(FfiChainViolation::TooFewTransactions);
    };
    if receipts.len() != user_count {
        return Err(FfiChainViolation::ReceiptCount);
    }

    let (clock, front) = transactions
        .split_last()
        .ok_or(FfiChainViolation::TooFewTransactions)?;
    let (fee, users) = front
        .split_last()
        .ok_or(FfiChainViolation::TooFewTransactions)?;
    match clock {
        LeeTransaction::Public(clock)
            if *clock == clock_invocation(header.block_id, header.timestamp) => {}
        LeeTransaction::Public(_) | LeeTransaction::PrivacyPreserving(_) => {
            return Err(FfiChainViolation::ClockTransaction);
        }
    }
    if !is_fee_transaction(fee) {
        return Err(FfiChainViolation::FeeTransaction);
    }

    let mut roles = Vec::with_capacity(transactions.len());
    if header.block_id == GENESIS_BLOCK_ID {
        let genesis_shaped = header.prev_block_hash == HashType([0; 32])
            && header.timestamp == 0
            && users
                .iter()
                .all(|tx| matches!(tx, LeeTransaction::Public(_)))
            && receipts
                .iter()
                .all(|receipt| *receipt == TransactionReceipt::EXEMPT);
        if !genesis_shaped {
            return Err(FfiChainViolation::GenesisShape);
        }
        roles.resize(user_count, FfiTransactionRole::Genesis);
    } else {
        let last_user = user_count.checked_sub(1);
        for (index, (tx, receipt)) in users.iter().zip(receipts).enumerate() {
            let role = if is_system_upgrader_tx(tx) {
                if Some(index) != last_user {
                    return Err(FfiChainViolation::SystemUpgradePlacement);
                }
                FfiTransactionRole::SystemUpgrade
            } else if is_system_injection(tx) {
                FfiTransactionRole::BridgeDeposit
            } else {
                FfiTransactionRole::User
            };
            if role != FfiTransactionRole::User && *receipt != TransactionReceipt::EXEMPT {
                return Err(FfiChainViolation::SystemInjectionReceipt);
            }
            roles.push(role);
        }
    }
    roles.push(FfiTransactionRole::Fee);
    roles.push(FfiTransactionRole::Clock);
    Ok(roles)
}

/// A fee transaction as `common::transaction::fee_invocation` builds it: public, unsigned,
/// addressed to the fee program, carrying a `Distribute` message.
fn is_fee_transaction(tx: &LeeTransaction) -> bool {
    let LeeTransaction::Public(fee) = tx else {
        return false;
    };
    fee.witness_set().entries().is_empty()
        && fee.message().execution.root.to.program_account_id == programs::fee_account_id()
        && fee_invocation_payee(fee).is_some()
}

/// The id of an HTTP endpoint, from its URL with credentials and fragment already removed:
/// hashed under a domain tag, so replies can be grouped by endpoint without the URL leaving the
/// wallet.
#[must_use]
pub fn endpoint_id(url_without_credentials: &str) -> [u8; 32] {
    let mut bytes = ENDPOINT_ID_DOMAIN.to_vec();
    bytes.extend_from_slice(url_without_credentials.as_bytes());
    OwnHasher::hash(&bytes).0
}

/// The id of an embedded sequencer.
#[must_use]
pub fn embedded_endpoint_id() -> [u8; 32] {
    let mut bytes = ENDPOINT_ID_DOMAIN.to_vec();
    bytes.extend_from_slice(b"embedded");
    OwnHasher::hash(&bytes).0
}

fn session(handle: *mut WalletHandle) -> Result<Session, FfiOperationError> {
    let wrapper = get_wallet(handle)?;
    let wallet = wrapper.core.lock().map_err(|e| {
        print_error(format!("Failed to lock wallet: {e}"));
        FfiOperationError::InternalError
    })?;
    let client = wallet.client_owned();
    let (endpoint_kind, endpoint_id) = match &client {
        WalletClient::Http(_) => {
            let mut url = wallet.client_url();
            // Neither fails on an http(s) URL; one that cannot carry credentials has none.
            let _no_username = url.set_username("");
            let _no_password = url.set_password(None);
            url.set_fragment(None);
            (FfiEndpointKind::Http, endpoint_id(url.as_str()))
        }
        WalletClient::Embedded(_) => (FfiEndpointKind::Embedded, embedded_endpoint_id()),
    };
    Ok(Session {
        client,
        endpoint_kind,
        endpoint_id,
        zone: ZoneContext {
            configured: wallet.config().zone_id.map(|zone| zone.0),
            resolved: wallet.resolved_zone(),
        },
    })
}

/// The deadline `deadline_ms` asks for.
fn deadline(deadline_ms: u64) -> Result<Duration, FfiOperationError> {
    match deadline_ms {
        0 => Ok(Duration::from_millis(WALLET_FFI_CHAIN_DEFAULT_DEADLINE_MS)),
        ms if ms <= WALLET_FFI_CHAIN_MAX_DEADLINE_MS => Ok(Duration::from_millis(ms)),
        _ => {
            print_error("Deadline longer than the maximum");
            Err(FfiOperationError::InvalidArgument)
        }
    }
}

/// Runs `lookup` to completion or until `limit` passes, whichever comes first. Every request
/// the lookup makes is dropped, and so cancelled, at the deadline.
pub(crate) async fn within<T>(
    limit: Duration,
    lookup: impl Future<Output = Result<T, Failure>>,
) -> Result<T, Failure> {
    tokio::time::timeout(limit, lookup)
        .await
        .unwrap_or_else(|_| {
            print_error("Chain lookup passed its deadline");
            Err(Failure::Code(FfiOperationError::NetworkError))
        })
}

async fn reported_zone<C>(client: &C, zone: ZoneContext) -> Result<FfiChainProvenance, Failure>
where
    C: WalletSequencerClient,
    C::Error: LookupFailure,
{
    let reported = client
        .get_zone_id()
        .await
        .map_err(|e| Failure::Code(report("Zone lookup", &e)))?;
    Ok(FfiChainProvenance {
        endpoint_kind: FfiEndpointKind::Http,
        endpoint_id: FfiBytes32 { data: [0; 32] },
        endpoint_zone_id: FfiBytes32 { data: reported },
        endpoint_zone_verification: zone.verify(reported)?,
        block_zone_binding: FfiZoneBinding::Unbound,
    })
}

async fn fetch_block<C>(client: &C, block_id: BlockId) -> Result<Option<Block>, Failure>
where
    C: WalletSequencerClient,
    C::Error: LookupFailure,
{
    client
        .get_block(block_id)
        .await
        .map_err(|e| Failure::Code(report("Block lookup", &e)))
}

/// The head: its id, then its block, verified. A head that rewinds between the two reads is
/// read again, up to [`MAX_ATTEMPTS`] times, and then reported as unsettled.
pub(crate) async fn chain_head<C>(client: &C) -> Result<HeadOutcome, Failure>
where
    C: WalletSequencerClient,
    C::Error: LookupFailure,
{
    for _ in 0..MAX_ATTEMPTS {
        let head_id = client
            .get_last_block_id()
            .await
            .map_err(|e| Failure::Code(report("Head lookup", &e)))?;
        if head_id == 0 {
            return Ok(HeadOutcome::Empty);
        }
        if let Some(block) = fetch_block(client, head_id).await? {
            verify_block(&block, head_id)?;
            return Ok(HeadOutcome::Present(block));
        }
    }
    Ok(HeadOutcome::Unsettled)
}

/// The block at `block_id`, verified, with its transactions' roles.
pub(crate) async fn block_at<C>(
    client: &C,
    block_id: BlockId,
) -> Result<Option<(Block, Vec<FfiTransactionRole>)>, Failure>
where
    C: WalletSequencerClient,
    C::Error: LookupFailure,
{
    let Some(block) = fetch_block(client, block_id).await? else {
        return Ok(None);
    };
    let roles = verify_block(&block, block_id)?;
    Ok(Some((block, roles)))
}

/// Where `tx_hash` sits: the transaction's block id, then that block, verified, then the
/// transaction's position in it. A transaction that moves between the reads is looked up again,
/// up to [`MAX_ATTEMPTS`] times; once it has been seen moving, absence is no longer definitive.
pub(crate) async fn inclusion<C>(client: &C, tx_hash: HashType) -> Result<InclusionOutcome, Failure>
where
    C: WalletSequencerClient,
    C::Error: LookupFailure,
{
    let mut moved = false;
    for _ in 0..MAX_ATTEMPTS {
        let found = lookup_transaction(client, tx_hash).await.map_err(|code| {
            if code == FfiOperationError::InconsistentResponse {
                Failure::Violation(FfiChainViolation::TransactionHashMismatch)
            } else {
                Failure::Code(code)
            }
        })?;
        let Some((_, block_id)) = found else {
            return Ok(if moved {
                InclusionOutcome::Unsettled
            } else {
                InclusionOutcome::NotFound
            });
        };
        let Some((block, roles)) = block_at(client, block_id).await? else {
            moved = true;
            continue;
        };
        let Some(position) = block
            .body
            .transactions
            .iter()
            .position(|tx| tx.hash() == tx_hash)
        else {
            moved = true;
            continue;
        };
        let role = *roles
            .get(position)
            .expect("verify_block gives every transaction a role");
        return Ok(InclusionOutcome::Found {
            block,
            position,
            role,
        });
    }
    Ok(InclusionOutcome::Unsettled)
}

/// Runs one lookup for an FFI call: checks the deadline, reads the session, then runs `lookup`
/// and the zone query together within the deadline.
fn run<T, F, L>(
    handle: *mut WalletHandle,
    deadline_ms: u64,
    lookup: L,
) -> Result<(T, FfiChainProvenance), Failure>
where
    L: FnOnce(WalletClient) -> F,
    F: Future<Output = Result<T, Failure>>,
{
    let limit = deadline(deadline_ms).map_err(Failure::Code)?;
    let Session {
        client,
        endpoint_kind,
        endpoint_id,
        zone,
    } = session(handle).map_err(Failure::Code)?;
    let zone_client = client.clone();
    let (value, mut provenance) = block_on(within(limit, async move {
        tokio::try_join!(lookup(client), reported_zone(&zone_client, zone))
    }))?;
    provenance.endpoint_kind = endpoint_kind;
    provenance.endpoint_id = FfiBytes32 { data: endpoint_id };
    Ok((value, provenance))
}

/// Look up the chain head at the wallet's sequencer.
///
/// The head is read as its id and then its block, two requests; the block is verified. If the
/// head rewinds between them the pair is read again, and if it keeps moving the result is
/// `Unsettled`, not an error. The result is a recent head, not an atomic snapshot.
///
/// # Parameters
/// - `handle`: Valid wallet handle.
/// - `deadline_ms`: Async lookup timeout, including zone queries and retries; 0 for
///   [`WALLET_FFI_CHAIN_DEFAULT_DEADLINE_MS`], at most [`WALLET_FFI_CHAIN_MAX_DEADLINE_MS`]. Not a
///   hard wall-clock bound: session acquisition, synchronous processing and result marshalling may
///   extend call duration.
/// - `out_head`: Written on every call that returns a code other than `NullPointer` for it. Owns no
///   memory.
///
/// # Returns
/// - `Success`: `out_head.status` is `Present`, `Empty` or `Unsettled`.
/// - `NullPointer`: `handle` or `out_head` is null.
/// - `InvalidArgument`: `deadline_ms` is above the maximum.
/// - `NetworkError`: the sequencer could not be reached, or the deadline passed.
/// - `SerializationError`: a reply could not be decoded.
/// - `SequencerNotReady`: the sequencer is still bootstrapping.
/// - `QueryError`: the sequencer answered with an error.
/// - `InconsistentResponse`: a reply broke a rule; `out_head.violation` names it.
///
/// # Safety
/// - `handle` must be null or a valid wallet handle.
/// - `out_head` must be null or valid for writes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wallet_ffi_get_chain_head(
    handle: *mut WalletHandle,
    deadline_ms: u64,
    out_head: *mut FfiChainHead,
) -> FfiOperationError {
    if out_head.is_null() {
        print_error("Null output pointer for chain head lookup");
        return FfiOperationError::NullPointer;
    }
    unsafe {
        out_head.write(FfiChainHead::empty());
    }

    match run(handle, deadline_ms, |client| async move {
        chain_head(&client).await
    }) {
        Ok((outcome, provenance)) => {
            let (status, head) = match outcome {
                HeadOutcome::Present(block) => {
                    (FfiChainHeadStatus::Present, FfiBlockHeaderView::of(&block))
                }
                HeadOutcome::Empty => (FfiChainHeadStatus::Empty, FfiBlockHeaderView::empty()),
                HeadOutcome::Unsettled => {
                    (FfiChainHeadStatus::Unsettled, FfiBlockHeaderView::empty())
                }
            };
            unsafe {
                out_head.write(FfiChainHead {
                    status,
                    head,
                    provenance,
                    violation: FfiChainViolation::None,
                });
            }
            FfiOperationError::Success
        }
        Err(failure) => {
            unsafe {
                (*out_head).violation = failure.violation();
            }
            failure.code()
        }
    }
}

/// Look up a block's header at the wallet's sequencer.
///
/// The whole block is downloaded and verified (the pinned sequencer serves no header-only
/// read); only its header, status and counts cross the FFI.
///
/// # Parameters
/// - `handle`: Valid wallet handle.
/// - `block_id`: The block id.
/// - `deadline_ms`: As for `wallet_ffi_get_chain_head`.
/// - `out_lookup`: Written on every call that returns a code other than `NullPointer` for it. Owns
///   no memory.
///
/// # Returns
/// - `Success`: `out_lookup.found` tells whether the sequencer has the block.
/// - Otherwise as for `wallet_ffi_get_chain_head`.
///
/// # Safety
/// - `handle` must be null or a valid wallet handle.
/// - `out_lookup` must be null or valid for writes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wallet_ffi_get_block_header(
    handle: *mut WalletHandle,
    block_id: FfiBlockId,
    deadline_ms: u64,
    out_lookup: *mut FfiBlockHeaderLookup,
) -> FfiOperationError {
    if out_lookup.is_null() {
        print_error("Null output pointer for block header lookup");
        return FfiOperationError::NullPointer;
    }
    unsafe {
        out_lookup.write(FfiBlockHeaderLookup::not_found());
    }

    match run(handle, deadline_ms, |client| async move {
        block_at(&client, block_id).await
    }) {
        Ok((found, provenance)) => {
            let mut lookup = FfiBlockHeaderLookup::not_found();
            lookup.provenance = provenance;
            if let Some((block, _)) = found {
                lookup.found = true;
                lookup.view = FfiBlockHeaderView::of(&block);
            }
            unsafe {
                out_lookup.write(lookup);
            }
            FfiOperationError::Success
        }
        Err(failure) => {
            unsafe {
                (*out_lookup).violation = failure.violation();
            }
            failure.code()
        }
    }
}

/// Look up a whole block at the wallet's sequencer, verified, with each transaction's role.
///
/// # Parameters
/// - `handle`: Valid wallet handle.
/// - `block_id`: The block id.
/// - `deadline_ms`: As for `wallet_ffi_get_chain_head`.
/// - `out_lookup`: Overwritten without being freed, so it must not hold an unreleased result.
///   Written on every call that returns a code other than `NullPointer` for it; it holds the
///   not-found value, owning nothing, unless the call returns `Success`.
///
/// # Returns
/// As for `wallet_ffi_get_block_header`.
///
/// # Memory
/// Release a `Success` result with `wallet_ffi_free_block_lookup`, found or not.
///
/// # Safety
/// - `handle` must be null or a valid wallet handle.
/// - `out_lookup` must be null or valid for writes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wallet_ffi_get_block(
    handle: *mut WalletHandle,
    block_id: FfiBlockId,
    deadline_ms: u64,
    out_lookup: *mut FfiBlockLookup,
) -> FfiOperationError {
    if out_lookup.is_null() {
        print_error("Null output pointer for block lookup");
        return FfiOperationError::NullPointer;
    }
    unsafe {
        out_lookup.write(FfiBlockLookup::not_found());
    }

    match run(handle, deadline_ms, |client| async move {
        block_at(&client, block_id).await
    }) {
        Ok((found, provenance)) => {
            let mut lookup = FfiBlockLookup::not_found();
            lookup.provenance = provenance;
            if let Some((block, roles)) = found {
                lookup.found = true;
                lookup.block = Box::into_raw(Box::new(FfiBlock::from(block)));
                lookup.roles = roles.into();
            }
            unsafe {
                out_lookup.write(lookup);
            }
            FfiOperationError::Success
        }
        Err(failure) => {
            unsafe {
                (*out_lookup).violation = failure.violation();
            }
            failure.code()
        }
    }
}

/// Release what a `wallet_ffi_get_block` result owns, and reset it to not-found.
///
/// Null-safe, and safe to call again on a result it has already released.
///
/// # Safety
/// `lookup` must be null, or point to a result written by `wallet_ffi_get_block` (or one already
/// released by this function) that nothing else frees.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wallet_ffi_free_block_lookup(lookup: *mut FfiBlockLookup) {
    if lookup.is_null() {
        return;
    }
    let lookup = unsafe { &mut *lookup };
    let block = std::mem::replace(&mut lookup.block, std::ptr::null_mut());
    let roles = std::mem::take(&mut lookup.roles);
    lookup.found = false;
    drop(Vec::<FfiTransactionRole>::from(roles));
    if !block.is_null() {
        let block = unsafe { Box::from_raw(block) };
        unsafe {
            primitives_ffi_free_ffi_block(*block);
        }
    }
}

/// Look up where a transaction sits, at the wallet's sequencer.
///
/// The transaction's block id is read (as `wallet_ffi_get_transaction` does), then that block,
/// which is verified, then the transaction's position in it. Its receipt comes from the same
/// block, so position, receipt and block hash agree. A transaction that moves between the reads
/// is looked up again; if it keeps moving, or vanishes after moving, the result is `Unsettled`.
///
/// # Parameters
/// - `handle`: Valid wallet handle.
/// - `tx_hash`: The 32 hash bytes.
/// - `deadline_ms`: As for `wallet_ffi_get_chain_head`.
/// - `out_inclusion`: Written on every call that returns a code other than `NullPointer` for it.
///   Owns no memory.
///
/// # Returns
/// - `Success`: `out_inclusion.status` is `Found`, `NotFound` or `Unsettled`.
/// - Otherwise as for `wallet_ffi_get_chain_head`.
///
/// # Safety
/// - `handle` must be null or a valid wallet handle.
/// - `out_inclusion` must be null or valid for writes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wallet_ffi_get_transaction_inclusion(
    handle: *mut WalletHandle,
    tx_hash: FfiBytes32,
    deadline_ms: u64,
    out_inclusion: *mut FfiTransactionInclusion,
) -> FfiOperationError {
    if out_inclusion.is_null() {
        print_error("Null output pointer for transaction inclusion lookup");
        return FfiOperationError::NullPointer;
    }
    unsafe {
        out_inclusion.write(FfiTransactionInclusion::not_found());
    }

    let hash = HashType(tx_hash.data);
    match run(handle, deadline_ms, |client| async move {
        inclusion(&client, hash).await
    }) {
        Ok((outcome, provenance)) => {
            let mut result = FfiTransactionInclusion::not_found();
            result.provenance = provenance;
            match outcome {
                InclusionOutcome::NotFound => {}
                InclusionOutcome::Unsettled => result.status = FfiInclusionStatus::Unsettled,
                InclusionOutcome::Found {
                    block,
                    position,
                    role,
                } => {
                    result.status = FfiInclusionStatus::Found;
                    result.block_id = block.header.block_id;
                    result.block_hash = block.header.hash.into();
                    result.bedrock_status = block.bedrock_status.clone().into();
                    result.position = count(position);
                    result.role = role;
                    result.receipt = block.body.receipts.get(position).copied().into();
                }
            }
            unsafe {
                out_inclusion.write(result);
            }
            FfiOperationError::Success
        }
        Err(failure) => {
            unsafe {
                (*out_inclusion).violation = failure.violation();
            }
            failure.code()
        }
    }
}

#[cfg(test)]
#[path = "chain_tests.rs"]
mod tests;
