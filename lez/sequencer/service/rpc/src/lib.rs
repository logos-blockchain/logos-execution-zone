use std::collections::BTreeMap;

use common::event_filter::EventRecord;
pub use jsonrpsee::types::ErrorObjectOwned;
#[cfg(feature = "client")]
pub use jsonrpsee::{
    core::ClientError, http_client::HttpClientBuilder as SequencerClientBuilder,
    ws_client::PingConfig, ws_client::WsClientBuilder as SequencerWsClientBuilder,
};
use jsonrpsee::{
    core::{Serialize, SubscriptionResult},
    proc_macros::rpc,
};
use sequencer_service_protocol::{
    Account, AccountId, AccountSummary, AccountTransactionsCursor, AccountTransactionsPage, Actor,
    Block, BlockFinalitySubscriptionFilter, BlockId, ChannelId, Commitment, CommitmentPosition,
    CommitmentSetDigest, EncryptedNote, EventSubscriptionFilter, Finality, GetEventsFilter,
    HashType, LeeTransaction, MembershipProof, Nonce, PageLimit, ProgramId, PublicationsPage,
    SequencerStatus, SubmittedTransaction, SystemProposalReport, TransactionReceipt,
    TransactionSubscriptionFilter, ZoneId,
};
pub use sequencer_service_protocol::{FeeStateQuote, HexBytes};
use serde::Deserialize;

#[cfg(all(not(feature = "server"), not(feature = "client")))]
compile_error!("At least one of `server` or `client` features must be enabled.");

/// Error code of a transaction turned away because the mempool is full.
pub const MEMPOOL_IS_FULL_ERROR_CODE: i32 = -31900;

/// Error code of a privacy-preserving transaction turned away because its fee reserve is below
/// the fee at the head: priced again off a fresh quote, it may pass.
pub const PRIVATE_FEE_BELOW_HEAD_ERROR_CODE: i32 = -31901;

/// Error code the sequencer replies with while it is not online yet, e.g. still bootstrapping
/// from the channel.
pub const SEQUENCER_IS_NOT_ONLINE_ERROR_CODE: i32 = -31902;

/// Error code of a transaction turned away from a full mempool because it does not raise the tip
/// per gas enough over the pending one it would evict.
pub const MEMPOOL_UNDERPRICED_ERROR_CODE: i32 = -31903;

/// Error code of a transaction turned away because its nonces order it both before and after a
/// pending transaction, so neither could ever be included.
pub const MEMPOOL_NONCE_CYCLE_ERROR_CODE: i32 = -31904;

/// Type alias for RPC client. Only available when `client` feature is enabled.
///
/// It's cheap to clone this client, so it can be cloned and shared across the application.
///
/// # Example
///
/// ```no_run
/// use common::transaction::LeeTransaction;
/// use sequencer_service_rpc::{RpcClient as _, SequencerClientBuilder};
///
/// let url = "http://localhost:3040".parse()?;
/// let client = SequencerClientBuilder::default().build(url)?;
///
/// let tx: LeeTransaction = unimplemented!("Construct your transaction here");
/// let tx_hash = client.send_transaction(tx.into()).await?;
/// ```
#[cfg(feature = "client")]
pub type SequencerClient = jsonrpsee::http_client::HttpClient;

#[cfg(feature = "client")]
pub type SequencerWsClient = jsonrpsee::ws_client::WsClient;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StreamingFinalizedBlockIdResponse {
    pub block_id: Option<BlockId>,
    pub error: Option<ErrorObjectOwned>,
}

impl From<Result<BlockId, ErrorObjectOwned>> for StreamingFinalizedBlockIdResponse {
    fn from(value: Result<BlockId, ErrorObjectOwned>) -> Self {
        match value {
            Ok(block_id) => Self {
                block_id: Some(block_id),
                error: None,
            },
            Err(err) => Self {
                block_id: None,
                error: Some(err),
            },
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StreamingTransactionResponse {
    pub tx: Option<LeeTransaction>,
    pub included_in: Option<u64>,
    pub error: Option<ErrorObjectOwned>,
}

impl From<Result<(LeeTransaction, u64), ErrorObjectOwned>> for StreamingTransactionResponse {
    fn from(value: Result<(LeeTransaction, u64), ErrorObjectOwned>) -> Self {
        match value {
            Ok((tx, included_in)) => Self {
                tx: Some(tx),
                included_in: Some(included_in),
                error: None,
            },
            Err(err) => Self {
                tx: None,
                included_in: None,
                error: Some(err),
            },
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StreamingEventsResponse {
    pub events: Option<EventRecord>,
    pub error: Option<ErrorObjectOwned>,
}

impl From<Result<EventRecord, ErrorObjectOwned>> for StreamingEventsResponse {
    fn from(value: Result<EventRecord, ErrorObjectOwned>) -> Self {
        match value {
            Ok(events) => Self {
                events: Some(events),
                error: None,
            },
            Err(err) => Self {
                events: None,
                error: Some(err),
            },
        }
    }
}

#[cfg_attr(all(feature = "server", not(feature = "client")), rpc(server))]
#[cfg_attr(all(feature = "client", not(feature = "server")), rpc(client))]
#[cfg_attr(all(feature = "server", feature = "client"), rpc(server, client))]
pub trait Rpc {
    #[method(name = "sendTransaction")]
    async fn send_transaction(
        &self,
        tx: SubmittedTransaction,
    ) -> Result<HashType, ErrorObjectOwned>;

    /// The head fee market: current base fees and the band the next block's
    /// can move within, for sizing `max_fee` at submission time.
    #[method(name = "getFeeState")]
    async fn get_fee_state(&self) -> Result<FeeStateQuote, ErrorObjectOwned>;

    // TODO: expand healthcheck response into some kind of report
    #[method(name = "checkHealth")]
    async fn check_health(&self) -> Result<(), ErrorObjectOwned>;

    #[method(name = "getBlock")]
    async fn get_block(&self, block_id: BlockId) -> Result<Option<Block>, ErrorObjectOwned>;

    #[method(name = "getBlockByHash")]
    async fn get_block_by_hash(
        &self,
        block_hash: HashType,
    ) -> Result<Option<Block>, ErrorObjectOwned>;

    #[method(name = "getBlockRange")]
    async fn get_block_range(
        &self,
        start_block_id: BlockId,
        end_block_id: BlockId,
    ) -> Result<Vec<Block>, ErrorObjectOwned>;

    #[method(name = "getLastBlockId")]
    async fn get_last_block_id(&self) -> Result<Option<BlockId>, ErrorObjectOwned>;

    #[method(name = "getLastFinalizedBlockId")]
    async fn get_last_final_block_id(&self) -> Result<Option<BlockId>, ErrorObjectOwned>;

    /// Note: `finality`: `None` means data at head state.
    #[method(name = "getAccountBalance")]
    async fn get_account_balance(
        &self,
        account_id: AccountId,
        finality: Option<Finality>,
    ) -> Result<u128, ErrorObjectOwned>;

    #[method(name = "getTransaction")]
    async fn get_transaction(
        &self,
        tx_hash: HashType,
    ) -> Result<Option<(LeeTransaction, BlockId)>, ErrorObjectOwned>;

    /// `None` for an unknown transaction, and for a block's trailing fee and clock transactions.
    #[method(name = "getTransactionReceipt")]
    async fn get_transaction_receipt(
        &self,
        tx_hash: HashType,
    ) -> Result<Option<TransactionReceipt>, ErrorObjectOwned>;

    /// A page of the transactions affecting `account_id`, from its latest back if `newest_first`
    /// and from its first on otherwise; empty for an account none affected. `cursor` is the
    /// `next_cursor` of the page before, asked with the same `newest_first`, and `None` for the
    /// first page.
    #[method(name = "getTransactionsByAccount")]
    async fn get_transactions_by_account(
        &self,
        account_id: AccountId,
        cursor: Option<AccountTransactionsCursor>,
        limit: u64,
        newest_first: bool,
    ) -> Result<AccountTransactionsPage, ErrorObjectOwned>;

    /// Note: `finality`: `None` means data at head state.
    #[method(name = "getAccountsNonces")]
    async fn get_accounts_nonces(
        &self,
        account_ids: Vec<AccountId>,
        finality: Option<Finality>,
    ) -> Result<Vec<Nonce>, ErrorObjectOwned>;

    /// Returns the account's nonce and the selected actor state; its balance is the actor state at
    /// the native token program.
    ///
    /// Note: `finality`: `None` means data at head state.
    #[method(name = "getAccountView")]
    async fn get_account_view(
        &self,
        actor_state_selector: Actor,
        finality: Option<Finality>,
    ) -> Result<Option<Account>, ErrorObjectOwned>;

    /// Returns the account's nonce, balance and the size of each actor state. Unlike `getAccount`,
    /// the reply stays small however much state the account holds.
    #[method(name = "getAccountSummary")]
    async fn get_account_summary(
        &self,
        account_id: AccountId,
        finality: Option<Finality>,
    ) -> Result<Option<AccountSummary>, ErrorObjectOwned>;

    /// Note: `finality`: `None` means data at head state.
    #[method(name = "getPublications")]
    async fn get_publications(
        &self,
        from_position: CommitmentPosition,
        limit: PageLimit,
        finality: Option<Finality>,
    ) -> Result<PublicationsPage, ErrorObjectOwned>;

    /// Note: `finality`: `None` means data at head state.
    #[method(name = "getMessagePath")]
    async fn get_message_path(
        &self,
        position: CommitmentPosition,
        finality: Option<Finality>,
    ) -> Result<Option<MembershipProof>, ErrorObjectOwned>;

    /// Note: `finality`: `None` means data at head state.
    #[method(name = "getRecoveryBinding")]
    async fn get_recovery_binding(
        &self,
        address: AccountId,
        finality: Option<Finality>,
    ) -> Result<Option<EncryptedNote>, ErrorObjectOwned>;

    /// The membership paths of `commitments` and of the message leaves at `message_positions`,
    /// all under the root returned with them.
    ///
    /// Note: `finality`: `None` means data at head state.
    #[method(name = "getProofsAndRoot")]
    async fn get_proofs_and_root(
        &self,
        commitments: Vec<Commitment>,
        message_positions: Vec<CommitmentPosition>,
        finality: Option<Finality>,
    ) -> Result<
        (
            Vec<Option<MembershipProof>>,
            Vec<Option<MembershipProof>>,
            CommitmentSetDigest,
        ),
        ErrorObjectOwned,
    >;

    /// Note: `finality`: `None` means data at head state.
    #[method(name = "getAccount")]
    async fn get_account(
        &self,
        account_id: AccountId,
        finality: Option<Finality>,
    ) -> Result<Option<Account>, ErrorObjectOwned>;

    #[method(name = "getProgramIds")]
    async fn get_program_ids(&self) -> Result<BTreeMap<String, ProgramId>, ErrorObjectOwned>;

    #[method(name = "getChannelId")]
    async fn get_channel_id(&self) -> Result<ChannelId, ErrorObjectOwned>;

    /// The zone of the head state, which every signature is bound to.
    #[method(name = "getZoneId")]
    async fn get_zone_id(&self) -> Result<ZoneId, ErrorObjectOwned>;

    /// What the sequencer is doing: bootstrapping from the channel, or online.
    #[method(name = "getSequencerStatus")]
    async fn get_sequencer_status(&self) -> Result<SequencerStatus, ErrorObjectOwned>;

    /// Hands the node a committee member's approval of a `system_upgrader` change: a borsh
    /// `SignedApproval`, as `approve_system_change` prints it.
    #[method(name = "submitSystemApproval")]
    async fn submit_system_approval(&self, approval: HexBytes) -> Result<(), ErrorObjectOwned>;

    #[method(name = "getSystemProposals")]
    async fn get_system_proposals(&self) -> Result<SystemProposalReport, ErrorObjectOwned>;

    #[method(name = "getEvents")]
    async fn get_events(
        &self,
        filter: GetEventsFilter,
    ) -> Result<Vec<EventRecord>, ErrorObjectOwned>;

    #[subscription(name = "subscribeToBlocksFinality", item = StreamingFinalizedBlockIdResponse)]
    async fn subscribe_to_blocks_finality(
        &self,
        filter: BlockFinalitySubscriptionFilter,
    ) -> SubscriptionResult;

    #[subscription(name = "subscribeToTransactions", item = StreamingTransactionResponse)]
    async fn subscribe_to_transactions(
        &self,
        filter: TransactionSubscriptionFilter,
    ) -> SubscriptionResult;

    #[subscription(name = "subscribeToEvents", item = StreamingEventsResponse)]
    async fn subscribe_to_events(&self, filter: EventSubscriptionFilter) -> SubscriptionResult;
}
