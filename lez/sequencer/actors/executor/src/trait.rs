use common::{
    block::{Block, TransactionReceipt},
    event_filter::EventRecord,
    transaction::LeeTransaction,
};
use kameo::{Actor, message::Message, reply::DelegatedReply};
use lee::Account;
use lee_core::{
    BlockId, EncryptedNote, MembershipProof,
    account::{Balance, Nonce},
};
use sequencer_actors_common::Reply;

use crate::{
    Result,
    error::Error,
    protocol::{
        AccountSummary, AccountTransactionsPage, ChannelId, ExecutorStatus, FeeStateQuote,
        GetAccount, GetAccountBalance, GetAccountNonces, GetAccountSummary, GetAccountTransactions,
        GetAccountView, GetBlock, GetBlockByHash, GetBlockRange, GetChannelId, GetEventsAtBlock,
        GetEventsRange, GetFeeQuote, GetLastBlockId, GetLastFinalizedBlockId, GetMessagePath,
        GetProofsAndRoot, GetProofsAndRootReply, GetPublications, GetPublicationsReply,
        GetRecoveryBinding, GetStatus, GetSystemProposals, GetSystemProposalsReply, GetTransaction,
        GetTransactionReceipt, GetZoneId, ProduceBlock, SubmitSystemApproval, Transaction,
    },
};

pub trait ExecutorActorTrait: Actor<Error = Error>
    + Message<ProduceBlock, Reply = Result<()>>
    + Message<Transaction, Reply = Result<()>>
    + Message<GetBlock, Reply = Result<Option<Block>>>
    + Message<GetBlockRange, Reply = DelegatedReply<Result<Vec<Block>>>>
    + Message<GetBlockByHash, Reply = Result<Option<BlockId>>>
    + Message<GetAccountTransactions, Reply = DelegatedReply<Result<Option<AccountTransactionsPage>>>>
    + Message<GetLastBlockId, Reply = Result<Option<BlockId>>>
    + Message<GetLastFinalizedBlockId, Reply = Result<Option<BlockId>>>
    + Message<GetAccountBalance, Reply = Result<Balance>>
    + Message<GetTransaction, Reply = Result<Option<(LeeTransaction, BlockId)>>>
    + Message<GetTransactionReceipt, Reply = Result<Option<TransactionReceipt>>>
    + Message<GetAccountNonces, Reply = Result<Vec<Nonce>>>
    + Message<GetProofsAndRoot, Reply = Result<GetProofsAndRootReply>>
    + Message<GetAccount, Reply = Result<Option<Account>>>
    + Message<GetAccountView, Reply = Result<Option<Account>>>
    + Message<GetAccountSummary, Reply = Result<Option<AccountSummary>>>
    + Message<GetPublications, Reply = Result<GetPublicationsReply>>
    + Message<GetMessagePath, Reply = Result<Option<MembershipProof>>>
    + Message<GetRecoveryBinding, Reply = Result<Option<EncryptedNote>>>
    + Message<GetChannelId, Reply = Reply<ChannelId>>
    + Message<GetZoneId, Reply = Result<[u8; 32]>>
    + Message<GetStatus, Reply = ExecutorStatus>
    + Message<GetFeeQuote, Reply = Result<FeeStateQuote>>
    + Message<GetSystemProposals, Reply = Result<GetSystemProposalsReply>>
    + Message<SubmitSystemApproval, Reply = Result<()>>
    + Message<GetEventsAtBlock, Reply = Result<Vec<EventRecord>>>
    + Message<GetEventsRange, Reply = DelegatedReply<Result<Vec<EventRecord>>>>
{
}
