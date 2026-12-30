#![expect(
    clippy::struct_field_names,
    reason = "`handle*` prefix is used for convenience with `Message` trait"
)]

use common::{
    block::{Block, TransactionReceipt},
    event_filter::EventRecord,
    transaction::LeeTransaction,
};
use kameo::{
    Actor,
    actor::ActorRef,
    message::{Context, Message},
    reply::DelegatedReply,
};
use lee::Account;
use lee_core::{
    BlockId, EncryptedNote, MembershipProof,
    account::{Balance, Nonce},
};
use sequencer_actors_common::Reply;
pub use sequencer_actors_common::mock::{Checkpoint, Replace, ReplaceReply};

use crate::{
    ExecutorActorTrait, Result,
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

mockall::mock! {
    pub ExecutorActor {
        pub fn handle_produce_block(
            &mut self,
            msg: ProduceBlock,
            ctx: &mut Context<Self, Result<()>>
        ) -> Result<()>;

        pub fn handle_transaction(
            &mut self,
            msg: Transaction,
            ctx: &mut Context<Self, Result<()>>
        ) -> Result<()>;

        pub fn handle_get_block(
            &mut self,
            msg: GetBlock,
            ctx: &mut Context<Self, Result<Option<Block>>>
        ) -> Result<Option<Block>>;

        pub fn handle_get_block_by_hash(
            &mut self,
            msg: GetBlockByHash,
            ctx: &mut Context<Self, Result<Option<BlockId>>>
        ) -> Result<Option<BlockId>>;

        pub fn handle_get_account_transactions(
            &mut self,
            msg: GetAccountTransactions,
            ctx: &mut Context<Self, DelegatedReply<Result<Option<AccountTransactionsPage>>>>
        ) -> DelegatedReply<Result<Option<AccountTransactionsPage>>>;

        pub fn handle_get_block_range(
            &mut self,
            msg: GetBlockRange,
            ctx: &mut Context<Self, DelegatedReply<Result<Vec<Block>>>>
        ) -> DelegatedReply<Result<Vec<Block>>>;

        pub fn handle_get_last_block_id(
            &mut self,
            msg: GetLastBlockId,
            ctx: &mut Context<Self, Result<Option<BlockId>>>
        ) -> Result<Option<BlockId>>;

        pub fn handle_get_last_finalized_block_id(
            &mut self,
            msg: GetLastFinalizedBlockId,
            ctx: &mut Context<Self, Result<Option<BlockId>>>
        ) -> Result<Option<BlockId>>;

        pub fn handle_get_account_balance(
            &mut self,
            msg: GetAccountBalance,
            ctx: &mut Context<Self, Result<Balance>>
        ) -> Result<Balance>;

        pub fn handle_get_transaction(
            &mut self,
            msg: GetTransaction,
            ctx: &mut Context<Self, Result<Option<(LeeTransaction, BlockId)>>>
        ) -> Result<Option<(LeeTransaction, BlockId)>>;

        pub fn handle_get_transaction_receipt(
            &mut self,
            msg: GetTransactionReceipt,
            ctx: &mut Context<Self, Result<Option<TransactionReceipt>>>
        ) -> Result<Option<TransactionReceipt>>;

        pub fn handle_get_account_nonces(
            &mut self,
            msg: GetAccountNonces,
            ctx: &mut Context<Self, Result<Vec<Nonce>>>
        ) -> Result<Vec<Nonce>>;

        pub fn handle_get_proofs_and_root(
            &mut self,
            msg: GetProofsAndRoot,
            ctx: &mut Context<Self, Result<GetProofsAndRootReply>>
        ) -> Result<GetProofsAndRootReply>;

        pub fn handle_get_account(
            &mut self,
            msg: GetAccount,
            ctx: &mut Context<Self, Result<Option<Account>>>
        ) -> Result<Option<Account>>;

        pub fn handle_get_account_view(
            &mut self,
            msg: GetAccountView,
            ctx: &mut Context<Self, Result<Option<Account>>>
        ) -> Result<Option<Account>>;

        pub fn handle_get_account_summary(
            &mut self,
            msg: GetAccountSummary,
            ctx: &mut Context<Self, Result<Option<AccountSummary>>>
        ) -> Result<Option<AccountSummary>>;

        pub fn handle_get_publications(
            &mut self,
            msg: GetPublications,
            ctx: &mut Context<Self, Result<GetPublicationsReply>>
        ) -> Result<GetPublicationsReply>;

        pub fn handle_get_message_path(
            &mut self,
            msg: GetMessagePath,
            ctx: &mut Context<Self, Result<Option<MembershipProof>>>
        ) -> Result<Option<MembershipProof>>;

        pub fn handle_get_recovery_binding(
            &mut self,
            msg: GetRecoveryBinding,
            ctx: &mut Context<Self, Result<Option<EncryptedNote>>>
        ) -> Result<Option<EncryptedNote>>;

        pub fn handle_get_channel_id(
            &mut self,
            msg: GetChannelId,
            ctx: &mut Context<Self, Reply<ChannelId>>
        ) -> Reply<ChannelId>;

        pub fn handle_get_zone_id(
            &mut self,
            msg: GetZoneId,
            ctx: &mut Context<Self, Result<[u8; 32]>>
        ) -> Result<[u8; 32]>;

        pub fn handle_get_status(
            &mut self,
            msg: GetStatus,
            ctx: &mut Context<Self, ExecutorStatus>
        ) -> ExecutorStatus;

        pub fn handle_get_system_proposals(
            &mut self,
            msg: GetSystemProposals,
            ctx: &mut Context<Self, Result<GetSystemProposalsReply>>
        ) -> Result<GetSystemProposalsReply>;

        pub fn handle_submit_system_approval(
            &mut self,
            msg: SubmitSystemApproval,
            ctx: &mut Context<Self, Result<()>>
        ) -> Result<()>;

        pub fn handle_get_fee_quote(
            &mut self,
            msg: GetFeeQuote,
            ctx: &mut Context<Self, Result<FeeStateQuote>>
        ) -> Result<FeeStateQuote>;

        pub fn handle_get_events_at_block(
            &mut self,
            msg: GetEventsAtBlock,
            ctx: &mut Context<Self, Result<Vec<EventRecord>>>
        ) -> Result<Vec<EventRecord>>;

        pub fn handle_get_events_range(
            &mut self,
            msg: GetEventsRange,
            ctx: &mut Context<Self, DelegatedReply<Result<Vec<EventRecord>>>>
        ) -> DelegatedReply<Result<Vec<EventRecord>>>;
    }
}

impl ExecutorActorTrait for MockExecutorActor {}

impl Actor for MockExecutorActor {
    type Args = Self;
    type Error = Error;

    async fn on_start(args: Self::Args, _actor_ref: ActorRef<Self>) -> Result<Self> {
        Ok(args)
    }
}

impl Message<Checkpoint> for MockExecutorActor {
    type Reply = ();

    async fn handle(
        &mut self,
        Checkpoint: Checkpoint,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.checkpoint();
    }
}

impl Message<Replace<Self>> for MockExecutorActor {
    type Reply = ReplaceReply<Self>;

    async fn handle(
        &mut self,
        Replace { mock }: Replace<Self>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let old_mock = std::mem::replace(self, mock);
        ReplaceReply { old_mock }
    }
}

impl Message<Transaction> for MockExecutorActor {
    type Reply = Result<()>;

    async fn handle(
        &mut self,
        msg: Transaction,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.handle_transaction(msg, ctx)
    }
}

impl Message<ProduceBlock> for MockExecutorActor {
    type Reply = Result<()>;

    async fn handle(
        &mut self,
        msg: ProduceBlock,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.handle_produce_block(msg, ctx)
    }
}

impl Message<GetBlock> for MockExecutorActor {
    type Reply = Result<Option<Block>>;

    async fn handle(&mut self, msg: GetBlock, ctx: &mut Context<Self, Self::Reply>) -> Self::Reply {
        self.handle_get_block(msg, ctx)
    }
}

impl Message<GetBlockByHash> for MockExecutorActor {
    type Reply = Result<Option<BlockId>>;

    async fn handle(
        &mut self,
        msg: GetBlockByHash,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.handle_get_block_by_hash(msg, ctx)
    }
}

impl Message<GetAccountTransactions> for MockExecutorActor {
    type Reply = DelegatedReply<Result<Option<AccountTransactionsPage>>>;

    async fn handle(
        &mut self,
        msg: GetAccountTransactions,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.handle_get_account_transactions(msg, ctx)
    }
}

impl Message<GetBlockRange> for MockExecutorActor {
    type Reply = DelegatedReply<Result<Vec<Block>>>;

    async fn handle(
        &mut self,
        msg: GetBlockRange,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.handle_get_block_range(msg, ctx)
    }
}

impl Message<GetLastBlockId> for MockExecutorActor {
    type Reply = Result<Option<BlockId>>;

    async fn handle(
        &mut self,
        msg: GetLastBlockId,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.handle_get_last_block_id(msg, ctx)
    }
}

impl Message<GetLastFinalizedBlockId> for MockExecutorActor {
    type Reply = Result<Option<BlockId>>;

    async fn handle(
        &mut self,
        msg: GetLastFinalizedBlockId,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.handle_get_last_finalized_block_id(msg, ctx)
    }
}

impl Message<GetAccountBalance> for MockExecutorActor {
    type Reply = Result<Balance>;

    async fn handle(
        &mut self,
        msg: GetAccountBalance,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.handle_get_account_balance(msg, ctx)
    }
}

impl Message<GetTransaction> for MockExecutorActor {
    type Reply = Result<Option<(LeeTransaction, BlockId)>>;

    async fn handle(
        &mut self,
        msg: GetTransaction,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.handle_get_transaction(msg, ctx)
    }
}

impl Message<GetTransactionReceipt> for MockExecutorActor {
    type Reply = Result<Option<TransactionReceipt>>;

    async fn handle(
        &mut self,
        msg: GetTransactionReceipt,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.handle_get_transaction_receipt(msg, ctx)
    }
}

impl Message<GetAccountNonces> for MockExecutorActor {
    type Reply = Result<Vec<Nonce>>;

    async fn handle(
        &mut self,
        msg: GetAccountNonces,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.handle_get_account_nonces(msg, ctx)
    }
}

impl Message<GetProofsAndRoot> for MockExecutorActor {
    type Reply = Result<GetProofsAndRootReply>;

    async fn handle(
        &mut self,
        msg: GetProofsAndRoot,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.handle_get_proofs_and_root(msg, ctx)
    }
}

impl Message<GetAccount> for MockExecutorActor {
    type Reply = Result<Option<Account>>;

    async fn handle(
        &mut self,
        msg: GetAccount,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.handle_get_account(msg, ctx)
    }
}

impl Message<GetAccountView> for MockExecutorActor {
    type Reply = Result<Option<Account>>;

    async fn handle(
        &mut self,
        msg: GetAccountView,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.handle_get_account_view(msg, ctx)
    }
}

impl Message<GetAccountSummary> for MockExecutorActor {
    type Reply = Result<Option<AccountSummary>>;

    async fn handle(
        &mut self,
        msg: GetAccountSummary,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.handle_get_account_summary(msg, ctx)
    }
}

impl Message<GetPublications> for MockExecutorActor {
    type Reply = Result<GetPublicationsReply>;

    async fn handle(
        &mut self,
        msg: GetPublications,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.handle_get_publications(msg, ctx)
    }
}

impl Message<GetMessagePath> for MockExecutorActor {
    type Reply = Result<Option<MembershipProof>>;

    async fn handle(
        &mut self,
        msg: GetMessagePath,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.handle_get_message_path(msg, ctx)
    }
}

impl Message<GetRecoveryBinding> for MockExecutorActor {
    type Reply = Result<Option<EncryptedNote>>;

    async fn handle(
        &mut self,
        msg: GetRecoveryBinding,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.handle_get_recovery_binding(msg, ctx)
    }
}

impl Message<GetChannelId> for MockExecutorActor {
    type Reply = Reply<ChannelId>;

    async fn handle(
        &mut self,
        msg: GetChannelId,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.handle_get_channel_id(msg, ctx)
    }
}

impl Message<GetZoneId> for MockExecutorActor {
    type Reply = Result<[u8; 32]>;

    async fn handle(
        &mut self,
        msg: GetZoneId,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.handle_get_zone_id(msg, ctx)
    }
}

impl Message<GetStatus> for MockExecutorActor {
    type Reply = ExecutorStatus;

    async fn handle(
        &mut self,
        msg: GetStatus,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.handle_get_status(msg, ctx)
    }
}

impl Message<GetSystemProposals> for MockExecutorActor {
    type Reply = Result<GetSystemProposalsReply>;

    async fn handle(
        &mut self,
        msg: GetSystemProposals,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.handle_get_system_proposals(msg, ctx)
    }
}

impl Message<SubmitSystemApproval> for MockExecutorActor {
    type Reply = Result<()>;

    async fn handle(
        &mut self,
        msg: SubmitSystemApproval,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.handle_submit_system_approval(msg, ctx)
    }
}

impl Message<GetFeeQuote> for MockExecutorActor {
    type Reply = Result<FeeStateQuote>;

    async fn handle(
        &mut self,
        msg: GetFeeQuote,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.handle_get_fee_quote(msg, ctx)
    }
}

impl Message<GetEventsAtBlock> for MockExecutorActor {
    type Reply = Result<Vec<EventRecord>>;

    async fn handle(
        &mut self,
        msg: GetEventsAtBlock,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.handle_get_events_at_block(msg, ctx)
    }
}

impl Message<GetEventsRange> for MockExecutorActor {
    type Reply = DelegatedReply<Result<Vec<EventRecord>>>;

    async fn handle(
        &mut self,
        msg: GetEventsRange,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.handle_get_events_range(msg, ctx)
    }
}
