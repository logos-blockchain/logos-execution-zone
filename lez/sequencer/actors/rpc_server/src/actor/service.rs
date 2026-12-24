use std::{collections::BTreeMap, ops::RangeInclusive};

use common::{
    Finality,
    event_filter::{EventRecord, MAX_EVENT_QUERY_BLOCK_SPAN},
    transaction::{LeeTransaction, SubmittedTransaction},
};
use futures::StreamExt as _;
use jsonrpsee::{
    core::{SubscriptionResult, async_trait},
    types::{ErrorCode, ErrorObjectOwned},
};
use kameo::{
    actor::{ActorRef, Recipient, Spawn as _},
    error::{Infallible, SendError},
};
use sequencer_executor_actor::{
    ExecutorActorTrait,
    protocol::{
        BoundedRangeInclusive, ExecutorStatus, GetEventsAtBlock, GetEventsRange, GetStatus,
        MAX_BLOCK_RANGE_LEN,
    },
};
use sequencer_gossip_actor::protocol::Publish;
use sequencer_service_protocol::{
    Account, AccountId, AccountSummary, AccountTransactionsCursor, AccountTransactionsPage, Actor,
    Block, BlockFinalitySubscriptionFilter, BlockId, ChannelId, Commitment, CommitmentPosition,
    CommitmentSetDigest, EncryptedNote, EventFilterKinds, EventFilterPlan, EventSubscriptionFilter,
    FeeStateQuote, GetEventsFilter, HashType, HexBytes, MembershipProof, Nonce, PageLimit,
    PlanError, ProgramId, PublicationsPage, SequencerPublicKey, SequencerStatus, SystemProposal,
    SystemProposalApproval, SystemProposalReport, TransactionReceipt,
    TransactionSubscriptionFilter, ZoneId,
};
use sequencer_service_rpc::{
    StreamingEventsResponse, StreamingFinalizedBlockIdResponse, StreamingTransactionResponse,
};
use tracing::debug;

use crate::actor::subscription::{AddSink, SinkHolderActor, StreamerActor, SubscriptionSinkTyped};

pub struct Service<E: ExecutorActorTrait> {
    _block_streamer: ActorRef<StreamerActor<StreamingFinalizedBlockIdResponse>>,
    block_sink: ActorRef<SinkHolderActor<StreamingFinalizedBlockIdResponse>>,
    _tx_streamer: ActorRef<StreamerActor<StreamingTransactionResponse>>,
    tx_sink: ActorRef<SinkHolderActor<StreamingTransactionResponse>>,
    _event_streamer: ActorRef<StreamerActor<StreamingEventsResponse>>,
    event_sink: ActorRef<SinkHolderActor<StreamingEventsResponse>>,
    gossip: Option<Recipient<Publish>>,
    executor_ref: ActorRef<E>,
}

impl<E: ExecutorActorTrait> Service<E> {
    pub async fn new(
        executor_ref: ActorRef<E>,
        gossip: Option<Recipient<Publish>>,
        poll_interval: std::time::Duration,
    ) -> Self {
        sequencer_rpc_server_actor_metrics::init();

        let block_sink = SinkHolderActor::spawn(SinkHolderActor::new());
        let tx_sink = SinkHolderActor::spawn(SinkHolderActor::new());
        let event_sink = SinkHolderActor::spawn(SinkHolderActor::new());

        Self::wait_executor_online(&executor_ref, poll_interval).await;

        let block_stream = Self::produce_block_id_stream(executor_ref.clone(), poll_interval)
            .map(StreamingFinalizedBlockIdResponse::from)
            .boxed();
        let block_streamer =
            StreamerActor::spawn(StreamerActor::new(block_sink.clone(), block_stream));

        let tx_stream = Self::produce_tx_stream(executor_ref.clone(), poll_interval)
            .await
            .expect("Startup guaranteed after executor going online")
            .map(StreamingTransactionResponse::from)
            .boxed();
        let tx_streamer = StreamerActor::spawn(StreamerActor::new(tx_sink.clone(), tx_stream));

        let event_stream = Self::produce_event_stream(executor_ref.clone(), poll_interval)
            .await
            .expect("Startup guaranteed after executor going online")
            .map(StreamingEventsResponse::from)
            .boxed();
        let event_streamer =
            StreamerActor::spawn(StreamerActor::new(event_sink.clone(), event_stream));

        Self {
            executor_ref,
            gossip,
            block_sink,
            tx_sink,
            event_sink,
            _block_streamer: block_streamer,
            _tx_streamer: tx_streamer,
            _event_streamer: event_streamer,
        }
    }

    async fn wait_executor_online(executor_ref: &ActorRef<E>, poll_interval: std::time::Duration) {
        loop {
            let status_res = executor_ref.ask(GetStatus).await;

            if let Ok(status) = status_res {
                match status {
                    ExecutorStatus::Online {
                        height: _,
                        is_our_turn: _,
                    } => {
                        break;
                    }
                    ExecutorStatus::Bootstrapping { .. } => {
                        tokio::time::sleep(poll_interval).await;
                    }
                }
            }
        }
    }

    fn produce_block_id_stream(
        executor_ref: ActorRef<E>,
        poll_interval: std::time::Duration,
    ) -> impl futures::Stream<Item = Result<u64, ErrorObjectOwned>> {
        let stream_ref = executor_ref.clone();

        async_stream::try_stream! {
            // Need to fait for first finalization, not guaranteed to be `Some`
            // at executor `Online`.
            let mut tip = loop {
                let tip_opt = executor_ref
                    .ask(sequencer_executor_actor::protocol::GetLastFinalizedBlockId)
                    .await
                    .map_err(map_executor_error)?;

                if let Some(tip) = tip_opt {
                    break tip;
                }

                tokio::time::sleep(poll_interval).await;
            };

            loop {
                let tip_next_opt = stream_ref
                            .ask(sequencer_executor_actor::protocol::GetLastFinalizedBlockId)
                            .await
                            .map_err(map_executor_error)?;

                let Some(tip_next) = tip_next_opt else { break };

                for block_id in tip..=tip_next {
                    yield block_id;
                }

                tip = tip_next;

                tokio::time::sleep(poll_interval).await;
            }
        }
    }

    async fn produce_tx_stream(
        executor_ref: ActorRef<E>,
        poll_interval: std::time::Duration,
    ) -> Result<
        impl futures::Stream<Item = Result<(LeeTransaction, u64), ErrorObjectOwned>>,
        ErrorObjectOwned,
    > {
        let mut tip = executor_ref
            .ask(sequencer_executor_actor::protocol::GetLastBlockId)
            .await
            .map_err(map_executor_error)?
            .ok_or_else(|| {
                ErrorObjectOwned::owned(
                    ErrorCode::InternalError.code(),
                    "Sequencer is not ready for streaming yet".to_owned(),
                    None::<()>,
                )
            })?;

        let stream_ref = executor_ref.clone();

        Ok(async_stream::try_stream! {
            loop {
                let tip_next_opt = stream_ref
                            .ask(sequencer_executor_actor::protocol::GetLastBlockId)
                            .await
                            .map_err(map_executor_error)?;

                let Some(tip_next) = tip_next_opt else { break };

                for block_chunk in split_range(tip, tip_next, MAX_BLOCK_RANGE_LEN) {
                    let block_range = stream_ref
                                .ask(
                                    sequencer_executor_actor::protocol::GetBlockRange {
                                        range: BoundedRangeInclusive::try_from(block_chunk).expect("Fits by construction")
                                    }
                                )
                                .await
                                .map_err(map_executor_error)?;

                    for block in block_range {
                        for tx in block.body.transactions {
                            yield (tx, block.header.block_id);
                        }
                    }
                }

                tip = tip_next;

                tokio::time::sleep(poll_interval).await;
            }
        })
    }

    async fn produce_event_stream(
        executor_ref: ActorRef<E>,
        poll_interval: std::time::Duration,
    ) -> Result<impl futures::Stream<Item = Result<EventRecord, ErrorObjectOwned>>, ErrorObjectOwned>
    {
        let mut tip = executor_ref
            .ask(sequencer_executor_actor::protocol::GetLastBlockId)
            .await
            .map_err(map_executor_error)?
            .ok_or_else(|| {
                ErrorObjectOwned::owned(
                    ErrorCode::InternalError.code(),
                    "Sequencer is not ready for streaming yet".to_owned(),
                    None::<()>,
                )
            })?;

        let stream_ref = executor_ref.clone();

        Ok(async_stream::try_stream! {
            loop {
                let tip_next_opt = stream_ref
                            .ask(sequencer_executor_actor::protocol::GetLastBlockId)
                            .await
                            .map_err(map_executor_error)?;

                let Some(tip_next) = tip_next_opt else { break };

                for block_chunk in split_range(tip, tip_next, MAX_EVENT_QUERY_BLOCK_SPAN) {
                    let events = stream_ref
                                .ask(
                                    sequencer_executor_actor::protocol::GetEventsRange {
                                        range: BoundedRangeInclusive::try_from(block_chunk).expect("Fits by construction"),
                                        program_account_id: None,
                                        selector: None
                                    }
                                )
                                .await
                                .map_err(map_executor_error)?;

                    for event in events {
                        yield event;
                    }
                }

                tip = tip_next;

                tokio::time::sleep(poll_interval).await;
            }
        })
    }
}

#[async_trait]
impl<E: ExecutorActorTrait> sequencer_service_rpc::RpcServer for Service<E> {
    async fn send_transaction(
        &self,
        SubmittedTransaction(tx): SubmittedTransaction,
    ) -> Result<HashType, ErrorObjectOwned> {
        sequencer_rpc_server_actor_metrics::increment_submitted_transactions_total();

        let tx_hash = tx.hash();

        let res = async move {
            let checked_tx = tx.transaction_stateless_check().map_err(|err| {
                ErrorObjectOwned::owned(
                    ErrorCode::InvalidParams.code(),
                    err.to_string(),
                    None::<()>,
                )
            })?;

            // Sequencer-only programs are invoked by transactions the sequencer
            // builds; a user must not invoke them top-level.
            if let Some((to, _)) = checked_tx.public_call()
                && sequencer_core::is_sequencer_only_program(to.program_account_id)
            {
                return Err(ErrorObjectOwned::owned(
                    ErrorCode::InvalidParams.code(),
                    "Program is sequencer-only and cannot be invoked by a user transaction"
                        .to_owned(),
                    None::<()>,
                ));
            }

            Ok(checked_tx)
        };

        let checked_tx = res.await.inspect_err(|err| {
            sequencer_rpc_server_actor_metrics::increment_before_mempool_failed_transactions_total(
            );
            debug!(error = ?err, "Transaction failed before reaching mempool");
        })?;

        self
            .executor_ref
            .ask(sequencer_executor_actor::protocol::Transaction {
                transaction: checked_tx.clone(),
                origin: sequencer_executor_actor::protocol::TransactionOrigin::User,
            })
            .await
            .map_err(map_executor_error)
            .inspect_err(|_| {
                sequencer_rpc_server_actor_metrics::increment_before_mempool_failed_transactions_total();
            })?;

        // Published only once admitted, so peers are not fed what the door
        // refused. (A full local mempool has already errored above, so a
        // publish cannot be lost to it either.)
        // Non-blocking: a full gossip mailbox sheds the publish instead of
        // stalling the RPC response.
        if let Some(gossip) = &self.gossip
            && let Err(err) = gossip
                .tell(Publish::Transaction(Box::new(checked_tx)))
                .try_send()
        {
            tracing::warn!(error = %err, "Dropping local tx publish: gossip mailbox full or closed");
        }

        Ok(tx_hash)
    }

    async fn get_fee_state(&self) -> Result<FeeStateQuote, ErrorObjectOwned> {
        self.executor_ref
            .ask(sequencer_executor_actor::protocol::GetFeeQuote)
            .await
            .map(map_fee_state_quote)
            .map_err(map_executor_error)
    }

    async fn check_health(&self) -> Result<(), ErrorObjectOwned> {
        // A stopped executor means production halted while reads still answer.
        if self.executor_ref.is_alive() {
            Ok(())
        } else {
            Err(internal_error(
                "Executor actor is stopped; block production has halted",
            ))
        }
    }

    async fn get_block(&self, block_id: BlockId) -> Result<Option<Block>, ErrorObjectOwned> {
        self.executor_ref
            .ask(sequencer_executor_actor::protocol::GetBlock { block_id })
            .await
            .map_err(map_executor_error)
    }

    async fn get_block_by_hash(
        &self,
        block_hash: HashType,
    ) -> Result<Option<Block>, ErrorObjectOwned> {
        let block_id = self
            .executor_ref
            .ask(sequencer_executor_actor::protocol::GetBlockByHash { block_hash })
            .await
            .map_err(map_executor_error)?;
        match block_id {
            Some(block_id) => self.get_block(block_id).await,
            None => Ok(None),
        }
    }

    async fn get_block_range(
        &self,
        start_block_id: BlockId,
        end_block_id: BlockId,
    ) -> Result<Vec<Block>, ErrorObjectOwned> {
        let range = (start_block_id..=end_block_id).try_into().map_err(|err| {
            ErrorObjectOwned::owned(
                ErrorCode::InvalidParams.code(),
                format!("Invalid block range: {err:#}"),
                None::<()>,
            )
        })?;

        self.executor_ref
            .ask(sequencer_executor_actor::protocol::GetBlockRange { range })
            .await
            .map_err(map_executor_error)
    }

    async fn get_last_block_id(&self) -> Result<Option<BlockId>, ErrorObjectOwned> {
        self.executor_ref
            .ask(sequencer_executor_actor::protocol::GetLastBlockId)
            .await
            .map_err(map_executor_error)
    }

    async fn get_last_final_block_id(&self) -> Result<Option<BlockId>, ErrorObjectOwned> {
        self.executor_ref
            .ask(sequencer_executor_actor::protocol::GetLastFinalizedBlockId)
            .await
            .map_err(map_executor_error)
    }

    async fn get_account_balance(
        &self,
        account_id: AccountId,
        finality: Option<Finality>,
    ) -> Result<u128, ErrorObjectOwned> {
        self.executor_ref
            .ask(sequencer_executor_actor::protocol::GetAccountBalance {
                account_id,
                finality,
            })
            .await
            .map_err(map_executor_error)
    }

    async fn get_transaction(
        &self,
        tx_hash: HashType,
    ) -> Result<Option<(LeeTransaction, BlockId)>, ErrorObjectOwned> {
        self.executor_ref
            .ask(sequencer_executor_actor::protocol::GetTransaction { tx_hash })
            .await
            .map_err(map_executor_error)
    }

    async fn get_transaction_receipt(
        &self,
        tx_hash: HashType,
    ) -> Result<Option<TransactionReceipt>, ErrorObjectOwned> {
        self.executor_ref
            .ask(sequencer_executor_actor::protocol::GetTransactionReceipt { tx_hash })
            .await
            .map_err(map_executor_error)
    }

    async fn get_transactions_by_account(
        &self,
        account_id: AccountId,
        cursor: Option<AccountTransactionsCursor>,
        limit: u64,
        newest_first: bool,
    ) -> Result<AccountTransactionsPage, ErrorObjectOwned> {
        self.executor_ref
            .ask(sequencer_executor_actor::protocol::GetAccountTransactions {
                account_id,
                cursor: cursor.map(|cursor| {
                    sequencer_executor_actor::protocol::AccountTransactionsCursor {
                        entry: cursor.entry,
                        tx: cursor.tx,
                    }
                }),
                limit,
                newest_first,
            })
            .await
            .map(|page| {
                page.map_or_else(
                    || AccountTransactionsPage {
                        transactions: Vec::new(),
                        next_cursor: None,
                    },
                    |page| AccountTransactionsPage {
                        transactions: page.transactions,
                        next_cursor: page.next_cursor.map(|next| AccountTransactionsCursor {
                            entry: next.entry,
                            tx: next.tx,
                        }),
                    },
                )
            })
            .map_err(map_executor_error)
    }

    async fn get_accounts_nonces(
        &self,
        account_ids: Vec<AccountId>,
        finality: Option<Finality>,
    ) -> Result<Vec<Nonce>, ErrorObjectOwned> {
        self.executor_ref
            .ask(sequencer_executor_actor::protocol::GetAccountNonces {
                account_ids,
                finality,
            })
            .await
            .map_err(map_executor_error)
    }

    async fn get_account_view(
        &self,
        actor_state_selector: Actor,
        finality: Option<Finality>,
    ) -> Result<Option<Account>, ErrorObjectOwned> {
        self.executor_ref
            .ask(sequencer_executor_actor::protocol::GetAccountView {
                actor_state_selector,
                finality,
            })
            .await
            .map_err(map_executor_error)
    }

    async fn get_account_summary(
        &self,
        account_id: AccountId,
        finality: Option<Finality>,
    ) -> Result<Option<AccountSummary>, ErrorObjectOwned> {
        self.executor_ref
            .ask(sequencer_executor_actor::protocol::GetAccountSummary {
                account_id,
                finality,
            })
            .await
            .map(|summary| {
                summary.map(|summary| AccountSummary {
                    nonce: summary.nonce,
                    balance: summary.balance,
                    actor_state_lens: summary.actor_state_lens,
                })
            })
            .map_err(map_executor_error)
    }

    async fn get_publications(
        &self,
        from_position: CommitmentPosition,
        limit: PageLimit,
        finality: Option<Finality>,
    ) -> Result<PublicationsPage, ErrorObjectOwned> {
        self.executor_ref
            .ask(sequencer_executor_actor::protocol::GetPublications {
                from_position,
                limit,
                finality,
            })
            .await
            .map(|reply| reply.page)
            .map_err(map_executor_error)
    }

    async fn get_message_path(
        &self,
        position: CommitmentPosition,
        finality: Option<Finality>,
    ) -> Result<Option<MembershipProof>, ErrorObjectOwned> {
        self.executor_ref
            .ask(sequencer_executor_actor::protocol::GetMessagePath { position, finality })
            .await
            .map_err(map_executor_error)
    }

    async fn get_recovery_binding(
        &self,
        address: AccountId,
        finality: Option<Finality>,
    ) -> Result<Option<EncryptedNote>, ErrorObjectOwned> {
        self.executor_ref
            .ask(sequencer_executor_actor::protocol::GetRecoveryBinding { address, finality })
            .await
            .map_err(map_executor_error)
    }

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
    > {
        self.executor_ref
            .ask(sequencer_executor_actor::protocol::GetProofsAndRoot {
                commitments,
                message_positions,
                finality,
            })
            .await
            .map(|reply| (reply.proofs, reply.message_paths, reply.root))
            .map_err(map_executor_error)
    }

    async fn get_account(
        &self,
        account_id: AccountId,
        finality: Option<Finality>,
    ) -> Result<Option<Account>, ErrorObjectOwned> {
        self.executor_ref
            .ask(sequencer_executor_actor::protocol::GetAccount {
                account_id,
                finality,
            })
            .await
            .map_err(map_executor_error)
    }

    async fn get_program_ids(&self) -> Result<BTreeMap<String, ProgramId>, ErrorObjectOwned> {
        // TODO: Get programs from state
        let mut program_ids = BTreeMap::new();
        program_ids.insert(
            "privacy_preserving_circuit".to_owned(),
            lee::PRIVACY_PRESERVING_CIRCUIT_ID,
        );
        Ok(program_ids)
    }

    async fn get_channel_id(&self) -> Result<ChannelId, ErrorObjectOwned> {
        self.executor_ref
            .ask(sequencer_executor_actor::protocol::GetChannelId)
            .await
            .map(|reply| ChannelId(*reply.0.as_ref()))
            .map_err(map_infallible_error)
    }

    async fn get_zone_id(&self) -> Result<ZoneId, ErrorObjectOwned> {
        self.executor_ref
            .ask(sequencer_executor_actor::protocol::GetZoneId)
            .await
            .map(ZoneId)
            .map_err(map_executor_error)
    }

    async fn get_sequencer_status(&self) -> Result<SequencerStatus, ErrorObjectOwned> {
        let status = self
            .executor_ref
            .ask(sequencer_executor_actor::protocol::GetStatus)
            .await
            .map_err(map_infallible_error)?;
        Ok(match status {
            sequencer_executor_actor::protocol::ExecutorStatus::Bootstrapping {
                target,
                replayed_up_to,
                height,
            } => SequencerStatus::Bootstrapping {
                target_slot: target.map(sequencer_executor_actor::protocol::Slot::into_inner),
                replayed_up_to_slot: replayed_up_to
                    .map(sequencer_executor_actor::protocol::Slot::into_inner),
                height,
            },
            sequencer_executor_actor::protocol::ExecutorStatus::Online {
                height,
                is_our_turn,
            } => SequencerStatus::Online {
                height,
                is_our_turn,
            },
        })
    }

    async fn get_system_proposals(&self) -> Result<SystemProposalReport, ErrorObjectOwned> {
        let sequencer_executor_actor::protocol::GetSystemProposalsReply {
            threshold,
            proposals,
        } = self
            .executor_ref
            .ask(sequencer_executor_actor::protocol::GetSystemProposals)
            .await
            .map_err(map_executor_error)?;

        Ok(SystemProposalReport {
            threshold: u32::try_from(threshold).unwrap_or(u32::MAX),
            proposals: proposals
                .into_iter()
                .map(|held| SystemProposal {
                    proposal_hash: HashType(held.proposal.hash()),
                    proposal: HexBytes(held.proposal.to_bytes()),
                    approvals: held
                        .approvals
                        .into_iter()
                        .map(|approval| SystemProposalApproval {
                            signer: SequencerPublicKey(approval.signer.to_bytes()),
                            valid_until: approval.valid_until,
                        })
                        .collect(),
                })
                .collect(),
        })
    }

    async fn submit_system_approval(&self, approval: HexBytes) -> Result<(), ErrorObjectOwned> {
        let signed: system_upgrader_core::SignedApproval =
            borsh::from_slice(&approval.0).map_err(|err| {
                ErrorObjectOwned::owned(
                    ErrorCode::InvalidParams.code(),
                    format!("the approval does not decode: {err}"),
                    None::<()>,
                )
            })?;

        self.executor_ref
            .ask(sequencer_executor_actor::protocol::SubmitSystemApproval {
                approval: signed.clone(),
            })
            .await
            .map_err(map_executor_error)?;

        // Published only once accepted, like a transaction, so peers aren't fed what this node
        // refused.
        if let Some(gossip) = &self.gossip
            && let Err(err) = gossip.tell(Publish::SystemApproval(signed)).try_send()
        {
            tracing::warn!(error = %err, "Dropping local approval publish: gossip mailbox full or closed");
        }
        Ok(())
    }

    // For now, storage is only archival, we store all of the events,
    // and custom event filter is a breaking change, considering that
    // both `Archival` and empty event filters are unfit for default
    // event filtration and require consideration from user side.
    // TODO: update method after configuring event filtration on storage side.
    async fn get_events(
        &self,
        filter: GetEventsFilter,
    ) -> Result<Vec<EventRecord>, ErrorObjectOwned> {
        let tip = self.get_last_final_block_id().await?.ok_or_else(|| {
            ErrorObjectOwned::owned(
                ErrorCode::InternalError.code(),
                "final block not found".to_owned(),
                None::<()>,
            )
        })?;

        let EventFilterPlan {
            event_filter_kind,
            program_account_id,
            selector,
        } = filter.into_plan(tip).map_err(|err| map_plan_error(&err))?;

        let events = match event_filter_kind {
            EventFilterKinds::TxHash(tx_hash) => {
                let (_, tx_block_id) = self.get_transaction(tx_hash).await?.ok_or_else(|| {
                    ErrorObjectOwned::owned(
                        ErrorCode::InvalidParams.code(),
                        format!("transaction at hash {tx_hash} not found"),
                        None::<()>,
                    )
                })?;

                if tx_block_id > tip {
                    return Err(ErrorObjectOwned::owned(
                        ErrorCode::InvalidParams.code(),
                        "transaction not finalized yet".to_owned(),
                        None::<()>,
                    ));
                }

                // Should return all of the events in transaction, regardless of a limit.
                // It is the responsibility of a protocol to control amount of events in one
                // transaction.
                self.executor_ref
                    .ask(GetEventsAtBlock {
                        block_id: tx_block_id,
                        program_account_id,
                        selector,
                    })
                    .await
                    .map_err(map_executor_error)?
                    .into_iter()
                    .filter(|ev_rec| ev_rec.tx_hash == tx_hash)
                    .collect()
            }
            EventFilterKinds::BlockRange {
                from_block,
                to_block,
            } => {
                let range = (from_block..=to_block).try_into().map_err(|err| {
                    ErrorObjectOwned::owned(
                        ErrorCode::InvalidParams.code(),
                        format!("Invalid block range: {err:#}"),
                        None::<()>,
                    )
                })?;

                self.executor_ref
                    .ask(GetEventsRange {
                        range,
                        program_account_id,
                        selector,
                    })
                    .await
                    .map_err(map_executor_error)?
                    .into_iter()
                    .collect()
            }
        };

        Ok(events)
    }

    async fn subscribe_to_blocks_finality(
        &self,
        subscription_sink: jsonrpsee::PendingSubscriptionSink,
        filter: BlockFinalitySubscriptionFilter,
    ) -> SubscriptionResult {
        let sink = subscription_sink.accept().await?;

        let id = self
            .block_sink
            .ask(AddSink {
                sink: SubscriptionSinkTyped::new(sink),
                filter: move |block_id: &StreamingFinalizedBlockIdResponse| {
                    block_id
                        .block_id
                        .is_none_or(|block_id| filter.after.is_none_or(|after| block_id > after))
                },
            })
            .await
            .map_err(|_err| {
                ErrorObjectOwned::owned(
                    ErrorCode::InternalError.code(),
                    "Failed to add sink".to_owned(),
                    None::<()>,
                )
            })?;

        tracing::info!("Added new subscription for blocks with corresponding actor id {id}");

        Ok(())
    }

    async fn subscribe_to_transactions(
        &self,
        subscription_sink: jsonrpsee::PendingSubscriptionSink,
        filter: TransactionSubscriptionFilter,
    ) -> SubscriptionResult {
        let sink = subscription_sink.accept().await?;

        let id = self
            .tx_sink
            .ask(AddSink {
                sink: SubscriptionSinkTyped::new(sink),
                filter: move |tx: &StreamingTransactionResponse| {
                    tx.tx.as_ref().is_none_or(|tx| {
                        filter.tx_hash.is_none_or(|tx_hash| tx_hash == tx.hash())
                            && filter.affects_account.is_none_or(|affected_account| {
                                tx.affected_public_account_ids().contains(&affected_account)
                            })
                    })
                },
            })
            .await
            .map_err(|_err| {
                ErrorObjectOwned::owned(
                    ErrorCode::InternalError.code(),
                    "Failed to add sink".to_owned(),
                    None::<()>,
                )
            })?;

        tracing::info!("Added new subscription for transactions with corresponding actor id {id}");

        Ok(())
    }

    async fn subscribe_to_events(
        &self,
        subscription_sink: jsonrpsee::PendingSubscriptionSink,
        filter: EventSubscriptionFilter,
    ) -> SubscriptionResult {
        let sink = subscription_sink.accept().await?;

        let id = self
            .event_sink
            .ask(AddSink {
                sink: SubscriptionSinkTyped::new(sink),
                filter: move |event: &StreamingEventsResponse| {
                    event.events.as_ref().is_none_or(|event| {
                        filter
                            .tx_hash
                            .is_none_or(|tx_hash| event.tx_hash == tx_hash)
                            && event.matches_fields(filter.program_account_id, filter.selector)
                    })
                },
            })
            .await
            .map_err(|_err| {
                ErrorObjectOwned::owned(
                    ErrorCode::InternalError.code(),
                    "Failed to add sink".to_owned(),
                    None::<()>,
                )
            })?;

        tracing::info!("Added new subscription for events with corresponding actor id {id}");

        Ok(())
    }
}

fn split_range(
    start: u64,
    end: u64,
    chunk_size: usize,
) -> impl Iterator<Item = RangeInclusive<u64>> {
    let chunk_size_u64 = u64::try_from(chunk_size).expect("For all use cases will fit");

    (start..=end).step_by(chunk_size).map(move |chunk_start| {
        let chunk_end = chunk_start
            .saturating_add(chunk_size_u64.saturating_sub(1))
            .min(end);
        chunk_start..=chunk_end
    })
}

#[expect(clippy::needless_pass_by_value, reason = "More convenient mapping")]
const fn map_fee_state_quote(
    quote: sequencer_executor_actor::protocol::FeeStateQuote,
) -> FeeStateQuote {
    FeeStateQuote {
        height: quote.height,
        base_fee_exec: quote.base_fee_exec,
        base_fee_stor: quote.base_fee_stor,
        next_base_fee_exec_floor: quote.next_base_fee_exec_floor,
        next_base_fee_exec_ceiling: quote.next_base_fee_exec_ceiling,
        next_base_fee_stor_floor: quote.next_base_fee_stor_floor,
        next_base_fee_stor_ceiling: quote.next_base_fee_stor_ceiling,
        max_gas_exec: quote.max_gas_exec,
        max_gas_stor: quote.max_gas_stor,
    }
}

fn map_executor_error<M>(
    err: SendError<M, sequencer_executor_actor::error::Error>,
) -> ErrorObjectOwned {
    match err {
        SendError::HandlerError(handle_err) => match handle_err {
            refused @ sequencer_executor_actor::error::Error::SystemApprovalRefused(_) => {
                ErrorObjectOwned::owned(
                    ErrorCode::InvalidParams.code(),
                    format!("{refused:#}"),
                    None::<()>,
                )
            }
            // A reserve the head fee outgrew gets its own code: priced again, it may pass.
            below @ sequencer_executor_actor::error::Error::PrivateFeeBelowHead { .. } => {
                ErrorObjectOwned::owned(
                    sequencer_service_rpc::PRIVATE_FEE_BELOW_HEAD_ERROR_CODE,
                    below.to_string(),
                    None::<()>,
                )
            }
            invalid @ (sequencer_executor_actor::error::Error::IncorrectFee(_)
            | sequencer_executor_actor::error::Error::TransactionTooLarge { .. }
            | sequencer_executor_actor::error::Error::InvalidTransaction(_)
            | sequencer_executor_actor::error::Error::RefusedAtHead(_)
            | sequencer_executor_actor::error::Error::AlreadySeen(_)
            | sequencer_executor_actor::error::Error::PendingAuthentication(_)
            | sequencer_executor_actor::error::Error::PendingSlot(_)
            | sequencer_executor_actor::error::Error::SystemInjectionNotSequencer) => {
                // With its cause, which the sender is shown.
                let message = std::error::Error::source(&invalid).map_or_else(
                    || invalid.to_string(),
                    |cause| format!("{invalid}: {cause:#}"),
                );
                ErrorObjectOwned::owned(ErrorCode::InvalidParams.code(), message, None::<()>)
            }
            exceeded @ sequencer_executor_actor::error::Error::MaxEventQuotaExceeded {
                allowed: _,
                spent: _,
                stopped_at: _,
            } => {
                // With its cause, which the sender is shown.
                let message = std::error::Error::source(&exceeded).map_or_else(
                    || exceeded.to_string(),
                    |cause| format!("{exceeded}: {cause:#}"),
                );
                ErrorObjectOwned::owned(ErrorCode::InvalidParams.code(), message, None::<()>)
            }
            sequencer_executor_actor::error::Error::MempoolIsFull => ErrorObjectOwned::owned(
                sequencer_service_rpc::MEMPOOL_IS_FULL_ERROR_CODE,
                "Mempool is full".to_owned(),
                None::<()>,
            ),
            underpriced @ sequencer_executor_actor::error::Error::MempoolUnderpriced => {
                ErrorObjectOwned::owned(
                    sequencer_service_rpc::MEMPOOL_UNDERPRICED_ERROR_CODE,
                    underpriced.to_string(),
                    None::<()>,
                )
            }
            cycle @ sequencer_executor_actor::error::Error::MempoolNonceCycle => {
                ErrorObjectOwned::owned(
                    sequencer_service_rpc::MEMPOOL_NONCE_CYCLE_ERROR_CODE,
                    cycle.to_string(),
                    None::<()>,
                )
            }
            sequencer_executor_actor::error::Error::NotOnline => ErrorObjectOwned::owned(
                sequencer_service_rpc::SEQUENCER_IS_NOT_ONLINE_ERROR_CODE,
                "Sequencer is not online yet, try again later".to_owned(),
                None::<()>,
            ),
            handle_err @ (sequencer_executor_actor::error::Error::StorageRequestFailed(_)
            | sequencer_executor_actor::error::Error::BedrockActorStartFailed
            | sequencer_executor_actor::error::Error::BedrockRequestFailed(_)
            | sequencer_executor_actor::error::Error::SlasherRequestFailed(_)
            | sequencer_executor_actor::error::Error::SystemProposalsUnavailable(_)
            | sequencer_executor_actor::error::Error::SequencerStartFailed(_)
            | sequencer_executor_actor::error::Error::StoreAndChannelDivergence(_)
            | sequencer_executor_actor::error::Error::StorageInconsistency(_)
            | sequencer_executor_actor::error::Error::InvalidSequencerKey
            | sequencer_executor_actor::error::Error::InvalidGenesisConfig(_)
            | sequencer_executor_actor::error::Error::MissingGenesisConfig(_)
            | sequencer_executor_actor::error::Error::ChannelWithoutBlocks(_)
            | sequencer_executor_actor::error::Error::UnsupportedChannelParams(_)
            | sequencer_executor_actor::error::Error::FundingKeyUnavailable(_)
            | sequencer_executor_actor::error::Error::BlockReconstructionFailed {
                ..
            }
            | sequencer_executor_actor::error::Error::SequencerStakeConfigNotFound) => {
                internal_error(handle_err)
            }
        },
        err @ (SendError::ActorNotRunning(_)
        | SendError::ActorStopped
        | SendError::ActorRestarting(_)
        | SendError::MailboxFull(_)
        | SendError::Timeout(_)) => internal_error(err),
    }
}

fn map_infallible_error<M>(err: SendError<M, Infallible>) -> ErrorObjectOwned {
    internal_error(err)
}

fn internal_error(err: impl std::fmt::Display) -> ErrorObjectOwned {
    ErrorObjectOwned::owned(ErrorCode::InternalError.code(), err.to_string(), None::<()>)
}

fn map_plan_error(err: &PlanError) -> ErrorObjectOwned {
    ErrorObjectOwned::owned(
        ErrorCode::InvalidParams.code(),
        format!("{err:#}"),
        None::<()>,
    )
}

#[cfg(test)]
mod tests {
    use futures::stream::BoxStream;
    use jsonrpsee::rpc_params;
    use sequencer_executor_actor::mock::MockExecutorActor;
    use sequencer_service_rpc::RpcServer as _;

    use super::*;

    const POLL_INTERVAL: u64 = 10;

    impl Service<MockExecutorActor> {
        pub async fn new_mocked_streams(
            executor_ref: ActorRef<MockExecutorActor>,
            gossip: Option<Recipient<Publish>>,
            block_stream: BoxStream<'static, StreamingFinalizedBlockIdResponse>,
            tx_stream: BoxStream<'static, StreamingTransactionResponse>,
            event_stream: BoxStream<'static, StreamingEventsResponse>,
        ) -> Self {
            sequencer_rpc_server_actor_metrics::init();

            let block_sink = SinkHolderActor::spawn(SinkHolderActor::new());
            let tx_sink = SinkHolderActor::spawn(SinkHolderActor::new());
            let event_sink = SinkHolderActor::spawn(SinkHolderActor::new());

            Self::wait_executor_online(
                &executor_ref,
                std::time::Duration::from_secs(POLL_INTERVAL),
            )
            .await;

            let block_streamer =
                StreamerActor::spawn(StreamerActor::new(block_sink.clone(), block_stream));
            let tx_streamer = StreamerActor::spawn(StreamerActor::new(tx_sink.clone(), tx_stream));
            let event_streamer =
                StreamerActor::spawn(StreamerActor::new(event_sink.clone(), event_stream));

            Self {
                executor_ref,
                gossip,
                block_sink,
                tx_sink,
                event_sink,
                _block_streamer: block_streamer,
                _tx_streamer: tx_streamer,
                _event_streamer: event_streamer,
            }
        }
    }

    fn default_mocked_streams() -> (
        BoxStream<'static, StreamingFinalizedBlockIdResponse>,
        BoxStream<'static, StreamingTransactionResponse>,
        BoxStream<'static, StreamingEventsResponse>,
    ) {
        (
            futures::stream::pending().boxed(),
            futures::stream::pending().boxed(),
            futures::stream::pending().boxed(),
        )
    }

    fn make_mock_executor() -> MockExecutorActor {
        let mut executor = MockExecutorActor::new();

        executor
            .expect_handle_get_status()
            .returning(|_, _| ExecutorStatus::Online {
                height: 1,
                is_our_turn: false,
            });

        executor
    }

    #[tokio::test]
    async fn health_fails_once_the_executor_actor_is_stopped() {
        let executor_ref = MockExecutorActor::spawn(make_mock_executor());
        let (block_stream, tx_stream, event_stream) = default_mocked_streams();
        let service = Service::new_mocked_streams(
            executor_ref.clone(),
            None,
            block_stream,
            tx_stream,
            event_stream,
        )
        .await;

        assert!(service.check_health().await.is_ok());

        executor_ref.stop_gracefully().await.expect("stop request");
        executor_ref.wait_for_shutdown().await;
        assert!(
            service.check_health().await.is_err(),
            "a stopped executor means no block production, so health must fail"
        );
    }

    #[tokio::test]
    async fn an_account_transactions_cursor_goes_to_the_executor_and_the_next_one_comes_back() {
        let mut executor = make_mock_executor();
        executor
            .expect_handle_get_account_transactions()
            .withf(|msg, _| {
                msg.cursor
                    == Some(
                        sequencer_executor_actor::protocol::AccountTransactionsCursor {
                            entry: 4,
                            tx: 2,
                        },
                    )
            })
            .returning(|_, _| {
                Ok(Some(
                    sequencer_executor_actor::protocol::AccountTransactionsPage {
                        transactions: Vec::new(),
                        next_cursor: Some(
                            sequencer_executor_actor::protocol::AccountTransactionsCursor {
                                entry: 3,
                                tx: 0,
                            },
                        ),
                    },
                ))
            });
        let (block_stream, tx_stream, event_stream) = default_mocked_streams();
        let service = Service::new_mocked_streams(
            MockExecutorActor::spawn(executor),
            None,
            block_stream,
            tx_stream,
            event_stream,
        )
        .await;

        let page = service
            .get_transactions_by_account(
                AccountId::new([0; 32]),
                Some(AccountTransactionsCursor { entry: 4, tx: 2 }),
                1,
                true,
            )
            .await
            .expect("the page read must succeed");
        assert_eq!(
            page.next_cursor,
            Some(AccountTransactionsCursor { entry: 3, tx: 0 })
        );
    }

    #[tokio::test]
    async fn an_account_summary_carries_what_the_executor_replied() {
        let program = AccountId::new([1; 32]);
        let mut executor = make_mock_executor();
        executor
            .expect_handle_get_account_summary()
            .returning(move |_, _| {
                Ok(Some(sequencer_executor_actor::protocol::AccountSummary {
                    nonce: Nonce(7),
                    balance: Some(5),
                    actor_state_lens: BTreeMap::from([(program, 3)]),
                }))
            });
        let (block_stream, tx_stream, event_stream) = default_mocked_streams();
        let service = Service::new_mocked_streams(
            MockExecutorActor::spawn(executor),
            None,
            block_stream,
            tx_stream,
            event_stream,
        )
        .await;

        let summary = service
            .get_account_summary(AccountId::new([0; 32]), None)
            .await
            .expect("the summary read must succeed");
        assert_eq!(
            summary,
            Some(AccountSummary {
                nonce: Nonce(7),
                balance: Some(5),
                actor_state_lens: BTreeMap::from([(program, 3)]),
            })
        );
    }

    #[tokio::test]
    async fn a_block_of_an_unknown_hash_is_none() {
        // No `GetBlock` expectation: with no id to look up, the executor is not asked again.
        let mut executor = make_mock_executor();
        executor
            .expect_handle_get_block_by_hash()
            .returning(|_, _| Ok(None));
        let (block_stream, tx_stream, event_stream) = default_mocked_streams();
        let service = Service::new_mocked_streams(
            MockExecutorActor::spawn(executor),
            None,
            block_stream,
            tx_stream,
            event_stream,
        )
        .await;

        let block = service
            .get_block_by_hash(HashType([0; 32]))
            .await
            .expect("the hash read must succeed");
        assert!(block.is_none());
    }

    #[test]
    fn a_reserve_below_the_head_fee_gets_the_reprice_code() {
        let below = map_executor_error(SendError::<(), _>::HandlerError(
            sequencer_executor_actor::error::Error::PrivateFeeBelowHead {
                required: 2,
                reserve: 1,
            },
        ));
        assert_eq!(
            below.code(),
            sequencer_service_rpc::PRIVATE_FEE_BELOW_HEAD_ERROR_CODE
        );
        assert!(below.message().contains("below the 2 required"));
    }

    #[tokio::test]
    async fn get_events_fails_on_non_finalized_transaction_if_final_finality_is_requested() {
        let mut executor = make_mock_executor();
        executor
            .expect_handle_get_last_finalized_block_id()
            .returning(|_, _| Ok(Some(10)));
        executor.expect_handle_get_transaction().returning(|_, _| {
            Ok(Some((
                common::test_utils::produce_dummy_empty_transaction(),
                12,
            )))
        });
        let (block_stream, tx_stream, event_stream) = default_mocked_streams();
        let service = Service::new_mocked_streams(
            MockExecutorActor::spawn(executor),
            None,
            block_stream,
            tx_stream,
            event_stream,
        )
        .await;

        let event_records_vec = service
            .get_events(GetEventsFilter {
                from_block: None,
                to_block: None,
                tx_hash: Some(HashType([42; 32])),
                program_account_id: None,
                selector: None,
            })
            .await;
        let ev_records_error = event_records_vec.expect_err("Must error");
        assert_eq!(ev_records_error.code(), ErrorCode::InvalidParams.code());
        assert_eq!(ev_records_error.message(), "transaction not finalized yet");
    }

    #[tokio::test]
    async fn block_finality_stream_filtered_to_the_required_block() {
        let executor = make_mock_executor();

        let block_stream = async_stream::stream! {
            for i in 0..10 {
                yield StreamingFinalizedBlockIdResponse {
                        block_id: Some(i),
                        error: None,
                    };
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
        }
        .chain(futures::stream::pending())
        .boxed();

        let (_, tx_stream, event_stream) = default_mocked_streams();
        let service = Service::new_mocked_streams(
            MockExecutorActor::spawn(executor),
            None,
            block_stream,
            tx_stream,
            event_stream,
        )
        .await;

        let module = service.into_rpc();

        let mut sub = module
            .subscribe_unbounded(
                "subscribeToBlocksFinality",
                rpc_params![BlockFinalitySubscriptionFilter { after: Some(6) }],
            )
            .await
            .expect("subscription should be accepted");

        for expected in 7..10 {
            let (item, _sub_id) = tokio::time::timeout(
                std::time::Duration::from_secs(20),
                sub.next::<StreamingFinalizedBlockIdResponse>(),
            )
            .await
            .expect("timed out waiting for item")
            .expect("stream ended")
            .expect("deserialization failed");

            assert_eq!(item.block_id, Some(expected));
            assert!(item.error.is_none());
        }
    }
}
