use std::collections::{BTreeMap, BTreeSet, HashSet};

use anyhow::anyhow;
use chain_state::{DepositFinality, L1Deposit, note_key};
use common::transaction::LeeTransaction;
use kameo::{
    actor::ActorRef,
    message::{Context, Message},
};
use sequencer_bedrock_actor::{
    BedrockActorTrait,
    protocol::{ChannelId, GetChannelNotes},
};
use sequencer_bridge::{DepositOpId, deposit_minted, mints_to_restricted_account};
use sequencer_channel_signing_actor::{ChannelSigningActor, protocol as channel_signing};
use sequencer_storage_actor::{
    protocol::{Delete, Get, Store, WriteBatch},
    utils::Pages,
};
use sharding_pool_actor::ShardingPoolActor;
use tracing::{info, warn};

use crate::{
    BridgeActorTrait, Result,
    error::Error,
    mints::deposit_mint,
    protocol::{
        Candidate, ChainMoved, DepositInfo, FinalDeposits, L1Events, NoteId, PinFailed, Pins,
        ProposeTxs, Published, WithdrawInfo,
    },
    storage::{
        BridgeStorage, FinalMintWrites, L1EventWrites, PendingDepositEventRecord,
        PendingWithdrawalRecord, PublishWrites, WithdrawalReconciliationKey,
    },
};

#[cfg(test)]
mod tests;

/// How many deposit records one read takes when loading them.
const RECORDS_PAGE: usize = 64;

pub struct BridgeActor<S: BridgeStorage, B: BedrockActorTrait> {
    channel_id: ChannelId,
    storage_ref: ActorRef<S>,
    bedrock_pool_ref: ActorRef<ShardingPoolActor<B, ChannelId>>,
    channel_signer_ref: ActorRef<ChannelSigningActor>,
    /// Final deposits whose mints are not final yet, by op id, as the store holds them.
    recorded: BTreeMap<DepositOpId, PendingDepositEventRecord>,
    /// Deposits seen on L1 before finality, minted in a block pinned on their notes. In memory
    /// only: after a restart they mint once final.
    observed: Vec<Observed>,
}

/// A deposit seen on L1 before finality.
struct Observed {
    deposit: DepositInfo,
    /// Whether a block pinned on its notes did not go out pinned, so it waits for finality.
    pin_failed: bool,
}

impl<S: BridgeStorage, B: BedrockActorTrait> BridgeActor<S, B> {
    /// Restores the deposit records the store holds.
    pub async fn new(
        channel_id: ChannelId,
        storage_ref: ActorRef<S>,
        bedrock_pool_ref: ActorRef<ShardingPoolActor<B, ChannelId>>,
        channel_signer_ref: ActorRef<ChannelSigningActor>,
    ) -> Result<Self> {
        let mut recorded = BTreeMap::new();
        let mut pages =
            Pages::<_, PendingDepositEventRecord>::new(&storage_ref, None, None, RECORDS_PAGE);
        while let Some(page) = pages.next().await? {
            recorded.extend(page);
        }

        Ok(Self {
            channel_id,
            storage_ref,
            bedrock_pool_ref,
            channel_signer_ref,
            recorded,
            observed: Vec::new(),
        })
    }

    /// Tells the channel signer of `deposits`, and holds those not held or recorded yet.
    async fn observe(&mut self, deposits: &[DepositInfo]) {
        if deposits.is_empty() {
            return;
        }
        let message = channel_signing::ObservedDeposits(
            deposits
                .iter()
                .map(|deposit| channel_signing::ObservedDeposit {
                    op_id: deposit.op_id,
                    notes: deposit.notes.to_vec(),
                })
                .collect(),
        );
        if let Err(err) = self.channel_signer_ref.tell(message).await {
            warn!(
                error = format_args!("{:#}", anyhow!(err)),
                "Failed to tell the channel-signing actor of observed deposits"
            );
        }
        for deposit in deposits {
            if !self.recorded.contains_key(&deposit.op_id)
                && self
                    .observed
                    .iter()
                    .all(|observed| observed.deposit.op_id != deposit.op_id)
            {
                self.observed.push(Observed {
                    deposit: deposit.clone(),
                    pin_failed: false,
                });
            }
        }
    }

    /// Adds to `writes` the settling of the intents `withdrawals` report, returning the released
    /// notes no intent is held for.
    async fn settle_withdrawals(
        &self,
        withdrawals: &[WithdrawInfo],
        writes: &mut L1EventWrites,
    ) -> Result<Vec<WithdrawalReconciliationKey>> {
        // A released note identifies its withdrawal outright: the chain releases a note once, so
        // a repeat is a re-delivery, not a second withdrawal.
        let released: BTreeSet<WithdrawalReconciliationKey> = withdrawals
            .iter()
            .flat_map(|withdrawal| withdrawal.op.inputs.iter().map(reconciliation_key))
            .collect();
        let mut unmatched = Vec::new();
        for key in released {
            let intent = self
                .storage_ref
                .ask(Get::<PendingWithdrawalRecord>::new(key))
                .await?;
            if intent.is_some() {
                writes.withdrawal_deletes.push(Delete::new(key));
            } else {
                unmatched.push(key);
            }
        }
        Ok(unmatched)
    }

    /// Drops the records of the deposits minted on `final_state`, returning their op ids.
    async fn drop_final_records(
        &mut self,
        final_state: &lee::V03State,
    ) -> Result<Vec<DepositOpId>> {
        let minted: Vec<DepositOpId> = self
            .recorded
            .keys()
            .copied()
            .filter(|op_id| deposit_minted(final_state, *op_id))
            .collect();
        if minted.is_empty() {
            return Ok(minted);
        }
        let writes = FinalMintWrites {
            deposit_deletes: minted.iter().map(|op_id| Delete::new(*op_id)).collect(),
        };
        self.storage_ref.ask(WriteBatch(writes)).await?;
        for op_id in &minted {
            self.recorded.remove(op_id);
        }
        Ok(minted)
    }

    /// Forgets the observed deposits a reorg dropped: those unminted on `head_state` with a note
    /// off the channel's L1 branch.
    async fn forget_dropped(&mut self, head_state: &lee::V03State) {
        if self.observed.is_empty() {
            return;
        }
        let channel_notes = match self.channel_notes().await {
            Ok(notes) => notes,
            Err(err) => {
                warn!(
                    error = format_args!("{err:#}"),
                    "Keeping observed deposits this update"
                );
                return;
            }
        };
        self.observed.retain(|observed| {
            deposit_minted(head_state, observed.deposit.op_id)
                || observed
                    .deposit
                    .notes
                    .iter()
                    .all(|note| channel_notes.contains(&note.note_id))
        });
    }

    /// Mints of the observed deposits a block on `state` may pin: not pinned in vain before, not
    /// recorded as final, unminted on `state`, and with every note on the channel's L1 branch.
    async fn pinnable(&self, state: &lee::V03State) -> Vec<Candidate> {
        let unminted: Vec<&DepositInfo> = self
            .observed
            .iter()
            .filter(|observed| {
                !observed.pin_failed
                    && !observed.deposit.notes.is_empty()
                    && !self.recorded.contains_key(&observed.deposit.op_id)
                    && !deposit_minted(state, observed.deposit.op_id)
            })
            .map(|observed| &observed.deposit)
            .collect();
        if unminted.is_empty() {
            return Vec::new();
        }
        let channel_notes = match self.channel_notes().await {
            Ok(notes) => notes,
            Err(err) => {
                warn!(
                    error = format_args!("{err:#}"),
                    "Pinning no deposits this turn"
                );
                return Vec::new();
            }
        };

        unminted
            .into_iter()
            .filter(|deposit| {
                deposit
                    .notes
                    .iter()
                    .all(|note| channel_notes.contains(&note.note_id))
            })
            .filter_map(|deposit| {
                Some(Candidate {
                    tx: mint(deposit.op_id, deposit_mint(deposit))?,
                    pin: deposit.notes.iter().map(|note| note.note_id).collect(),
                })
            })
            .collect()
    }

    /// The channel's notes on the current L1 branch.
    async fn channel_notes(&self) -> anyhow::Result<HashSet<NoteId>> {
        self.bedrock_pool_ref
            .ask(GetChannelNotes {
                channel_id: self.channel_id,
            })
            .await
            .map_err(|err| anyhow!(err))
    }

    /// Tells the channel signer which deposits final blocks mint, so it stops holding their
    /// notes.
    async fn tell_final_mints(&self, op_ids: Vec<DepositOpId>) {
        if op_ids.is_empty() {
            return;
        }
        if let Err(err) = self
            .channel_signer_ref
            .tell(channel_signing::FinalMints(op_ids))
            .await
        {
            warn!(
                error = format_args!("{:#}", anyhow!(err)),
                "Failed to tell the channel-signing actor of final mints"
            );
        }
    }
}

impl<S: BridgeStorage, B: BedrockActorTrait> BridgeActorTrait for BridgeActor<S, B> {}

impl<S: BridgeStorage, B: BedrockActorTrait> kameo::Actor for BridgeActor<S, B> {
    type Args = Self;
    type Error = Error;

    async fn on_start(args: Self::Args, _actor_ref: ActorRef<Self>) -> Result<Self> {
        Ok(args)
    }
}

impl<S: BridgeStorage, B: BedrockActorTrait> Message<L1Events> for BridgeActor<S, B> {
    type Reply = Result<Vec<L1Deposit>>;

    async fn handle(
        &mut self,
        L1Events {
            final_deposits,
            non_final_deposits,
            final_withdrawals,
        }: L1Events,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.observe(&non_final_deposits).await;
        // A final deposit mints from its record from here on.
        self.observed.retain(|held| {
            final_deposits
                .iter()
                .all(|(_, deposit)| deposit.op_id != held.deposit.op_id)
        });

        // Zone SDK may deliver a deposit again, which is recorded once.
        let mut new_records = BTreeMap::new();
        for (at, deposit) in &final_deposits {
            if !self.recorded.contains_key(&deposit.op_id) {
                new_records
                    .entry(deposit.op_id)
                    .or_insert_with(|| PendingDepositEventRecord::of(*at, deposit));
            }
        }
        let mut writes = L1EventWrites {
            deposit_stores: new_records
                .values()
                .map(|record| Store::new(record.deposit_op_id, record.clone()))
                .collect(),
            withdrawal_deletes: Vec::new(),
        };
        let unmatched = self
            .settle_withdrawals(&final_withdrawals, &mut writes)
            .await?;
        if !writes.is_empty() {
            self.storage_ref.ask(WriteBatch(writes)).await?;
        }
        log_recorded_deposits(new_records.len());
        log_unmatched_withdrawals(&unmatched);
        self.recorded.extend(new_records);

        Ok(final_deposits
            .iter()
            .map(|(at, deposit)| (deposit, DepositFinality::Final { at: *at }))
            .chain(
                non_final_deposits
                    .iter()
                    .map(|deposit| (deposit, DepositFinality::NotFinal)),
            )
            .filter_map(|(deposit, finality)| {
                Some(L1Deposit {
                    op_id: deposit.op_id,
                    mint: mint(deposit.op_id, deposit_mint(deposit))?.hash(),
                    notes: deposit
                        .notes
                        .iter()
                        .map(|note| note_key(&note.note_id))
                        .collect(),
                    finality,
                })
            })
            .collect())
    }
}

impl<S: BridgeStorage, B: BedrockActorTrait> Message<ChainMoved> for BridgeActor<S, B> {
    type Reply = Result<HashSet<DepositOpId>>;

    async fn handle(
        &mut self,
        ChainMoved {
            final_state,
            head_state,
        }: ChainMoved,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let mut final_mints = self.drop_final_records(&final_state).await?;
        self.observed.retain(|observed| {
            let minted = deposit_minted(&final_state, observed.deposit.op_id);
            if minted && !final_mints.contains(&observed.deposit.op_id) {
                final_mints.push(observed.deposit.op_id);
            }
            !minted
        });
        self.tell_final_mints(final_mints).await;
        self.forget_dropped(&head_state).await;

        Ok(self
            .observed
            .iter()
            .map(|observed| observed.deposit.op_id)
            .collect())
    }
}

impl<S: BridgeStorage, B: BedrockActorTrait> Message<ProposeTxs> for BridgeActor<S, B> {
    type Reply = Vec<Candidate>;

    async fn handle(
        &mut self,
        ProposeTxs { state, pins }: ProposeTxs,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        // Reverting a block reverts its receipts too, so a deposit whose mint was orphaned is
        // proposed again.
        let mut candidates: Vec<Candidate> = self
            .recorded
            .values()
            .filter(|record| !deposit_minted(&state, record.deposit_op_id))
            .filter_map(|record| mint(record.deposit_op_id, record.mint()))
            .map(|tx| Candidate {
                tx,
                pin: Vec::new(),
            })
            .collect();
        if pins == Pins::Allowed {
            candidates.extend(self.pinnable(&state).await);
        }
        // A mint to a restricted account can never settle.
        candidates.retain(|candidate| !mints_to_restricted_account(&candidate.tx));
        candidates
    }
}

impl<S: BridgeStorage, B: BedrockActorTrait> Message<PinFailed> for BridgeActor<S, B> {
    type Reply = ();

    async fn handle(
        &mut self,
        PinFailed { notes }: PinFailed,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        for observed in &mut self.observed {
            if observed
                .deposit
                .notes
                .iter()
                .any(|note| notes.contains(&note.note_id))
            {
                observed.pin_failed = true;
            }
        }
    }
}

impl<S: BridgeStorage, B: BedrockActorTrait> Message<Published> for BridgeActor<S, B> {
    type Reply = ();

    async fn handle(
        &mut self,
        Published { released_notes }: Published,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        if released_notes.is_empty() {
            return;
        }
        let writes = PublishWrites {
            withdrawal_stores: released_notes
                .iter()
                .map(|note| Store::new(reconciliation_key(note), PendingWithdrawalRecord))
                .collect(),
        };
        if let Err(err) = self.storage_ref.ask(WriteBatch(writes)).await {
            warn!(
                error = format_args!("{:#}", anyhow!(err)),
                "Failed to store withdraw intents, their Bedrock events will be reported unmatched"
            );
        }
    }
}

impl<S: BridgeStorage, B: BedrockActorTrait> Message<FinalDeposits> for BridgeActor<S, B> {
    type Reply = Vec<L1Deposit>;

    async fn handle(
        &mut self,
        FinalDeposits { final_state }: FinalDeposits,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.recorded
            .values()
            .filter(|record| !deposit_minted(&final_state, record.deposit_op_id))
            .filter_map(|record| {
                Some(L1Deposit {
                    op_id: record.deposit_op_id,
                    mint: mint(record.deposit_op_id, record.mint())?.hash(),
                    notes: Vec::new(),
                    finality: DepositFinality::Final { at: record.at },
                })
            })
            .collect()
    }
}

/// The mint of the deposit `op_id`, `None` when it does not build.
fn mint(op_id: DepositOpId, built: anyhow::Result<LeeTransaction>) -> Option<LeeTransaction> {
    built
        .map_err(|err| {
            warn!(
                deposit = %hex::encode(op_id),
                error = format_args!("{err:#}"),
                "Skipping deposit whose mint does not build"
            );
        })
        .ok()
}

/// The reconciliation identity of one released channel note.
///
/// A `ChannelWithdrawOp` releases notes the channel already owns and carries only their ids: the
/// recipient key and value live in the note itself, which neither the op nor the Bedrock Withdraw
/// event reports. The note id is therefore the one handle both sides share, and it is unique: a
/// note is spent once.
fn reconciliation_key(note_id: &NoteId) -> WithdrawalReconciliationKey {
    WithdrawalReconciliationKey {
        released_note_id: note_key(note_id),
    }
}

fn log_recorded_deposits(recorded: usize) {
    if recorded > 0 {
        info!(
            deposits = recorded,
            "Recorded Bedrock Deposit events, their mints are proposed on our next turn"
        );
    }
}

fn log_unmatched_withdrawals(unmatched: &[WithdrawalReconciliationKey]) {
    for withdrawal in unmatched {
        warn!(
            note_id = %hex::encode(withdrawal.released_note_id),
            "Unexpected Bedrock Withdraw event releasing a channel note this node published no withdrawal for"
        );
    }
}
