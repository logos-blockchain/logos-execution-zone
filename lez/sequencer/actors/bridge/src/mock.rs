#![expect(
    clippy::struct_field_names,
    reason = "`handle*` prefix is used for convenience with `Message` trait"
)]

use std::collections::HashSet;

use chain_state::L1Deposit;
use kameo::{
    Actor,
    actor::ActorRef,
    message::{Context, Message},
};
pub use sequencer_actors_common::mock::Checkpoint;
use sequencer_bridge::DepositOpId;

use crate::{
    BridgeActorTrait, Result,
    error::Error,
    protocol::{Candidate, ChainMoved, FinalDeposits, L1Events, PinFailed, ProposeTxs, Published},
};

mockall::mock! {
    pub BridgeActor {
        pub fn handle_l1_events(
            &mut self,
            msg: L1Events,
            ctx: &mut Context<Self, Result<Vec<L1Deposit>>>
        ) -> Result<Vec<L1Deposit>>;

        pub fn handle_chain_moved(
            &mut self,
            msg: ChainMoved,
            ctx: &mut Context<Self, Result<HashSet<DepositOpId>>>
        ) -> Result<HashSet<DepositOpId>>;

        pub fn handle_propose_txs(
            &mut self,
            msg: ProposeTxs,
            ctx: &mut Context<Self, Vec<Candidate>>
        ) -> Vec<Candidate>;

        pub fn handle_pin_failed(
            &mut self,
            msg: PinFailed,
            ctx: &mut Context<Self, ()>
        );

        pub fn handle_published(
            &mut self,
            msg: Published,
            ctx: &mut Context<Self, ()>
        );

        pub fn handle_final_deposits(
            &mut self,
            msg: FinalDeposits,
            ctx: &mut Context<Self, Vec<L1Deposit>>
        ) -> Vec<L1Deposit>;
    }
}

impl MockBridgeActor {
    /// Answers every message as a bridge with no deposits would: no deposits, no mints, and
    /// nothing kept.
    ///
    /// Mockall uses the first expectation that matches, so expectations set before this call
    /// take precedence.
    #[must_use]
    pub fn with_no_deposits(mut self) -> Self {
        self.expect_handle_l1_events()
            .returning(|_msg, _ctx| Ok(Vec::new()));
        self.expect_handle_chain_moved()
            .returning(|_msg, _ctx| Ok(HashSet::new()));
        self.expect_handle_propose_txs()
            .returning(|_msg, _ctx| Vec::new());
        self.expect_handle_pin_failed().returning(|_msg, _ctx| ());
        self.expect_handle_published().returning(|_msg, _ctx| ());
        self.expect_handle_final_deposits()
            .returning(|_msg, _ctx| Vec::new());
        self
    }
}

impl BridgeActorTrait for MockBridgeActor {}

impl Actor for MockBridgeActor {
    type Args = Self;
    type Error = Error;

    async fn on_start(args: Self::Args, _actor_ref: ActorRef<Self>) -> Result<Self> {
        Ok(args)
    }
}

impl Message<Checkpoint> for MockBridgeActor {
    type Reply = ();

    async fn handle(
        &mut self,
        _msg: Checkpoint,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.checkpoint();
    }
}

impl Message<L1Events> for MockBridgeActor {
    type Reply = Result<Vec<L1Deposit>>;

    async fn handle(&mut self, msg: L1Events, ctx: &mut Context<Self, Self::Reply>) -> Self::Reply {
        self.handle_l1_events(msg, ctx)
    }
}

impl Message<ChainMoved> for MockBridgeActor {
    type Reply = Result<HashSet<DepositOpId>>;

    async fn handle(
        &mut self,
        msg: ChainMoved,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.handle_chain_moved(msg, ctx)
    }
}

impl Message<ProposeTxs> for MockBridgeActor {
    type Reply = Vec<Candidate>;

    async fn handle(
        &mut self,
        msg: ProposeTxs,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.handle_propose_txs(msg, ctx)
    }
}

impl Message<PinFailed> for MockBridgeActor {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: PinFailed,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.handle_pin_failed(msg, ctx);
    }
}

impl Message<Published> for MockBridgeActor {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: Published,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.handle_published(msg, ctx);
    }
}

impl Message<FinalDeposits> for MockBridgeActor {
    type Reply = Vec<L1Deposit>;

    async fn handle(
        &mut self,
        msg: FinalDeposits,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.handle_final_deposits(msg, ctx)
    }
}
