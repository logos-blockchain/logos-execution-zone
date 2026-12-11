use std::convert::Infallible;

use common::{HashType, transaction::LeeTransaction};
use kameo::{
    Actor,
    actor::{ActorRef, WeakActorRef},
    message::{Context, Message},
};
use libp2p::{PeerId, gossipsub};
use system_upgrader_core::SignedApproval;
use tracing::Instrument as _;

use super::{GossipActor, IngestSubmit, IngestVerdict, SystemApprovalSubmit};

/// Submits gossiped transactions and approvals to the node one at a time, in arrival order, so
/// the swarm loop never waits on the node.
pub struct AdmissionActor {
    submit: IngestSubmit,
    submit_system_approval: SystemApprovalSubmit,
    gossip: WeakActorRef<GossipActor>,
}

impl AdmissionActor {
    pub const fn new(
        submit: IngestSubmit,
        submit_system_approval: SystemApprovalSubmit,
        gossip: WeakActorRef<GossipActor>,
    ) -> Self {
        Self {
            submit,
            submit_system_approval,
            gossip,
        }
    }
}

/// A gossiped message that passed validation, with the trace span of its arrival.
pub enum Admission {
    Transaction {
        source: PeerId,
        message_id: gossipsub::MessageId,
        tx: Box<LeeTransaction>,
        span: tracing::Span,
    },
    SystemApproval {
        signed: SignedApproval,
        span: tracing::Span,
    },
}

/// The node's verdict on a gossiped transaction, returned to the gossip actor.
pub struct AdmissionVerdict {
    pub source: PeerId,
    pub message_id: gossipsub::MessageId,
    pub hash: HashType,
    pub verdict: IngestVerdict,
}

impl Actor for AdmissionActor {
    type Args = Self;
    type Error = Infallible;

    async fn on_start(args: Self::Args, _actor_ref: ActorRef<Self>) -> Result<Self, Infallible> {
        Ok(args)
    }
}

impl Message<Admission> for AdmissionActor {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: Admission,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        match msg {
            Admission::Transaction {
                source,
                message_id,
                tx,
                span,
            } => {
                let hash = tx.hash();
                let verdict = async {
                    let verdict = (self.submit)(*tx).await;
                    match &verdict {
                        IngestVerdict::Admitted => {}
                        IngestVerdict::Refused(reason) | IngestVerdict::AlreadySeen(reason) => {
                            tracing::debug!(tx_hash = %hash, %reason, "Not admitting gossiped tx");
                        }
                        IngestVerdict::Invalid(reason) => {
                            tracing::debug!(
                                tx_hash = %hash,
                                %source,
                                %reason,
                                "Rejecting gossiped tx"
                            );
                        }
                    }
                    verdict
                }
                .instrument(span)
                .await;
                if let Some(gossip) = self.gossip.upgrade() {
                    _ = gossip
                        .tell(AdmissionVerdict {
                            source,
                            message_id,
                            hash,
                            verdict,
                        })
                        .send()
                        .await;
                }
            }
            Admission::SystemApproval { signed, span } => {
                // The pool's verdict (e.g. expired at this head) doesn't affect the mesh.
                async {
                    if let Err(err) = (self.submit_system_approval)(signed).await {
                        tracing::debug!(
                            error = format_args!("{err:#}"),
                            "The approval pool refused a gossiped approval"
                        );
                    }
                }
                .instrument(span)
                .await;
            }
        }
    }
}
