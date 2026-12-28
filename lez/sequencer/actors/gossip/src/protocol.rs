//! Messages the gossip actor accepts.

use common::transaction::LeeTransaction;

/// Ed25519 public keys of currently connected, identified peers.
pub struct GetConnectedPeers;

/// Publish what this node accepted to the gossip mesh.
pub enum Publish {
    /// A locally-submitted transaction.
    Transaction(Box<LeeTransaction>),
    /// A committee member's approval of a `system_upgrader` change.
    SystemApproval(system_upgrader_core::SignedApproval),
}

/// Publish one of this node's own channel-config messages to the mesh.
#[cfg(feature = "actor")]
pub struct PublishConfig(pub sequencer_channel_signing_actor::protocol::Wire);

/// Warn and rediscover peers if none shares this node's channel, and refresh the peer metrics; sent
/// periodically by the scheduler.
#[derive(Copy, Clone)]
pub struct CheckPeers;
