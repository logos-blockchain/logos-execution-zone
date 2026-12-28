pub use sequencer_stake_core::SequencerStakeConfig;
use sequencer_stake_core::{
    SequencerKey,
    ed25519_dalek::{Signature, VerifyingKey},
};

/// An invalid inscription and the key that wrote it.
#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    borsh::BorshSerialize,
    borsh::BorshDeserialize,
)]
pub struct Offence {
    pub offender: SequencerKey,
    /// The inscription's `MsgId`.
    pub inscription: [u8; 32],
}

/// What a slashable inscription did wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// Its payload does not decode as a block.
    NotABlock,
    /// Its block is malformed, or chains on the final tip and does not apply.
    InvalidBlock,
    /// Its block does not follow the final tip: a wrong id or parent hash.
    MisplacedBlock,
}

/// One finalized inscription that is not a valid block.
#[derive(Debug, PartialEq, Eq)]
pub struct ReportedOffence {
    /// Ed25519 public key bytes, not yet checked for validity.
    pub signer: [u8; 32],
    pub inscription: [u8; 32],
    pub fault: Fault,
}

/// Offences the follow path saw; await it before the checkpoint moves past them.
pub struct Report {
    pub offences: Vec<ReportedOffence>,
}

/// Slash transactions for a block built on `config`.
pub struct Propose {
    pub config: SequencerStakeConfig,
}

/// The committee arrivals are screened against, as the chain now holds it.
/// Sent from the follow path, which moves whether or not this node produces.
pub struct SetCommittee(pub SequencerStakeConfig);

/// One sequencer's signature over an offence, gossiped for peers to collect.
#[derive(Clone, Debug, PartialEq, Eq, borsh::BorshSerialize, borsh::BorshDeserialize)]
pub struct Approval {
    pub offence: Offence,
    pub signer: SequencerKey,
    /// The offender's stake the signature binds, for as long as that stake is held.
    pub serial: u64,
    pub signature: [u8; 64],
}

impl Approval {
    /// Whether the signature is `signer`'s over exactly what `Slash` verifies.
    #[must_use]
    pub fn verify(&self, channel_id: [u8; 32], salt: [u8; 32]) -> bool {
        let message = sequencer_stake_core::slash_approval_message(
            channel_id,
            salt,
            self.offence.offender,
            self.serial,
            self.offence.inscription,
        );
        let Ok(key) = VerifyingKey::from_bytes(&self.signer.to_bytes()) else {
            return false;
        };

        key.verify_strict(&message, &Signature::from_bytes(&self.signature))
            .is_ok()
    }
}

/// Where this node publishes its own approvals; unset until gossip is up.
pub struct SetApprovalPublisher(pub tokio::sync::mpsc::Sender<Approval>);
