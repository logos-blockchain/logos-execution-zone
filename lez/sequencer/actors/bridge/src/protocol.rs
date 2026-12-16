use common::transaction::LeeTransaction;
pub use sequencer_bedrock_actor::protocol::{DepositInfo, L1Order, NoteId, WithdrawInfo};

/// The L1 events of one channel update. Answers with each deposit and the mint it backs, once
/// the events are stored.
pub struct L1Events {
    /// Each with its position on final L1.
    pub final_deposits: Vec<(L1Order, DepositInfo)>,
    pub non_final_deposits: Vec<DepositInfo>,
    pub final_withdrawals: Vec<WithdrawInfo>,
}

/// The chain moved to these final and head states. Answers with the op ids of the deposits seen
/// before finality that are still on L1, or already minted on the head.
pub struct ChainMoved {
    pub final_state: lee::V03State,
    pub head_state: lee::V03State,
}

/// The mints a block built on `state` may carry.
pub struct ProposeTxs {
    pub state: lee::V03State,
    pub pins: Pins,
}

/// Whether a block may carry mints that need a pin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pins {
    /// The block can go out pinned on the notes of deposits not final yet, so it may mint them.
    Allowed,
    /// The block goes out without a pin, for example because pinning failed, so it mints only
    /// final deposits.
    None,
}

/// A mint a block may carry.
#[derive(Clone, Debug)]
pub struct Candidate {
    pub tx: LeeTransaction,
    /// The channel notes the block must pin to carry it, empty for a final deposit.
    pub pin: Vec<NoteId>,
}

/// A block pinned on these notes did not go out pinned, so their deposits wait for finality.
pub struct PinFailed {
    pub notes: Vec<NoteId>,
}

/// A block releasing these channel notes was published, so a Bedrock withdraw event is due for
/// each.
pub struct Published {
    pub released_notes: Vec<NoteId>,
}

/// The final deposits whose mints are not on `final_state`.
pub struct FinalDeposits {
    pub final_state: lee::V03State,
}
