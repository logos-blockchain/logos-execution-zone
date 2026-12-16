use std::collections::HashSet;

use chain_state::L1Deposit;
use kameo::{Actor, message::Message};
use sequencer_bridge::DepositOpId;

use crate::{
    Result,
    error::Error,
    protocol::{Candidate, ChainMoved, FinalDeposits, L1Events, PinFailed, ProposeTxs, Published},
};

pub trait BridgeActorTrait:
    Actor<Error = Error>
    + Message<L1Events, Reply = Result<Vec<L1Deposit>>>
    + Message<ChainMoved, Reply = Result<HashSet<DepositOpId>>>
    + Message<ProposeTxs, Reply = Vec<Candidate>>
    + Message<PinFailed, Reply = ()>
    + Message<Published, Reply = ()>
    + Message<FinalDeposits, Reply = Vec<L1Deposit>>
{
}
