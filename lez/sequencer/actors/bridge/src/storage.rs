//! What the bridge keeps in the store: final deposits waiting for their mints to finalize, and
//! withdrawals waiting for their Bedrock events.

use kameo::message::Message;
use sequencer_storage_actor::{
    Result, Schema, StoredType, Stores, Writes,
    protocol::{Delete, Store, WriteBatch},
};
use trait_set::trait_set;

pub use self::{
    pending_deposit_event::PendingDepositEventRecord,
    pending_withdrawal::{PendingWithdrawalRecord, WithdrawalReconciliationKey},
};

pub mod pending_deposit_event;
pub mod pending_withdrawal;

/// Every type the bridge stores.
pub const SCHEMA: Schema = Schema::new(&[
    StoredType::of::<PendingDepositEventRecord>(),
    StoredType::of::<PendingWithdrawalRecord>(),
]);

trait_set! {
    /// A storage actor keeping everything the bridge stores.
    pub trait BridgeStorage = Stores<PendingDepositEventRecord>
        + Stores<PendingWithdrawalRecord>
        + Message<WriteBatch<L1EventWrites>, Reply = Result<()>>
        + Message<WriteBatch<FinalMintWrites>, Reply = Result<()>>
        + Message<WriteBatch<PublishWrites>, Reply = Result<()>>;
}

/// The records of new final deposits, and the deletes of the withdraw intents their Bedrock
/// events settle.
#[derive(Writes)]
pub struct L1EventWrites {
    pub deposit_stores: Vec<Store<PendingDepositEventRecord>>,
    pub withdrawal_deletes: Vec<Delete<PendingWithdrawalRecord>>,
}

impl L1EventWrites {
    /// Whether nothing is written.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.deposit_stores.is_empty() && self.withdrawal_deletes.is_empty()
    }
}

/// The deletes of the deposit records whose mints are final.
#[derive(Writes)]
pub struct FinalMintWrites {
    pub deposit_deletes: Vec<Delete<PendingDepositEventRecord>>,
}

/// The withdraw intents of the notes a published block releases.
#[derive(Writes)]
pub struct PublishWrites {
    pub withdrawal_stores: Vec<Store<PendingWithdrawalRecord>>,
}

#[cfg(test)]
mod tests {
    #[test]
    fn every_stored_type_has_a_layout_test() {
        sequencer_storage_actor::assert_every_layout_tested!(super::SCHEMA);
    }
}
