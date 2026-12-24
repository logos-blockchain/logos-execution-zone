use chain_state::L1Order;
use common::{HashType, transaction::LeeTransaction};
use logos_blockchain_zone_sdk::sequencer::DepositInfo;

pub use self::v1::PendingDepositEventRecord;
use crate::mints::build_mint;

pub mod v1;

impl PendingDepositEventRecord {
    /// The record of `deposit`, final on L1 at `at`.
    #[must_use]
    pub fn of(at: L1Order, deposit: &DepositInfo) -> Self {
        Self {
            deposit_op_id: deposit.op_id,
            source_tx_hash: HashType(deposit.tx_hash.0),
            amount: deposit.amount,
            metadata: deposit.metadata.clone().into(),
            at,
        }
    }

    /// The mint of this deposit, the one transaction every node accepts for it.
    pub fn mint(&self) -> anyhow::Result<LeeTransaction> {
        build_mint(self.deposit_op_id, self.amount, &self.metadata)
    }
}
