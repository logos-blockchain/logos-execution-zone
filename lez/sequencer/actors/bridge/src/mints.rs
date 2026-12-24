//! The mints the bridge builds.

use anyhow::Context as _;
use common::transaction::LeeTransaction;
use logos_blockchain_zone_sdk::sequencer::DepositInfo;
use sequencer_bridge::DepositOpId;

/// The mint of `deposit`, the one transaction every node accepts for it.
pub fn deposit_mint(deposit: &DepositInfo) -> anyhow::Result<LeeTransaction> {
    let metadata: Vec<u8> = deposit.metadata.clone().into();
    build_mint(deposit.op_id, deposit.amount, &metadata)
}

/// The mint of the deposit `op_id` of `amount` with `metadata`.
pub fn build_mint(
    op_id: DepositOpId,
    amount: u64,
    metadata: &[u8],
) -> anyhow::Result<LeeTransaction> {
    Ok(LeeTransaction::Public(
        sequencer_bridge::deposit_mint(op_id, amount, metadata)
            .context("Failed to build the bridge deposit mint")?,
    ))
}
