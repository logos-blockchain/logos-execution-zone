//! Bridge operations the sequencer builds itself.

use std::collections::BTreeMap;

use borsh::BorshDeserialize as _;
use bridge_core::{BridgeAmount, DepositMetadata};
use lee::{
    AccountId, Actor, Authority, PublicAccountEvidence, PublicTransaction,
    public_transaction::Message,
};

/// The mint of the L1 deposit `op_id` carrying `metadata`, the one transaction every node accepts
/// for it.
pub fn deposit_mint(
    op_id: [u8; 32],
    amount: BridgeAmount,
    metadata: &[u8],
) -> anyhow::Result<PublicTransaction> {
    let metadata = DepositMetadata::try_from_slice(metadata)?;
    Ok(deposit_tx(op_id, metadata.recipient.evidence(), amount)?)
}

/// A bridge `Deposit` of `amount` under `op_id`, crediting the public account `recipient` names.
///
/// # Errors
///
/// Returns an error when the deposit message fails to serialize, or `recipient` names no account.
pub fn deposit_tx(
    op_id: [u8; 32],
    recipient: &PublicAccountEvidence,
    amount: BridgeAmount,
) -> Result<PublicTransaction, lee::error::LeeError> {
    let receipt = receipt_actor(op_id);
    let recipient_id = recipient.account_id().ok_or_else(|| {
        lee::error::LeeError::InvalidInput(
            "the deposit recipient's evidence names no account".into(),
        )
    })?;
    let message = Message {
        admission_evidence: [
            PublicAccountEvidence::Pda {
                program: programs::bridge_account_id(),
                seed: bridge_core::deposit_receipt_seed(op_id),
            },
            recipient.clone(),
        ]
        .into_iter()
        .collect(),
        ..Message::try_new(
            receipt,
            deposit_actors(receipt, recipient_id),
            BTreeMap::new(),
            bridge_core::Message::Deposit {
                l1_deposit_op_id: op_id,
                recipient_id,
                amount,
            },
        )?
    };
    let witness_set = lee::public_transaction::WitnessSet::from_raw_parts(Vec::new());

    Ok(PublicTransaction::new(message, witness_set))
}

/// The deposit-receipt actor a `Deposit` for `op_id` is addressed to.
fn receipt_actor(op_id: [u8; 32]) -> Actor {
    let bridge_program_id = programs::bridge_account_id();
    Actor::new(
        bridge_core::deposit_receipt_account_id(bridge_program_id, op_id),
        bridge_program_id,
    )
}

/// The receipt, then the bridge custody and the recipient the deposit's transfer moves balance
/// between.
fn deposit_actors(receipt: Actor, recipient_id: AccountId) -> Vec<(Actor, Authority)> {
    vec![
        (receipt, Authority::None),
        (
            Actor::native_balance(system_accounts::bridge_account_id()),
            Authority::None,
        ),
        (Actor::native_balance(recipient_id), Authority::None),
    ]
}
