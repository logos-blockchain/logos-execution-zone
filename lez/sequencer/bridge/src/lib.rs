//! Bridge operations the sequencer builds itself, and what it reads off bridge transactions,
//! blocks and state.

use std::collections::BTreeMap;

use borsh::BorshDeserialize as _;
use bridge_core::{BridgeAmount, DepositMetadata};
use common::{block::Block, transaction::LeeTransaction};
use lee::{
    AccountId, Actor, Authority, PublicAccountEvidence, PublicTransaction,
    public_transaction::Message,
};
use logos_blockchain_zone_sdk::{
    core::mantle::{Note, ledger::Outputs},
    key_management_system_service::keys::ZkPublicKey,
    sequencer::WithdrawArg,
};
use num_bigint::BigUint;

/// The id of a deposit op on L1.
pub type DepositOpId = [u8; 32];

/// The mint of the L1 deposit `op_id` carrying `metadata`, the one transaction every node accepts
/// for it.
pub fn deposit_mint(
    op_id: DepositOpId,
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
    op_id: DepositOpId,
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

/// Whether `tx` is a bridge `Deposit`, which only the sequencer builds, from its L1 deposit.
#[must_use]
pub fn is_deposit_mint(tx: &LeeTransaction) -> bool {
    deposit_op_id(tx).is_some()
}

/// The L1 withdrawal `tx` asks for when it settles, if it is a bridge `Withdraw`.
#[must_use]
pub fn withdraw_arg(tx: &LeeTransaction) -> Option<WithdrawArg> {
    let bridge_core::Message::Withdraw {
        amount,
        bedrock_account_pk,
    } = bridge_message(tx)?
    else {
        return None;
    };
    let recipient_pk = ZkPublicKey::from(BigUint::from_bytes_le(&bedrock_account_pk));

    Some(WithdrawArg {
        outputs: Outputs::new(Note::new(amount, recipient_pk)),
    })
}

/// The deposits a block inscription mints, or `None` when it is not a block.
#[must_use]
pub fn inscribed_block_deposits(inscription: &[u8]) -> Option<Vec<DepositOpId>> {
    let block = borsh::from_slice::<Block>(inscription).ok()?;

    Some(
        block
            .body
            .transactions
            .iter()
            .filter_map(deposit_op_id)
            .collect(),
    )
}

/// Whether the mint of deposit `op_id` is in `state`: the bridge owns its receipt, which is the
/// exactly-once ledger the bridge program keeps.
#[must_use]
pub fn deposit_minted(state: &lee::V03State, op_id: DepositOpId) -> bool {
    let bridge_program_id = programs::bridge_account_id();
    let receipt_id = bridge_core::deposit_receipt_account_id(bridge_program_id, op_id);
    state
        .get_account_by_id_ref(receipt_id)
        .is_some_and(|receipt| !receipt.data.actor_state(bridge_program_id).is_empty())
}

/// The op id of the L1 deposit `tx` mints, if it is a bridge `Deposit`.
#[must_use]
pub fn deposit_op_id(tx: &LeeTransaction) -> Option<DepositOpId> {
    match bridge_message(tx)? {
        bridge_core::Message::Deposit {
            l1_deposit_op_id, ..
        } => Some(l1_deposit_op_id),
        bridge_core::Message::Withdraw { .. } => None,
    }
}

/// Whether a mint to `tx`'s recipient can never settle, as the account is restricted.
#[must_use]
pub fn mints_to_restricted_account(tx: &LeeTransaction) -> bool {
    deposit_recipient(tx)
        .is_some_and(|recipient| system_accounts::restricted_account_ids().contains(&recipient))
}

/// The deposit-receipt actor a `Deposit` for `op_id` is addressed to.
fn receipt_actor(op_id: DepositOpId) -> Actor {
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

fn deposit_recipient(tx: &LeeTransaction) -> Option<AccountId> {
    match bridge_message(tx)? {
        bridge_core::Message::Deposit { recipient_id, .. } => Some(recipient_id),
        bridge_core::Message::Withdraw { .. } => None,
    }
}

/// The bridge message `tx` calls the bridge with, if it does.
fn bridge_message(tx: &LeeTransaction) -> Option<bridge_core::Message> {
    let (to, message) = tx.public_call()?;
    if to.program_account_id != programs::bridge_account_id() {
        return None;
    }
    borsh::from_slice(message).ok()
}
