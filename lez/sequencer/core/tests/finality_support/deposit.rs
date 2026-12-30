use bridge_core::{DepositMetadata, DepositRecipient};
use lee::test_utils::TestSigner;
use logos_blockchain_zone_sdk::{
    core::{
        events::{DepositNote, DepositRecreatedNotes},
        mantle::{
            TxHash,
            ledger::{Inputs, NoteId},
            ops::channel::deposit::Metadata,
        },
    },
    key_management_system_service::keys::ZkPublicKey,
    sequencer::DepositInfo,
};
use sequencer_storage_actor::protocol::GetPendingDepositEvents;
use testnet_initial_state::initial_pub_accounts_private_keys;
fn create_signing_key_for_account1() -> TestSigner {
    TestSigner::from(&initial_pub_accounts_private_keys()[0].secret)
}
fn deposit_info(op_id: [u8; 32], amount: u64, notes: &[NoteId]) -> DepositInfo {
    let recipient = DepositRecipient::Identified(create_signing_key_for_account1().evidence());
    let metadata = borsh::to_vec(&DepositMetadata { recipient }).unwrap();
    let notes: Vec<DepositNote> = notes
        .iter()
        .map(|&note_id| DepositNote {
            note_id,
            value: amount,
            pk: ZkPublicKey::from(num_bigint::BigUint::from(1_u8)),
        })
        .collect();
    DepositInfo {
        op_id,
        tx_hash: TxHash::from([9; 32]),
        channel_id: ChannelId::from([0; 32]),
        inputs: Inputs::empty(),
        amount,
        metadata: Metadata::new_unchecked(metadata),
        notes: DepositRecreatedNotes::try_from(notes).expect("deposit notes fit"),
    }
}
