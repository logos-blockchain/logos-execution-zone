use std::io;

use borsh::{BorshDeserialize, BorshSerialize};
use sequencer_storage_actor::{ColumnFamily, Storable, encoding::SingletonKey};

use crate::protocol::{DeserializeOp as _, SequencerCheckpoint, SerializeOp as _};

/// The zone-sdk checkpoint following resumes from.
pub struct ZoneCheckpoint(pub SequencerCheckpoint);

impl Storable for ZoneCheckpoint {
    type Key = SingletonKey;

    const COLUMN_FAMILY: ColumnFamily = ColumnFamily::LongLived;
    const DATA_NAME: &'static str = "zone_checkpoint";
    const VERSION: u8 = 1;
}

/// Kept as zone-sdk encodes it, behind a length prefix.
impl BorshSerialize for ZoneCheckpoint {
    fn serialize<W: io::Write>(&self, writer: &mut W) -> io::Result<()> {
        let bytes = self.0.to_bytes().map_err(io::Error::other)?;
        <[u8] as BorshSerialize>::serialize(&bytes, writer)
    }
}

impl BorshDeserialize for ZoneCheckpoint {
    fn deserialize_reader<R: io::Read>(reader: &mut R) -> io::Result<Self> {
        let bytes = Vec::<u8>::deserialize_reader(reader)?;
        SequencerCheckpoint::from_bytes(&bytes)
            .map(Self)
            .map_err(io::Error::other)
    }
}

#[cfg(test)]
mod tests {
    //! Samples fill every list and set every optional value.

    use ark_bn254::Fr;
    use logos_blockchain_zone_sdk::{
        Slot,
        core::{
            era::ForkDigest,
            mantle::{
                SignedOps,
                ledger::{Note, NoteId, Utxo, verification_mode::StandardMode},
                ops::{
                    Op, OpProof,
                    channel::{
                        ChannelId, MsgId,
                        inscribe::{Inscription, InscriptionOp},
                    },
                },
                transactions::{MantleTxBuilder, OpProofs, TxHash, states::Unverified},
            },
        },
        key_management_system_service::keys::{Ed25519Key, ZkPublicKey},
        node_types::HeaderId,
        sequencer::{ChannelNote, PendingFunding, SequencerCheckpoint},
    };
    use sequencer_storage_actor::{assert_layout, encoding::SingletonKey};

    use super::ZoneCheckpoint;

    fn signer(seed: u8) -> Ed25519Key {
        Ed25519Key::from_bytes(&[seed; 32])
    }

    fn inscribe(seed: u8) -> Op {
        Op::ChannelInscribe(InscriptionOp {
            channel_id: ChannelId::from([seed; 32]),
            inscription: Inscription::new_unchecked(vec![seed, seed.wrapping_add(1)]),
            parent: MsgId::from([seed.wrapping_add(2); 32]),
            signer: signer(seed).public_key().into_unverified(),
        })
    }

    fn zk_key(seed: u64) -> ZkPublicKey {
        ZkPublicKey::from(Fr::from(seed))
    }

    fn tx_builder(seed: u8) -> MantleTxBuilder {
        MantleTxBuilder::new()
            .add_ledger_input(Utxo {
                op_id: [seed; 32],
                output_index: 1,
                note: Note::new(u64::from(seed), zk_key(u64::from(seed))),
            })
            .expect("input fits")
            .add_ledger_output(Note::new(
                u64::from(seed.wrapping_add(1)),
                zk_key(u64::from(seed.wrapping_add(1))),
            ))
            .expect("output fits")
            .extend_ops([inscribe(seed.wrapping_add(2))])
            .expect("op fits")
    }

    fn signed_tx(seed: u8) -> SignedOps<Unverified, StandardMode> {
        let seeds = [seed, seed.wrapping_add(1)];
        let raw = MantleTxBuilder::new()
            .extend_ops(seeds.map(inscribe))
            .expect("ops fit")
            .build(ForkDigest::new([seed; 32]))
            .expect("tx builds");
        let proofs =
            seeds.map(|op_seed| OpProof::Ed25519Sig(signer(op_seed).sign_payload(&[op_seed; 32])));
        SignedOps::from_parts(raw, OpProofs::from(proofs)).expect("one proof per op")
    }

    fn channel_note(seed: u8) -> ChannelNote {
        ChannelNote {
            note_id: NoteId::from(Fr::from(u64::from(seed))),
            value: u64::from(seed.wrapping_add(1)),
            pk: zk_key(u64::from(seed.wrapping_add(2))),
            slot: Slot::from(u64::from(seed.wrapping_add(3))),
        }
    }

    fn checkpoint() -> SequencerCheckpoint {
        SequencerCheckpoint {
            last_msg_id: MsgId::from([1; 32]),
            pending_txs: vec![
                (TxHash::from([2; 32]), signed_tx(3)),
                (TxHash::from([5; 32]), signed_tx(6)),
            ],
            lib: HeaderId::from([8; 32]),
            lib_slot: Slot::from(9),
            channel_notes: vec![channel_note(10), channel_note(14)],
            finalized_config: MsgId::from([18; 32]),
            funding: vec![
                PendingFunding {
                    tx_hash: TxHash::from([2; 32]),
                    funded_at: Slot::from(19),
                    pre_fund: Some(tx_builder(20)),
                },
                PendingFunding {
                    tx_hash: TxHash::from([5; 32]),
                    funded_at: Slot::from(23),
                    pre_fund: None,
                },
            ],
        }
    }

    #[test]
    fn layout() {
        assert_layout!(SingletonKey => ZoneCheckpoint(checkpoint()));
    }
}
