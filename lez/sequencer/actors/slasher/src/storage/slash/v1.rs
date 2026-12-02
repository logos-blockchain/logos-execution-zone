use std::collections::{BTreeMap, BTreeSet};

use borsh::{BorshDeserialize, BorshSerialize};
use sequencer_stake_core::SequencerKey;
use sequencer_storage_actor::{ColumnFamily, Storable, encoding::SingletonKey};

use crate::protocol::Offence;

/// Peers' signatures, by offence and then by signer.
pub type Approvals = BTreeMap<Offence, BTreeMap<SequencerKey, [u8; 64]>>;

/// Offences this node found and peers' approvals of them.
///
/// Tagged so a later build can migrate instead of failing to decode.
#[derive(BorshSerialize, BorshDeserialize)]
pub enum SlashRecord {
    V2 {
        found: BTreeSet<Offence>,
        approvals: Approvals,
    },
}

impl Storable for SlashRecord {
    type Key = SingletonKey;

    const COLUMN_FAMILY: ColumnFamily = ColumnFamily::LongLived;
    const DATA_NAME: &'static str = "slash";
    const VERSION: u8 = 1;
}
