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
