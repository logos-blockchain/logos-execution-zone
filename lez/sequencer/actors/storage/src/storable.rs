//! What a type needs to be kept in the store.

use borsh::{BorshDeserialize, BorshSerialize};

/// Groups stored types by how they are written, not by what they mean: types
/// sharing a family are still kept under disjoint keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ColumnFamily {
    /// Many medium-sized records, appended and scanned in key order.
    Appended,
    /// A handful of large values, rewritten often.
    LargeRewritten,
    /// Small records that live as long as the database.
    LongLived,
    /// Small records deleted as the work they track settles.
    ShortLived,
    /// Many small records written in bursts, like index entries.
    Index,
    /// Large records, appended in key order.
    LargeAppended,
}

/// A type the store can keep.
pub trait Storable: BorshSerialize + BorshDeserialize + Send + Sync + 'static {
    /// Key the value is stored under.
    ///
    /// Key bytes are compared lexicographically to determine the order of the
    /// values of the type. A key is read back from its bytes.
    type Key: AsRef<[u8]> + for<'bytes> TryFrom<&'bytes [u8]> + Send + Sync + 'static;

    const COLUMN_FAMILY: ColumnFamily;

    /// Name of the data, telling it apart from all other stored data, e.g. `block`.
    ///
    /// It prefixes every key of the type, so it must be unique across the whole
    /// store and must not change once values are stored under it.
    ///
    /// Says in snake case what one value is. Names neither the version, as every version has the
    /// same name, nor the owner, as data can be moved to another one.
    const DATA_NAME: &'static str;

    /// Version of the data, telling the type apart from others the data was kept as.
    ///
    /// Whatever changes how values are kept needs a type of a new version: the encoding of the
    /// value, the key or the column family. A type of a released version must not change, nor the
    /// types it holds.
    const VERSION: u8;
}

impl ColumnFamily {
    /// Every family, in the order a database dump lists them.
    pub const ALL: [Self; 6] = [
        Self::Appended,
        Self::LargeRewritten,
        Self::LongLived,
        Self::ShortLived,
        Self::Index,
        Self::LargeAppended,
    ];

    /// Name the family is kept under on disk.
    ///
    /// Spelled out instead of derived, so that renaming a variant does not
    /// change the database layout.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Appended => "Appended",
            Self::LargeRewritten => "LargeRewritten",
            Self::LongLived => "LongLived",
            Self::ShortLived => "ShortLived",
            Self::Index => "Index",
            Self::LargeAppended => "LargeAppended",
        }
    }
}
