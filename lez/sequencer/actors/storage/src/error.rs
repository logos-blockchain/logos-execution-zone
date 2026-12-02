#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[cfg(feature = "actor")]
    #[error("RocksDB error")]
    RocksDb(#[from] rocksdb::Error),

    #[error("Failed to encode or decode a stored value")]
    Encoding(#[from] borsh::io::Error),

    #[error("A stored key of {0} does not decode")]
    KeyDecoding(&'static str),

    #[error("{0} is used without being in the schema")]
    NotInSchema(&'static str),

    #[error(
        "The database holds data {data_name:?} of version {version:?} in column family \
         {column_family}, which is not in the schema"
    )]
    UnknownData {
        data_name: String,
        version: Option<u8>,
        column_family: &'static str,
    },

    #[error("The database has migration {applied:?} applied where this build has {known:?}")]
    UnknownMigration {
        applied: String,
        known: Option<&'static str>,
    },

    #[error("Failed to compress or decompress a database dump")]
    Compression(#[source] std::io::Error),

    #[error("Dump holds entries of column family {0:?}, which this database has none of")]
    UnknownColumnFamily(String),
}
