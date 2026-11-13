use std::{ops::Range, path::Path};

use borsh::{BorshDeserialize, BorshSerialize};
use strum::VariantArray as _;

pub use self::migration::MigrationStep;
use crate::{
    ReadStore, Result, Schema, Storable,
    error::Error,
    keys::{
        back_bounds, decode_entry, encode_key, key_range, range_bounds, split_prefix, start_key,
        version_end,
    },
    protocol::RangeStart,
    schema::StoredType,
    storable::ColumnFamily,
    writes::{StagedWrite, StagedWrites},
};

mod migration;

/// Memtable size for the families holding small records, well above
/// what they take between flushes.
const SMALL_WRITE_BUFFER_SIZE: usize = 4 * 1024 * 1024;

/// Values above this are large enough to be worth keeping out of the
/// LSM tree.
const MIN_BLOB_SIZE: u64 = 4 * 1024;

/// Zstandard compression level used for dumps.
///
/// Keeps a committed dump small, at a decompression cost that stays
/// negligible.
const ZSTD_LEVEL: i32 = 19;

pub struct Database {
    db: rocksdb::DB,
}

impl Database {
    pub fn new(path: &Path) -> Result<Self> {
        let cfs = ColumnFamily::VARIANTS
            .iter()
            .map(|&cf| rocksdb::ColumnFamilyDescriptor::new(cf.name(), options(cf)))
            .collect::<Vec<_>>();

        let mut db_opts = rocksdb::Options::default();
        db_opts.create_missing_column_families(true);
        db_opts.create_if_missing(true);
        // Column families written a little each block never fill a memtable, so they
        // never flush, and every write-ahead log stays on disk until RocksDB's dynamic
        // limit (several GB). Capping the total forces those flushes.
        db_opts.set_max_total_wal_size(256 * 1024 * 1024);
        // The default keeps every table file open. Under a low descriptor limit (macOS
        // gives 256 by default) opens start failing, compaction stops and each
        // crash-restart leaves more files behind.
        db_opts.set_max_open_files(200);
        // Info LOG files kept; the default is 1000.
        db_opts.set_keep_log_file_num(10);
        let db = rocksdb::DB::open_cf_descriptors(&db_opts, path, cfs)?;

        Ok(Self { db })
    }

    /// Opens the database at `path`, writing `dump` into it.
    pub fn restore(path: &Path, dump: &Dump) -> Result<Self> {
        let database = Self::new(path)?;

        let mut batch = rocksdb::WriteBatch::default();
        for entry in &dump.entries {
            let cf = database
                .db
                .cf_handle(&entry.column_family)
                .ok_or_else(|| Error::UnknownColumnFamily(entry.column_family.clone()))?;
            batch.put_cf(cf, &entry.key, &entry.value);
        }
        database.db.write(batch)?;

        Ok(database)
    }

    pub fn put<T: Storable>(&self, key: &T::Key, value: &T) -> Result<()> {
        let bytes = borsh::to_vec(value)?;
        self.db.put_cf(
            self.column_family(T::COLUMN_FAMILY),
            encode_key::<T>(key),
            bytes,
        )?;

        Ok(())
    }

    /// Commits every write of `staged` together, in order.
    pub fn write(&self, staged: StagedWrites) -> Result<()> {
        if staged.writes.is_empty() {
            return Ok(());
        }

        let mut batch = rocksdb::WriteBatch::default();
        self.add_writes(&mut batch, staged);
        self.db.write(batch)?;
        Ok(())
    }

    /// The stored bytes for `key`, undecoded.
    pub fn get_bytes<T: Storable>(&self, key: &T::Key) -> Result<Option<Vec<u8>>> {
        self.get_raw(T::COLUMN_FAMILY, &encode_key::<T>(key))
    }

    /// Iterator over the items of the given type from `start` to `end`, with their keys.
    ///
    /// `end` is included if stored, and `None` stops at the last key.
    pub fn iter_range<T: Storable>(
        &self,
        start: &RangeStart<T>,
        end: Option<&T::Key>,
    ) -> impl Iterator<Item = Result<(T::Key, T)>> + '_ {
        let bounds = range_bounds::<T>(start_key(start), end);
        let empty = bounds.start >= bounds.end;
        let mut values = self
            .db
            .raw_iterator_cf_opt(self.column_family(T::COLUMN_FAMILY), iterate_opts(bounds));
        values.seek_to_first();

        std::iter::from_fn(move || {
            if empty {
                return None;
            }
            if let Err(err) = values.status() {
                return Some(Err(err.into()));
            }
            let item = decode_entry::<T>(values.key()?, values.value()?);
            values.next();
            Some(item)
        })
    }

    pub fn iter_range_back<T: Storable>(
        &self,
        start: &RangeStart<T>,
        end: Option<&T::Key>,
    ) -> impl Iterator<Item = Result<(T::Key, T)>> + '_ {
        let bounds = back_bounds::<T>(start, end);
        let empty = bounds.start >= bounds.end;
        let values = (!empty).then(|| Iter::<T> {
            values: self.values(T::COLUMN_FAMILY, bounds),
            _phantom: std::marker::PhantomData,
        });
        values.into_iter().flat_map(Iterator::rev)
    }

    /// How many items of the given type are stored, counted without decoding
    /// any of them.
    pub fn count<T: Storable>(&self) -> Result<usize> {
        self.count_raw(T::COLUMN_FAMILY, key_range::<T>())
    }

    pub fn delete<T: Storable>(&self, key: &T::Key) -> Result<()> {
        self.db
            .delete_cf(self.column_family(T::COLUMN_FAMILY), encode_key::<T>(key))?;
        Ok(())
    }

    /// Runs the `steps` not applied yet, in order.
    pub fn migrate(&self, steps: &[MigrationStep]) -> Result<()> {
        migration::run(self, steps)
    }

    /// Fails if an entry is not of a type of `schema`.
    pub fn check_schema(&self, schema: Schema) -> Result<()> {
        let applied_migrations = StoredType::of::<migration::AppliedMigrations>();
        let mut types = schema.types();
        types.push(applied_migrations);

        for &column_family in ColumnFamily::VARIANTS {
            let mut iter = self.db.raw_iterator_cf(self.column_family(column_family));
            iter.seek_to_first();
            while let Some(key) = iter.key() {
                let (data_name, version) = split_prefix(key);
                let stored = types.iter().find(|stored| {
                    stored.column_family == column_family
                        && stored.data_name.as_bytes() == data_name
                        && Some(stored.version) == version
                });
                let Some(stored) = stored else {
                    return Err(Error::UnknownData {
                        data_name: String::from_utf8_lossy(data_name).into_owned(),
                        version,
                        column_family: column_family.name(),
                    });
                };
                // Entries of a type are next to each other.
                iter.seek(version_end(stored.data_name, stored.version));
            }
            // An iterator stops at an error as it does at the last entry.
            iter.status()?;
        }

        Ok(())
    }

    /// Every entry of every column family, as the bytes they are stored as.
    pub fn dump(&self) -> Result<Dump> {
        let mut entries = Vec::new();

        for &column_family in ColumnFamily::VARIANTS {
            let cf = self.column_family(column_family);

            for entry in self.db.iterator_cf(cf, rocksdb::IteratorMode::Start) {
                let (key, value) = entry?;
                entries.push(DumpEntry {
                    column_family: column_family.name().to_owned(),
                    key: key.into_vec(),
                    value: value.into_vec(),
                });
            }
        }

        Ok(Dump { entries })
    }

    fn add_writes(&self, batch: &mut rocksdb::WriteBatch, staged: StagedWrites) {
        for StagedWrite {
            column_family,
            key,
            value,
            ..
        } in staged.writes
        {
            let cf = self.column_family(column_family);
            match value {
                Some(value) => batch.put_cf(cf, key, value),
                None => batch.delete_cf(cf, key),
            }
        }
    }

    fn get_raw(&self, column_family: ColumnFamily, key: &[u8]) -> Result<Option<Vec<u8>>> {
        Ok(self.db.get_cf(self.column_family(column_family), key)?)
    }

    fn values(&self, column_family: ColumnFamily, keys: Range<Vec<u8>>) -> Values<'_> {
        Values::new(&self.db, self.column_family(column_family), keys)
    }

    fn count_raw(&self, column_family: ColumnFamily, keys: Range<Vec<u8>>) -> Result<usize> {
        let mut iter = self
            .db
            .raw_iterator_cf_opt(self.column_family(column_family), iterate_opts(keys));
        iter.seek_to_first();

        let mut count = 0_usize;
        while iter.valid() {
            count = count.saturating_add(1);
            iter.next();
        }
        iter.status()?;

        Ok(count)
    }

    fn column_family(&self, column_family: ColumnFamily) -> &rocksdb::ColumnFamily {
        let name = column_family.name();
        self.db
            .cf_handle(name)
            .unwrap_or_else(|| panic!("Column family {name:?} must be present"))
    }
}

impl ReadStore for Database {
    fn get<T: Storable>(&self, key: &T::Key) -> Result<Option<T>> {
        let Some(bytes) = self.get_bytes::<T>(key)? else {
            return Ok(None);
        };

        let value = T::try_from_slice(&bytes)?;
        Ok(Some(value))
    }

    /// Order of items is determined by lexicographic order of their encoded keys, see
    /// [`Storable::Key`] for more details.
    fn iter<T: Storable>(&self) -> impl DoubleEndedIterator<Item = Result<(T::Key, T)>> + '_ {
        Iter::<T> {
            values: self.values(T::COLUMN_FAMILY, key_range::<T>()),
            _phantom: std::marker::PhantomData,
        }
    }
}

/// Snapshot of a whole database: every key/value pair across all of its column
/// families, taken by [`Database::dump`] and written back by
/// [`Database::restore`].
#[derive(BorshSerialize, BorshDeserialize)]
pub struct Dump {
    entries: Vec<DumpEntry>,
}

/// One key/value pair of a [`Dump`], under the name of the family holding it.
#[derive(BorshSerialize, BorshDeserialize)]
struct DumpEntry {
    column_family: String,
    key: Vec<u8>,
    value: Vec<u8>,
}

impl Dump {
    /// The single compressed blob a dump ships as.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let bytes = borsh::to_vec(self)?;
        zstd::encode_all(bytes.as_slice(), ZSTD_LEVEL).map_err(Error::Compression)
    }

    /// Reads back a blob [`Self::to_bytes`] produced.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let bytes = zstd::decode_all(bytes).map_err(Error::Compression)?;
        borsh::from_slice(&bytes).map_err(Into::into)
    }
}

/// Iterator over the items of one type in the database, with their keys.
///
/// Order of items is determined by lexicographic order of their encoded keys, see
/// [`Storable::Key`] for more details.
pub struct Iter<'db, T: Storable> {
    values: Values<'db>,
    _phantom: std::marker::PhantomData<T>,
}

impl<T: Storable> Iterator for Iter<'_, T> {
    type Item = Result<(T::Key, T)>;

    fn next(&mut self) -> Option<Self::Item> {
        self.values.next().map(|entry| {
            let (key, value) = entry?;
            decode_entry::<T>(&key, &value)
        })
    }
}

impl<T: Storable> DoubleEndedIterator for Iter<'_, T> {
    fn next_back(&mut self) -> Option<Self::Item> {
        self.values.next_back().map(|entry| {
            let (key, value) = entry?;
            decode_entry::<T>(&key, &value)
        })
    }
}

/// Stored keys and values in a range, from both ends towards each other.
struct Values<'db> {
    front: rocksdb::DBRawIterator<'db>,
    back: rocksdb::DBRawIterator<'db>,
}

impl<'db> Values<'db> {
    fn new(db: &'db rocksdb::DB, cf: &rocksdb::ColumnFamily, keys: Range<Vec<u8>>) -> Self {
        let mut front = db.raw_iterator_cf_opt(cf, iterate_opts(keys.clone()));
        front.seek_to_first();

        let mut back = db.raw_iterator_cf_opt(cf, iterate_opts(keys));
        back.seek_to_last();

        Self { front, back }
    }

    /// The read error either end stopped on, as a raw iterator stops on one like at the end of
    /// its range.
    fn status(&self) -> Result<()> {
        self.front.status()?;
        self.back.status()?;
        Ok(())
    }

    /// Whether the ends have met, meaning every value has been yielded.
    ///
    /// Relies on keys being ordered bytewise, which holds for the default comparator.
    fn ends_met(&self) -> bool {
        match (self.front.key(), self.back.key()) {
            (Some(front), Some(back)) => front > back,
            _ => true,
        }
    }
}

impl Iterator for Values<'_> {
    /// The encoded key and the value.
    type Item = Result<(Vec<u8>, Vec<u8>)>;

    fn next(&mut self) -> Option<Self::Item> {
        if let Err(err) = self.status() {
            return Some(Err(err));
        }
        if self.ends_met() {
            return None;
        }

        let entry = (self.front.key()?.to_vec(), self.front.value()?.to_vec());
        self.front.next();
        Some(Ok(entry))
    }
}

impl DoubleEndedIterator for Values<'_> {
    fn next_back(&mut self) -> Option<Self::Item> {
        if let Err(err) = self.status() {
            return Some(Err(err));
        }
        if self.ends_met() {
            return None;
        }

        let entry = (self.back.key()?.to_vec(), self.back.value()?.to_vec());
        self.back.prev();
        Some(Ok(entry))
    }
}

/// Options `column_family` is created and opened with.
fn options(column_family: ColumnFamily) -> rocksdb::Options {
    let mut options = rocksdb::Options::default();

    match column_family {
        ColumnFamily::Appended | ColumnFamily::Index => {
            // Written in bursts, so more memtables to fill while one flushes.
            options.set_max_write_buffer_number(4);
        }
        ColumnFamily::LargeRewritten | ColumnFamily::LargeAppended => {
            // Large values rewritten or appended often. Blob files keep them
            // out of compaction, which would otherwise copy every one of them
            // through each level.
            options.set_enable_blob_files(true);
            options.set_min_blob_size(MIN_BLOB_SIZE);
            options.set_enable_blob_gc(true);
        }
        ColumnFamily::LongLived | ColumnFamily::ShortLived => {
            options.set_write_buffer_size(SMALL_WRITE_BUFFER_SIZE);
        }
    }

    options
}

/// Read options confining an iterator to the keys in `keys`.
fn iterate_opts(keys: Range<Vec<u8>>) -> rocksdb::ReadOptions {
    let mut read_opts = rocksdb::ReadOptions::default();
    read_opts.set_iterate_lower_bound(keys.start);
    read_opts.set_iterate_upper_bound(keys.end);
    read_opts
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::{BigEndian, SingletonKey};

    #[derive(Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
    struct Number {
        id: u64,
    }

    impl Storable for Number {
        type Key = BigEndian<u64>;

        const COLUMN_FAMILY: ColumnFamily = ColumnFamily::LongLived;
        const DATA_NAME: &'static str = "number";
        const VERSION: u8 = 1;
    }

    /// Shares the column family with [`Number`], under a name [`Number`]'s is a
    /// prefix of.
    #[derive(Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
    struct NumberPair {
        ids: (u64, u64),
    }

    impl Storable for NumberPair {
        type Key = BigEndian<u64>;

        const COLUMN_FAMILY: ColumnFamily = ColumnFamily::LongLived;
        const DATA_NAME: &'static str = "number_pair";
        const VERSION: u8 = 1;
    }

    /// Shares the column family with [`Number`], keyed by nothing at all.
    #[derive(Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
    struct NumberCount {
        count: u64,
    }

    impl Storable for NumberCount {
        type Key = SingletonKey;

        const COLUMN_FAMILY: ColumnFamily = ColumnFamily::LongLived;
        const DATA_NAME: &'static str = "number_count";
        const VERSION: u8 = 1;
    }

    /// Opens a database at `dir` holding a [`Number`] per id in `ids`.
    fn database_with(dir: &tempfile::TempDir, ids: &[u64]) -> Database {
        let db = Database::new(dir.path()).expect("Failed to open db");
        for &id in ids {
            db.put(&BigEndian::new(&id), &Number { id })
                .expect("Failed to put a number");
        }
        db
    }

    fn collect_ids(iter: impl Iterator<Item = Result<(BigEndian<u64>, Number)>>) -> Vec<u64> {
        iter.map(|entry| entry.expect("Failed to read a number").1.id)
            .collect()
    }

    /// Restoring a dump has to bring back every family's entries under the keys
    /// they were stored at, and nothing else.
    #[test]
    fn a_restored_database_holds_what_the_dumped_one_held() {
        let dir = tempfile::tempdir().expect("Failed to create temp dir");
        let db = database_with(&dir, &[0, 1, 2]);
        db.put(&SingletonKey, &NumberCount { count: 3 })
            .expect("Failed to put a number count");

        let bytes = db
            .dump()
            .expect("Failed to dump the database")
            .to_bytes()
            .expect("Failed to serialize the dump");

        let restored_dir = tempfile::tempdir().expect("Failed to create temp dir");
        let restored = Database::restore(
            restored_dir.path(),
            &Dump::from_bytes(&bytes).expect("Failed to read the dump back"),
        )
        .expect("Failed to restore the database");

        assert_eq!(collect_ids(restored.iter::<Number>()), vec![0, 1, 2]);
        assert_eq!(
            restored
                .get::<NumberCount>(&SingletonKey)
                .expect("Failed to read the number count"),
            Some(NumberCount { count: 3 })
        );
    }

    /// A dump of another schema names families this database has none of, and
    /// has to be refused rather than silently dropped.
    #[test]
    fn restoring_a_dump_of_an_unknown_column_family_fails() {
        let dir = tempfile::tempdir().expect("Failed to create temp dir");
        let dump = Dump {
            entries: vec![DumpEntry {
                column_family: "no family of this database".to_owned(),
                key: vec![0],
                value: vec![1],
            }],
        };

        let Err(error) = Database::restore(dir.path(), &dump) else {
            panic!("Restore must refuse an unknown column family");
        };

        assert!(matches!(error, Error::UnknownColumnFamily(_)));
    }

    #[test]
    fn a_dump_of_an_empty_database_restores_to_an_empty_one() {
        let dir = tempfile::tempdir().expect("Failed to create temp dir");
        let db = database_with(&dir, &[]);

        let dump = db.dump().expect("Failed to dump the database");

        let restored_dir = tempfile::tempdir().expect("Failed to create temp dir");
        let restored =
            Database::restore(restored_dir.path(), &dump).expect("Failed to restore the database");

        assert_eq!(collect_ids(restored.iter::<Number>()), Vec::<u64>::new());
    }

    /// Values of different types under the same key bytes are distinct entries.
    #[test]
    fn types_sharing_a_column_family_do_not_collide() {
        let dir = tempfile::tempdir().expect("Failed to create temp dir");
        let db = database_with(&dir, &[7]);

        db.put(&BigEndian::new(&7), &NumberPair { ids: (7, 8) })
            .expect("Failed to put a number pair");
        db.put(&SingletonKey, &NumberCount { count: 2 })
            .expect("Failed to put a number count");

        assert_eq!(
            db.get::<Number>(&BigEndian::new(&7))
                .expect("Failed to read the number"),
            Some(Number { id: 7 })
        );
        assert_eq!(
            db.get::<NumberPair>(&BigEndian::new(&7))
                .expect("Failed to read the number pair"),
            Some(NumberPair { ids: (7, 8) })
        );
        assert_eq!(
            db.get::<NumberCount>(&SingletonKey)
                .expect("Failed to read the number count"),
            Some(NumberCount { count: 2 })
        );
    }

    #[test]
    fn deleting_a_type_leaves_the_others_sharing_the_column_family_alone() {
        let dir = tempfile::tempdir().expect("Failed to create temp dir");
        let db = database_with(&dir, &[7]);

        db.put(&BigEndian::new(&7), &NumberPair { ids: (7, 8) })
            .expect("Failed to put a number pair");

        db.delete::<Number>(&BigEndian::new(&7))
            .expect("Failed to delete the number");

        assert_eq!(
            db.get::<NumberPair>(&BigEndian::new(&7))
                .expect("Failed to read the number pair"),
            Some(NumberPair { ids: (7, 8) })
        );
    }

    #[test]
    fn iter_yields_only_the_items_of_its_own_type() {
        let dir = tempfile::tempdir().expect("Failed to create temp dir");
        let db = database_with(&dir, &[0, 1, 2]);

        for id in [0, 1, 2] {
            db.put(&BigEndian::new(&id), &NumberPair { ids: (id, id) })
                .expect("Failed to put a number pair");
        }
        db.put(&SingletonKey, &NumberCount { count: 3 })
            .expect("Failed to put a number count");

        assert_eq!(collect_ids(db.iter::<Number>()), vec![0, 1, 2]);
        assert_eq!(collect_ids(db.iter::<Number>().rev()), vec![2, 1, 0]);
    }

    #[test]
    fn iter_yields_items_in_lexicographical_key_order() {
        // `Number` uses `BigEndian` for its keys, so the iteration order will be ascending
        // according to the lexicographical order of the encoded keys.

        let dir = tempfile::tempdir().expect("Failed to create temp dir");
        let db = database_with(&dir, &[277, 0, 500, 1, 2, 256]);

        assert_eq!(
            collect_ids(db.iter::<Number>()),
            vec![0, 1, 2, 256, 277, 500]
        );
    }

    #[test]
    fn iter_over_empty_column_family_yields_nothing() {
        let dir = tempfile::tempdir().expect("Failed to create temp dir");
        let db = database_with(&dir, &[]);

        assert_eq!(collect_ids(db.iter::<Number>()), Vec::<u64>::new());
    }

    #[test]
    fn iter_keeps_yielding_none_after_exhaustion() {
        let dir = tempfile::tempdir().expect("Failed to create temp dir");
        let db = database_with(&dir, &[0, 1]);

        let mut iter = db.iter::<Number>();
        assert!(iter.next().is_some());
        assert!(iter.next().is_some());

        assert!(iter.next().is_none());
        assert!(iter.next().is_none());
    }

    #[test]
    fn next_back_yields_the_last_item() {
        let dir = tempfile::tempdir().expect("Failed to create temp dir");
        let db = database_with(&dir, &[0, 1, 2]);

        let (key, last) = db
            .iter::<Number>()
            .next_back()
            .expect("Iterator must yield the last number")
            .expect("Failed to read the last number");

        assert_eq!(key.as_ref(), BigEndian::new(&2_u64).as_ref());
        assert_eq!(last.id, 2);
    }

    #[test]
    fn rev_yields_items_in_descending_key_order() {
        let dir = tempfile::tempdir().expect("Failed to create temp dir");
        let db = database_with(&dir, &[0, 1, 2, 3, 4]);

        assert_eq!(collect_ids(db.iter::<Number>().rev()), vec![4, 3, 2, 1, 0]);
    }

    /// `next` and `next_back` walk towards each other over one shared sequence, so
    /// alternating between them must consume every item exactly once.
    #[test]
    fn next_and_next_back_never_yield_the_same_item() {
        let dir = tempfile::tempdir().expect("Failed to create temp dir");
        let db = database_with(&dir, &[0, 1, 2, 3]);

        let read = |item: Option<Result<(BigEndian<u64>, Number)>>| {
            item.expect("Iterator must yield every number")
                .expect("Failed to read a number")
                .1
                .id
        };

        let mut iter = db.iter::<Number>();
        let mut seen = vec![
            read(iter.next()),
            read(iter.next_back()),
            read(iter.next()),
            read(iter.next_back()),
        ];

        seen.sort_unstable();
        assert_eq!(seen, vec![0, 1, 2, 3]);
        assert!(iter.next().is_none());
    }

    /// A raw iterator stops on a read error like at the end of its range, so a read must return
    /// the error rather than end early.
    #[test]
    fn reads_over_a_corrupted_table_fail() {
        let dir = tempfile::tempdir().expect("Failed to create temp dir");
        let db = database_with(&dir, &[0, 1, 2]);
        corrupt_tables::<Number>(&db, &dir);

        let read_error = |item: Option<Result<(BigEndian<u64>, Number)>>| {
            matches!(item, Some(Err(Error::RocksDb(_))))
        };
        assert!(read_error(db.iter::<Number>().next()));
        assert!(read_error(db.iter::<Number>().next_back()));
        assert!(read_error(
            db.iter_range::<Number>(&RangeStart::First, None).next()
        ));
        assert!(matches!(db.count::<Number>(), Err(Error::RocksDb(_))));
    }

    /// Flushes the family of `T` and corrupts the first data block of every table file in `dir`,
    /// so reading it fails its checksum.
    fn corrupt_tables<T: Storable>(db: &Database, dir: &tempfile::TempDir) {
        db.db
            .flush_cf(db.column_family(T::COLUMN_FAMILY))
            .expect("Failed to flush the column family");
        let mut corrupted = 0_usize;
        for entry in std::fs::read_dir(dir.path()).expect("Failed to list the db directory") {
            let path = entry.expect("Failed to read a db directory entry").path();
            if path.extension().is_some_and(|extension| extension == "sst") {
                let mut bytes = std::fs::read(&path).expect("Failed to read a table file");
                for byte in bytes.iter_mut().take(16) {
                    *byte ^= 0xFF;
                }
                std::fs::write(&path, bytes).expect("Failed to write a table file");
                corrupted = corrupted.saturating_add(1);
            }
        }
        assert!(corrupted > 0, "The flush must leave a table file");
    }
}
