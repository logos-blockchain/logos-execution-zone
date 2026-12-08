use std::ops::Range;

use super::*;
use crate::{
    ReadStore, Schema, StoredType, Writes,
    encoding::BigEndian,
    protocol::{Delete, Store},
};

const TO_V2: MigrationStep = MigrationStep::each::<ReadingV2>("scale");
const TO_V3: MigrationStep = MigrationStep::each::<ReadingV3>("multiply");
const SPLIT: MigrationStep = MigrationStep::each::<SplitReading>("split");
const DROP_SEEN: MigrationStep = MigrationStep::each::<DropSeen>("drop_seen");
const COUNT: MigrationStep = MigrationStep::custom::<CountReadings>("count");
const FAILING: MigrationStep = MigrationStep::custom::<Failing>("failing");

const FIRST_SCHEMA: Schema = Schema::new(&[
    StoredType::of::<ReadingV1>(),
    StoredType::of::<ReadingCount>(),
]);
const LAST_SCHEMA: Schema = Schema::new(&[
    StoredType::of::<ReadingV3>(),
    StoredType::of::<ReadingCount>(),
]);

#[derive(Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
struct ReadingV1 {
    id: u64,
    value: u8,
}

impl Storable for ReadingV1 {
    type Key = BigEndian<u64>;

    const COLUMN_FAMILY: ColumnFamily = ColumnFamily::LongLived;
    const DATA_NAME: &'static str = "reading";
    const VERSION: u8 = 1;
}

/// Keyed by one more than [`ReadingV1`], so its keys are the old keys of other values.
#[derive(Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
struct ReadingV2 {
    id: u64,
    value: u8,
    scale: u8,
}

impl Storable for ReadingV2 {
    type Key = BigEndian<u64>;

    const COLUMN_FAMILY: ColumnFamily = ColumnFamily::LongLived;
    const DATA_NAME: &'static str = ReadingV1::DATA_NAME;
    const VERSION: u8 = 2;
}

impl Migration for ReadingV2 {
    type From = ReadingV1;
    type To = Store<Self>;

    fn migrate(_key: BigEndian<u64>, ReadingV1 { id, value }: ReadingV1) -> Store<Self> {
        let id = id.checked_add(1).expect("Ids must not run out");
        let scale = 10;
        Store::new(BigEndian::new(&id), Self { id, value, scale })
    }
}

/// Kept in another column family than [`ReadingV2`], under keys of another size.
#[derive(Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
struct ReadingV3 {
    id: u64,
    scaled: u64,
}

impl Storable for ReadingV3 {
    type Key = BigEndian<u128>;

    const COLUMN_FAMILY: ColumnFamily = ColumnFamily::Index;
    const DATA_NAME: &'static str = ReadingV1::DATA_NAME;
    const VERSION: u8 = 3;
}

impl Migration for ReadingV3 {
    type From = ReadingV2;
    type To = Store<Self>;

    fn migrate(_key: BigEndian<u64>, ReadingV2 { id, value, scale }: ReadingV2) -> Store<Self> {
        let scaled = u64::from(value)
            .checked_mul(u64::from(scale))
            .expect("Two bytes multiplied fit");
        Store::new(BigEndian::new(&u128::from(id)), Self { id, scaled })
    }
}

/// Other data sharing a column family with [`ReadingV1`], under a name its name is a prefix of.
#[derive(Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
struct ReadingCount {
    count: u64,
}

impl Storable for ReadingCount {
    type Key = SingletonKey;

    const COLUMN_FAMILY: ColumnFamily = ColumnFamily::LongLived;
    const DATA_NAME: &'static str = "reading_count";
    const VERSION: u8 = 1;
}

/// One half of what a [`ReadingV3`] holds.
#[derive(Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
struct Scaled {
    scaled: u64,
}

impl Storable for Scaled {
    type Key = BigEndian<u64>;

    const COLUMN_FAMILY: ColumnFamily = ColumnFamily::Appended;
    const DATA_NAME: &'static str = "scaled";
    const VERSION: u8 = 1;
}

/// The other half of what a [`ReadingV3`] holds.
#[derive(Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
struct Seen;

impl Storable for Seen {
    type Key = BigEndian<u64>;

    const COLUMN_FAMILY: ColumnFamily = ColumnFamily::ShortLived;
    const DATA_NAME: &'static str = "seen";
    const VERSION: u8 = 1;
}

#[derive(Writes)]
struct SplitReading {
    scaled: Store<Scaled>,
    seen: Store<Seen>,
}

impl Migration for SplitReading {
    type From = ReadingV3;
    type To = Self;

    fn migrate(_key: BigEndian<u128>, ReadingV3 { id, scaled }: ReadingV3) -> Self {
        Self {
            scaled: Store::new(BigEndian::new(&id), Scaled { scaled }),
            seen: Store::new(BigEndian::new(&id), Seen),
        }
    }
}

/// Deletes every [`Seen`].
#[derive(Writes)]
struct DropSeen;

impl Migration for DropSeen {
    type From = Seen;
    type To = Self;

    fn migrate(_key: BigEndian<u64>, _value: Seen) -> Self {
        Self
    }
}

/// Turns every [`ReadingV1`] into one [`ReadingCount`].
#[derive(Writes)]
struct CountReadings {
    readings: Vec<Delete<ReadingV1>>,
    count: Store<ReadingCount>,
}

impl CustomMigration for CountReadings {
    type To = Self;

    fn migrate(stored: &impl ReadStore) -> Result<Self> {
        let counted = stored
            .get::<ReadingCount>(&SingletonKey)?
            .map_or(0, |count| count.count);
        let readings = stored
            .iter::<ReadingV1>()
            .map(|entry| entry.map(|(key, _value)| Delete::new(key)))
            .collect::<Result<Vec<_>>>()?;
        let count = u64::try_from(readings.len())
            .expect("Readings are few")
            .checked_add(counted)
            .expect("Readings are few");
        Ok(Self {
            readings,
            count: Store::from_value(ReadingCount { count }),
        })
    }
}

/// Fails after having read a value.
struct Failing;

impl CustomMigration for Failing {
    type To = DropSeen;

    fn migrate(_stored: &impl ReadStore) -> Result<DropSeen> {
        Err(Error::NotInSchema("failing"))
    }
}

/// Large enough for a few to fill a batch.
#[derive(BorshSerialize, BorshDeserialize)]
struct LargeV1 {
    bytes: Vec<u8>,
}

impl Storable for LargeV1 {
    type Key = BigEndian<u64>;

    const COLUMN_FAMILY: ColumnFamily = ColumnFamily::LargeAppended;
    const DATA_NAME: &'static str = "large";
    const VERSION: u8 = 1;
}

#[derive(BorshSerialize, BorshDeserialize)]
struct LargeV2 {
    bytes: Vec<u8>,
    checked: bool,
}

impl Storable for LargeV2 {
    type Key = BigEndian<u64>;

    const COLUMN_FAMILY: ColumnFamily = ColumnFamily::LargeAppended;
    const DATA_NAME: &'static str = LargeV1::DATA_NAME;
    const VERSION: u8 = 2;
}

impl Migration for LargeV2 {
    type From = LargeV1;
    type To = Store<Self>;

    fn migrate(key: BigEndian<u64>, LargeV1 { bytes }: LargeV1) -> Store<Self> {
        let checked = true;
        Store::new(key, Self { bytes, checked })
    }
}

fn database(dir: &tempfile::TempDir) -> Database {
    Database::new(dir.path()).expect("Failed to open db")
}

fn migrate(db: &Database, steps: &[MigrationStep]) {
    db.migrate(steps).expect("Failed to migrate");
}

fn put_first_versions(db: &Database, ids: Range<u8>) {
    for value in ids {
        let id = u64::from(value);
        db.put(&BigEndian::new(&id), &ReadingV1 { id, value })
            .expect("Failed to put a first version");
    }
}

/// Every stored `T`, in key order.
fn all<T: Storable>(db: &Database) -> Vec<T> {
    db.iter::<T>()
        .map(|entry| entry.expect("Failed to read a value").1)
        .collect()
}

fn count<T: Storable>(db: &Database) -> usize {
    db.count::<T>().expect("Failed to count values")
}

fn applied(db: &Database) -> Vec<String> {
    db.get::<AppliedMigrations>(&SingletonKey)
        .expect("Failed to read the applied migrations")
        .unwrap_or_default()
        .names
}

/// What the values of [`put_first_versions`] migrate to.
fn last_versions(ids: Range<u8>) -> Vec<ReadingV3> {
    ids.map(|value| {
        let value = u64::from(value);
        ReadingV3 {
            id: value.checked_add(1).expect("Values are small"),
            scaled: value.checked_mul(10).expect("Values are small"),
        }
    })
    .collect()
}

#[test]
fn first_versions_migrate_to_the_last_one() {
    let dir = tempfile::tempdir().expect("Failed to create temp dir");
    let db = database(&dir);
    put_first_versions(&db, 0..5);
    db.put(&SingletonKey, &ReadingCount { count: 5 })
        .expect("Failed to put a reading count");

    migrate(&db, &[TO_V2, TO_V3]);

    assert_eq!(all::<ReadingV3>(&db), last_versions(0..5));
    assert_eq!(count::<ReadingV1>(&db), 0);
    assert_eq!(count::<ReadingV2>(&db), 0);
    assert_eq!(
        all::<ReadingCount>(&db),
        vec![ReadingCount { count: 5 }],
        "Other data must be left alone"
    );
    assert_eq!(applied(&db), vec!["scale", "multiply"]);
    db.check_schema(LAST_SCHEMA).expect("All data is known");
}

#[test]
fn only_steps_not_applied_yet_run() {
    let dir = tempfile::tempdir().expect("Failed to create temp dir");
    let db = database(&dir);
    put_first_versions(&db, 0..2);
    migrate(&db, &[COUNT]);

    migrate(&db, &[COUNT]);
    put_first_versions(&db, 2..3);
    migrate(&db, &[COUNT, TO_V2]);

    assert_eq!(all::<ReadingCount>(&db), vec![ReadingCount { count: 2 }]);
    assert_eq!(count::<ReadingV1>(&db), 0);
    assert_eq!(count::<ReadingV2>(&db), 1);
    assert_eq!(applied(&db), vec!["count", "scale"]);
}

#[test]
fn steps_apply_to_an_empty_database() {
    let dir = tempfile::tempdir().expect("Failed to create temp dir");
    let db = database(&dir);

    migrate(&db, &[TO_V2, TO_V3]);

    assert_eq!(applied(&db), vec!["scale", "multiply"]);
    db.check_schema(LAST_SCHEMA).expect("All data is known");
}

#[test]
fn no_steps_write_nothing() {
    let dir = tempfile::tempdir().expect("Failed to create temp dir");
    let db = database(&dir);

    migrate(&db, &[]);

    assert_eq!(count::<AppliedMigrations>(&db), 0);
}

/// An interrupted step has some of its values migrated, and is not recorded.
#[test]
fn an_interrupted_step_migrates_the_values_left() {
    let dir = tempfile::tempdir().expect("Failed to create temp dir");
    let db = database(&dir);
    put_first_versions(&db, 2..4);
    for (id, value) in [(1, 0), (2, 1)] {
        db.put(
            &BigEndian::new(&id),
            &ReadingV2 {
                id,
                value,
                scale: 10,
            },
        )
        .expect("Failed to put a second version");
    }

    migrate(&db, &[TO_V2, TO_V3]);

    assert_eq!(all::<ReadingV3>(&db), last_versions(0..4));
}

#[test]
fn values_past_one_batch_all_migrate() {
    let dir = tempfile::tempdir().expect("Failed to create temp dir");
    let db = database(&dir);
    let size = BATCH_SIZE.div_ceil(3);
    for id in 0..10_u64 {
        db.put(
            &BigEndian::new(&id),
            &LargeV1 {
                bytes: vec![1; size],
            },
        )
        .expect("Failed to put a large value");
    }

    migrate(&db, &[MigrationStep::each::<LargeV2>("check")]);

    assert_eq!(count::<LargeV1>(&db), 0);
    let migrated = all::<LargeV2>(&db);
    assert_eq!(migrated.len(), 10);
    assert!(
        migrated
            .iter()
            .all(|large| large.checked && large.bytes.len() == size)
    );
}

#[test]
fn a_value_splits_into_several_data() {
    let dir = tempfile::tempdir().expect("Failed to create temp dir");
    let db = database(&dir);
    put_first_versions(&db, 0..2);

    migrate(&db, &[TO_V2, TO_V3, SPLIT]);

    assert_eq!(count::<ReadingV3>(&db), 0);
    assert_eq!(
        all::<Scaled>(&db),
        vec![Scaled { scaled: 0 }, Scaled { scaled: 10 }]
    );
    assert_eq!(all::<Seen>(&db), vec![Seen, Seen]);
}

#[test]
fn data_is_deleted_by_a_step_without_writes() {
    let dir = tempfile::tempdir().expect("Failed to create temp dir");
    let db = database(&dir);
    put_first_versions(&db, 0..2);

    migrate(&db, &[TO_V2, TO_V3, SPLIT, DROP_SEEN]);

    assert_eq!(count::<Seen>(&db), 0);
    assert_eq!(count::<Scaled>(&db), 2);
}

#[test]
fn a_custom_step_turns_many_values_into_one() {
    let dir = tempfile::tempdir().expect("Failed to create temp dir");
    let db = database(&dir);
    put_first_versions(&db, 0..3);
    db.put(&SingletonKey, &ReadingCount { count: 4 })
        .expect("Failed to put a reading count");

    migrate(&db, &[COUNT]);

    assert_eq!(count::<ReadingV1>(&db), 0);
    assert_eq!(all::<ReadingCount>(&db), vec![ReadingCount { count: 7 }]);
}

#[test]
fn a_failed_step_is_not_applied_and_stops_the_later_ones() {
    let dir = tempfile::tempdir().expect("Failed to create temp dir");
    let db = database(&dir);
    put_first_versions(&db, 0..2);

    let failed = db.migrate(&[TO_V2, FAILING, TO_V3]);

    assert!(matches!(failed, Err(Error::NotInSchema("failing"))));
    assert_eq!(applied(&db), vec!["scale"]);
    assert_eq!(count::<ReadingV2>(&db), 2);
    assert_eq!(count::<ReadingV3>(&db), 0);
}

#[test]
fn a_migration_of_a_newer_build_is_refused() {
    let dir = tempfile::tempdir().expect("Failed to create temp dir");
    let db = database(&dir);
    migrate(&db, &[TO_V2, TO_V3]);

    let refused = db.migrate(&[TO_V2]);

    assert!(matches!(
        refused,
        Err(Error::UnknownMigration { applied, known: None }) if applied == "multiply"
    ));
}

#[test]
fn migrations_in_another_order_are_refused() {
    let dir = tempfile::tempdir().expect("Failed to create temp dir");
    let db = database(&dir);
    migrate(&db, &[TO_V2, TO_V3]);
    put_first_versions(&db, 0..1);

    let refused = db.migrate(&[COUNT, TO_V2, TO_V3]);

    assert!(matches!(
        refused,
        Err(Error::UnknownMigration { applied, known: Some("count") }) if applied == "scale"
    ));
    assert_eq!(count::<ReadingV1>(&db), 1, "Nothing must be written");
}

#[test]
fn data_of_the_schema_is_accepted() {
    let dir = tempfile::tempdir().expect("Failed to create temp dir");
    let db = database(&dir);
    db.check_schema(FIRST_SCHEMA)
        .expect("No data is there to be unknown");

    put_first_versions(&db, 0..3);
    db.put(&SingletonKey, &ReadingCount { count: 3 })
        .expect("Failed to put a reading count");

    db.check_schema(FIRST_SCHEMA).expect("All data is known");
}

#[test]
fn data_left_at_an_old_version_is_refused() {
    let dir = tempfile::tempdir().expect("Failed to create temp dir");
    let db = database(&dir);
    put_first_versions(&db, 0..1);

    let refused = db.check_schema(LAST_SCHEMA);

    assert!(matches!(
        refused,
        Err(Error::UnknownData { data_name, version: Some(1), column_family: "LongLived" })
            if data_name == "reading"
    ));
}

/// Unknown data comes after known data of the same family, in the last family listed.
#[test]
fn data_of_an_unknown_name_is_refused() {
    let dir = tempfile::tempdir().expect("Failed to create temp dir");
    let db = database(&dir);
    put_first_versions(&db, 0..3);
    db.put(&BigEndian::new(&1), &LargeV1 { bytes: Vec::new() })
        .expect("Failed to put a large value");

    let refused = db.check_schema(FIRST_SCHEMA);

    assert!(matches!(
        refused,
        Err(Error::UnknownData { data_name, version: Some(1), .. }) if data_name == "large"
    ));
}

#[test]
fn data_in_a_column_family_of_another_version_is_refused() {
    let dir = tempfile::tempdir().expect("Failed to create temp dir");
    let db = database(&dir);
    db.db
        .put_cf(
            db.column_family(ColumnFamily::LongLived),
            encode_key::<ReadingV3>(&BigEndian::new(&1)),
            [],
        )
        .expect("Failed to put bytes");

    let refused = db.check_schema(LAST_SCHEMA);

    assert!(matches!(
        refused,
        Err(Error::UnknownData {
            version: Some(3),
            ..
        })
    ));
}

#[test]
fn keys_without_a_version_are_refused() {
    let dir = tempfile::tempdir().expect("Failed to create temp dir");
    let db = database(&dir);
    db.db
        .put_cf(db.column_family(ColumnFamily::LongLived), b"reading\0", [])
        .expect("Failed to put bytes");

    let refused = db.check_schema(FIRST_SCHEMA);

    assert!(matches!(
        refused,
        Err(Error::UnknownData { data_name, version: None, .. }) if data_name == "reading"
    ));
}

#[test]
fn a_restored_dump_of_an_older_version_migrates() {
    let dir = tempfile::tempdir().expect("Failed to create temp dir");
    let db = database(&dir);
    put_first_versions(&db, 0..3);
    migrate(&db, &[TO_V2]);
    let dump = db.dump().expect("Failed to dump the database");

    let restored_dir = tempfile::tempdir().expect("Failed to create temp dir");
    let restored =
        Database::restore(restored_dir.path(), &dump).expect("Failed to restore the database");
    migrate(&restored, &[TO_V2, TO_V3]);

    assert_eq!(all::<ReadingV3>(&restored), last_versions(0..3));
    assert_eq!(applied(&restored), vec!["scale", "multiply"]);
}
