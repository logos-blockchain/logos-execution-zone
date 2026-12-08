//! Snapshot tests of how values are kept.
//!
//! Snapshots of a crate are kept in its `src/storage/snapshots` directory, one per type.

use std::{fmt::Write as _, path::Path};

#[doc(hidden)]
pub use insta;

#[doc(hidden)]
pub use crate::{__assert_layout_snapshot as assert_snapshot, __layout_snapshots as snapshots};
use crate::{
    Migration, Schema, Storable,
    keys::encode_key,
    writes::{StagedWrite, StagedWrites},
};

/// Asserts that how the `key => value` samples of a type are kept matches the snapshot
/// `{data name}_v{version}`.
///
/// Keep the test of every version once it is released.
///
/// # Panics
///
/// If a sample does not encode or read back as the same bytes, or the snapshot does not match.
#[macro_export]
macro_rules! assert_layout {
    ($($key:expr => $value:expr),+ $(,)?) => {{
        let (name, text) = $crate::layout::snapshot(&[$(($key, $value)),+]);
        $crate::layout::assert_snapshot!(name, text);
    }};
}

/// Asserts that how the `key => value` samples of an old version are kept, and the writes the
/// migration `$migration` makes of them, match the snapshot `{data name}_v{version}_migrated`.
///
/// # Panics
///
/// If a sample does not encode or read back as the same bytes, a value it is migrated to does not
/// encode, or the snapshot does not match.
#[macro_export]
macro_rules! assert_migrated_layout {
    ($migration:ty, $($key:expr => $value:expr),+ $(,)?) => {{
        let (name, text) =
            $crate::layout::migrated_snapshot::<$migration>(vec![$(($key, $value)),+]);
        $crate::layout::assert_snapshot!(name, text);
    }};
}

/// Asserts that every type of the schema `$schema` has a snapshot.
///
/// # Panics
///
/// If a type of the schema has no snapshot.
#[macro_export]
macro_rules! assert_every_layout_tested {
    ($schema:expr $(,)?) => {
        $crate::layout::assert_every_type_has_one($schema, $crate::layout::snapshots!())
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __layout_snapshots {
    () => {
        concat!(env!("CARGO_MANIFEST_DIR"), "/src/storage/snapshots")
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __assert_layout_snapshot {
    ($name:expr, $text:expr) => {
        $crate::layout::insta::with_settings!({
            snapshot_path => $crate::layout::snapshots!(),
            prepend_module_to_snapshot => false,
            omit_expression => true,
        }, {
            $crate::layout::insta::assert_snapshot!($name, $text);
        })
    };
}

/// Bytes on a line of hex.
const LINE_BYTES: usize = 32;

/// The snapshot name and text of `samples`.
#[doc(hidden)]
#[must_use]
pub fn snapshot<T: Storable>(samples: &[(T::Key, T)]) -> (String, String) {
    (snapshot_name(T::DATA_NAME, T::VERSION), text(samples))
}

/// The snapshot name and text of `samples` and the writes `M` migrates them to.
#[doc(hidden)]
#[must_use]
pub fn migrated_snapshot<M: Migration>(
    samples: Vec<(<M::From as Storable>::Key, M::From)>,
) -> (String, String) {
    let name = snapshot_name(
        <M::From as Storable>::DATA_NAME,
        <M::From as Storable>::VERSION,
    );
    (format!("{name}_migrated"), migrated_text::<M>(samples))
}

/// Panics if a type of `schema` has no snapshot in `snapshots`.
#[doc(hidden)]
pub fn assert_every_type_has_one(schema: Schema, snapshots: &str) {
    let missing = missing(schema, Path::new(snapshots));
    assert!(
        missing.is_empty(),
        "No layout test of {}",
        missing.join(", ")
    );
}

fn snapshot_name(data_name: &str, version: u8) -> String {
    format!("{data_name}_v{version}")
}

/// Types of `schema` without a snapshot in `snapshots`, as `{data name} v{version}`.
fn missing(schema: Schema, snapshots: &Path) -> Vec<String> {
    schema
        .types()
        .into_iter()
        .filter(|stored| {
            let name = snapshot_name(stored.data_name, stored.version);
            !snapshots.join(format!("{name}.snap")).exists()
        })
        .map(|stored| format!("{} v{}", stored.data_name, stored.version))
        .collect()
}

fn text<T: Storable>(samples: &[(T::Key, T)]) -> String {
    assert!(!samples.is_empty(), "A layout test needs a sample");
    let mut text = heading::<T>("");
    for (key, value) in samples {
        text.push('\n');
        add_entry(&mut text, 0, &encode_key::<T>(key), Some(&encode(value)));
    }
    text
}

fn migrated_text<M: Migration>(samples: Vec<(<M::From as Storable>::Key, M::From)>) -> String {
    assert!(!samples.is_empty(), "A layout test needs a sample");
    let mut text = heading::<M::From>(", migrated");
    for (key, value) in samples {
        text.push('\n');
        add_line(&mut text, 0, "from:");
        add_entry(
            &mut text,
            1,
            &encode_key::<M::From>(&key),
            Some(&encode(&value)),
        );

        let migrated =
            StagedWrites::of(&M::migrate(key, value)).expect("A migrated sample must encode");
        for write in migrated.writes {
            let StagedWrite {
                data_name,
                column_family,
                ..
            } = write;
            let action = if write.value.is_some() {
                "store"
            } else {
                "delete"
            };
            add_line(
                &mut text,
                0,
                &format!("{action} {data_name} in {column_family:?}:"),
            );
            add_entry(&mut text, 1, &write.key, write.value.as_deref());
        }
    }
    text
}

fn heading<T: Storable>(suffix: &str) -> String {
    format!(
        "{} v{} in {:?}{suffix}\n",
        T::DATA_NAME,
        T::VERSION,
        T::COLUMN_FAMILY
    )
}

fn add_entry(text: &mut String, indent: usize, key: &[u8], value: Option<&[u8]>) {
    add_bytes(text, indent, "key", key);
    if let Some(value) = value {
        add_bytes(text, indent, "value", value);
    }
}

fn add_bytes(text: &mut String, indent: usize, name: &str, bytes: &[u8]) {
    let plural = if bytes.len() == 1 { "" } else { "s" };
    add_line(
        text,
        indent,
        &format!("{name}, {} byte{plural}:", bytes.len()),
    );
    for line in bytes.chunks(LINE_BYTES) {
        add_line(text, indent.saturating_add(1), &hex(line));
    }
}

fn add_line(text: &mut String, indent: usize, line: &str) {
    for _ in 0..indent {
        text.push_str("  ");
    }
    text.push_str(line);
    text.push('\n');
}

fn encode<T: Storable>(value: &T) -> Vec<u8> {
    let bytes = borsh::to_vec(value).expect("A sample must encode");
    let read = T::try_from_slice(&bytes).expect("A sample must read back");
    assert_eq!(
        borsh::to_vec(&read).expect("A read sample must encode"),
        bytes,
        "A sample of {} v{} must read back as the same bytes",
        T::DATA_NAME,
        T::VERSION
    );
    bytes
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut hex, byte| {
        write!(hex, "{byte:02x}").expect("Writing to a string never fails");
        hex
    })
}

#[cfg(test)]
mod tests {
    use borsh::{BorshDeserialize, BorshSerialize};

    use super::*;
    use crate::{
        ColumnFamily, StoredType, Writes,
        encoding::{BigEndian, SingletonKey},
        protocol::{Delete, Store},
    };

    const SCHEMA: Schema = Schema::new(&[StoredType::of::<CountV2>(), StoredType::of::<Total>()]);

    #[derive(BorshSerialize, BorshDeserialize)]
    struct CountV1 {
        count: u8,
    }

    impl Storable for CountV1 {
        type Key = SingletonKey;

        const COLUMN_FAMILY: ColumnFamily = ColumnFamily::LongLived;
        const DATA_NAME: &'static str = "count";
        const VERSION: u8 = 1;
    }

    #[derive(BorshSerialize, BorshDeserialize)]
    struct CountV2 {
        count: u64,
    }

    impl Storable for CountV2 {
        type Key = BigEndian<u8>;

        const COLUMN_FAMILY: ColumnFamily = ColumnFamily::Index;
        const DATA_NAME: &'static str = CountV1::DATA_NAME;
        const VERSION: u8 = 2;
    }

    #[derive(BorshSerialize, BorshDeserialize)]
    struct Total {
        total: u64,
    }

    impl Storable for Total {
        type Key = SingletonKey;

        const COLUMN_FAMILY: ColumnFamily = ColumnFamily::LongLived;
        const DATA_NAME: &'static str = "total";
        const VERSION: u8 = 1;
    }

    /// Keeps the count under the shard it falls in, and drops the total.
    #[derive(Writes)]
    struct Shard {
        count: Store<CountV2>,
        total: Delete<Total>,
    }

    impl Migration for Shard {
        type From = CountV1;
        type To = Self;

        fn migrate(_key: SingletonKey, CountV1 { count }: CountV1) -> Self {
            Self {
                count: Store::new(
                    BigEndian::new(&3),
                    CountV2 {
                        count: count.into(),
                    },
                ),
                total: Delete::default(),
            }
        }
    }

    /// Reads back with its count doubled.
    struct Doubling {
        count: u8,
    }

    impl BorshSerialize for Doubling {
        fn serialize<W: std::io::Write>(&self, writer: &mut W) -> std::io::Result<()> {
            self.count.serialize(writer)
        }
    }

    impl BorshDeserialize for Doubling {
        fn deserialize_reader<R: std::io::Read>(reader: &mut R) -> std::io::Result<Self> {
            let count = u8::deserialize_reader(reader)?;
            Ok(Self {
                count: count.saturating_mul(2),
            })
        }
    }

    impl Storable for Doubling {
        type Key = SingletonKey;

        const COLUMN_FAMILY: ColumnFamily = ColumnFamily::LongLived;
        const DATA_NAME: &'static str = "doubling";
        const VERSION: u8 = 1;
    }

    #[test]
    fn samples_show_their_keys_and_values() {
        let text = text(&[
            (BigEndian::new(&3), CountV2 { count: 7 }),
            (
                BigEndian::new(&4),
                CountV2 {
                    count: u64::from(u32::MAX).saturating_add(2),
                },
            ),
        ]);

        insta::assert_snapshot!(text, @"
        count v2 in Index

        key, 8 bytes:
          636f756e74000203
        value, 8 bytes:
          0700000000000000

        key, 8 bytes:
          636f756e74000204
        value, 8 bytes:
          0100000001000000
        ");
    }

    #[test]
    fn migrated_samples_show_what_they_are_migrated_to() {
        let text = migrated_text::<Shard>(vec![(SingletonKey, CountV1 { count: 7 })]);

        insta::assert_snapshot!(text, @"
        count v1 in LongLived, migrated

        from:
          key, 7 bytes:
            636f756e740001
          value, 1 byte:
            07
        store count in Index:
          key, 8 bytes:
            636f756e74000203
          value, 8 bytes:
            0700000000000000
        delete total in LongLived:
          key, 7 bytes:
            746f74616c0001
        ");
    }

    #[test]
    #[should_panic(expected = "A sample of doubling v1 must read back as the same bytes")]
    fn a_sample_reading_back_differently_is_refused() {
        let _text = text(&[(SingletonKey, Doubling { count: 3 })]);
    }

    #[test]
    fn types_of_the_schema_without_a_snapshot_are_found() {
        let snapshots = tempfile::tempdir().expect("A temporary directory");
        std::fs::write(snapshots.path().join("count_v2.snap"), "").expect("A writable directory");

        assert_eq!(missing(SCHEMA, snapshots.path()), ["total v1"]);
    }
}
