//! The types a store keeps.

use std::any::TypeId;

use crate::storable::{ColumnFamily, Storable};

/// [`Storable::DATA_NAME`] of the record of applied migrations.
pub(crate) const APPLIED_MIGRATIONS: &str = "applied_migrations";

/// How values of a type are kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoredType {
    pub(crate) type_id: TypeId,
    pub(crate) data_name: &'static str,
    pub(crate) version: u8,
    pub(crate) column_family: ColumnFamily,
}

impl StoredType {
    #[must_use]
    pub const fn of<T: Storable>() -> Self {
        Self {
            type_id: TypeId::of::<T>(),
            data_name: T::DATA_NAME,
            version: T::VERSION,
            column_family: T::COLUMN_FAMILY,
        }
    }
}

/// Types a store keeps, in their current versions.
#[derive(Debug, Clone, Copy)]
pub struct Schema {
    types: &'static [StoredType],
    merged: &'static [Self],
}

impl Schema {
    /// The schema of `types`.
    ///
    /// # Panics
    ///
    /// If a [`Storable::DATA_NAME`] is reserved, is not in snake case or is shared by two types.
    /// Make it a constant for that to fail the build.
    #[must_use]
    pub const fn new(types: &'static [StoredType]) -> Self {
        let mut left = types;
        while let [stored, next @ ..] = left {
            assert!(
                is_snake_case(stored.data_name),
                "A data name must be in snake case"
            );
            assert!(
                !same(stored.data_name, APPLIED_MIGRATIONS),
                "A data name must not be reserved"
            );
            assert!(
                !has_data_name(next, stored.data_name),
                "Two stored types must not share a data name"
            );
            left = next;
        }

        Self { types, merged: &[] }
    }

    /// The schema of the types of all `schemas`.
    ///
    /// # Panics
    ///
    /// If two schemas have a [`Storable::DATA_NAME`] in common. Make it a constant for that to fail
    /// the build.
    #[must_use]
    pub const fn merge(schemas: &'static [Self]) -> Self {
        let mut left = schemas;
        while let [schema, next @ ..] = left {
            let mut others = next;
            while let [other, next_others @ ..] = others {
                assert!(
                    schema.is_disjoint(*other),
                    "Two stored types must not share a data name"
                );
                others = next_others;
            }
            left = next;
        }

        Self {
            types: &[],
            merged: schemas,
        }
    }

    /// Every type of the schema.
    #[must_use]
    pub fn types(self) -> Vec<StoredType> {
        let mut types = self.types.to_vec();
        for schema in self.merged {
            types.extend(schema.types());
        }
        types
    }

    const fn is_disjoint(self, other: Self) -> bool {
        let mut types = self.types;
        while let [stored, next @ ..] = types {
            if other.has(stored.data_name) {
                return false;
            }
            types = next;
        }

        let mut merged = self.merged;
        while let [schema, next @ ..] = merged {
            if !schema.is_disjoint(other) {
                return false;
            }
            merged = next;
        }

        true
    }

    const fn has(self, data_name: &str) -> bool {
        if has_data_name(self.types, data_name) {
            return true;
        }

        let mut merged = self.merged;
        while let [schema, next @ ..] = merged {
            if schema.has(data_name) {
                return true;
            }
            merged = next;
        }

        false
    }
}

const fn has_data_name(types: &[StoredType], data_name: &str) -> bool {
    let mut left = types;
    while let [stored, next @ ..] = left {
        if same(stored.data_name, data_name) {
            return true;
        }
        left = next;
    }
    false
}

const fn is_snake_case(name: &str) -> bool {
    let mut rest = name.as_bytes();
    let mut previous = None;
    while let [byte, next @ ..] = rest {
        match (previous, *byte) {
            (_, b'a'..=b'z') | (Some(_), b'0'..=b'9') | (Some(b'a'..=b'z' | b'0'..=b'9'), b'_') => {
            }
            _ => return false,
        }
        previous = Some(*byte);
        rest = next;
    }
    matches!(previous, Some(b'a'..=b'z' | b'0'..=b'9'))
}

/// `left == right`, which can't be used in constants.
const fn same(left: &str, right: &str) -> bool {
    let mut left = left.as_bytes();
    let mut right = right.as_bytes();
    while let ([left_byte, left_rest @ ..], [right_byte, right_rest @ ..]) = (left, right) {
        if *left_byte != *right_byte {
            return false;
        }
        left = left_rest;
        right = right_rest;
    }
    left.is_empty() && right.is_empty()
}

#[cfg(test)]
mod tests {
    use borsh::{BorshDeserialize, BorshSerialize};

    use super::*;
    use crate::encoding::SingletonKey;

    const FIRST: Schema = Schema::new(&[StoredType::of::<First>()]);
    const FIRST_OF_ALL: Schema = Schema::new(&[StoredType::of::<FirstOfAll>()]);
    const FIRST_IMPOSTOR: Schema = Schema::new(&[StoredType::of::<FirstImpostor>()]);
    const RESERVED: &[StoredType] = &[StoredType::of::<Reserved>()];
    const SHARED: &[StoredType] = &[
        StoredType::of::<First>(),
        StoredType::of::<FirstOfAll>(),
        StoredType::of::<FirstImpostor>(),
    ];

    #[derive(BorshSerialize, BorshDeserialize)]
    struct First;

    impl Storable for First {
        type Key = SingletonKey;

        const COLUMN_FAMILY: ColumnFamily = ColumnFamily::LongLived;
        const DATA_NAME: &'static str = "first";
        const VERSION: u8 = 1;
    }

    /// Shares the name of [`First`].
    #[derive(BorshSerialize, BorshDeserialize)]
    struct FirstImpostor;

    impl Storable for FirstImpostor {
        type Key = SingletonKey;

        const COLUMN_FAMILY: ColumnFamily = ColumnFamily::Index;
        const DATA_NAME: &'static str = First::DATA_NAME;
        const VERSION: u8 = 2;
    }

    /// Has a name [`First`]'s is a prefix of.
    #[derive(BorshSerialize, BorshDeserialize)]
    struct FirstOfAll;

    impl Storable for FirstOfAll {
        type Key = SingletonKey;

        const COLUMN_FAMILY: ColumnFamily = ColumnFamily::LongLived;
        const DATA_NAME: &'static str = "first_of_all";
        const VERSION: u8 = 1;
    }

    #[derive(BorshSerialize, BorshDeserialize)]
    struct Reserved;

    impl Storable for Reserved {
        type Key = SingletonKey;

        const COLUMN_FAMILY: ColumnFamily = ColumnFamily::LongLived;
        const DATA_NAME: &'static str = APPLIED_MIGRATIONS;
        const VERSION: u8 = 1;
    }

    #[test]
    fn schemas_with_names_that_differ_merge() {
        const MERGED: Schema =
            Schema::merge(&[FIRST, Schema::merge(&[Schema::new(&[]), FIRST_OF_ALL])]);

        assert_eq!(
            MERGED.types(),
            vec![StoredType::of::<First>(), StoredType::of::<FirstOfAll>()]
        );
    }

    #[test]
    #[should_panic(expected = "Two stored types must not share a data name")]
    fn a_name_shared_in_a_schema_is_refused() {
        let _schema = Schema::new(SHARED);
    }

    #[test]
    #[should_panic(expected = "Two stored types must not share a data name")]
    fn a_name_shared_by_merged_schemas_is_refused() {
        let _schema = Schema::merge(&[FIRST, FIRST_OF_ALL, FIRST_IMPOSTOR]);
    }

    #[test]
    #[should_panic(expected = "Two stored types must not share a data name")]
    fn a_name_shared_with_a_schema_merged_before_is_refused() {
        const FIRSTS: Schema = Schema::merge(&[FIRST_OF_ALL, FIRST]);

        let _schema = Schema::merge(&[FIRSTS, FIRST_IMPOSTOR]);
    }

    #[test]
    #[should_panic(expected = "A data name must not be reserved")]
    fn a_reserved_name_is_refused() {
        let _schema = Schema::new(RESERVED);
    }

    #[test]
    fn snake_case_is_told_apart() {
        for name in ["block", "b", "block_id_by_hash", "block2", "block_2_id"] {
            assert!(is_snake_case(name), "{name:?} is in snake case");
        }
        for name in [
            "",
            "_",
            "Block",
            "blockId",
            "block-id",
            "block id",
            "_block",
            "block_",
            "block__id",
            "2_blocks",
            "executor/block",
            "executor::block",
            "block\0",
            "bl\u{f6}ck",
        ] {
            assert!(!is_snake_case(name), "{name:?} is not in snake case");
        }
    }
}
