//! Turning values of old types into values of other types.

use crate::{Result, Storable, writes::Writes};

/// Turns every value of an old type into writes, e.g. of the next version of the type.
///
/// Each value is deleted along with its writes being made, so an interrupted migration has the
/// values left to do.
///
/// Types it is written with must not change once it is released.
pub trait Migration: 'static {
    /// The old type, no longer stored once migrated.
    type From: Storable;

    /// Writes made from one value.
    type To: Writes;

    /// Distinct keys must not make writes of the same keys, else values replace each other.
    fn migrate(key: <Self::From as Storable>::Key, value: Self::From) -> Self::To;
}

/// Turns any stored data into writes, e.g. many values into one.
///
/// The writes are committed all together, so must fit in memory. Use [`Migration`] when each value
/// can be migrated on its own.
///
/// Types it reads and writes must not change once it is released.
pub trait CustomMigration: 'static {
    type To: Writes;

    fn migrate(stored: &impl ReadStore) -> Result<Self::To>;
}

/// Reads data kept in the store, by type.
pub trait ReadStore {
    fn get<T: Storable>(&self, key: &T::Key) -> Result<Option<T>>;

    /// Every `T` with its key, in key order.
    fn iter<T: Storable>(&self) -> impl DoubleEndedIterator<Item = Result<(T::Key, T)>> + '_;
}
