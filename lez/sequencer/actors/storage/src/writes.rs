//! Writes a store commits together, or not at all.

use std::any::TypeId;

pub use sequencer_storage_actor_derive::Writes;

use crate::{
    ColumnFamily, Result, Storable,
    error::Error,
    keys::encode_key,
    protocol::{Delete, Store},
};

/// [`Store`] and [`Delete`] messages, committed together or not at all, sent in a
/// [`WriteBatch`](crate::protocol::WriteBatch).
///
/// Derive it with [`Writes`](sequencer_storage_actor_derive::Writes).
///
/// Implemented for the messages themselves and for [`Option`]s and [`Vec`]s of writes.
pub trait Writes: Send + Sync + 'static {
    /// Stages every write in `staged`, in order.
    fn write_to(&self, staged: &mut StagedWrites) -> Result<()>;
}

/// Writes a store stages before committing them, with their keys and values encoded.
pub struct StagedWrites {
    pub(crate) writes: Vec<StagedWrite>,
}

/// One write of [`StagedWrites`]: the encoded value to store under `key`, or `None` to delete it.
#[cfg_attr(
    not(feature = "actor"),
    expect(dead_code, reason = "Only the actor reads every field")
)]
pub(crate) struct StagedWrite {
    pub type_id: TypeId,
    pub data_name: &'static str,
    pub column_family: ColumnFamily,
    pub key: Vec<u8>,
    pub value: Option<Vec<u8>>,
}

impl StagedWrites {
    /// Stages every write of `writes`.
    #[cfg(any(feature = "actor", feature = "mock", feature = "test-utils"))]
    pub(crate) fn of(writes: &dyn Writes) -> Result<Self> {
        let mut staged = Self { writes: Vec::new() };
        writes.write_to(&mut staged)?;
        Ok(staged)
    }

    /// Stages storing `value` under `key`, failing if `value` does not encode.
    pub fn store<T: Storable>(&mut self, key: &T::Key, value: &T) -> Result<()> {
        let value = borsh::to_vec(value).map_err(Error::Encoding)?;
        self.writes.push(StagedWrite {
            type_id: TypeId::of::<T>(),
            data_name: T::DATA_NAME,
            column_family: T::COLUMN_FAMILY,
            key: encode_key::<T>(key),
            value: Some(value),
        });
        Ok(())
    }

    /// Stages deleting the value under `key`.
    pub fn delete<T: Storable>(&mut self, key: &T::Key) {
        self.writes.push(StagedWrite {
            type_id: TypeId::of::<T>(),
            data_name: T::DATA_NAME,
            column_family: T::COLUMN_FAMILY,
            key: encode_key::<T>(key),
            value: None,
        });
    }
}

impl<T: Storable> Writes for Store<T> {
    fn write_to(&self, staged: &mut StagedWrites) -> Result<()> {
        staged.store(&self.key, &self.value)
    }
}

impl<T: Storable> Writes for Delete<T> {
    fn write_to(&self, staged: &mut StagedWrites) -> Result<()> {
        staged.delete::<T>(&self.key);
        Ok(())
    }
}

impl<W: Writes> Writes for Option<W> {
    fn write_to(&self, staged: &mut StagedWrites) -> Result<()> {
        self.as_ref()
            .map_or(Ok(()), |writes| writes.write_to(staged))
    }
}

impl<W: Writes> Writes for Vec<W> {
    fn write_to(&self, staged: &mut StagedWrites) -> Result<()> {
        self.iter().try_for_each(|writes| writes.write_to(staged))
    }
}
