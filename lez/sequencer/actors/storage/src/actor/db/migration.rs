//! Running the migrations a database has not applied yet.

use borsh::{BorshDeserialize, BorshSerialize};
use tracing::info;

use super::{Database, iterate_opts};
use crate::{
    ColumnFamily, CustomMigration, Migration, ReadStore as _, Result, Storable,
    encoding::SingletonKey,
    error::Error,
    keys::{decode_entry, encode_key, key_range},
    schema::APPLIED_MIGRATIONS,
    writes::StagedWrites,
};

/// Size a batch of migrated values is committed at.
const BATCH_SIZE: usize = 4 * 1024 * 1024;

/// A migration under the name it is recorded as applied with.
///
/// A list of steps is only ever added to at its end.
#[derive(Debug, Clone, Copy)]
pub struct MigrationStep {
    /// Must not change once the step is released.
    name: &'static str,
    run: Run,
}

/// Adds the writes of a migration to a batch, committing it when it grows large.
type Run = fn(&Database, &mut rocksdb::WriteBatch) -> Result<()>;

impl MigrationStep {
    /// Runs `M` for each value.
    #[must_use]
    pub const fn each<M: Migration>(name: &'static str) -> Self {
        Self {
            name,
            run: run_each::<M>,
        }
    }

    /// Runs `M` once.
    #[must_use]
    pub const fn custom<M: CustomMigration>(name: &'static str) -> Self {
        Self {
            name,
            run: run_custom::<M>,
        }
    }
}

/// Names of the migrations applied to a database, in order.
#[derive(Debug, Default, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub(super) struct AppliedMigrations {
    names: Vec<String>,
}

impl Storable for AppliedMigrations {
    type Key = SingletonKey;

    const COLUMN_FAMILY: ColumnFamily = ColumnFamily::LongLived;
    const DATA_NAME: &'static str = APPLIED_MIGRATIONS;
    const VERSION: u8 = 1;
}

/// [`Database::migrate`].
pub(super) fn run(db: &Database, steps: &[MigrationStep]) -> Result<()> {
    let mut applied = db
        .get::<AppliedMigrations>(&SingletonKey)?
        .unwrap_or_default();

    let mut steps_left = steps.iter();
    for name in &applied.names {
        let known = steps_left.next().map(|step| step.name);
        if known != Some(name.as_str()) {
            return Err(Error::UnknownMigration {
                applied: name.clone(),
                known,
            });
        }
    }

    for MigrationStep { name, run } in steps_left {
        info!(migration = name, "Migrating the database");
        let mut batch = rocksdb::WriteBatch::default();
        run(db, &mut batch)?;

        applied.names.push((*name).to_owned());
        batch.put_cf(
            db.column_family(AppliedMigrations::COLUMN_FAMILY),
            encode_key::<AppliedMigrations>(&SingletonKey),
            borsh::to_vec(&applied)?,
        );
        db.db.write(batch)?;
    }

    Ok(())
}

fn run_each<M: Migration>(db: &Database, batch: &mut rocksdb::WriteBatch) -> Result<()> {
    let cf = db.column_family(M::From::COLUMN_FAMILY);
    let mut iter = db
        .db
        .raw_iterator_cf_opt(cf, iterate_opts(key_range::<M::From>()));
    iter.seek_to_first();

    while let Some((encoded_key, value)) = iter.item() {
        let (key, value) = decode_entry::<M::From>(encoded_key, value)?;
        batch.delete_cf(cf, encoded_key);
        db.add_writes(batch, StagedWrites::of(&M::migrate(key, value))?);

        if batch.size_in_bytes() >= BATCH_SIZE {
            db.db.write(std::mem::take(batch))?;
        }
        iter.next();
    }
    // An iterator stops at an error as it does at the last entry.
    iter.status()?;

    Ok(())
}

fn run_custom<M: CustomMigration>(db: &Database, batch: &mut rocksdb::WriteBatch) -> Result<()> {
    let writes = M::migrate(db)?;
    db.add_writes(batch, StagedWrites::of(&writes)?);
    Ok(())
}

#[cfg(test)]
mod tests;
