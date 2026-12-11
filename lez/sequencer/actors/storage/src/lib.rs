//! Storage Actor is responsible for persisting data in local database.

#[cfg(feature = "actor")]
pub use actor::{MigrationStep, StorageActor};
pub use migration::{CustomMigration, Migration, ReadStore};
pub use schema::{Schema, StoredType};
pub use storable::{ColumnFamily, Storable};
pub use r#trait::{StorageActorTrait, Stores};
pub use writes::Writes;

// Lets the `Writes` derive name this crate from within it.
extern crate self as sequencer_storage_actor;

#[cfg(feature = "actor")]
pub mod actor;
pub mod encoding;
pub mod error;
mod keys;
#[cfg(feature = "test-utils")]
pub mod layout;
pub mod migration;
#[cfg(feature = "mock")]
pub mod mock;
pub mod protocol;
pub mod schema;
pub mod storable;
pub mod r#trait;
pub mod utils;
pub mod writes;

pub type Result<T> = std::result::Result<T, error::Error>;
