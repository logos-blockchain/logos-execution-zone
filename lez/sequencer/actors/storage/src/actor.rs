use std::{any::TypeId, collections::HashSet, path::Path};

use kameo::{
    Actor,
    actor::{ActorRef, WeakActorRef},
    error::ActorStopReason,
    message::{Context, Message},
};

pub use self::db::MigrationStep;
use crate::{
    ReadStore as _, Result, Schema, Storable, StorageActorTrait,
    error::Error,
    protocol::{
        Count, DbDump, Delete, DumpDb, Get, GetFirst, GetLast, GetRange, GetRangeBack, Store,
        WriteBatch,
    },
    writes::{StagedWrites, Writes},
};

mod db;
#[cfg(test)]
mod tests;

pub struct StorageActor {
    /// `None` after [`Actor::on_stop`] closed the database.
    db: Option<db::Database>,
    /// Types of the schema.
    stored: HashSet<TypeId>,
}

impl StorageActor {
    /// Creates a new `StorageActor` with a database at `location`.
    /// If the database does not exist, it will be created.
    ///
    /// Runs the `migrations` not applied to the database yet, in order. Fails if it then holds data
    /// that is not in `schema`, or if it has migrations applied that `migrations` does not start
    /// with, e.g. by a newer build.
    pub fn new(location: &Path, schema: Schema, migrations: &[MigrationStep]) -> Result<Self> {
        let db = db::Database::new(location)?;
        db.migrate(migrations)?;
        db.check_schema(schema)?;
        Ok(Self {
            db: Some(db),
            stored: schema.types().iter().map(|stored| stored.type_id).collect(),
        })
    }

    /// Creates a fresh database at `location` from `dump`.
    pub fn restore_from_dump(location: &Path, dump: &DbDump) -> Result<()> {
        let dump = db::Dump::from_bytes(&dump.bytes)?;
        db::Database::restore(location, &dump)?;
        Ok(())
    }

    /// The open database.
    ///
    /// # Panics
    ///
    /// If called after the actor has stopped, which can't happen for message handlers as kameo
    /// stops delivering messages before [`Actor::on_stop`].
    const fn db(&self) -> &db::Database {
        self.db
            .as_ref()
            .expect("Database is closed, the actor has already stopped")
    }

    /// The open database, if `T` is in the schema.
    ///
    /// # Panics
    ///
    /// As [`Self::db`] does.
    fn db_of<T: Storable>(&self) -> Result<&db::Database> {
        self.check_stored(TypeId::of::<T>(), T::DATA_NAME)?;
        Ok(self.db())
    }

    fn check_stored(&self, type_id: TypeId, data_name: &'static str) -> Result<()> {
        if self.stored.contains(&type_id) {
            Ok(())
        } else {
            Err(Error::NotInSchema(data_name))
        }
    }
}

impl StorageActorTrait for StorageActor {}

impl Actor for StorageActor {
    type Args = Self;
    type Error = Error;

    async fn on_start(args: Self::Args, _actor_ref: ActorRef<Self>) -> Result<Self> {
        Ok(args)
    }

    /// Closes the database, releasing the rocksdb lock on its directory.
    async fn on_stop(
        &mut self,
        _actor_ref: WeakActorRef<Self>,
        _reason: ActorStopReason,
    ) -> Result<()> {
        let Self { db, stored: _ } = self;

        drop(db.take());

        Ok(())
    }
}

impl<T: Storable> Message<Store<T>> for StorageActor {
    type Reply = Result<()>;

    async fn handle(
        &mut self,
        Store { key, value }: Store<T>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.db_of::<T>()?.put(&key, &value)
    }
}

impl<T: Storable> Message<Get<T>> for StorageActor {
    type Reply = Result<Option<T>>;

    async fn handle(
        &mut self,
        Get { key }: Get<T>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.db_of::<T>()?.get(&key)
    }
}

impl<T: Storable> Message<Delete<T>> for StorageActor {
    type Reply = Result<()>;

    async fn handle(
        &mut self,
        Delete { key }: Delete<T>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.db_of::<T>()?.delete::<T>(&key)
    }
}

impl<T: Storable> Message<GetRange<T>> for StorageActor {
    type Reply = Result<Vec<(T::Key, T)>>;

    async fn handle(
        &mut self,
        GetRange { start, end, limit }: GetRange<T>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.db_of::<T>()?
            .iter_range::<T>(&start, end.as_ref())
            .take(limit)
            .collect()
    }
}

impl<T: Storable> Message<GetRangeBack<T>> for StorageActor {
    type Reply = Result<Vec<(T::Key, T)>>;

    async fn handle(
        &mut self,
        GetRangeBack { start, end, limit }: GetRangeBack<T>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.db_of::<T>()?
            .iter_range_back::<T>(&start, end.as_ref())
            .take(limit)
            .collect()
    }
}

impl<T: Storable> Message<GetFirst<T>> for StorageActor {
    type Reply = Result<Option<(T::Key, T)>>;

    async fn handle(
        &mut self,
        _msg: GetFirst<T>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.db_of::<T>()?.iter::<T>().next().transpose()
    }
}

impl<T: Storable> Message<GetLast<T>> for StorageActor {
    type Reply = Result<Option<(T::Key, T)>>;

    async fn handle(
        &mut self,
        _msg: GetLast<T>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.db_of::<T>()?.iter::<T>().next_back().transpose()
    }
}

impl<T: Storable> Message<Count<T>> for StorageActor {
    type Reply = Result<usize>;

    async fn handle(
        &mut self,
        _msg: Count<T>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.db_of::<T>()?.count::<T>()
    }
}

impl<W: Writes> Message<WriteBatch<W>> for StorageActor {
    type Reply = Result<()>;

    async fn handle(
        &mut self,
        WriteBatch(writes): WriteBatch<W>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let staged = StagedWrites::of(&writes)?;
        for write in &staged.writes {
            self.check_stored(write.type_id, write.data_name)?;
        }
        self.db().write(staged)
    }
}

impl Message<DumpDb> for StorageActor {
    type Reply = Result<DbDump>;

    async fn handle(
        &mut self,
        DumpDb: DumpDb,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        Ok(DbDump {
            bytes: self.db().dump()?.to_bytes()?,
        })
    }
}
