//! What the sequencer core keeps in the store.

use kameo::message::Message;
use sequencer_storage_actor::{
    Result, Schema, StoredType, Stores, Writes,
    protocol::{Store, WriteBatch},
};
use trait_set::trait_set;

use self::blocks::{
    AccountBlockRecord, BlockDeletes, BlockEventsRecord, BlockIdByHashRecord,
    BlockIdByTransactionRecord, BlockRecord, ChainWrites, HeadWrites,
};
pub use self::{
    channel_view::ChannelViewRecord, final_snapshot::FinalSnapshotRecord,
    head_state::HeadStateRecord, system_approvals::SystemApprovalsRecord,
    zone_anchor::ZoneAnchorRecord,
};

pub mod blocks;
pub mod channel_view;
pub mod final_snapshot;
pub mod head_state;
pub mod system_approvals;
pub mod zone_anchor;

#[cfg(test)]
mod samples;

/// Every type the sequencer core stores.
pub const SCHEMA: Schema = Schema::new(&[
    StoredType::of::<SystemApprovalsRecord>(),
    StoredType::of::<ZoneAnchorRecord>(),
    StoredType::of::<ChannelViewRecord>(),
    StoredType::of::<BlockRecord>(),
    StoredType::of::<BlockIdByHashRecord>(),
    StoredType::of::<BlockIdByTransactionRecord>(),
    StoredType::of::<AccountBlockRecord>(),
    StoredType::of::<BlockEventsRecord>(),
    StoredType::of::<HeadStateRecord>(),
    StoredType::of::<FinalSnapshotRecord>(),
]);

trait_set! {
    /// A storage actor keeping everything the sequencer core stores.
    pub trait CoreStorage = Stores<SystemApprovalsRecord>
        + Stores<ZoneAnchorRecord>
        + Stores<ChannelViewRecord>
        + Stores<BlockRecord>
        + Stores<BlockIdByHashRecord>
        + Stores<BlockIdByTransactionRecord>
        + Stores<AccountBlockRecord>
        + Stores<BlockEventsRecord>
        + Stores<HeadStateRecord>
        + Stores<FinalSnapshotRecord>
        + Message<WriteBatch<ChainWrites>, Reply = Result<()>>
        + Message<WriteBatch<ReplayWrites>, Reply = Result<()>>
        + Message<WriteBatch<BlockDeletes>, Reply = Result<()>>
        + Message<WriteBatch<HeadWrites>, Reply = Result<()>>;
}

/// Writes of finalized channel entries replayed while bootstrapping.
#[derive(Writes)]
pub struct ReplayWrites {
    pub chain: ChainWrites,
    pub anchor: Option<Store<ZoneAnchorRecord>>,
}

#[cfg(test)]
mod tests {
    #[test]
    fn every_stored_type_has_a_layout_test() {
        sequencer_storage_actor::assert_every_layout_tested!(super::SCHEMA);
    }
}
