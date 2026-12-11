use std::sync::Arc;

use common::block::BlockMeta;
use lee::V03State;

pub use self::v1::FinalSnapshotRecord;

pub mod v1;

impl FinalSnapshotRecord {
    #[must_use]
    pub fn into_parts(self) -> (V03State, BlockMeta) {
        (Arc::unwrap_or_clone(self.state.0), self.meta)
    }
}
