use std::sync::Arc;

use lee::V03State;

pub use self::v1::HeadStateRecord;

pub mod v1;

impl HeadStateRecord {
    #[must_use]
    pub fn into_state(self) -> V03State {
        Arc::unwrap_or_clone(self.state.0)
    }
}
