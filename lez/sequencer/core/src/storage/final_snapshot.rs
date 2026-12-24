use std::sync::Arc;

use chain_state::{EraState, Eras, PastStateError};
use common::block::BlockMeta;
use era_core::EraId;
use sequencer_storage_actor::encoding::BorshArc;

pub use self::v1::{FinalSnapshotRecord, FinalState};

pub mod v1;

impl FinalSnapshotRecord {
    /// The state and the meta. The libraries of `eras` read a past-era state.
    pub fn into_parts(self, eras: &Eras) -> Result<(EraState, BlockMeta), PastStateError> {
        let state = match self.state {
            FinalState::Current(state) => Arc::unwrap_or_clone(state.0).into(),
            FinalState::Past { era, exported } => eras.import_state(EraId(era), &exported)?,
        };
        Ok((state, self.meta))
    }
}

impl From<&EraState> for FinalState {
    /// # Panics
    /// If the library of a past era can't export its own state: the node could not store the chain
    /// it follows.
    fn from(state: &EraState) -> Self {
        match state {
            EraState::Current(state) => Self::Current(BorshArc(Arc::new(state.clone()))),
            EraState::Past(state) => Self::Past {
                era: state.era().0,
                exported: state
                    .export()
                    .expect("The library of a past era exports its own state"),
            },
        }
    }
}
