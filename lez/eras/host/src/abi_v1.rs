//! [`EraLibrary`] over [`era_core::abi::v1`].

use std::ptr;

use borsh::BorshDeserialize;
use era_core::{
    EraId,
    abi::{
        stable::{Buf, Slice},
        v1::{
            self, ApplyBlockFn, ApplyInput, BlockSummaryFn, ExportStateFn, ImportStateFn,
            MigrateFromPreviousFn, OpenPreGenesisFn, State, StateCloneFn, StateFreeFn,
            StateSummary, StateSummaryFn, Status,
        },
    },
};
use libloading::Library;

use crate::{CallError, EraLibrary, LibraryState, PastBlock};

/// The calls of a library that speaks ABI version 1. They stay valid because no library is ever
/// closed.
#[derive(Clone, Copy)]
pub struct AbiV1 {
    era: EraId,
    open_pre_genesis: OpenPreGenesisFn,
    import_state: ImportStateFn,
    migrate_from_previous: MigrateFromPreviousFn,
    state_clone: StateCloneFn,
    state_free: StateFreeFn,
    state_summary: StateSummaryFn,
    block_summary: BlockSummaryFn,
    apply_block: ApplyBlockFn,
    export_state: ExportStateFn,
}

impl AbiV1 {
    /// # Safety
    /// `library` is the library of `era` and speaks ABI version 1.
    #[expect(
        clippy::multiple_unsafe_ops_per_block,
        reason = "every lookup rests on the same guarantee"
    )]
    pub unsafe fn bind(era: EraId, library: &'static Library) -> Result<Self, libloading::Error> {
        // SAFETY: the caller guarantees the library speaks ABI version 1, which gives each symbol
        // the type its field has.
        unsafe {
            Ok(Self {
                era,
                open_pre_genesis: *library.get(v1::OPEN_PRE_GENESIS_SYMBOL)?,
                import_state: *library.get(v1::IMPORT_STATE_SYMBOL)?,
                migrate_from_previous: *library.get(v1::MIGRATE_FROM_PREVIOUS_SYMBOL)?,
                state_clone: *library.get(v1::STATE_CLONE_SYMBOL)?,
                state_free: *library.get(v1::STATE_FREE_SYMBOL)?,
                state_summary: *library.get(v1::STATE_SUMMARY_SYMBOL)?,
                block_summary: *library.get(v1::BLOCK_SUMMARY_SYMBOL)?,
                apply_block: *library.get(v1::APPLY_BLOCK_SYMBOL)?,
                export_state: *library.get(v1::EXPORT_STATE_SYMBOL)?,
            })
        }
    }

    /// The state `make` writes.
    fn new_state(
        self,
        make: impl FnOnce(*mut State, *mut Buf) -> Status,
    ) -> Result<Box<dyn LibraryState>, CallError> {
        let mut state = ptr::null_mut();
        call(|out| make(&raw mut state, out))?;
        Ok(Box::new(StateV1 { abi: self, state }))
    }
}

impl EraLibrary for AbiV1 {
    fn era(&self) -> EraId {
        self.era
    }

    fn open_pre_genesis(&self, channel_id: &[u8; 32]) -> Result<Box<dyn LibraryState>, CallError> {
        // SAFETY: `channel_id` is valid for reads, `state` and `out` for writes.
        self.new_state(|state, out| unsafe { (self.open_pre_genesis)(channel_id, state, out) })
    }

    fn import_state(&self, exported: &[u8]) -> Result<Box<dyn LibraryState>, CallError> {
        // SAFETY: `state` and `out` are valid for writes.
        self.new_state(|state, out| unsafe { (self.import_state)(exported.into(), state, out) })
    }

    fn migrate_from_previous(&self, exported: &[u8]) -> Result<Box<dyn LibraryState>, CallError> {
        self.new_state(|state, out| {
            // SAFETY: `state` and `out` are valid for writes.
            unsafe { (self.migrate_from_previous)(exported.into(), state, out) }
        })
    }

    fn read_block(&self, bytes: Vec<u8>) -> Result<PastBlock, CallError> {
        // SAFETY: `out` is valid for writes.
        let out = call(|out| unsafe { (self.block_summary)(bytes.as_slice().into(), out) })?;
        Ok(PastBlock {
            era: self.era,
            summary: decode::<v1::BlockSummary>(&out)?,
            bytes: bytes.into(),
        })
    }
}

/// A live state of the library behind `abi`, freed on drop.
struct StateV1 {
    abi: AbiV1,
    state: State,
}

// SAFETY: ABI version 1 lets any thread use a state.
unsafe impl Send for StateV1 {}
// SAFETY: ABI version 1 lets the calls that only read a state run at once, and only those take
// `&self`.
unsafe impl Sync for StateV1 {}

impl LibraryState for StateV1 {
    fn era(&self) -> EraId {
        self.abi.era
    }

    fn boxed_clone(&self) -> Box<dyn LibraryState> {
        // SAFETY: `self.state` is a live state of this library.
        let state = unsafe { (self.abi.state_clone)(self.state) };
        assert!(
            !state.is_null(),
            "The library of era {} failed to copy a state",
            self.abi.era
        );
        Box::new(Self {
            abi: self.abi,
            state,
        })
    }

    fn summary(&self) -> Result<StateSummary, CallError> {
        // SAFETY: `self.state` is a live state of this library, and `out` is valid for writes.
        decode(&call(|out| unsafe {
            (self.abi.state_summary)(self.state, out)
        })?)
    }

    fn apply_block(&mut self, input: &ApplyInput) -> Result<(), CallError> {
        let input = borsh::to_vec(input).expect("The input encodes");
        // SAFETY: `self.state` is a live state of this library that nothing else uses during the
        // call, and `out` is valid for writes.
        call(|out| unsafe {
            (self.abi.apply_block)(self.state, Slice::from(input.as_slice()), out)
        })?;
        Ok(())
    }

    fn export(&self) -> Result<Vec<u8>, CallError> {
        // SAFETY: `self.state` is a live state of this library, and `out` is valid for writes.
        let out = call(|out| unsafe { (self.abi.export_state)(self.state, out) })?;
        Ok(out.as_slice().to_vec())
    }
}

impl Drop for StateV1 {
    fn drop(&mut self) {
        // SAFETY: `self.state` is a live state of this library, not used after this.
        unsafe {
            (self.abi.state_free)(self.state);
        }
    }
}

/// The output of a call that writes it to the buffer it is given.
fn call(make: impl FnOnce(*mut Buf) -> Status) -> Result<Buf, CallError> {
    let mut out = Buf::EMPTY;
    let status = make(&raw mut out);
    if status == v1::OK {
        return Ok(out);
    }
    Err(CallError {
        message: String::from_utf8_lossy(out.as_slice()).into_owned(),
        is_retryable: status == v1::RETRYABLE,
    })
}

fn decode<T: BorshDeserialize>(out: &Buf) -> Result<T, CallError> {
    borsh::from_slice(out.as_slice()).map_err(|err| CallError {
        message: format!("The library's answer does not decode: {err}"),
        is_retryable: false,
    })
}
