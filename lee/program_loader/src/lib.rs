//! Native program deployment and updates through [`PROGRAM_LOADER_ACCOUNT_ID`].
//!
//! Instructions only change loader actor states. Every write target must be `is_authorized`, and
//! every loader actor state is a tagged [`LoaderEntry`], so a segment and a header can never be
//! read as each other.
//!
//! The loader is protocol code that runs only at public settlement: [`handle_message`] handles each
//! message against the target's live loader actor state.
use borsh::{BorshDeserialize, BorshSerialize};
pub use lee_core::program::{ProgramHeader, immutable_mirror_commitment};
use lee_core::{
    Commitment,
    account::{AccountId, ActorState},
    native_token::NATIVE_TOKEN_PROGRAM_ID,
    program::{PROGRAM_LOADER_ACCOUNT_ID, ProgramId, ReceiveInput, Response, Transition},
};

/// Hard cap on a deployed program's segment chain length, bounding a resolution walk.
pub const MAX_PROGRAM_SEGMENTS: usize = 20;

/// Recommended bytecode chunk size for deployment.
///
/// This is a client-side batching choice, not a limit enforced by the program.
pub const MAX_SEGMENT_DATA_LEN: usize = 96 * 1024;

/// Most `PT_LOAD` segments a deployed program may carry.
pub const MAX_LOAD_SEGMENTS: usize = 8;

/// Most summed `p_memsz` a deployed program's `PT_LOAD` segments may carry.
pub const MAX_LOADABLE_MEMORY: u64 = 4 << 20;

/// Where rules v1 loads a checked program's code. No risc0 guest is linked there.
pub const CHECKED_CODE: core::ops::Range<u32> = 0x2000_0000..0x3000_0000;

/// Variants are append-only. Borsh encodes the variant as a leading tag byte, so inserting one
/// ahead of `WriteSegment` shifts every existing encoding.
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum Message {
    /// Writes a new segment to the target's empty loader actor state; the target must be
    /// authorized.
    ///
    /// If `next_segment` is `Some`, that account must already hold a valid [`ProgramSegment`].
    /// Segments are immutable and linked from tail to head.
    WriteSegment {
        bytecode: Vec<u8>,
        next_segment: Option<AccountId>,
    },
    CreateHeader {
        first_segment: AccountId,
        immutable: bool,
    },
    UpdateHeader {
        first_segment: AccountId,
        immutable: bool,
    },
    /// Creates a header as [`Message::CreateHeader`] does, but fails unless the chain's image ID
    /// is `image_id`.
    CreateHeaderOf {
        first_segment: AccountId,
        image_id: ProgramId,
        immutable: bool,
    },
    /// Fails unless the target holds a mutable header. Changes nothing.
    AssertMutable,
}

/// One link in a program's bytecode chain: a chunk of the ELF plus where the next chunk lives,
/// tail-to-head — the account itself carries no notion of "first" or "last".
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct ProgramSegment {
    pub bytecode: Vec<u8>,
    /// The next segment toward the head of the chain, or `None` if this is the head (the first
    /// segment executed, chronologically the last one written).
    pub next_segment: Option<AccountId>,
}

/// What the loader's actor state in an account holds. The tag keeps a header and a segment from
/// decoding as each other; variants are append-only.
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum LoaderEntry {
    Header(ProgramHeader),
    Segment(ProgramSegment),
}

impl LoaderEntry {
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        borsh::to_vec(self).expect("loader entry serializes")
    }

    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        borsh::from_slice(bytes).ok()
    }
}

/// A header or a segment as the loader's actor state holds it: a tagged [`LoaderEntry`].
pub trait LoaderActorState: Sized {
    #[must_use]
    fn to_loader_actor_state(self) -> Vec<u8>;

    #[must_use]
    fn from_loader_actor_state(bytes: &[u8]) -> Option<Self>;
}

impl LoaderActorState for ProgramHeader {
    fn to_loader_actor_state(self) -> Vec<u8> {
        LoaderEntry::Header(self).to_bytes()
    }

    fn from_loader_actor_state(bytes: &[u8]) -> Option<Self> {
        match LoaderEntry::from_bytes(bytes)? {
            LoaderEntry::Header(header) => Some(header),
            LoaderEntry::Segment(_) => None,
        }
    }
}

impl LoaderActorState for ProgramSegment {
    fn to_loader_actor_state(self) -> Vec<u8> {
        LoaderEntry::Segment(self).to_bytes()
    }

    fn from_loader_actor_state(bytes: &[u8]) -> Option<Self> {
        match LoaderEntry::from_bytes(bytes)? {
            LoaderEntry::Segment(segment) => Some(segment),
            LoaderEntry::Header(_) => None,
        }
    }
}

/// Why [`build_segments`] refused a program before any segment was uploaded.
#[derive(Debug, thiserror::Error, Clone, Copy, PartialEq, Eq)]
pub enum SegmentChainError {
    #[error("Program bytecode splits into {expected} segment(s) but {actual} were supplied")]
    CountMismatch { expected: usize, actual: usize },
    #[error("Program needs {count} segments, over the {MAX_PROGRAM_SEGMENTS}-segment cap")]
    TooManySegments { count: usize },
}

/// How many segments [`build_segments`] splits `user_elf` into.
#[must_use]
pub const fn segment_count(user_elf: &[u8]) -> usize {
    user_elf.len().div_ceil(MAX_SEGMENT_DATA_LEN)
}

/// The `PT_LOAD` segment count and summed `p_memsz` of an ELF32, `None` if its program headers do
/// not parse.
#[must_use]
pub fn loadable_memory(elf: &[u8]) -> Option<(usize, u64)> {
    const PT_LOAD: u32 = 1;
    let bytes = |at: usize, len: usize| elf.get(at..at.checked_add(len)?);
    let u16_at = |at| Some(u16::from_le_bytes(bytes(at, 2)?.try_into().ok()?));
    let u32_at = |at| Some(u32::from_le_bytes(bytes(at, 4)?.try_into().ok()?));

    let table = usize::try_from(u32_at(28)?).ok()?;
    let entry_len = usize::from(u16_at(42)?);
    let mut segments = 0_usize;
    let mut memory = 0_u64;
    for index in 0..usize::from(u16_at(44)?) {
        let header = table.checked_add(index.checked_mul(entry_len)?)?;
        if u32_at(header)? == PT_LOAD {
            segments = segments.checked_add(1)?;
            memory = memory.checked_add(u64::from(u32_at(header.checked_add(20)?)?))?;
        }
    }
    Some((segments, memory))
}

/// Whether the entry point of an ELF32 is where a checked program's code is loaded.
#[must_use]
pub fn has_checked_entry(elf: &[u8]) -> bool {
    elf.get(24..28)
        .and_then(|bytes| bytes.try_into().ok())
        .is_some_and(|bytes| CHECKED_CODE.contains(&u32::from_le_bytes(bytes)))
}

/// The image ID and bytecode of the program whose header is at `account_id`, walking its segment
/// chain through `loader_actor_state`.
#[must_use]
pub fn get_program_via<'state>(
    account_id: AccountId,
    loader_actor_state: impl Fn(AccountId) -> Option<&'state ActorState>,
) -> Option<(ProgramId, Vec<u8>)> {
    let header = ProgramHeader::from_loader_actor_state(loader_actor_state(account_id)?)?;

    let mut elf = Vec::new();
    let mut next = Some(header.program_first_segment);
    let mut segment_count = 0_usize;
    while let Some(segment_id) = next {
        segment_count = segment_count.checked_add(1)?;
        if segment_count > MAX_PROGRAM_SEGMENTS {
            return None;
        }
        let segment = ProgramSegment::from_loader_actor_state(loader_actor_state(segment_id)?)?;
        elf.extend_from_slice(&segment.bytecode);
        next = segment.next_segment;
    }

    Some((header.image_id, elf))
}

/// Splits `user_elf` into a segment chain written to `segment_ids`, each linking to the next.
/// A deployer's pre-check.
pub fn build_segments(
    user_elf: &[u8],
    segment_ids: &[AccountId],
) -> Result<Vec<ProgramSegment>, SegmentChainError> {
    let count = segment_count(user_elf);
    if count != segment_ids.len() {
        return Err(SegmentChainError::CountMismatch {
            expected: count,
            actual: segment_ids.len(),
        });
    }
    if count > MAX_PROGRAM_SEGMENTS {
        return Err(SegmentChainError::TooManySegments { count });
    }
    Ok(user_elf
        .chunks(MAX_SEGMENT_DATA_LEN)
        .enumerate()
        .map(|(index, chunk)| ProgramSegment {
            bytecode: chunk.to_vec(),
            next_segment: segment_ids.get(index.saturating_add(1)).copied(),
        })
        .collect())
}

pub fn handle_message<'state>(
    input: &ReceiveInput,
    actor_state: impl Fn(AccountId) -> &'state ActorState,
) -> (Transition, Option<Commitment>) {
    let message: Message = borsh::from_slice(&input.message).expect("a loader message must decode");
    assert_eq!(
        input.receiver.program_account_id, PROGRAM_LOADER_ACCOUNT_ID,
        "a loader message must target (account, PROGRAM_LOADER_ACCOUNT_ID)"
    );
    reject_reserved_target(input.receiver.account_id);

    let (bytes, new_commitment) = match message {
        Message::WriteSegment {
            bytecode,
            next_segment,
        } => {
            assert!(
                input.pre_state.is_empty(),
                "segment target already deployed"
            );
            assert!(
                input.is_authorized(),
                "WriteSegment target must be an authorized account"
            );
            if let Some(next) = next_segment {
                assert!(
                    ProgramSegment::from_loader_actor_state(actor_state(next)).is_some(),
                    "`next_segment` must already hold a valid segment \u{2014} segments are linked tail-to-head"
                );
            }
            let segment = ProgramSegment {
                bytecode,
                next_segment,
            };
            (segment.to_loader_actor_state(), None)
        }
        Message::CreateHeader {
            first_segment,
            immutable,
        } => {
            assert!(input.pre_state.is_empty(), "header target already deployed");
            assert!(
                input.is_authorized(),
                "CreateHeader target must be an authorized account"
            );
            header_write(input, first_segment, immutable, None, &actor_state)
        }
        Message::CreateHeaderOf {
            first_segment,
            image_id,
            immutable,
        } => {
            assert!(input.pre_state.is_empty(), "header target already deployed");
            assert!(
                input.is_authorized(),
                "CreateHeaderOf target must be an authorized account"
            );
            header_write(
                input,
                first_segment,
                immutable,
                Some(image_id),
                &actor_state,
            )
        }
        Message::UpdateHeader {
            first_segment,
            immutable,
        } => {
            let old_header = ProgramHeader::from_loader_actor_state(&input.pre_state).expect(
                "UpdateHeader target must already hold a valid header \u{2014} use CreateHeader to make one",
            );
            assert!(
                !old_header.immutable,
                "UpdateHeader target is immutable and cannot be updated"
            );
            assert!(
                input.is_authorized(),
                "UpdateHeader target must be authorized by the signer"
            );
            header_write(input, first_segment, immutable, None, &actor_state)
        }
        Message::AssertMutable => {
            let header = ProgramHeader::from_loader_actor_state(&input.pre_state)
                .expect("AssertMutable target must hold a valid header");
            assert!(!header.immutable, "AssertMutable target is immutable");
            return (Response::keep_state().into_transition(input.clone()), None);
        }
    };

    (
        Response::set_state(bytes).into_transition(input.clone()),
        new_commitment,
    )
}

fn reject_reserved_target(account_id: AccountId) {
    assert_ne!(
        account_id, NATIVE_TOKEN_PROGRAM_ID,
        "the native token program has no deployable bytecode"
    );
    // A program at this address would run as the loader, and so could rewrite any program's
    // header or segments.
    assert_ne!(
        account_id, PROGRAM_LOADER_ACCOUNT_ID,
        "the loader's own dispatch address is not a deployable target"
    );
}

fn header_write<'state>(
    input: &ReceiveInput,
    first_segment: AccountId,
    immutable: bool,
    expected_image_id: Option<ProgramId>,
    actor_state: impl Fn(AccountId) -> &'state ActorState,
) -> (Vec<u8>, Option<Commitment>) {
    let header = build_header(first_segment, immutable, actor_state);
    if let Some(expected) = expected_image_id {
        assert_eq!(
            header.image_id, expected,
            "the chain's image ID is not the expected one"
        );
    }
    let new_commitment =
        immutable.then(|| immutable_mirror_commitment(input.receiver.account_id, &header));
    (header.to_loader_actor_state(), new_commitment)
}

fn build_header<'state>(
    first_segment: AccountId,
    immutable: bool,
    actor_state: impl Fn(AccountId) -> &'state ActorState,
) -> ProgramHeader {
    ProgramHeader {
        image_id: compute_image_id(first_segment, actor_state),
        program_first_segment: first_segment,
        immutable,
    }
}

fn compute_image_id<'state>(
    first_segment: AccountId,
    actor_state: impl Fn(AccountId) -> &'state ActorState,
) -> ProgramId {
    let mut elf = Vec::new();
    let mut expected_next = Some(first_segment);
    let mut segment_count = 0_usize;
    while let Some(next) = expected_next {
        segment_count = segment_count.saturating_add(1);
        assert!(
            segment_count <= MAX_PROGRAM_SEGMENTS,
            "segment chain exceeds the {MAX_PROGRAM_SEGMENTS}-segment cap"
        );
        let segment = ProgramSegment::from_loader_actor_state(actor_state(next))
            .expect("every supplied segment account must decode as a valid ProgramSegment");
        elf.extend_from_slice(&segment.bytecode);
        expected_next = segment.next_segment;
    }

    // risc0-binfmt builds the image unmetered.
    let (segments, memory) =
        loadable_memory(&elf).expect("program bytecode must carry parseable ELF32 program headers");
    assert!(
        segments <= MAX_LOAD_SEGMENTS,
        "loadable segments exceed the cap of {MAX_LOAD_SEGMENTS}"
    );
    assert!(
        memory <= MAX_LOADABLE_MEMORY,
        "loadable memory exceeds the cap of {MAX_LOADABLE_MEMORY} bytes"
    );
    // FIXME: allow this once a header can only be written with a checker claim. Until then such a
    // program would run under our kernel with nothing having checked it.
    assert!(
        !has_checked_entry(&elf),
        "checked programs cannot be deployed yet"
    );

    let full_binary =
        risc0_binfmt::ProgramBinary::new(&elf, risc0_zkos_v1compat::V1COMPAT_ELF).encode();
    risc0_binfmt::compute_image_id(&full_binary)
        .expect("concatenated segment bytecode must decode as a valid RISC0 program binary")
        .into()
}

#[cfg(test)]
mod tests;
