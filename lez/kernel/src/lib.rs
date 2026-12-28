//! What our kernel and LEZ agree on: the trailer that ends every journal, and the hashing the
//! kernel does to halt with the output digest risc0 expects.

#![cfg_attr(not(test), no_std)]

use core::ops::Range;

// What the kernel charges, in gas. Placeholders: the design leaves the values open, and nothing
// has measured them against the 12 cycles a unit of gas may cost.
/// Every kernel call.
pub const C_CALL: u64 = 100;
/// Each byte of input, at the start.
pub const C_INPUT: u64 = 1;
/// Each byte `SYS_RANDOM` serves.
pub const C_RANDOM: u64 = 1;
/// Each byte `SYS_READ` copies.
pub const C_READ: u64 = 1;
/// Each 64-byte block of a `sha` call.
pub const C_SHA_BLOCK: u64 = 8;
/// Every session, at the start.
pub const C_START: u64 = 1000;
/// Each byte written to the journal.
pub const C_WRITE: u64 = 1;

/// The data window: the only memory a kernel call reads or writes for the program. `gp` holds
/// its start and `s10` its size less 4, for the program's guards.
pub const DATA: Range<u32> = 0x4000_0000..0x8000_0000;
/// The longest input a run can start with. Not settled in the design yet.
pub const MAX_INPUT: usize = 1 << 20;
/// The most a program can write to its journal. Not settled in the design yet.
pub const MAX_JOURNAL: usize = 1 << 20;
/// The trailer's layout: 1 until it changes.
pub const TRAILER_VERSION: u8 = 1;

/// Size of an encoded [`Trailer`].
pub const TRAILER_SIZE: usize = 54;

// The `status` of a trailer. Only `OK` keeps the program's output.
pub const BAD_JUMP: u8 = 6;
pub const BAD_KERNEL_CALL: u8 = 8;
pub const BAD_STACK: u8 = 5;
/// The program halted with a code other than 0, which is in `exit_code`.
pub const EXIT: u8 = 1;
pub const OK: u8 = 0;
pub const OUT_OF_GAS: u8 = 3;
pub const PANIC: u8 = 2;
pub const STACK_OVERFLOW: u8 = 4;
/// Where `sp` starts.
pub const STACK_TOP: u32 = 0x4010_0000;
pub const TRAP: u8 = 7;

/// The SHA-256 initial state.
const INITIAL_STATE: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// Bytes at a word boundary, which risc0's SHA accelerator needs.
#[repr(C, align(4))]
struct Aligned<const N: usize>([u8; N]);

/// The last [`TRAILER_SIZE`] bytes of every journal, written by our kernel, never by the program.
/// Integers are little-endian.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trailer {
    pub version: u8,
    pub status: u8,
    /// The program's code for [`EXIT`], otherwise 0.
    pub exit_code: u32,
    /// The gas the run started with.
    pub gas_limit: u64,
    /// Counted instructions plus kernel charges.
    pub gas_used: u64,
    /// SHA-256 of the input's length and bytes.
    pub input_hash: [u8; 32],
}

impl Trailer {
    #[must_use]
    pub fn encode(&self) -> [u8; TRAILER_SIZE] {
        let mut out = [0; TRAILER_SIZE];
        out[0] = self.version;
        out[1] = self.status;
        out[2..6].copy_from_slice(&self.exit_code.to_le_bytes());
        out[6..14].copy_from_slice(&self.gas_limit.to_le_bytes());
        out[14..22].copy_from_slice(&self.gas_used.to_le_bytes());
        out[22..].copy_from_slice(&self.input_hash);
        out
    }

    /// Splits a journal into the program's output and the trailer.
    #[must_use]
    pub fn split(journal: &[u8]) -> Option<(&[u8], Self)> {
        let (output, trailer) =
            journal.split_at_checked(journal.len().checked_sub(TRAILER_SIZE)?)?;
        let trailer = Self {
            version: *trailer.first()?,
            status: *trailer.get(1)?,
            exit_code: u32::from_le_bytes(trailer.get(2..6)?.try_into().ok()?),
            gas_limit: u64::from_le_bytes(trailer.get(6..14)?.try_into().ok()?),
            gas_used: u64::from_le_bytes(trailer.get(14..22)?.try_into().ok()?),
            input_hash: trailer.get(22..)?.try_into().ok()?,
        };
        Some((output, trailer))
    }
}

/// SHA-256 of `data`, with compression left to `compress`.
///
/// `compress` updates a state with whole 64-byte blocks. Our kernel passes risc0's accelerator,
/// which wants the state's words byte-swapped, as they are here, and `data` at a word boundary.
#[must_use]
pub fn sha256(data: &[u8], mut compress: impl FnMut(&mut [u32; 8], &[u8])) -> [u8; 32] {
    let mut state = INITIAL_STATE.map(u32::swap_bytes);
    let (blocks, rest) = data.split_at(data.len() & !63);
    if !blocks.is_empty() {
        compress(&mut state, blocks);
    }

    // The rest, a 1 bit, zeros, and the length in bits as a big-endian u64.
    let mut tail = Aligned([0; 128]);
    tail.0[..rest.len()].copy_from_slice(rest);
    tail.0[rest.len()] = 0x80;
    let end: usize = if rest.len() < 56 { 64 } else { 128 };
    let bits = u64::try_from(data.len())
        .unwrap_or(u64::MAX)
        .wrapping_mul(8);
    tail.0[end.wrapping_sub(8)..end].copy_from_slice(&bits.swap_bytes().to_le_bytes());
    compress(&mut state, &tail.0[..end]);

    let mut out = [0; 32];
    for (bytes, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(state) {
        *bytes = word.to_le_bytes();
    }
    out
}

/// Block `n` of the bytes `SYS_RANDOM` serves: they depend only on the input.
#[must_use]
pub fn random_block(
    input_hash: &[u8; 32],
    n: u64,
    compress: impl FnMut(&mut [u32; 8], &[u8]),
) -> [u8; 32] {
    let mut data = [0; 53];
    data[..13].copy_from_slice(b"LEZ/v1/Random");
    data[13..45].copy_from_slice(input_hash);
    data[45..].copy_from_slice(&n.to_le_bytes());
    sha256(&data, compress)
}

/// `value` modulo `modulus`, both as little-endian words. `modulus` must not be zero.
///
/// When `value` is already below `modulus`, as an honest host's bigint result is, it is returned
/// without the division.
// One bit per step: the division only runs for a host that returns an unreduced result.
#[must_use]
pub fn reduce(value: &[u32], modulus: &[u32; 8]) -> [u32; 8] {
    let (low, high) = value.split_at_checked(8).unwrap_or((value, &[]));
    if high.iter().all(|word| *word == 0) && low.iter().rev().lt(modulus.iter().rev()) {
        let mut out = [0; 8];
        out[..low.len()].copy_from_slice(low);
        return out;
    }

    let mut rem = [0_u32; 8];
    for (word, shift) in value
        .iter()
        .rev()
        .flat_map(|word| (0..32).rev().map(move |shift| (word, shift)))
    {
        // rem = 2 * rem + the next bit of `value`; `carry` ends as the bit shifted out.
        let mut carry = word.wrapping_shr(shift) & 1;
        for limb in &mut rem {
            let next = limb.wrapping_shr(31);
            *limb = limb.wrapping_shl(1) | carry;
            carry = next;
        }

        // Take the modulus off once if it fits.
        let mut diff = [0_u32; 8];
        let mut borrow = false;
        for ((out, limb), m) in diff.iter_mut().zip(rem).zip(modulus) {
            let (first, under) = limb.overflowing_sub(*m);
            let (second, under_again) = first.overflowing_sub(u32::from(borrow));
            *out = second;
            borrow = under || under_again;
        }
        if carry == 1 || !borrow {
            rem = diff;
        }
    }
    rem
}

/// The digest a session halts with, as risc0's guest library computes it: the tagged hash of the
/// journal's digest and of an empty list of assumptions.
#[must_use]
pub fn output_digest(
    journal_digest: &[u8; 32],
    mut sha: impl FnMut(&[u8]) -> [u8; 32],
) -> [u8; 32] {
    // tag digest, journal digest, assumptions digest (zero), and the number of digests after the
    // tag
    let mut all = Aligned([0; 100]);
    all.0[..32].copy_from_slice(&sha(b"risc0.Output"));
    all.0[32..64].copy_from_slice(journal_digest);
    all.0[96..98].copy_from_slice(&2_u16.to_le_bytes());
    sha(&all.0[..98])
}

#[cfg(test)]
mod tests;
