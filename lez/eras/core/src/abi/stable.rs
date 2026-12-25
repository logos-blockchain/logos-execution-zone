//! The part of the ABI every version keeps: a node reads [`EraInfo`] first to know which version
//! the rest of the library speaks, every version lends bytes in a [`Slice`] and hands them over
//! in a [`Buf`].

use std::marker::PhantomData;

#[cfg(test)]
mod tests;

/// The symbol of [`EraInfoFn`].
pub const ERA_INFO_SYMBOL: &[u8] = b"era_info";

pub type EraInfoFn = unsafe extern "C" fn() -> EraInfo;

/// Frees a [`Buf`]'s bytes, given its parts, in the library that allocated them.
pub type FreeBufFn = unsafe extern "C" fn(ptr: *mut u8, len: usize, cap: usize);

/// What an era library is.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EraInfo {
    pub abi_version: u32,
    pub era_id: u32,
}

/// Bytes the caller lends for one call, as a `&'bytes [u8]`.
///
/// Holds `len` initialized bytes at `ptr`, unchanged for `'bytes`, or a `len` of zero. Only
/// [`From`] a byte slice and a caller over the ABI make one.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Slice<'bytes> {
    ptr: *const u8,
    len: usize,
    bytes: PhantomData<&'bytes [u8]>,
}

impl<'bytes> Slice<'bytes> {
    /// The bytes lent.
    #[must_use]
    pub const fn as_slice(&self) -> &'bytes [u8] {
        if self.len == 0 {
            return &[];
        }
        // SAFETY: a `Slice` holds `len` initialized bytes at `ptr`, unchanged for `'bytes`.
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }
}

impl<'bytes> From<&'bytes [u8]> for Slice<'bytes> {
    fn from(bytes: &'bytes [u8]) -> Self {
        Self {
            ptr: bytes.as_ptr(),
            len: bytes.len(),
            bytes: PhantomData,
        }
    }
}

/// Bytes allocated by one era library or by the node, freed on drop by the code that allocated
/// them.
///
/// Holds `len` initialized bytes at `ptr`, or a null `ptr`, and the function that frees them.
#[repr(C)]
#[derive(Debug)]
pub struct Buf {
    ptr: *mut u8,
    len: usize,
    cap: usize,
    free: FreeBufFn,
}

impl Buf {
    pub const EMPTY: Self = Self {
        ptr: std::ptr::null_mut(),
        len: 0,
        cap: 0,
        free: free_vec,
    };

    /// Hands `bytes` over the ABI.
    #[must_use]
    pub fn from_vec(bytes: Vec<u8>) -> Self {
        let mut bytes = std::mem::ManuallyDrop::new(bytes);
        Self {
            ptr: bytes.as_mut_ptr(),
            len: bytes.len(),
            cap: bytes.capacity(),
            free: free_vec,
        }
    }

    /// The bytes, borrowed.
    #[must_use]
    pub const fn as_slice(&self) -> &[u8] {
        if self.ptr.is_null() {
            return &[];
        }
        // SAFETY: a `Buf` holds `len` initialized bytes at `ptr`, which is not null here.
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }
}

impl Drop for Buf {
    fn drop(&mut self) {
        // SAFETY: `free` is compiled into the code that allocated these parts.
        unsafe {
            (self.free)(self.ptr, self.len, self.cap);
        }
    }
}

/// [`FreeBufFn`] of a `Vec<u8>` of this allocator.
///
/// # Safety
/// The parts are those of a `Vec<u8>` of this allocator, or `ptr` is null.
unsafe extern "C" fn free_vec(ptr: *mut u8, len: usize, cap: usize) {
    if ptr.is_null() {
        return;
    }
    // SAFETY: the caller guarantees the parts are those of a `Vec<u8>` of this allocator.
    drop(unsafe { Vec::from_raw_parts(ptr, len, cap) });
}
