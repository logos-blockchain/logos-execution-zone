//! The C ABI between a node and an era library.
//!
//! A library built from an era's last commit keeps that commit's ABI forever, so a node keeps every
//! ABI version it may meet. [`stable`] is the same in every version; each version module holds the
//! rest.

pub mod stable;
pub mod v1;

/// The ABI version this code's era library exposes.
pub const ABI_VERSION: u32 = v1::VERSION;
