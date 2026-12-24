//! How keys are kept: each behind the name and the version of its type.

#[cfg(any(feature = "actor", feature = "mock"))]
pub use self::read::{back_bounds, decode_entry, key_range, range_bounds, start_key};
#[cfg(feature = "actor")]
pub use self::read::{split_prefix, version_end};
use crate::Storable;

#[cfg(any(feature = "actor", feature = "mock"))]
mod read;

/// Separates the data name from the version and the key it prefixes.
///
/// Data names never contain it, so no key can be read as another type's.
const DATA_NAME_SEPARATOR: u8 = 0;

/// Bytes `key` is stored under: the name and the version of `T` and the key itself, so that types
/// sharing a column family, and versions of one type, stay in disjoint key ranges.
pub fn encode_key<T: Storable>(key: &T::Key) -> Vec<u8> {
    [
        T::DATA_NAME.as_bytes(),
        &[DATA_NAME_SEPARATOR, T::VERSION],
        key.as_ref(),
    ]
    .concat()
}
