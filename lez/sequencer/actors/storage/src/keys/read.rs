//! Reading keys back: the key a value is stored under and the keys a type holds.

use super::{DATA_NAME_SEPARATOR, encode_key};
use crate::{Result, Storable, error::Error, protocol::RangeStart};

/// First byte past [`DATA_NAME_SEPARATOR`], bounding a type's key range from above.
const DATA_NAME_SEPARATOR_END: u8 = DATA_NAME_SEPARATOR + 1;

/// The key a `T` is stored under as `encoded`. `None` when the bytes after the name and the version
/// of `T` are not a key of `T`.
fn decode_key<T: Storable>(encoded: &[u8]) -> Option<T::Key> {
    let key = encoded.get(T::DATA_NAME.len().saturating_add(2)..)?;
    T::Key::try_from(key).ok()
}

/// The key and the value of a `T` stored as `encoded_key` and `value`.
pub fn decode_entry<T: Storable>(encoded_key: &[u8], value: &[u8]) -> Result<(T::Key, T)> {
    let key = decode_key::<T>(encoded_key).ok_or(Error::KeyDecoding(T::DATA_NAME))?;
    Ok((key, T::try_from_slice(value)?))
}

/// Key range holding every `T`: from the prefix all of its keys share up to
/// the first key past them.
pub fn key_range<T: Storable>() -> std::ops::Range<Vec<u8>> {
    version_start(T::DATA_NAME, T::VERSION)..version_end(T::DATA_NAME, T::VERSION)
}

/// The prefix of every key of a version of the data.
fn version_start(data_name: &str, version: u8) -> Vec<u8> {
    [data_name.as_bytes(), &[DATA_NAME_SEPARATOR, version]].concat()
}

/// The first key past every key of a version of the data.
pub fn version_end(data_name: &str, version: u8) -> Vec<u8> {
    version.checked_add(1).map_or_else(
        || [data_name.as_bytes(), &[DATA_NAME_SEPARATOR_END]].concat(),
        |next| version_start(data_name, next),
    )
}

/// The data name and the version an encoded key starts with, as far as it has them.
#[cfg(feature = "actor")]
pub fn split_prefix(encoded: &[u8]) -> (&[u8], Option<u8>) {
    let mut parts = encoded.splitn(2, |byte| *byte == DATA_NAME_SEPARATOR);
    let data_name = parts.next().unwrap_or_default();
    let version = parts.next().and_then(<[u8]>::first).copied();
    (data_name, version)
}

/// Encoded key a range from `start` starts at. `None` starts at the first key of `T`.
pub fn start_key<T: Storable>(start: &RangeStart<T>) -> Option<Vec<u8>> {
    match start {
        RangeStart::First => None,
        RangeStart::At(key) => Some(encode_key::<T>(key)),
        RangeStart::After(key) => Some(past(encode_key::<T>(key))),
    }
}

/// Key range of `T` from the encoded `start` up to the first key past `end`. `None` starts at the
/// first key, or stops at the last one.
pub fn range_bounds<T: Storable>(
    start: Option<Vec<u8>>,
    end: Option<&T::Key>,
) -> std::ops::Range<Vec<u8>> {
    let all = key_range::<T>();
    let lower = start.unwrap_or(all.start);
    let upper = end.map_or(all.end, |key| past(encode_key::<T>(key)));
    lower..upper
}

/// Key range of a [`GetRangeBack`](crate::protocol::GetRangeBack) from `start` down to `end`.
pub fn back_bounds<T: Storable>(
    start: &RangeStart<T>,
    end: Option<&T::Key>,
) -> std::ops::Range<Vec<u8>> {
    let all = key_range::<T>();
    let lower = end.map_or(all.start, |key| encode_key::<T>(key));
    let upper = match start {
        RangeStart::First => all.end,
        RangeStart::At(key) => past(encode_key::<T>(key)),
        RangeStart::After(key) => encode_key::<T>(key),
    };
    lower..upper
}

/// The first encoded key past `encoded`: a zero byte appended.
fn past(mut encoded: Vec<u8>) -> Vec<u8> {
    encoded.push(0);
    encoded
}
