//! This module provides utilities for serializing and deserializing data by combining Borsh and
//! Base64 encodings.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use borsh::{BorshDeserialize, BorshSerialize};
use serde::{Deserialize, Serialize};

pub fn serialize<T: BorshSerialize, S: serde::Serializer>(
    value: &T,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    let borsh_encoded = borsh::to_vec(value).map_err(serde::ser::Error::custom)?;
    let base64_encoded = STANDARD.encode(&borsh_encoded);
    Serialize::serialize(&base64_encoded, serializer)
}

pub fn deserialize<'de, T: BorshDeserialize, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<T, D::Error> {
    borsh::from_slice(&decode(deserializer, u64::MAX)?).map_err(serde::de::Error::custom)
}

/// The borsh bytes a base64 string holds, refused above `max_len` before decoding.
pub fn decode<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
    max_len: u64,
) -> Result<Vec<u8>, D::Error> {
    let base64_encoded = <String as Deserialize>::deserialize(deserializer)?;
    let decoded_len = base64::decoded_len_estimate(base64_encoded.len());
    if u64::try_from(decoded_len).map_or(true, |len| len > max_len) {
        return Err(serde::de::Error::custom(format!(
            "payload of up to {decoded_len} bytes exceeds {max_len}"
        )));
    }
    STANDARD
        .decode(base64_encoded.as_bytes())
        .map_err(serde::de::Error::custom)
}
