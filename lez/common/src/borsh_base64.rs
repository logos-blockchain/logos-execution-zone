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

/// The length of the JSON string [`serialize`] writes for `value`, without encoding it.
pub fn json_len<T: BorshSerialize>(value: &T) -> borsh::io::Result<usize> {
    // Padded base64 between two quotes: its alphabet needs no JSON escaping.
    let base64_len = borsh::object_length(value)?.div_ceil(3).saturating_mul(4);
    Ok(base64_len.saturating_add(2))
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

#[cfg(test)]
mod tests {
    use super::{json_len, serialize};

    #[test]
    fn json_len_matches_the_serialized_json() {
        // Borsh lengths 4 to 7 (a length prefix and 0 to 3 bytes) cover every base64 padding.
        for payload_len in 0..4 {
            let value = vec![0xff_u8; payload_len];
            let mut json = Vec::new();
            serialize(&value, &mut serde_json::Serializer::new(&mut json)).unwrap();
            assert_eq!(
                json_len(&value).unwrap(),
                json.len(),
                "{payload_len} payload bytes"
            );
        }
    }
}
