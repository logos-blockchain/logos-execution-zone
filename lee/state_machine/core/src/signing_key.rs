use std::{fmt, str::FromStr};

use borsh::{BorshDeserialize, BorshSerialize};
use serde_with::{DeserializeFromStr, SerializeDisplay};

use crate::{
    account::{AccountId, Actor, ActorState},
    program::{MessageData, SystemProgramName},
};

pub const SIGNATURE_PROGRAM_NAME: SystemProgramName = SystemProgramName::new(b"signature");

/// How many times an account's key has been set.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, BorshSerialize, BorshDeserialize,
)]
pub struct RotationCount(pub u128);

impl RotationCount {
    pub const fn increment(&mut self) {
        self.0 = self
            .0
            .checked_add(1)
            .expect("Overflow when incrementing rotation count");
    }
}

/// Messages to an account's signature actor. Append only.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum SignatureMessage {
    SetKey {
        rotation_count: RotationCount,
        next: SigningKeyState,
    },
}

/// A transaction signer's key rotation, delivered as a `SetKey` its signature actor sends itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignatureRotation {
    pub signer: AccountId,
    pub rotation_count: RotationCount,
    pub next: SigningKeyState,
}

impl SignatureRotation {
    #[must_use]
    pub fn actor(&self) -> Actor {
        Actor::new(self.signer, signature_program_id())
    }

    #[must_use]
    pub fn message(&self) -> MessageData {
        borsh::to_vec(&SignatureMessage::SetKey {
            rotation_count: self.rotation_count,
            next: self.next,
        })
        .expect("a signature message serializes")
    }
}

/// Append only.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum KeyType {
    Schnorr = 0,
}

impl KeyType {
    /// Whether an account may rotate to this type. Every type, until a scheme is blocked.
    #[must_use]
    pub const fn is_allowed_rotation_target(self) -> bool {
        true
    }
}

/// 32-byte commitment to a signing key; its encoding/decoding depends on the `KeyType`.
pub type KeyCommitment = [u8; 32];

/// Serialized as the hex of its 33-byte borsh encoding.
#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    BorshSerialize,
    BorshDeserialize,
    SerializeDisplay,
    DeserializeFromStr,
)]
pub struct SigningKeyState {
    pub key_type: KeyType,
    pub key_commitment: KeyCommitment,
}

impl fmt::Display for SigningKeyState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        borsh::to_vec(self)
            .expect("a signing key state encodes to 33 bytes")
            .iter()
            .try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

#[derive(Debug, thiserror::Error)]
#[error("invalid signing key state: expected the hex of a 33-byte encoding")]
pub struct SigningKeyStateParseError;

impl FromStr for SigningKeyState {
    type Err = SigningKeyStateParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if !s.is_ascii() {
            return Err(SigningKeyStateParseError);
        }
        let bytes = s
            .as_bytes()
            .chunks(2)
            .map(|pair| {
                std::str::from_utf8(pair)
                    .ok()
                    .filter(|pair| pair.len() == 2)
                    .and_then(|pair| u8::from_str_radix(pair, 16).ok())
                    .ok_or(SigningKeyStateParseError)
            })
            .collect::<Result<Vec<u8>, _>>()?;
        borsh::from_slice(&bytes).map_err(|_err| SigningKeyStateParseError)
    }
}

/// A signature actor's state: the account's current key and its rotation count.
///
/// Every signed transaction and every `SetKey` increments the count. Keys are derived at it, so it
/// equals the nonce until a manual rotation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct SignatureState {
    pub key: SigningKeyState,
    pub rotation_count: RotationCount,
}

impl SignatureState {
    #[must_use]
    pub fn encode(self) -> ActorState {
        ActorState::from(borsh::to_vec(&self).expect("a signature state encodes to 49 bytes"))
    }

    pub fn decode(state: &ActorState) -> Result<Self, borsh::io::Error> {
        borsh::from_slice(state)
    }

    /// The state an actor stores, or `None` before its account's first key is set.
    pub fn stored(state: &ActorState) -> Result<Option<Self>, borsh::io::Error> {
        if state.is_empty() {
            return Ok(None);
        }
        Self::decode(state).map(Some)
    }

    /// The rotation count of a stored state: 0 before the first key is set.
    #[must_use]
    pub fn count_of(stored: Option<Self>) -> RotationCount {
        stored.map_or(RotationCount(0), |state| state.rotation_count)
    }
}

/// The address of `signature_program`, the `system_upgrader` PDA for its name.
///
/// Its actor state holds each account's signing key. A public message there is handled natively:
/// only `SetKey`, either a signer's rotation its signature actor sends itself at the root, or the
/// manual rotation its guest performs when run privately.
#[must_use]
pub fn signature_program_id() -> AccountId {
    AccountId::from_system_program_name(&SIGNATURE_PROGRAM_NAME)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_type_encodes_to_its_discriminant_byte() {
        let bytes = borsh::to_vec(&KeyType::Schnorr).unwrap();
        assert_eq!(bytes, [0]);
        assert_eq!(
            borsh::from_slice::<KeyType>(&bytes).unwrap(),
            KeyType::Schnorr
        );
    }

    #[test]
    fn signing_key_state_encodes_to_33_bytes() {
        let state = SigningKeyState {
            key_type: KeyType::Schnorr,
            key_commitment: [0; 32],
        };
        let bytes = borsh::to_vec(&state).unwrap();
        assert_eq!(bytes, [&[0][..], &[0; 32][..]].concat());
        assert_eq!(borsh::from_slice::<SigningKeyState>(&bytes).unwrap(), state);
    }

    #[test]
    fn decoding_rejects_unknown_key_type() {
        assert_eq!(
            borsh::from_slice::<KeyType>(&[1]).unwrap_err().to_string(),
            "Unexpected variant tag: 1"
        );
        assert_eq!(
            borsh::from_slice::<SigningKeyState>(&[&[2][..], &[0; 32][..]].concat())
                .unwrap_err()
                .to_string(),
            "Unexpected variant tag: 2"
        );
    }

    #[test]
    fn decoding_rejects_wrong_length() {
        assert_eq!(
            borsh::from_slice::<SigningKeyState>(&[0; 32])
                .unwrap_err()
                .to_string(),
            "Unexpected length of input"
        );
        assert_eq!(
            borsh::from_slice::<SigningKeyState>(&[0; 34])
                .unwrap_err()
                .to_string(),
            "Not all bytes read"
        );
    }

    #[test]
    fn signature_message_encoding_is_pinned() {
        let message = SignatureMessage::SetKey {
            rotation_count: RotationCount(5),
            next: SigningKeyState {
                key_type: KeyType::Schnorr,
                key_commitment: [7; 32],
            },
        };
        let bytes = borsh::to_vec(&message).unwrap();
        assert_eq!(
            bytes,
            [
                &[0][..],                  // SetKey
                &5_u128.to_le_bytes()[..], // rotation count
                &[0],                      // next: Schnorr
                &[7; 32],                  // next: commitment
            ]
            .concat()
        );
        assert_eq!(
            borsh::from_slice::<SignatureMessage>(&bytes).unwrap(),
            message
        );
    }

    #[test]
    fn a_signature_state_round_trips_through_an_actor_state() {
        let state = SignatureState {
            key: SigningKeyState {
                key_type: KeyType::Schnorr,
                key_commitment: [7; 32],
            },
            rotation_count: RotationCount(3),
        };
        let actor_state = state.encode();
        assert_eq!(
            actor_state.as_ref(),
            [&[0][..], &[7; 32][..], &3_u128.to_le_bytes()[..]].concat()
        );
        assert_eq!(SignatureState::decode(&actor_state).unwrap(), state);
        assert_eq!(SignatureState::stored(&actor_state).unwrap(), Some(state));
    }

    #[test]
    fn an_empty_actor_state_stores_no_key_at_count_zero() {
        let stored = SignatureState::stored(&ActorState::from(Vec::new())).unwrap();
        assert_eq!(stored, None);
        assert_eq!(SignatureState::count_of(stored), RotationCount(0));
    }

    #[test]
    fn an_actor_state_of_another_shape_is_not_a_signature_state() {
        for (bytes, error) in [
            (vec![0; 33], "Unexpected length of input"),
            (vec![0; 50], "Not all bytes read"),
            (
                [&[1][..], &[7; 32][..], &[0; 16][..]].concat(),
                "Unexpected variant tag: 1",
            ),
        ] {
            assert_eq!(
                SignatureState::stored(&ActorState::from(bytes))
                    .unwrap_err()
                    .to_string(),
                error
            );
        }
    }
}
