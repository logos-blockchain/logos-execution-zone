//! Viewing key material shared by the circuit and the wallet.

use borsh::{BorshDeserialize, BorshSerialize};
use serde::{Deserialize, Serialize};
use serde_with::serde_as;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// The encryption scheme of a viewing key. Append only.
#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    BorshSerialize,
    BorshDeserialize,
)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum ViewingScheme {
    MlKem768 = 0,
    MlKem1024 = 1,
}

impl ViewingScheme {
    pub const ALL: [Self; 2] = [Self::MlKem768, Self::MlKem1024];

    #[must_use]
    pub const fn to_byte(self) -> u8 {
        match self {
            Self::MlKem768 => 0,
            Self::MlKem1024 => 1,
        }
    }

    #[must_use]
    pub const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::MlKem768),
            1 => Some(Self::MlKem1024),
            _ => None,
        }
    }
}

/// A viewing secret key as its 64-byte seed, from which each scheme's key generation derives its
/// own secret key.
#[serde_as]
#[derive(
    Clone,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Serialize,
    Deserialize,
    BorshSerialize,
    BorshDeserialize,
    Zeroize,
    ZeroizeOnDrop,
)]
pub struct ViewingSeed(#[serde_as(as = "serde_with::Bytes")] pub [u8; 64]);

impl ViewingSeed {
    /// The seed whose two 32-byte halves are `d` and `z`, as ML-KEM splits it.
    #[must_use]
    pub fn from_halves(d: [u8; 32], z: [u8; 32]) -> Self {
        let mut seed = [0; 64];
        seed[..32].copy_from_slice(&d);
        seed[32..].copy_from_slice(&z);
        Self(seed)
    }
}

impl std::fmt::Debug for ViewingSeed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ViewingSeed(<redacted>)")
    }
}
