use std::fmt;

use borsh::{BorshDeserialize, BorshSerialize};
#[cfg(feature = "host")]
use ml_kem::Encapsulate as _;
use ml_kem::{Decapsulate as _, KeyExport as _, Seed};
use serde::{
    Serialize,
    de::{self, Deserialize, Deserializer, SeqAccess, Visitor},
};

use crate::{EphemeralPublicKey, SharedSecretKey};

/// ML-KEM-768 encapsulation key bytes (1184 bytes, opaque to this crate).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlKem768EncapsulationKey(ml_kem::EncapsulationKey768);

impl PartialOrd for MlKem768EncapsulationKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for MlKem768EncapsulationKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        let self_raw = self.to_bytes();
        let other_raw = other.to_bytes();

        self_raw.cmp(&other_raw)
    }
}

impl BorshSerialize for MlKem768EncapsulationKey {
    fn serialize<W: std::io::prelude::Write>(&self, writer: &mut W) -> std::io::Result<()> {
        let raw_bytes = self.to_bytes();
        writer.write_all(&raw_bytes)
    }
}

impl Serialize for MlKem768EncapsulationKey {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let raw_bytes = self.to_bytes();
        serializer.serialize_bytes(&raw_bytes)
    }
}

impl BorshDeserialize for MlKem768EncapsulationKey {
    fn deserialize_reader<R: std::io::prelude::Read>(reader: &mut R) -> std::io::Result<Self> {
        let mut buff = [0_u8; Self::LEN];
        reader.read_exact(&mut buff)?;

        let ek_bytes: ml_kem::kem::Key<ml_kem::EncapsulationKey768> =
            buff.as_slice().try_into().map_err(|_e| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("MlKem768EncapsulationKey must be {} bytes", Self::LEN),
                )
            })?;

        let ek = ml_kem::EncapsulationKey768::new(&ek_bytes).map_err(|_e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "MlKem768EncapsulationKey failed validation",
            )
        })?;

        Ok(Self(ek))
    }
}

impl<'de> Deserialize<'de> for MlKem768EncapsulationKey {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct KeyVisitor;

        impl KeyVisitor {
            fn build<E: de::Error>(bytes: &[u8]) -> Result<MlKem768EncapsulationKey, E> {
                let ek_bytes: ml_kem::kem::Key<ml_kem::EncapsulationKey768> = bytes
                    .try_into()
                    .map_err(|_e| E::invalid_length(bytes.len(), &"1184 bytes"))?;

                let ek = ml_kem::EncapsulationKey768::new(&ek_bytes)
                    .map_err(|_e| E::custom("MlKem768EncapsulationKey failed validation"))?;

                Ok(MlKem768EncapsulationKey(ek))
            }
        }

        impl<'de> Visitor<'de> for KeyVisitor {
            type Value = MlKem768EncapsulationKey;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(
                    formatter,
                    "{} bytes of an ML-KEM-768 encapsulation key",
                    MlKem768EncapsulationKey::LEN
                )
            }

            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                Self::build(v)
            }

            // Formats like JSON represent bytes as a sequence of integers.
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                const LEN: usize = MlKem768EncapsulationKey::LEN;
                let mut buf = Vec::with_capacity(LEN);

                while let Some(b) = seq.next_element::<u8>()? {
                    if buf.len() == LEN {
                        // More elements than expected.
                        return Err(de::Error::invalid_length(LEN + 1, &self));
                    }
                    buf.push(b);
                }

                Self::build(&buf)
            }
        }

        deserializer.deserialize_bytes(KeyVisitor)
    }
}

pub type ViewingPublicKey = MlKem768EncapsulationKey;

impl MlKem768EncapsulationKey {
    /// Expected byte length of an ML-KEM-768 encapsulation key.
    pub const LEN: usize = 1184;

    /// Construct from raw bytes, returning an error if the length is not [`Self::LEN`] or bytes
    /// represent invalid key.
    #[cfg(feature = "host")]
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, crate::error::LeeCoreError> {
        let ek_bytes: ml_kem::kem::Key<ml_kem::EncapsulationKey768> =
            bytes.try_into().map_err(|_e| {
                crate::error::LeeCoreError::DeserializationError(format!(
                    "MlKem768EncapsulationKey must be {} bytes, got {}",
                    Self::LEN,
                    bytes.len()
                ))
            })?;
        let ek_obj = ml_kem::EncapsulationKey768::new(&ek_bytes).map_err(|_e| {
            crate::error::LeeCoreError::DeserializationError(
                "MlKem768EncapsulationKey failed validation".to_owned(),
            )
        })?;
        Ok(Self(ek_obj))
    }

    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.to_bytes().to_vec()
    }

    /// Derive the ML-KEM-768 encapsulation key from the FIPS 203 seed halves `d` and `z`.
    #[must_use]
    pub fn from_seed(d: &[u8; 32], z: &[u8; 32]) -> Self {
        let mut seed = Seed::default();
        seed[..32].copy_from_slice(d);
        seed[32..].copy_from_slice(z);
        let dk = ml_kem::DecapsulationKey768::from_seed(seed);
        Self(dk.encapsulation_key().clone())
    }
}

impl From<ml_kem::EncapsulationKey768> for MlKem768EncapsulationKey {
    fn from(value: ml_kem::EncapsulationKey768) -> Self {
        Self(value)
    }
}

impl From<MlKem768EncapsulationKey> for ml_kem::EncapsulationKey768 {
    fn from(value: MlKem768EncapsulationKey) -> Self {
        value.0
    }
}

impl AsRef<ml_kem::EncapsulationKey768> for MlKem768EncapsulationKey {
    fn as_ref(&self) -> &ml_kem::EncapsulationKey768 {
        &self.0
    }
}

impl SharedSecretKey {
    /// Sender: encapsulate a fresh shared secret toward `ek`.
    ///
    /// Returns `(shared_secret, ciphertext)`.  The ciphertext must be included in the transaction
    /// as the `EphemeralPublicKey`; the receiver recovers the same shared secret via
    /// [`Self::decapsulate`].
    #[cfg(feature = "host")]
    #[must_use]
    pub fn encapsulate(ek: &MlKem768EncapsulationKey) -> (Self, EphemeralPublicKey) {
        let (ct, ss) = ek.as_ref().encapsulate();
        let ss_bytes: [u8; 32] = ss
            .as_slice()
            .try_into()
            .expect("ML-KEM shared key is 32 bytes");
        (Self(ss_bytes), EphemeralPublicKey(ct.to_vec()))
    }

    /// Deterministically encapsulate a shared secret toward `ek` using a
    /// pre-derived `esk` as the ML-KEM encapsulation randomness.
    ///
    /// The `esk` must be derived via `derive_esk(account_id, random_seed, nonce)`
    /// which binds it to the account and incorporates OS entropy.
    #[must_use]
    pub fn encapsulate_deterministic(
        ek: &MlKem768EncapsulationKey,
        esk: &crate::encryption::EphemeralSecretKey,
    ) -> (Self, EphemeralPublicKey) {
        let m: ml_kem::B32 = ml_kem::array::Array::try_from(esk.0.as_slice())
            .expect("EphemeralSecretKey is 32 bytes");

        let (ct, ss) = ek.as_ref().encapsulate_deterministic(&m);
        let ss_bytes: [u8; 32] = ss
            .as_slice()
            .try_into()
            .expect("ML-KEM shared key is 32 bytes");
        (Self(ss_bytes), EphemeralPublicKey(ct.to_vec()))
    }

    /// Receiver: decapsulate the shared secret from a KEM ciphertext.
    ///
    /// Returns `None` if the `EphemeralPublicKey` is not exactly [`ML_KEM_768_CIPHERTEXT_LEN`]
    /// bytes — callers on the wallet scan path should skip the output rather than panic on
    /// malformed chain data.
    ///
    /// `d` and `z` are the two 32-byte halves of the FIPS 203 `ViewingSecretKey` seed.
    #[must_use]
    pub fn decapsulate(
        ciphertext: &EphemeralPublicKey,
        d: &[u8; 32],
        z: &[u8; 32],
    ) -> Option<Self> {
        let mut seed = Seed::default();
        seed[..32].copy_from_slice(d);
        seed[32..].copy_from_slice(z);
        let dk = ml_kem::DecapsulationKey768::from_seed(seed);
        let ss = dk.decapsulate_slice(&ciphertext.0).ok()?;
        let ss_bytes: [u8; 32] = ss
            .as_slice()
            .try_into()
            .expect("ML-KEM shared key is 32 bytes");
        Some(Self(ss_bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ML_KEM_768_CIPHERTEXT_LEN;

    #[test]
    fn encapsulate_decapsulate_round_trip() {
        let d = [1_u8; 32];
        let z = [2_u8; 32];

        let mut seed = Seed::default();
        seed[..32].copy_from_slice(&d);
        seed[32..].copy_from_slice(&z);

        let dk = ml_kem::DecapsulationKey768::from_seed(seed);
        let ek = MlKem768EncapsulationKey(dk.encapsulation_key().clone());

        let (sender_ss, epk) = SharedSecretKey::encapsulate(&ek);
        let receiver_ss = SharedSecretKey::decapsulate(&epk, &d, &z).unwrap();

        assert_eq!(sender_ss.0, receiver_ss.0, "shared secrets must match");
        assert_eq!(
            epk.0.len(),
            ML_KEM_768_CIPHERTEXT_LEN,
            "ML-KEM-768 ciphertext length"
        );
    }

    #[test]
    fn decapsulate_returns_none_for_malformed_epk() {
        let d = [1_u8; 32];
        let z = [2_u8; 32];

        // Too short — 100 bytes instead of ML_KEM_768_CIPHERTEXT_LEN.
        let short_epk = EphemeralPublicKey(vec![42_u8; 100]);
        assert!(
            SharedSecretKey::decapsulate(&short_epk, &d, &z).is_none(),
            "short EphemeralPublicKey must return None"
        );

        // Too long — ML_KEM_768_CIPHERTEXT_LEN + 1.
        let long_epk = EphemeralPublicKey(vec![42_u8; ML_KEM_768_CIPHERTEXT_LEN + 1]);
        assert!(
            SharedSecretKey::decapsulate(&long_epk, &d, &z).is_none(),
            "long EphemeralPublicKey must return None"
        );

        // Empty.
        let empty_epk = EphemeralPublicKey(vec![]);
        assert!(
            SharedSecretKey::decapsulate(&empty_epk, &d, &z).is_none(),
            "empty EphemeralPublicKey must return None"
        );
    }

    #[test]
    fn different_vpks_produce_different_shared_secrets() {
        let (d1, z1) = ([1_u8; 32], [2_u8; 32]);
        let (d2, z2) = ([3_u8; 32], [4_u8; 32]);

        let ek1 = {
            let mut seed = Seed::default();
            seed[..32].copy_from_slice(&d1);
            seed[32..].copy_from_slice(&z1);
            let dk = ml_kem::DecapsulationKey768::from_seed(seed);
            MlKem768EncapsulationKey(dk.encapsulation_key().clone())
        };
        let ek2 = {
            let mut seed = Seed::default();
            seed[..32].copy_from_slice(&d2);
            seed[32..].copy_from_slice(&z2);
            let dk = ml_kem::DecapsulationKey768::from_seed(seed);
            MlKem768EncapsulationKey(dk.encapsulation_key().clone())
        };

        let (ss1, _) = SharedSecretKey::encapsulate(&ek1);
        let (ss2, _) = SharedSecretKey::encapsulate(&ek2);

        assert_ne!(ss1.0, ss2.0);
    }
}
