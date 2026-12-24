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

/// Byte length of the encoded `t_hat` polynomials that precede `rho` in an encapsulation key.
const T_HAT_LEN: usize = 1152;
/// The ML-KEM modulus.
const Q: u32 = 3329;

/// ML-KEM-768 encapsulation key bytes (1184 bytes), checked to encode coefficients below `q`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct MlKem768EncapsulationKey(Box<[u8; Self::LEN]>);

impl BorshSerialize for MlKem768EncapsulationKey {
    fn serialize<W: std::io::prelude::Write>(&self, writer: &mut W) -> std::io::Result<()> {
        writer.write_all(self.as_bytes())
    }
}

impl Serialize for MlKem768EncapsulationKey {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_bytes(self.as_bytes())
    }
}

impl BorshDeserialize for MlKem768EncapsulationKey {
    fn deserialize_reader<R: std::io::prelude::Read>(reader: &mut R) -> std::io::Result<Self> {
        let mut buff = Box::new([0_u8; Self::LEN]);
        reader.read_exact(buff.as_mut_slice())?;
        Self::checked(buff).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "MlKem768EncapsulationKey failed validation",
            )
        })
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
                let bytes: [u8; MlKem768EncapsulationKey::LEN] = bytes
                    .try_into()
                    .map_err(|_e| E::invalid_length(bytes.len(), &"1184 bytes"))?;
                MlKem768EncapsulationKey::checked(Box::new(bytes))
                    .ok_or_else(|| E::custom("MlKem768EncapsulationKey failed validation"))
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
        let bytes: [u8; Self::LEN] = bytes.try_into().map_err(|_e| {
            crate::error::LeeCoreError::DeserializationError(format!(
                "MlKem768EncapsulationKey must be {} bytes, got {}",
                Self::LEN,
                bytes.len()
            ))
        })?;
        Self::checked(Box::new(bytes)).ok_or_else(|| {
            crate::error::LeeCoreError::DeserializationError(
                "MlKem768EncapsulationKey failed validation".to_owned(),
            )
        })
    }

    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.to_vec()
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }

    /// Derive the ML-KEM-768 encapsulation key from the FIPS 203 seed halves `d` and `z`.
    #[must_use]
    pub fn from_seed(d: &[u8; 32], z: &[u8; 32]) -> Self {
        let mut seed = Seed::default();
        seed[..32].copy_from_slice(d);
        seed[32..].copy_from_slice(z);
        let dk = ml_kem::DecapsulationKey768::from_seed(seed);
        Self::from(dk.encapsulation_key().clone())
    }

    /// The FIPS 203 §7.2 modulus check: every 12-bit coefficient of `t_hat` is below `q`.
    fn checked(bytes: Box<[u8; Self::LEN]>) -> Option<Self> {
        let in_range = bytes[..T_HAT_LEN]
            .as_chunks::<3>()
            .0
            .iter()
            .all(|&[b0, b1, b2]| {
                let pair = u32::from_le_bytes([b0, b1, b2, 0]);
                pair & 0xfff < Q && pair >> 12_u32 < Q
            });
        in_range.then_some(Self(bytes))
    }

    fn parse(&self) -> ml_kem::EncapsulationKey768 {
        let key: &ml_kem::kem::Key<ml_kem::EncapsulationKey768> = self.as_bytes().into();
        ml_kem::EncapsulationKey768::new(key).expect("the modulus check passed at construction")
    }
}

impl From<ml_kem::EncapsulationKey768> for MlKem768EncapsulationKey {
    fn from(value: ml_kem::EncapsulationKey768) -> Self {
        Self(Box::new(value.to_bytes().into()))
    }
}

impl From<&MlKem768EncapsulationKey> for ml_kem::EncapsulationKey768 {
    fn from(value: &MlKem768EncapsulationKey) -> Self {
        value.parse()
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
        let (ct, ss) = ek.parse().encapsulate();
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

        let (ct, ss) = ek.parse().encapsulate_deterministic(&m);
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
        let ek = MlKem768EncapsulationKey::from(dk.encapsulation_key().clone());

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

    fn ek_bytes(d: u8, z: u8) -> [u8; MlKem768EncapsulationKey::LEN] {
        *MlKem768EncapsulationKey::from_seed(&[d; 32], &[z; 32]).as_bytes()
    }

    // Sets one coefficient of the `pair`-th 3-byte group of `t_hat`: the low or the high 12 bits.
    fn set_coefficient(bytes: &mut [u8], pair: usize, high: bool, value: u16) {
        let group = &mut bytes.as_chunks_mut::<3>().0[pair];
        let word = u32::from_le_bytes([group[0], group[1], group[2], 0]);
        let value = u32::from(value);
        let word = if high {
            (word & 0x000_fff) | (value << 12_u32)
        } else {
            (word & 0xfff_000) | value
        };
        let [b0, b1, b2, _] = word.to_le_bytes();
        *group = [b0, b1, b2];
    }

    fn ml_kem_accepts(bytes: &[u8; MlKem768EncapsulationKey::LEN]) -> bool {
        let key: &ml_kem::kem::Key<ml_kem::EncapsulationKey768> = bytes.into();
        ml_kem::EncapsulationKey768::new(key).is_ok()
    }

    #[test]
    fn the_modulus_check_agrees_with_ml_kem() {
        let base = ek_bytes(1, 2);
        // The first, a middle and the last group, each half, at and around the modulus.
        for (pair, high) in [
            (0, false),
            (0, true),
            (127, false),
            (127, true),
            (383, true),
        ] {
            for value in [0, 1, 3327, 3328, 3329, 3330, 4095] {
                let mut bytes = base;
                set_coefficient(&mut bytes, pair, high, value);
                assert_eq!(
                    MlKem768EncapsulationKey::checked(Box::new(bytes)).is_some(),
                    ml_kem_accepts(&bytes),
                    "group {pair}, high {high}: {value}"
                );
                assert_eq!(ml_kem_accepts(&bytes), value < 3329);
            }
        }
        // `rho` is not range-checked.
        let mut bytes = base;
        bytes[T_HAT_LEN..].fill(0xff);
        assert!(MlKem768EncapsulationKey::checked(Box::new(bytes)).is_some());
        assert!(ml_kem_accepts(&bytes));
    }

    #[test]
    fn decoding_refuses_an_out_of_range_coefficient() {
        let mut bytes = ek_bytes(1, 2);
        set_coefficient(&mut bytes, 50, false, 3329);
        assert!(borsh::from_slice::<MlKem768EncapsulationKey>(&bytes).is_err());
        assert!(MlKem768EncapsulationKey::from_bytes(&bytes).is_err());

        set_coefficient(&mut bytes, 50, false, 3328);
        assert!(borsh::from_slice::<MlKem768EncapsulationKey>(&bytes).is_ok());
        assert!(MlKem768EncapsulationKey::from_bytes(&bytes).is_ok());
    }

    #[test]
    fn a_key_round_trips_through_its_bytes() {
        let key = MlKem768EncapsulationKey::from_seed(&[1; 32], &[2; 32]);
        let encoded = borsh::to_vec(&key).unwrap();
        assert_eq!(encoded.as_slice(), key.as_bytes().as_slice());
        assert_eq!(
            borsh::from_slice::<MlKem768EncapsulationKey>(&encoded).unwrap(),
            key
        );
        assert_eq!(MlKem768EncapsulationKey::from_bytes(&encoded).unwrap(), key);
        assert_eq!(
            MlKem768EncapsulationKey::from(ml_kem::EncapsulationKey768::from(&key)),
            key
        );
    }

    #[test]
    fn keys_order_by_their_bytes() {
        let a = MlKem768EncapsulationKey::from_seed(&[1; 32], &[2; 32]);
        let b = MlKem768EncapsulationKey::from_seed(&[3; 32], &[4; 32]);
        assert_eq!(a.cmp(&b), a.to_bytes().cmp(&b.to_bytes()));
        assert_eq!(b.cmp(&a), b.to_bytes().cmp(&a.to_bytes()));
    }

    #[test]
    fn deterministic_encapsulation_matches_ml_kem() {
        let key = MlKem768EncapsulationKey::from_seed(&[1; 32], &[2; 32]);
        let esk = crate::encryption::EphemeralSecretKey([9; 32]);
        let (ss, epk) = SharedSecretKey::encapsulate_deterministic(&key, &esk);

        let m: ml_kem::B32 = ml_kem::array::Array::try_from(esk.0.as_slice()).unwrap();
        let (ct, expected) = ml_kem::EncapsulationKey768::from(&key).encapsulate_deterministic(&m);
        assert_eq!(epk.0, ct.to_vec());
        assert_eq!(ss.0.as_slice(), expected.as_slice());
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
            MlKem768EncapsulationKey::from(dk.encapsulation_key().clone())
        };
        let ek2 = {
            let mut seed = Seed::default();
            seed[..32].copy_from_slice(&d2);
            seed[32..].copy_from_slice(&z2);
            let dk = ml_kem::DecapsulationKey768::from_seed(seed);
            MlKem768EncapsulationKey::from(dk.encapsulation_key().clone())
        };

        let (ss1, _) = SharedSecretKey::encapsulate(&ek1);
        let (ss2, _) = SharedSecretKey::encapsulate(&ek2);

        assert_ne!(ss1.0, ss2.0);
    }
}
