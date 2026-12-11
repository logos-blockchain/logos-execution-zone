use std::fmt;

use borsh::{BorshDeserialize, BorshSerialize};
#[cfg(feature = "host")]
use ml_kem::Encapsulate as _;
use ml_kem::{Decapsulate as _, KeyExport as _, Seed};
use serde::{
    Serialize,
    de::{self, Deserialize, Deserializer, Visitor},
};

use crate::{
    EphemeralPublicKey, EphemeralSecretKey, SharedSecretKey,
    keys::{ViewingScheme, ViewingSeed},
};

macro_rules! ml_kem_scheme {
    ($scheme:ident, $ek:ty, $dk:ty, $pk_len:expr, $ct_len:expr) => {
        impl ViewingKem for $scheme {
            type DecapsulationKey = $dk;
            type EncapsulationKey = $ek;

            const CIPHERTEXT_LEN: usize = $ct_len;
            const PUBLIC_KEY_LEN: usize = $pk_len;
            const SCHEME: ViewingScheme = ViewingScheme::$scheme;

            fn keygen(seed: &ViewingSeed) -> (Self::DecapsulationKey, Self::EncapsulationKey) {
                let dk = <$dk>::from_seed(Seed::from(seed.0));
                let ek = dk.encapsulation_key().clone();
                (dk, ek)
            }

            fn encapsulate_deterministic(
                ek: &Self::EncapsulationKey,
                esk: &EphemeralSecretKey,
            ) -> (SharedSecretKey, EphemeralPublicKey) {
                let m: ml_kem::B32 = ml_kem::array::Array::try_from(esk.0.as_slice())
                    .expect("EphemeralSecretKey is 32 bytes");
                let (ct, ss) = ek.encapsulate_deterministic(&m);
                (shared_secret(&ss), EphemeralPublicKey(ct.to_vec()))
            }

            fn decapsulate(
                dk: &Self::DecapsulationKey,
                ct: &EphemeralPublicKey,
            ) -> Option<SharedSecretKey> {
                (ct.0.len() == Self::CIPHERTEXT_LEN)
                    .then(|| dk.decapsulate_slice(&ct.0).ok())
                    .flatten()
                    .map(|ss| shared_secret(&ss))
            }
        }
    };
}

/// A key encapsulation mechanism a viewing key can use.
pub trait ViewingKem {
    const SCHEME: ViewingScheme;
    const PUBLIC_KEY_LEN: usize;
    /// The ciphertext length: what a note under this scheme carries as its `epk`, and what a
    /// filler note mimicking one is padded to.
    const CIPHERTEXT_LEN: usize;
    type EncapsulationKey;
    type DecapsulationKey;

    fn keygen(seed: &ViewingSeed) -> (Self::DecapsulationKey, Self::EncapsulationKey);

    fn encapsulate_deterministic(
        ek: &Self::EncapsulationKey,
        esk: &EphemeralSecretKey,
    ) -> (SharedSecretKey, EphemeralPublicKey);

    fn decapsulate(dk: &Self::DecapsulationKey, ct: &EphemeralPublicKey)
    -> Option<SharedSecretKey>;
}

pub struct MlKem768;
pub struct MlKem1024;

ml_kem_scheme!(
    MlKem768,
    ml_kem::EncapsulationKey768,
    ml_kem::DecapsulationKey768,
    1184,
    1088
);
ml_kem_scheme!(
    MlKem1024,
    ml_kem::EncapsulationKey1024,
    ml_kem::DecapsulationKey1024,
    1568,
    1568
);

impl ViewingScheme {
    #[must_use]
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::MlKem768 => MlKem768::PUBLIC_KEY_LEN,
            Self::MlKem1024 => MlKem1024::PUBLIC_KEY_LEN,
        }
    }

    #[must_use]
    pub const fn ciphertext_len(self) -> usize {
        match self {
            Self::MlKem768 => MlKem768::CIPHERTEXT_LEN,
            Self::MlKem1024 => MlKem1024::CIPHERTEXT_LEN,
        }
    }

    /// The scheme whose ciphertexts have length `len`: each scheme's is distinct.
    #[must_use]
    pub fn from_ciphertext_len(len: usize) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|scheme| scheme.ciphertext_len() == len)
    }

    /// The scheme whose public keys have length `len`: each scheme's is distinct.
    #[must_use]
    pub fn from_public_key_len(len: usize) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|scheme| scheme.public_key_len() == len)
    }
}

/// A viewing public key with its scheme. Encoded as the scheme byte followed by the raw key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ViewingPublicKey {
    MlKem768(ml_kem::EncapsulationKey768),
    MlKem1024(ml_kem::EncapsulationKey1024),
}

impl ViewingPublicKey {
    #[must_use]
    pub const fn scheme(&self) -> ViewingScheme {
        match self {
            Self::MlKem768(_) => ViewingScheme::MlKem768,
            Self::MlKem1024(_) => ViewingScheme::MlKem1024,
        }
    }

    /// The raw key, without its scheme.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::MlKem768(ek) => ek.to_bytes().to_vec(),
            Self::MlKem1024(ek) => ek.to_bytes().to_vec(),
        }
    }

    /// The public key of `seed` under `scheme`.
    #[must_use]
    pub fn from_seed(scheme: ViewingScheme, seed: &ViewingSeed) -> Self {
        match scheme {
            ViewingScheme::MlKem768 => Self::MlKem768(MlKem768::keygen(seed).1),
            ViewingScheme::MlKem1024 => Self::MlKem1024(MlKem1024::keygen(seed).1),
        }
    }

    /// A raw key of `scheme`, validated.
    fn parse(scheme: ViewingScheme, bytes: &[u8]) -> Option<Self> {
        match scheme {
            ViewingScheme::MlKem768 => bytes
                .try_into()
                .ok()
                .and_then(|key| ml_kem::EncapsulationKey768::new(&key).ok())
                .map(Self::MlKem768),
            ViewingScheme::MlKem1024 => bytes
                .try_into()
                .ok()
                .and_then(|key| ml_kem::EncapsulationKey1024::new(&key).ok())
                .map(Self::MlKem1024),
        }
    }

    /// A raw key of `scheme`, validated.
    #[cfg(feature = "host")]
    pub fn from_scheme_bytes(
        scheme: ViewingScheme,
        bytes: &[u8],
    ) -> Result<Self, crate::error::LeeCoreError> {
        Self::parse(scheme, bytes).ok_or_else(|| {
            crate::error::LeeCoreError::DeserializationError(format!(
                "not a valid {scheme:?} encapsulation key of {} bytes",
                scheme.public_key_len()
            ))
        })
    }

    /// A raw key, its scheme taken from its length.
    #[cfg(feature = "host")]
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, crate::error::LeeCoreError> {
        let scheme = ViewingScheme::from_public_key_len(bytes.len()).ok_or_else(|| {
            crate::error::LeeCoreError::DeserializationError(format!(
                "no viewing scheme has {}-byte public keys",
                bytes.len()
            ))
        })?;
        Self::from_scheme_bytes(scheme, bytes)
    }

    /// The scheme byte followed by the raw key.
    #[must_use]
    pub fn to_tagged_bytes(&self) -> Vec<u8> {
        let mut bytes = vec![self.scheme().to_byte()];
        bytes.extend(self.to_bytes());
        bytes
    }

    fn from_tagged_bytes(bytes: &[u8]) -> Option<Self> {
        let (&tag, key) = bytes.split_first()?;
        Self::parse(ViewingScheme::from_byte(tag)?, key)
    }
}

impl PartialOrd for ViewingPublicKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ViewingPublicKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.to_tagged_bytes().cmp(&other.to_tagged_bytes())
    }
}

impl BorshSerialize for ViewingPublicKey {
    fn serialize<W: std::io::prelude::Write>(&self, writer: &mut W) -> std::io::Result<()> {
        writer.write_all(&self.to_tagged_bytes())
    }
}

impl BorshDeserialize for ViewingPublicKey {
    fn deserialize_reader<R: std::io::prelude::Read>(reader: &mut R) -> std::io::Result<Self> {
        let scheme = ViewingScheme::deserialize_reader(reader)?;
        let mut key = vec![0_u8; scheme.public_key_len()];
        reader.read_exact(&mut key)?;
        Self::parse(scheme, &key).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "not a valid viewing public key",
            )
        })
    }
}

impl Serialize for ViewingPublicKey {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_bytes(&self.to_tagged_bytes())
    }
}

impl<'de> Deserialize<'de> for ViewingPublicKey {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct KeyVisitor;

        impl<'de> Visitor<'de> for KeyVisitor {
            type Value = ViewingPublicKey;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a viewing scheme byte followed by its encapsulation key")
            }

            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                ViewingPublicKey::from_tagged_bytes(v)
                    .ok_or_else(|| E::custom("not a valid viewing public key"))
            }

            // Formats like JSON represent bytes as a sequence of integers.
            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut bytes = Vec::new();
                while let Some(byte) = seq.next_element::<u8>()? {
                    bytes.push(byte);
                }
                ViewingPublicKey::from_tagged_bytes(&bytes)
                    .ok_or_else(|| de::Error::custom("not a valid viewing public key"))
            }
        }

        deserializer.deserialize_bytes(KeyVisitor)
    }
}

impl SharedSecretKey {
    /// Sender: encapsulate a fresh shared secret toward `ek`, under its scheme.
    ///
    /// Returns `(shared_secret, ciphertext)`. The ciphertext travels as the `EphemeralPublicKey`;
    /// the receiver recovers the same shared secret via [`Self::decapsulate`].
    #[cfg(feature = "host")]
    #[must_use]
    pub fn encapsulate(ek: &ViewingPublicKey) -> (Self, EphemeralPublicKey) {
        match ek {
            ViewingPublicKey::MlKem768(ek) => {
                let (ct, ss) = ek.encapsulate();
                (shared_secret(&ss), EphemeralPublicKey(ct.to_vec()))
            }
            ViewingPublicKey::MlKem1024(ek) => {
                let (ct, ss) = ek.encapsulate();
                (shared_secret(&ss), EphemeralPublicKey(ct.to_vec()))
            }
        }
    }

    /// Deterministically encapsulate a shared secret toward `ek`, under its scheme, using a
    /// pre-derived `esk` as the encapsulation randomness.
    ///
    /// The `esk` must be derived via `EphemeralSecretKey::new(account_id, random_seed, nonce)`,
    /// which binds it to the account and incorporates OS entropy.
    #[must_use]
    pub fn encapsulate_deterministic(
        ek: &ViewingPublicKey,
        esk: &EphemeralSecretKey,
    ) -> (Self, EphemeralPublicKey) {
        match ek {
            ViewingPublicKey::MlKem768(ek) => MlKem768::encapsulate_deterministic(ek, esk),
            ViewingPublicKey::MlKem1024(ek) => MlKem1024::encapsulate_deterministic(ek, esk),
        }
    }

    /// Receiver: decapsulate the shared secret from a ciphertext under the viewing key `seed`
    /// expands to in `scheme`.
    ///
    /// Returns `None` if the ciphertext is not of `scheme`'s length: callers on the wallet scan
    /// path skip such an output rather than panic on malformed chain data.
    #[must_use]
    pub fn decapsulate(
        scheme: ViewingScheme,
        ciphertext: &EphemeralPublicKey,
        seed: &ViewingSeed,
    ) -> Option<Self> {
        match scheme {
            ViewingScheme::MlKem768 => MlKem768::decapsulate(&MlKem768::keygen(seed).0, ciphertext),
            ViewingScheme::MlKem1024 => {
                MlKem1024::decapsulate(&MlKem1024::keygen(seed).0, ciphertext)
            }
        }
    }
}

fn shared_secret(ss: &[u8]) -> SharedSecretKey {
    SharedSecretKey(ss.try_into().expect("ML-KEM shared key is 32 bytes"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: ViewingSeed = ViewingSeed([1; 64]);

    #[test]
    fn each_scheme_round_trips_and_has_its_lengths() {
        for scheme in ViewingScheme::ALL {
            let ek = ViewingPublicKey::from_seed(scheme, &SEED);
            assert_eq!(ek.scheme(), scheme);
            assert_eq!(ek.to_bytes().len(), scheme.public_key_len());

            let (sender, epk) = SharedSecretKey::encapsulate(&ek);
            assert_eq!(epk.0.len(), scheme.ciphertext_len());
            let receiver = SharedSecretKey::decapsulate(scheme, &epk, &SEED).unwrap();
            assert_eq!(sender.0, receiver.0);
        }
    }

    #[test]
    fn deterministic_encapsulation_depends_only_on_the_key_and_esk() {
        let esk = EphemeralSecretKey([3; 32]);
        for scheme in ViewingScheme::ALL {
            let ek = ViewingPublicKey::from_seed(scheme, &SEED);
            let (first, first_ct) = SharedSecretKey::encapsulate_deterministic(&ek, &esk);
            let (second, second_ct) = SharedSecretKey::encapsulate_deterministic(&ek, &esk);
            assert_eq!((first.0, first_ct), (second.0, second_ct.clone()));
            assert_eq!(
                SharedSecretKey::decapsulate(scheme, &second_ct, &SEED)
                    .unwrap()
                    .0,
                first.0
            );
        }
    }

    #[test]
    fn the_same_seed_gives_unrelated_keys_under_each_scheme() {
        assert_ne!(
            ViewingPublicKey::from_seed(ViewingScheme::MlKem768, &SEED).to_bytes()[..32],
            ViewingPublicKey::from_seed(ViewingScheme::MlKem1024, &SEED).to_bytes()[..32]
        );
    }

    #[test]
    fn a_ciphertext_of_another_length_never_decapsulates() {
        for scheme in ViewingScheme::ALL {
            for len in [0, 100, scheme.ciphertext_len() + 1] {
                let epk = EphemeralPublicKey(vec![42; len]);
                assert!(SharedSecretKey::decapsulate(scheme, &epk, &SEED).is_none());
            }
        }
        let ek = ViewingPublicKey::from_seed(ViewingScheme::MlKem1024, &SEED);
        let (_, epk) = SharedSecretKey::encapsulate(&ek);
        assert!(SharedSecretKey::decapsulate(ViewingScheme::MlKem768, &epk, &SEED).is_none());
    }

    #[test]
    fn a_key_encodes_as_its_scheme_and_raw_bytes_in_borsh_and_serde() {
        for scheme in ViewingScheme::ALL {
            let ek = ViewingPublicKey::from_seed(scheme, &SEED);
            let encoded = borsh::to_vec(&ek).unwrap();
            assert_eq!(encoded[0], scheme.to_byte());
            assert_eq!(encoded[1..], ek.to_bytes());
            assert_eq!(borsh::from_slice::<ViewingPublicKey>(&encoded).unwrap(), ek);

            let json = serde_json::to_string(&ek).unwrap();
            assert_eq!(serde_json::from_str::<ViewingPublicKey>(&json).unwrap(), ek);
            assert_eq!(ViewingPublicKey::from_bytes(&ek.to_bytes()).unwrap(), ek);
        }
        assert!(borsh::from_slice::<ViewingPublicKey>(&[2]).is_err());
    }

    #[test]
    fn ml_kem_768_matches_the_seed_halves_it_replaced() {
        let mut seed = [0; 64];
        seed[..32].copy_from_slice(&[1; 32]);
        seed[32..].copy_from_slice(&[2; 32]);
        let dk = ml_kem::DecapsulationKey768::from_seed(Seed::from(seed));

        assert_eq!(
            ViewingPublicKey::from_seed(ViewingScheme::MlKem768, &ViewingSeed(seed)),
            ViewingPublicKey::MlKem768(dk.encapsulation_key().clone())
        );
    }
}
