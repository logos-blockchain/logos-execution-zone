use lee_core::{
    SharedSecretKey,
    encryption::{EphemeralPublicKey, ViewingPublicKey},
};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::secret_holders::SecretSpendingKey;

/// Viewing secret key: the FIPS 203 KEM seed split into its two 32-byte halves `d` and `z`,
/// from which the ML-KEM-768 decapsulation key is derived deterministically.
#[derive(
    Serialize, Deserialize, Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Zeroize, ZeroizeOnDrop,
)]
pub struct ViewingSecretKey {
    pub d: [u8; 32],
    pub z: [u8; 32],
}

impl ViewingSecretKey {
    #[must_use]
    pub const fn new(d: [u8; 32], z: [u8; 32]) -> Self {
        Self { d, z }
    }

    #[must_use]
    #[expect(clippy::big_endian_bytes, reason = "BIP-032 uses big endian")]
    pub fn derive(ssk: &SecretSpendingKey, index: Option<u32>) -> Self {
        const DOMAIN: &[u8; 27] = b"/LEE-Keys/v1/Viewing/Secret";

        let index = index.unwrap_or(0);

        let mut bytes = [0_u8; 27 + 32 + 4];
        bytes[..27].copy_from_slice(DOMAIN);
        bytes[27..59].copy_from_slice(&ssk.0);
        bytes[59..].copy_from_slice(&index.to_be_bytes());

        let full_seed = hmac_sha512::HMAC::mac(bytes, b"/LEE-Keys/v1/Viewing/Seed");

        Self::from_seed(full_seed)
    }

    #[must_use]
    pub const fn from_seed(seed: [u8; 64]) -> Self {
        Self::new(
            *seed.first_chunk::<32>().expect("seed is 64 bytes"),
            *seed.last_chunk::<32>().expect("seed is 64 bytes"),
        )
    }
}

impl From<&ViewingSecretKey> for ViewingPublicKey {
    fn from(sk: &ViewingSecretKey) -> Self {
        use ml_kem::{Kem, KeyExport as _, MlKem768, Seed};
        let mut seed_bytes = [0_u8; 64];
        seed_bytes[..32].copy_from_slice(&sk.d);
        seed_bytes[32..].copy_from_slice(&sk.z);
        let dk = <MlKem768 as Kem>::DecapsulationKey::from_seed(Seed::from(seed_bytes));
        Self::from_bytes(&dk.encapsulation_key().to_bytes())
            .expect("key_protocol::viewing::From<&ViewingSecretKey>: ML-KEM-768 encapsulation key is always ViewingPublicKey::LEN bytes")
    }
}

/// Encryption scheme of a viewing key.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ViewingScheme {
    MlKem768,
}

/// A private account's viewing key: decrypts the notes and messages sent to the account.
///
/// Serialized as its scheme and secret key; the public key is rebuilt on load.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
#[serde(from = "StoredViewingKeyPair", into = "StoredViewingKeyPair")]
pub struct ViewingKeyPair {
    pub scheme: ViewingScheme,
    pub secret_key: ViewingSecretKey,
    pub public_key: ViewingPublicKey,
}

#[derive(Serialize, Deserialize)]
struct StoredViewingKeyPair {
    scheme: ViewingScheme,
    secret_key: ViewingSecretKey,
}

impl From<StoredViewingKeyPair> for ViewingKeyPair {
    fn from(stored: StoredViewingKeyPair) -> Self {
        match stored.scheme {
            ViewingScheme::MlKem768 => Self::from_secret(stored.secret_key),
        }
    }
}

impl From<ViewingKeyPair> for StoredViewingKeyPair {
    fn from(pair: ViewingKeyPair) -> Self {
        Self {
            scheme: pair.scheme,
            secret_key: pair.secret_key,
        }
    }
}

impl ViewingKeyPair {
    #[must_use]
    pub fn derive(ssk: &SecretSpendingKey, index: Option<u32>) -> Self {
        Self::from_secret(ViewingSecretKey::derive(ssk, index))
    }

    #[must_use]
    pub fn from_secret(secret_key: ViewingSecretKey) -> Self {
        Self {
            scheme: ViewingScheme::MlKem768,
            public_key: ViewingPublicKey::from(&secret_key),
            secret_key,
        }
    }

    #[must_use]
    pub fn decapsulate(
        &self,
        ephemeral_public_key: &EphemeralPublicKey,
    ) -> Option<SharedSecretKey> {
        match self.scheme {
            ViewingScheme::MlKem768 => SharedSecretKey::decapsulate(
                ephemeral_public_key,
                &self.secret_key.d,
                &self.secret_key.z,
            ),
        }
    }
}

/// Ephemeral key holder for the sender side of a KEM-based shared-secret exchange.
///
/// Non-clonable as intended for one-time use: construction encapsulates once and
/// stores both the shared secret and the ciphertext (`EphemeralPublicKey`) that must
/// be sent to the receiver.
pub struct EphemeralKeyHolder {
    shared_secret: SharedSecretKey,
    ephemeral_public_key: EphemeralPublicKey,
}

// SharedSecretKey does not implement Debug (intentional — leaking key material via
// debug output would be a security risk). We implement Debug manually here, redacting the
// shared secret while still allowing the ephemeral public key (KEM ciphertext) to be inspected.
impl std::fmt::Debug for EphemeralKeyHolder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EphemeralKeyHolder")
            .field("shared_secret", &"<redacted>")
            .field("ephemeral_public_key", &self.ephemeral_public_key)
            .finish()
    }
}

impl EphemeralKeyHolder {
    #[must_use]
    pub fn new(receiver_viewing_public_key: &ViewingPublicKey) -> Self {
        let (shared_secret, ephemeral_public_key) =
            SharedSecretKey::encapsulate(receiver_viewing_public_key);
        Self {
            shared_secret,
            ephemeral_public_key,
        }
    }

    /// Returns the KEM ciphertext to be transmitted to the receiver as the `EphemeralPublicKey`.
    #[must_use]
    pub const fn ephemeral_public_key(&self) -> &EphemeralPublicKey {
        &self.ephemeral_public_key
    }

    /// Returns the sender-side shared secret (established at construction time).
    #[must_use]
    pub const fn calculate_shared_secret_sender(&self) -> SharedSecretKey {
        self.shared_secret
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serialization_rebuilds_the_public_key_from_the_secret() {
        let pair = ViewingKeyPair::from_secret(ViewingSecretKey::new([1; 32], [2; 32]));
        let mut tampered = pair.clone();
        tampered.public_key =
            ViewingKeyPair::from_secret(ViewingSecretKey::new([3; 32], [4; 32])).public_key;

        let restored: ViewingKeyPair =
            bincode::deserialize(&bincode::serialize(&tampered).unwrap()).unwrap();

        assert_eq!(restored, pair);
    }
}
