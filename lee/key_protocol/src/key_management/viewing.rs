pub use lee_core::ViewingScheme;
use lee_core::{
    SharedSecretKey, ViewingSeed,
    encryption::{EphemeralPublicKey, ViewingPublicKey},
};
use serde::{Deserialize, Serialize};

use super::secret_holders::SecretSpendingKey;

/// A private account's viewing key: decrypts the notes and messages sent to the account.
///
/// Serialized as its scheme and seed; the public key is rebuilt on load.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
#[serde(from = "StoredViewingKeyPair", into = "StoredViewingKeyPair")]
pub struct ViewingKeyPair {
    pub scheme: ViewingScheme,
    pub seed: ViewingSeed,
    pub public_key: ViewingPublicKey,
}

#[derive(Serialize, Deserialize)]
struct StoredViewingKeyPair {
    scheme: ViewingScheme,
    seed: ViewingSeed,
}

impl From<StoredViewingKeyPair> for ViewingKeyPair {
    fn from(stored: StoredViewingKeyPair) -> Self {
        Self::from_seed(stored.scheme, stored.seed)
    }
}

impl From<ViewingKeyPair> for StoredViewingKeyPair {
    fn from(pair: ViewingKeyPair) -> Self {
        Self {
            scheme: pair.scheme,
            seed: pair.seed,
        }
    }
}

impl ViewingKeyPair {
    /// The scheme of the keys key nodes derive.
    pub const DERIVED_SCHEME: ViewingScheme = ViewingScheme::MlKem768;

    #[must_use]
    pub fn derive(ssk: &SecretSpendingKey, index: Option<u32>) -> Self {
        Self::from_seed(Self::DERIVED_SCHEME, derive_seed(ssk, index))
    }

    #[must_use]
    pub fn from_seed(scheme: ViewingScheme, seed: ViewingSeed) -> Self {
        Self {
            scheme,
            public_key: ViewingPublicKey::from_seed(scheme, &seed),
            seed,
        }
    }

    #[must_use]
    pub fn decapsulate(
        &self,
        ephemeral_public_key: &EphemeralPublicKey,
    ) -> Option<SharedSecretKey> {
        SharedSecretKey::decapsulate(self.scheme, ephemeral_public_key, &self.seed)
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

/// The viewing seed of the key node `ssk` at `index`: HMAC-SHA512 of the node's secret.
#[must_use]
#[expect(clippy::big_endian_bytes, reason = "BIP-032 uses big endian")]
pub fn derive_seed(ssk: &SecretSpendingKey, index: Option<u32>) -> ViewingSeed {
    const DOMAIN: &[u8; 27] = b"/LEE-Keys/v1/Viewing/Secret";

    let index = index.unwrap_or(0);

    let mut bytes = [0_u8; 27 + 32 + 4];
    bytes[..27].copy_from_slice(DOMAIN);
    bytes[27..59].copy_from_slice(&ssk.0);
    bytes[59..].copy_from_slice(&index.to_be_bytes());

    ViewingSeed(hmac_sha512::HMAC::mac(bytes, b"/LEE-Keys/v1/Viewing/Seed"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serialization_rebuilds_the_public_key_from_the_seed() {
        for scheme in ViewingScheme::ALL {
            let pair = ViewingKeyPair::from_seed(scheme, ViewingSeed([1; 64]));
            let mut tampered = pair.clone();
            tampered.public_key =
                ViewingKeyPair::from_seed(scheme, ViewingSeed([3; 64])).public_key;

            let restored: ViewingKeyPair =
                bincode::deserialize(&bincode::serialize(&tampered).unwrap()).unwrap();

            assert_eq!(restored, pair);
        }
    }

    #[test]
    fn a_pair_decapsulates_what_is_encapsulated_to_its_public_key() {
        for scheme in ViewingScheme::ALL {
            let pair = ViewingKeyPair::from_seed(scheme, ViewingSeed([5; 64]));
            let (sent, epk) = SharedSecretKey::encapsulate(&pair.public_key);
            assert_eq!(pair.decapsulate(&epk).map(|ss| ss.0), Some(sent.0));
        }
    }
}
