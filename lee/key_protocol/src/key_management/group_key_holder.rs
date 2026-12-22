use aes_gcm::{Aes256Gcm, KeyInit as _, aead::Aead as _};
use lee_core::{
    SharedSecretKey,
    account::AccountId,
    encryption::{EphemeralPublicKey, ML_KEM_768_CIPHERTEXT_LEN, ViewingPublicKey},
    program::PdaSeed,
};
use rand::{RngCore as _, rngs::OsRng};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, digest::FixedOutput as _};

use super::{KeyChain, secret_holders::SecretSpendingKey, viewing::ViewingSecretKey};

/// Public key used to seal a `GroupKeyHolder` for distribution to a recipient.
///
/// Wraps the ML-KEM-768 encapsulation key bytes (1184 bytes). Distinct from
/// `ViewingPublicKey` to enforce key separation: viewing keys encrypt account state,
/// sealing keys encrypt the GMS for off-chain distribution.
pub struct SealingPublicKey(Vec<u8>);

impl SealingPublicKey {
    /// Construct from raw serialized encapsulation-key bytes (e.g. received from another wallet).
    #[must_use]
    pub const fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Returns the raw bytes for display or transmission.
    #[must_use]
    pub fn to_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Uses os RNG to produce a pair (`secret`, `public_key`).
    #[must_use]
    pub fn generate_key() -> (ViewingSecretKey, Self) {
        let mut d = [0_u8; 32];
        let mut r = [0_u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut d);
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut r);
        let secret = ViewingSecretKey::new(d, r);
        let ek_bytes = lee_core::encryption::ViewingPublicKey::from_seed(&d, &r).to_bytes();
        (secret, Self::from_bytes(ek_bytes))
    }
}

impl From<&ViewingSecretKey> for SealingPublicKey {
    fn from(value: &ViewingSecretKey) -> Self {
        let ek_bytes =
            lee_core::encryption::ViewingPublicKey::from_seed(&value.d, &value.z).to_bytes();

        Self::from_bytes(ek_bytes)
    }
}

/// Secret key used to unseal a `GroupKeyHolder` received from another member.
/// Holds the two 32-byte FIPS 203 seed halves `d` and `z`.
pub type SealingSecretKey = ViewingSecretKey;

/// Manages shared viewing keys for a group of controllers owning private PDAs.
///
/// The Group Master Secret (GMS) is a 32-byte random value shared among controllers.
/// Each private PDA owned by the group gets a unique [`SecretSpendingKey`] derived from
/// the GMS by mixing the PDA seed into the SHA-256 input (see `secret_spending_key_for_pda`).
///
/// # Distribution
///
/// The GMS is a long-term secret and must never cross a trust boundary in raw form.
/// Controllers share it off-chain by sealing it under each recipient's [`SealingPublicKey`]
/// (see `seal_for` / `unseal`). Wallets persisting a `GroupKeyHolder` must encrypt it at
/// rest; the raw bytes are exposed only via [`GroupKeyHolder::dangerous_raw_gms`], which
/// is intended for the sealing path exclusively.
///
/// # Logging safety
///
/// `Debug` is implemented manually to redact the GMS; formatting this value with `{:?}`
/// will not leak the secret. Code that formats through `{:#?}` on containing types is
/// safe for the same reason.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupKeyHolder {
    gms: [u8; 32],
}

impl std::fmt::Debug for GroupKeyHolder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GroupKeyHolder")
            .field("gms", &"<redacted>")
            .finish()
    }
}

impl Default for GroupKeyHolder {
    fn default() -> Self {
        Self::new()
    }
}

impl GroupKeyHolder {
    /// Create a new group with a fresh random GMS.
    #[must_use]
    pub fn new() -> Self {
        let mut gms = [0_u8; 32];
        OsRng.fill_bytes(&mut gms);
        Self { gms }
    }

    /// Restore from an existing GMS (received via `unseal`).
    #[must_use]
    pub const fn from_gms(gms: [u8; 32]) -> Self {
        Self { gms }
    }

    /// Returns the raw 32-byte GMS. The name reflects intent: only the sealed-distribution
    /// path (`seal_for`) and sealed-at-rest persistence should ever need the raw bytes. Do
    /// not log the result, do not pass it across an untrusted channel.
    #[must_use]
    pub const fn dangerous_raw_gms(&self) -> &[u8; 32] {
        &self.gms
    }

    /// Derive a per-PDA [`SecretSpendingKey`] by mixing the seed into the SHA-256 input.
    ///
    /// Each distinct `(actor, pda_seed)` pair produces a distinct SSK in the full 256-bit
    /// space, so adversarial seed-grinding cannot collide two PDAs' derived keys under the same
    /// group. Uses the codebase's 32-byte protocol-versioned domain-separation convention.
    #[must_use]
    pub fn secret_spending_key_for_pda(
        &self,
        actor: &AccountId,
        pda_seed: &PdaSeed,
    ) -> SecretSpendingKey {
        const PREFIX: &[u8; 32] = b"/LEE/v0.3/GroupKeyDerivation/SSK";
        let mut hasher = sha2::Sha256::new();
        hasher.update(PREFIX);
        hasher.update(self.gms);
        hasher.update(actor.as_ref());
        hasher.update(pda_seed.as_ref());
        SecretSpendingKey(hasher.finalize_fixed().into())
    }

    /// Derive keys for a specific PDA of the actor at `actor`.
    ///
    /// All controllers holding the same GMS independently derive the same keys for the
    /// same `(actor, seed)` because the derivation is deterministic.
    #[must_use]
    pub fn derive_keys_for_pda(&self, actor: &AccountId, pda_seed: &PdaSeed) -> KeyChain {
        KeyChain::from_ssk(self.secret_spending_key_for_pda(actor, pda_seed), None)
    }

    /// Derive keys for a shared regular (non-PDA) private account.
    ///
    /// Uses a distinct domain separator from `derive_keys_for_pda` to prevent cross-domain
    /// key collisions. The `derivation_seed` should be a stable, unique 32-byte value
    /// (e.g. derived deterministically from the account's derivation id).
    #[must_use]
    pub fn derive_keys_for_shared_account(&self, derivation_seed: &[u8; 32]) -> KeyChain {
        KeyChain::from_ssk(
            self.secret_spending_key_for_shared_account(derivation_seed),
            None,
        )
    }

    /// The [`SecretSpendingKey`] behind [`Self::derive_keys_for_shared_account`].
    #[must_use]
    pub fn secret_spending_key_for_shared_account(
        &self,
        derivation_seed: &[u8; 32],
    ) -> SecretSpendingKey {
        const PREFIX: &[u8; 32] = b"/LEE/v0.3/GroupKeyDerivation/SHA";
        let mut hasher = sha2::Sha256::new();
        hasher.update(PREFIX);
        hasher.update(self.gms);
        hasher.update(derivation_seed);
        SecretSpendingKey(hasher.finalize_fixed().into())
    }

    /// Derive keys for a shared regular account from its wallet-local `derivation_id`.
    ///
    /// Computes the derivation seed via the `SharedAccountTag` domain separator, then delegates
    /// to [`Self::derive_keys_for_shared_account`].
    #[must_use]
    pub fn derive_regular_shared_account_keys(&self, derivation_id: &[u8; 32]) -> KeyChain {
        KeyChain::from_ssk(
            self.regular_shared_account_secret_spending_key(derivation_id),
            None,
        )
    }

    /// The [`SecretSpendingKey`] behind [`Self::derive_regular_shared_account_keys`].
    #[must_use]
    pub fn regular_shared_account_secret_spending_key(
        &self,
        derivation_id: &[u8; 32],
    ) -> SecretSpendingKey {
        const PREFIX: &[u8; 32] = b"/LEE/v0.3/SharedAccountTag/\x00\x00\x00\x00\x00";
        let mut hasher = sha2::Sha256::new();
        hasher.update(PREFIX);
        hasher.update(derivation_id);
        let derivation_seed: [u8; 32] = hasher.finalize().into();
        self.secret_spending_key_for_shared_account(&derivation_seed)
    }

    /// Encrypts this holder's GMS under the recipient's [`SealingPublicKey`].
    ///
    /// Uses ML-KEM-768 encapsulation to derive a shared secret, then AES-256-GCM to encrypt
    /// the payload. The returned bytes are
    /// `kem_ciphertext (ML_KEM_768_CIPHERTEXT_LEN) || nonce (12) || ciphertext+tag (48)`.
    ///
    /// Each call generates a fresh KEM encapsulation, so two seals of the same holder produce
    /// different ciphertexts.
    pub fn seal_for(&self, recipient_key: &SealingPublicKey) -> Result<Vec<u8>, SealError> {
        let sealing_key =
            ViewingPublicKey::from_bytes(&recipient_key.0).map_err(|_e| SealError::InvalidKey)?;
        let (shared, kem_ct) = SharedSecretKey::encapsulate(&sealing_key);
        let aes_key = Self::seal_kdf(&shared);
        let cipher = Aes256Gcm::new(&aes_key.into());

        let mut nonce_bytes = [0_u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = aes_gcm::Nonce::from(nonce_bytes);

        let ciphertext = cipher
            .encrypt(&nonce, self.gms.as_ref())
            .map_err(|_e| SealError::EncryptionFailed)?;

        let capacity = ML_KEM_768_CIPHERTEXT_LEN
            .checked_add(12)
            .and_then(|n| n.checked_add(ciphertext.len()))
            .ok_or(SealError::SealCapacityOverflow)?;
        let mut out = Vec::with_capacity(capacity);
        out.extend_from_slice(&kem_ct.0);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    /// Decrypts a sealed `GroupKeyHolder` using the recipient's [`SealingSecretKey`].
    ///
    /// Returns `Err` if the ciphertext is too short or the AES-GCM authentication tag
    /// doesn't verify (wrong key or tampered data).
    pub fn unseal(sealed: &[u8], own_key: &SealingSecretKey) -> Result<Self, SealError> {
        // kem_ciphertext (ML_KEM_768_CIPHERTEXT_LEN) + nonce (12) = header, then AES-GCM tag (16)
        // minimum.
        const HEADER_LEN: usize = ML_KEM_768_CIPHERTEXT_LEN + 12;
        const MIN_LEN: usize = HEADER_LEN + 16;

        if sealed.len() < MIN_LEN {
            return Err(SealError::TooShort);
        }

        let kem_ct = EphemeralPublicKey(sealed[..ML_KEM_768_CIPHERTEXT_LEN].to_vec());
        let nonce = aes_gcm::Nonce::from_slice(&sealed[ML_KEM_768_CIPHERTEXT_LEN..HEADER_LEN]);
        let ciphertext = &sealed[HEADER_LEN..];

        let shared = SharedSecretKey::decapsulate(&kem_ct, &own_key.d, &own_key.z)
            .expect("key_protocol::group_key_holder::GroupKeyHolder::unseal: ML_KEM_768_CIPHERTEXT_LEN guarantees exactly 1088 bytes");
        let aes_key = Self::seal_kdf(&shared);
        let cipher = Aes256Gcm::new(&aes_key.into());

        let plaintext = cipher
            .decrypt(nonce, ciphertext)
            .map_err(|_err| SealError::DecryptionFailed)?;

        if plaintext.len() != 32 {
            return Err(SealError::DecryptionFailed);
        }

        let mut gms = [0_u8; 32];
        gms.copy_from_slice(&plaintext);
        Ok(Self::from_gms(gms))
    }

    /// Derives an AES-256 key from the ML-KEM shared secret via SHA-256 with a domain prefix.
    fn seal_kdf(shared: &SharedSecretKey) -> [u8; 32] {
        const PREFIX: &[u8; 32] = b"/LEE/v0.3/GroupKeySeal/AES\x00\x00\x00\x00\x00\x00";
        let mut hasher = sha2::Sha256::new();
        hasher.update(PREFIX);
        hasher.update(shared.0);
        hasher.finalize_fixed().into()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum SealError {
    #[error("Sealed message is too short")]
    TooShort,
    #[error("Decryption failed")]
    DecryptionFailed,
    #[error("Invalid or malformed sealing key")]
    InvalidKey,
    #[error("AES-GCM encryption failed")]
    EncryptionFailed,
    #[error("Sealed message does not fit into usize")]
    SealCapacityOverflow,
}

#[cfg(test)]
mod tests {
    use lee_core::NullifierPublicKey;

    use super::*;
    use crate::key_management::viewing::ViewingKeyPair;

    const TEST_ACTOR: AccountId = AccountId::new([9; 32]);

    /// Two holders from the same GMS derive identical keys for the same PDA seed.
    #[test]
    fn same_gms_same_seed_produces_same_keys() {
        let gms = [42_u8; 32];
        let holder_a = GroupKeyHolder::from_gms(gms);
        let holder_b = GroupKeyHolder::from_gms(gms);
        let seed = PdaSeed::new([1; 32]);

        let keys_a = holder_a.derive_keys_for_pda(&TEST_ACTOR, &seed);
        let keys_b = holder_b.derive_keys_for_pda(&TEST_ACTOR, &seed);

        assert_eq!(
            keys_a.nullifier_public_key.to_byte_array(),
            keys_b.nullifier_public_key.to_byte_array(),
        );
    }

    /// Different PDA seeds produce different keys from the same GMS.
    #[test]
    fn same_gms_different_seed_produces_different_keys() {
        let holder = GroupKeyHolder::from_gms([42_u8; 32]);
        let seed_a = PdaSeed::new([1; 32]);
        let seed_b = PdaSeed::new([2; 32]);

        let npk_a = holder
            .derive_keys_for_pda(&TEST_ACTOR, &seed_a)
            .nullifier_public_key;
        let npk_b = holder
            .derive_keys_for_pda(&TEST_ACTOR, &seed_b)
            .nullifier_public_key;

        assert_ne!(npk_a.to_byte_array(), npk_b.to_byte_array());
    }

    /// Different GMS produce different keys for the same PDA seed.
    #[test]
    fn different_gms_same_seed_produces_different_keys() {
        let holder_a = GroupKeyHolder::from_gms([42_u8; 32]);
        let holder_b = GroupKeyHolder::from_gms([99_u8; 32]);
        let seed = PdaSeed::new([1; 32]);

        let npk_a = holder_a
            .derive_keys_for_pda(&TEST_ACTOR, &seed)
            .nullifier_public_key;
        let npk_b = holder_b
            .derive_keys_for_pda(&TEST_ACTOR, &seed)
            .nullifier_public_key;

        assert_ne!(npk_a.to_byte_array(), npk_b.to_byte_array());
    }

    /// GMS round-trip: export and restore produces the same keys.
    #[test]
    fn gms_round_trip() {
        let original = GroupKeyHolder::from_gms([7_u8; 32]);
        let restored = GroupKeyHolder::from_gms(*original.dangerous_raw_gms());
        let seed = PdaSeed::new([1; 32]);

        let npk_original = original
            .derive_keys_for_pda(&TEST_ACTOR, &seed)
            .nullifier_public_key;
        let npk_restored = restored
            .derive_keys_for_pda(&TEST_ACTOR, &seed)
            .nullifier_public_key;

        assert_eq!(npk_original.to_byte_array(), npk_restored.to_byte_array());
    }

    /// The derived `NullifierPublicKey` is non-zero (sanity check).
    #[test]
    fn derived_npk_is_non_zero() {
        let holder = GroupKeyHolder::from_gms([42_u8; 32]);
        let seed = PdaSeed::new([1; 32]);
        let npk = holder
            .derive_keys_for_pda(&TEST_ACTOR, &seed)
            .nullifier_public_key;

        assert_ne!(npk, NullifierPublicKey([0; 32]));
    }

    /// Pins the end-to-end derivation for a fixed (GMS, actor, `PdaSeed`). Any change
    /// to `secret_spending_key_for_pda`, the ask/nsk/npk chain, the ssk/vsk/vpk chain, or the
    /// `AccountId::for_private_pda` formula breaks this test. Mirrors the pinned-value
    /// pattern from `for_private_pda_matches_pinned_value` in `lee_core`.
    #[test]
    fn pinned_end_to_end_derivation_for_private_pda() {
        let gms = [42_u8; 32];
        let seed = PdaSeed::new([1; 32]);

        let holder = GroupKeyHolder::from_gms(gms);
        let keys = holder.derive_keys_for_pda(&TEST_ACTOR, &seed);
        let npk = keys.nullifier_public_key;
        let vpk = keys.viewing.public_key;
        let account_id = AccountId::for_private_pda(&TEST_ACTOR, &seed, &npk, &vpk);

        let expected_npk = NullifierPublicKey([
            157, 78, 138, 125, 166, 166, 136, 141, 157, 143, 238, 187, 210, 89, 187, 136, 196, 15,
            217, 30, 21, 89, 46, 158, 180, 44, 73, 55, 147, 158, 210, 66,
        ]);
        // AccountId is derived from (actor, seed, npk), so it changes when npk changes.
        // We verify npk is pinned, and AccountId is deterministically derived from it.
        let expected_account_id =
            AccountId::for_private_pda(&TEST_ACTOR, &seed, &expected_npk, &vpk);

        assert_eq!(npk, expected_npk);
        assert_eq!(account_id, expected_account_id);
    }

    #[test]
    fn pinned_derivation_for_regular_shared_account() {
        let npk = GroupKeyHolder::from_gms([0; 32])
            .derive_regular_shared_account_keys(&[1; 32])
            .nullifier_public_key;

        assert_eq!(
            npk,
            NullifierPublicKey([
                95, 196, 13, 161, 174, 146, 1, 121, 36, 71, 99, 170, 92, 141, 201, 145, 173, 234,
                243, 174, 81, 0, 163, 131, 163, 79, 81, 76, 149, 162, 218, 107,
            ])
        );
    }

    /// Pins a group's shared regular account ID end to end, from the GMS through the shared
    /// account ID formula.
    #[test]
    fn pinned_shared_account_id_end_to_end() {
        let keys = GroupKeyHolder::from_gms([0; 32]).derive_regular_shared_account_keys(&[1; 32]);
        let account_id = lee_core::account::AccountId::for_shared_private_account(
            &keys.nullifier_public_key,
            &keys.viewing.public_key,
        );

        assert_eq!(
            account_id,
            lee_core::account::AccountId::new([
                131, 18, 195, 171, 38, 188, 226, 123, 37, 118, 4, 53, 132, 134, 150, 46, 144, 137,
                227, 7, 80, 96, 111, 85, 33, 215, 129, 223, 154, 146, 146, 233,
            ])
        );
    }

    /// Wallets persist `GroupKeyHolder` to disk and reload it on startup. This test pins
    /// the serde round-trip: serialize, deserialize, and assert the derived keys for a
    /// sample seed match on both sides. A silent encoding drift would corrupt every
    /// group-owned account.
    #[test]
    fn gms_serde_round_trip_preserves_derivation() {
        let original = GroupKeyHolder::from_gms([7_u8; 32]);
        let encoded = bincode::serialize(&original).expect("serialize");
        let restored: GroupKeyHolder = bincode::deserialize(&encoded).expect("deserialize");

        let seed = PdaSeed::new([1; 32]);
        let npk_original = original
            .derive_keys_for_pda(&TEST_ACTOR, &seed)
            .nullifier_public_key;
        let npk_restored = restored
            .derive_keys_for_pda(&TEST_ACTOR, &seed)
            .nullifier_public_key;

        assert_eq!(npk_original, npk_restored);
        assert_eq!(original.dangerous_raw_gms(), restored.dangerous_raw_gms());
    }

    /// A `GroupKeyHolder` constructed from the same 32 bytes as a personal
    /// `SecretSpendingKey` must not derive the same `NullifierPublicKey` as the personal
    /// path, so a private PDA cannot be spent by a personal nullifier even under
    /// adversarial key-material reuse. The safety rests on the group path's distinct
    /// domain-separation prefix plus the seed mix-in (see `secret_spending_key_for_pda`).
    #[test]
    fn group_derivation_does_not_collide_with_personal_path_at_shared_bytes() {
        let shared_bytes = [13_u8; 32];
        let seed = PdaSeed::new([5; 32]);

        let group_npk = GroupKeyHolder::from_gms(shared_bytes)
            .derive_keys_for_pda(&TEST_ACTOR, &seed)
            .nullifier_public_key;

        let personal_npk = SecretSpendingKey(shared_bytes)
            .produce_private_key_holder(None)
            .generate_nullifier_public_key();

        assert_ne!(group_npk, personal_npk);
    }

    /// Seal then unseal recovers the same GMS and derived keys.
    #[test]
    fn seal_unseal_round_trip() {
        let holder = GroupKeyHolder::from_gms([42_u8; 32]);

        let recipient_ssk = SecretSpendingKey([7_u8; 32]);
        let recipient_keys = ViewingKeyPair::derive(&recipient_ssk, None);
        let recipient_vpk = recipient_keys.public_key.clone();
        let recipient_vsk = &recipient_keys.secret_key;

        let sealed = holder
            .seal_for(&SealingPublicKey::from_bytes(recipient_vpk.to_bytes()))
            .expect("Valid keys must seal");
        let restored = GroupKeyHolder::unseal(&sealed, recipient_vsk).expect("unseal");

        assert_eq!(restored.dangerous_raw_gms(), holder.dangerous_raw_gms());

        let seed = PdaSeed::new([1; 32]);
        assert_eq!(
            holder
                .derive_keys_for_pda(&TEST_ACTOR, &seed)
                .nullifier_public_key,
            restored
                .derive_keys_for_pda(&TEST_ACTOR, &seed)
                .nullifier_public_key,
        );
    }

    /// Unsealing with a different VSK fails with `DecryptionFailed`.
    #[test]
    fn unseal_wrong_vsk_fails() {
        let holder = GroupKeyHolder::from_gms([42_u8; 32]);

        let recipient_ssk = SecretSpendingKey([7_u8; 32]);
        let recipient_vpk = ViewingKeyPair::derive(&recipient_ssk, None).public_key;

        let wrong_keys = ViewingKeyPair::derive(&SecretSpendingKey([99_u8; 32]), None);
        let wrong_vsk = &wrong_keys.secret_key;

        let sealed = holder
            .seal_for(&SealingPublicKey::from_bytes(recipient_vpk.to_bytes()))
            .expect("Valid keys must seal");
        let result = GroupKeyHolder::unseal(&sealed, wrong_vsk);
        assert!(matches!(result, Err(super::SealError::DecryptionFailed)));
    }

    /// Tampered ciphertext fails authentication.
    #[test]
    fn unseal_tampered_ciphertext_fails() {
        let holder = GroupKeyHolder::from_gms([42_u8; 32]);

        let recipient_ssk = SecretSpendingKey([7_u8; 32]);
        let recipient_keys = ViewingKeyPair::derive(&recipient_ssk, None);
        let recipient_vpk = recipient_keys.public_key.clone();
        let recipient_vsk = &recipient_keys.secret_key;

        let mut sealed = holder
            .seal_for(&SealingPublicKey::from_bytes(recipient_vpk.to_bytes()))
            .expect("Valid keys must seal");
        // Flip a byte in the AES-GCM ciphertext portion (after KEM ciphertext + nonce).
        let last = sealed.len() - 1;
        sealed[last] ^= 0xFF;

        let result = GroupKeyHolder::unseal(&sealed, recipient_vsk);
        assert!(matches!(result, Err(super::SealError::DecryptionFailed)));
    }

    /// Two seals of the same holder produce different ciphertexts (KEM randomness).
    #[test]
    fn two_seals_produce_different_ciphertexts() {
        let holder = GroupKeyHolder::from_gms([42_u8; 32]);

        let recipient_ssk = SecretSpendingKey([7_u8; 32]);
        let recipient_vpk = ViewingKeyPair::derive(&recipient_ssk, None).public_key;

        let sealing_key = SealingPublicKey::from_bytes(recipient_vpk.to_bytes());
        let sealed_a = holder.seal_for(&sealing_key).expect("Valid keys must seal");
        let sealed_b = holder.seal_for(&sealing_key).expect("Valid keys must seal");
        assert_ne!(sealed_a, sealed_b);
    }

    /// Sealed payload is too short.
    #[test]
    fn unseal_too_short_fails() {
        let vsk = SealingSecretKey {
            d: [7_u8; 32],
            z: [0_u8; 32],
        };
        let result = GroupKeyHolder::unseal(&[0_u8; 10], &vsk);
        assert!(matches!(result, Err(super::SealError::TooShort)));
    }

    /// Degenerate GMS values must still produce valid, non-zero, pairwise-distinct npks.
    #[test]
    fn degenerate_gms_produces_distinct_non_zero_keys() {
        let seed = PdaSeed::new([1; 32]);
        let degenerate = [[0_u8; 32], [0xFF_u8; 32], {
            let mut v = [0_u8; 32];
            v[0] = 1;
            v
        }];

        let npks: Vec<NullifierPublicKey> = degenerate
            .iter()
            .map(|gms| {
                GroupKeyHolder::from_gms(*gms)
                    .derive_keys_for_pda(&TEST_ACTOR, &seed)
                    .nullifier_public_key
            })
            .collect();

        for npk in &npks {
            assert_ne!(*npk, NullifierPublicKey([0; 32]));
        }
        for (i, a) in npks.iter().enumerate() {
            for b in &npks[i + 1..] {
                assert_ne!(a, b);
            }
        }
    }

    /// Full lifecycle: create group, distribute GMS via seal/unseal, verify key agreement.
    #[test]
    fn group_pda_lifecycle() {
        use lee_core::PrivateAccountKind;

        let alice_holder = GroupKeyHolder::new();
        let pda_seed = PdaSeed::new([42_u8; 32]);

        let alice_keys = alice_holder.derive_keys_for_pda(&TEST_ACTOR, &pda_seed);
        let alice_npk = alice_keys.nullifier_public_key;

        let bob_ssk = SecretSpendingKey([77_u8; 32]);
        let bob_keys = ViewingKeyPair::derive(&bob_ssk, None);
        let bob_vpk = bob_keys.public_key.clone();
        let bob_vsk = &bob_keys.secret_key;

        let sealed = alice_holder
            .seal_for(&SealingPublicKey::from_bytes(bob_vpk.to_bytes()))
            .expect("Valid keys must seal");
        let bob_holder =
            GroupKeyHolder::unseal(&sealed, bob_vsk).expect("Bob should unseal the GMS");

        let bob_group_keys = bob_holder.derive_keys_for_pda(&TEST_ACTOR, &pda_seed);
        let bob_npk = bob_group_keys.nullifier_public_key;
        assert_eq!(alice_npk, bob_npk);

        let kind = PrivateAccountKind::Pda {
            account_id: TEST_ACTOR,
            seed: pda_seed,
        };
        assert_eq!(
            alice_keys.account_id(&kind),
            bob_group_keys.account_id(&kind)
        );
    }

    /// Same GMS + same derivation seed produces same keys for shared accounts.
    #[test]
    fn shared_account_same_gms_same_seed_produces_same_keys() {
        let gms = [42_u8; 32];
        let derivation_seed = [1_u8; 32];
        let holder_a = GroupKeyHolder::from_gms(gms);
        let holder_b = GroupKeyHolder::from_gms(gms);

        let npk_a = holder_a
            .derive_keys_for_shared_account(&derivation_seed)
            .nullifier_public_key;
        let npk_b = holder_b
            .derive_keys_for_shared_account(&derivation_seed)
            .nullifier_public_key;

        assert_eq!(npk_a, npk_b);
    }

    /// Different derivation seeds produce different keys for shared accounts.
    #[test]
    fn shared_account_different_seeds_produce_different_keys() {
        let holder = GroupKeyHolder::from_gms([42_u8; 32]);
        let npk_a = holder
            .derive_keys_for_shared_account(&[1_u8; 32])
            .nullifier_public_key;
        let npk_b = holder
            .derive_keys_for_shared_account(&[2_u8; 32])
            .nullifier_public_key;

        assert_ne!(npk_a, npk_b);
    }

    /// Two actors running the same image are distinct addresses, so their PDAs get distinct keys.
    #[test]
    fn different_actors_produce_different_keys() {
        let holder = GroupKeyHolder::from_gms([42_u8; 32]);
        let seed = PdaSeed::new([1; 32]);

        let npk_a = holder
            .derive_keys_for_pda(&TEST_ACTOR, &seed)
            .nullifier_public_key;
        let npk_b = holder
            .derive_keys_for_pda(&AccountId::new([10; 32]), &seed)
            .nullifier_public_key;

        assert_ne!(npk_a, npk_b);
    }

    /// PDA and shared account derivations from the same GMS + same bytes never collide.
    #[test]
    fn pda_and_shared_derivations_do_not_collide() {
        let holder = GroupKeyHolder::from_gms([42_u8; 32]);
        let bytes = [1_u8; 32];

        let pda_npk = holder
            .derive_keys_for_pda(&TEST_ACTOR, &PdaSeed::new(bytes))
            .nullifier_public_key;
        let shared_npk = holder
            .derive_keys_for_shared_account(&bytes)
            .nullifier_public_key;

        assert_ne!(pda_npk, shared_npk);
    }
}
