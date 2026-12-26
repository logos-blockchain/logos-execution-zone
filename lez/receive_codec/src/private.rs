//! Experimental zone-bound receive code for regular private LEZ accounts.
//!
//! This is a transport for existing public receive keys, not a new account
//! derivation, proof of key ownership, or network discovery mechanism.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use lee_core::{NullifierPublicKey, account::AccountId, encryption::ViewingPublicKey};
use ml_kem::{
    EncapsulationKey768,
    kem::{Key, KeyExport as _},
};
use sha2::{Digest as _, Sha256};

const PREFIX: &str = "lezp:";
const VERSION: u8 = 1;
const SUITE_REGULAR_MLKEM768: u8 = 1;
const ZONE_OFFSET: usize = 2;
const NPK_OFFSET: usize = 34;
const VPK_OFFSET: usize = 66;
const BODY_LEN: usize = VPK_OFFSET + ViewingPublicKey::LEN;
const TAG_LEN: usize = 16;
const PAYLOAD_LEN: usize = BODY_LEN + TAG_LEN;

/// Exact canonical ASCII code length, including the experimental prefix.
pub const PRIVATE_CODE_LEN: usize = PREFIX.len() + (PAYLOAD_LEN * 4).div_ceil(3);

const CHECKSUM_DOMAIN: &[u8] = b"LEZ/PrivateReceive/v1\0";
const FINGERPRINT_DOMAIN: &[u8] = b"LEZ/PrivateReceive/Review/v1\0";

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum PrivateCodecError {
    #[error("invalid or noncanonical private receive code encoding")]
    InvalidEncoding,
    #[error("invalid private receive code length")]
    InvalidLength,
    #[error("private receive code checksum mismatch")]
    ChecksumMismatch,
    #[error("unsupported private receive code version")]
    UnsupportedVersion,
    #[error("unsupported private receive key suite")]
    UnsupportedSuite,
    #[error("private receive code zone mismatch")]
    ZoneMismatch,
    #[error("invalid ML-KEM-768 viewing public key")]
    InvalidViewingKey,
    #[error("private receive key pair does not match the expected regular account")]
    AccountMismatch,
}

/// A structurally validated regular private receive code.
///
/// Fields are immutable outside this module. The caller is responsible for
/// obtaining a trusted post-genesis `ZoneId` from its selected deployment and
/// checking that it remains current before authorizing a transaction. Neither
/// successful decoding nor the checksum proves recipient identity or key
/// ownership.
#[derive(Clone, PartialEq, Eq)]
pub struct PrivateReceiveCode {
    zone: [u8; 32],
    npk: NullifierPublicKey,
    vpk: ViewingPublicKey,
}

impl PrivateReceiveCode {
    /// Construct an export from the existing account ID and its receive keys.
    ///
    /// A wallet must supply its verified local regular account record. This
    /// check detects a mismatched pair, not proof that the caller owns it.
    pub fn from_account(
        zone: [u8; 32],
        expected_account_id: AccountId,
        npk: NullifierPublicKey,
        vpk: &ViewingPublicKey,
    ) -> Result<Self, PrivateCodecError> {
        let code = Self {
            zone,
            npk,
            vpk: validate_viewing_public_key(vpk.to_bytes())?,
        };
        if code.account_id() != expected_account_id {
            return Err(PrivateCodecError::AccountMismatch);
        }
        Ok(code)
    }

    #[must_use]
    pub const fn zone(&self) -> &[u8; 32] {
        &self.zone
    }

    #[must_use]
    pub const fn nullifier_public_key(&self) -> &NullifierPublicKey {
        &self.npk
    }

    #[must_use]
    pub const fn viewing_public_key(&self) -> &ViewingPublicKey {
        &self.vpk
    }

    #[must_use]
    pub fn account_id(&self) -> AccountId {
        AccountId::for_regular_private_account(&self.npk, &self.vpk)
    }

    fn body(&self) -> [u8; BODY_LEN] {
        let mut body = [0; BODY_LEN];
        body[0] = VERSION;
        body[1] = SUITE_REGULAR_MLKEM768;
        body[ZONE_OFFSET..NPK_OFFSET].copy_from_slice(&self.zone);
        body[NPK_OFFSET..VPK_OFFSET].copy_from_slice(&self.npk.0);
        // Only the validating constructors may populate the private fields.
        body[VPK_OFFSET..].copy_from_slice(self.vpk.to_bytes());
        body
    }

    /// A 16-byte fingerprint for comparison over an independently trusted
    /// channel. It is not authentication by itself.
    #[must_use]
    pub fn fingerprint(&self) -> [u8; TAG_LEN] {
        tag(FINGERPRINT_DOMAIN, &self.body())
    }

    #[must_use]
    pub fn encode(&self) -> String {
        let body = self.body();
        let mut payload = [0; PAYLOAD_LEN];
        payload[..BODY_LEN].copy_from_slice(&body);
        payload[BODY_LEN..].copy_from_slice(&tag(CHECKSUM_DOMAIN, &body));
        format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(payload))
    }

    /// Decode only for an explicitly provided trusted deployment `ZoneId`.
    ///
    /// Strictly bounded and offline: no state, RPC, resolution or signing.
    /// The wallet must never derive the expected zone from the untrusted code.
    pub fn decode(input: &str, expected_zone: [u8; 32]) -> Result<Self, PrivateCodecError> {
        if input.len() != PRIVATE_CODE_LEN {
            return Err(PrivateCodecError::InvalidLength);
        }
        let encoded = input
            .strip_prefix(PREFIX)
            .ok_or(PrivateCodecError::InvalidEncoding)?;
        if !encoded.is_ascii() {
            return Err(PrivateCodecError::InvalidEncoding);
        }
        let payload = URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|_error| PrivateCodecError::InvalidEncoding)?;
        if payload.len() != PAYLOAD_LEN {
            return Err(PrivateCodecError::InvalidLength);
        }
        // The fixed-size NoPad engine plus exact re-encoding enforces a
        // single spelling, independent of permissive alternative decoders.
        if URL_SAFE_NO_PAD.encode(&payload) != encoded {
            return Err(PrivateCodecError::InvalidEncoding);
        }
        let (body, checksum) = payload.split_at(BODY_LEN);
        let body: &[u8; BODY_LEN] = body
            .try_into()
            .map_err(|_error| PrivateCodecError::InvalidLength)?;
        if tag(CHECKSUM_DOMAIN, body).as_slice() != checksum {
            return Err(PrivateCodecError::ChecksumMismatch);
        }
        if body[0] != VERSION {
            return Err(PrivateCodecError::UnsupportedVersion);
        }
        if body[1] != SUITE_REGULAR_MLKEM768 {
            return Err(PrivateCodecError::UnsupportedSuite);
        }
        if body[ZONE_OFFSET..NPK_OFFSET] != expected_zone {
            return Err(PrivateCodecError::ZoneMismatch);
        }
        let mut npk = [0; 32];
        npk.copy_from_slice(&body[NPK_OFFSET..VPK_OFFSET]);
        let vpk = validate_viewing_public_key(&body[VPK_OFFSET..])?;
        Ok(Self {
            zone: expected_zone,
            npk: NullifierPublicKey(npk),
            vpk,
        })
    }
}

/// Validate a raw external viewing public key with the same fallible ML-KEM
/// decoder used by LEZ encapsulation, including the FIPS 203 modulus check.
///
/// Use this for legacy raw-pair input as well as private codes. This validates
/// the encoding only; it does not prove that anyone owns the matching secret.
pub fn validate_viewing_public_key(bytes: &[u8]) -> Result<ViewingPublicKey, PrivateCodecError> {
    let key = <&Key<EncapsulationKey768>>::try_from(bytes)
        .map_err(|_error| PrivateCodecError::InvalidViewingKey)?;
    let decoded =
        EncapsulationKey768::new(key).map_err(|_error| PrivateCodecError::InvalidViewingKey)?;
    if decoded.to_bytes().as_slice() != bytes {
        return Err(PrivateCodecError::InvalidViewingKey);
    }
    ViewingPublicKey::from_bytes(bytes.to_vec())
        .map_err(|_error| PrivateCodecError::InvalidViewingKey)
}

fn tag(domain: &[u8], body: &[u8]) -> [u8; TAG_LEN] {
    let mut hash = Sha256::new();
    hash.update(domain);
    hash.update(body);
    let digest = hash.finalize();
    let mut result = [0; TAG_LEN];
    result.copy_from_slice(&digest[..TAG_LEN]);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    const ZONE: [u8; 32] = [0x22; 32];
    const NPK: NullifierPublicKey = NullifierPublicKey([9; 32]);

    fn sample() -> PrivateReceiveCode {
        let vpk = ViewingPublicKey::from_seed(&[3; 32], &[3; 32]);
        let account_id = AccountId::for_regular_private_account(&NPK, &vpk);
        PrivateReceiveCode::from_account(ZONE, account_id, NPK, &vpk).unwrap()
    }

    fn render_body(body: &[u8; BODY_LEN]) -> String {
        let mut bytes = body.to_vec();
        bytes.extend(tag(CHECKSUM_DOMAIN, body));
        format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(bytes))
    }

    fn hex(bytes: &[u8]) -> String {
        use std::fmt::Write as _;
        let mut result = String::new();
        for byte in bytes {
            write!(result, "{byte:02x}").unwrap();
        }
        result
    }

    #[test]
    fn deterministic_interoperability_vector() {
        let sample = sample();
        let fixture = include_str!("../tests/vectors/private-v1.txt");
        let mut lines = fixture.lines();
        let encoded = lines.next().unwrap();
        assert_eq!(sample.encode(), encoded);
        assert_eq!(hex(sample.account_id().value()), lines.next().unwrap());
        assert_eq!(hex(&sample.fingerprint()), lines.next().unwrap());
        assert!(lines.next().is_none());
        assert_eq!(PRIVATE_CODE_LEN, 1693);
        let decoded = PrivateReceiveCode::decode(encoded, ZONE).unwrap();
        assert!(decoded == sample);
        assert_eq!(decoded.zone(), &ZONE);
        assert_eq!(decoded.nullifier_public_key(), &NPK);
        assert_eq!(decoded.viewing_public_key(), sample.viewing_public_key());
    }

    #[test]
    fn trusted_zone_required() {
        let sample = sample();
        assert_eq!(
            PrivateReceiveCode::decode(&sample.encode(), [0x23; 32]).err(),
            Some(PrivateCodecError::ZoneMismatch)
        );
        let mut changed = sample.body();
        changed[ZONE_OFFSET] ^= 1;
        assert_eq!(
            PrivateReceiveCode::decode(&render_body(&changed), ZONE).err(),
            Some(PrivateCodecError::ZoneMismatch)
        );
    }

    #[test]
    fn export_requires_exact_account_id() {
        let sample = sample();
        let wrong_npk = NullifierPublicKey([8; 32]);
        assert_eq!(
            PrivateReceiveCode::from_account(
                ZONE,
                sample.account_id(),
                wrong_npk,
                sample.viewing_public_key()
            )
            .err(),
            Some(PrivateCodecError::AccountMismatch)
        );
        let wrong_vpk = ViewingPublicKey::from_seed(&[4; 32], &[4; 32]);
        assert_eq!(
            PrivateReceiveCode::from_account(ZONE, sample.account_id(), NPK, &wrong_vpk).err(),
            Some(PrivateCodecError::AccountMismatch)
        );
    }

    #[test]
    fn checksum_binds_every_body_field() {
        let sample = sample();
        let encoded = sample.encode();
        let raw = URL_SAFE_NO_PAD
            .decode(encoded.strip_prefix(PREFIX).unwrap())
            .unwrap();
        for position in [
            0,
            1,
            ZONE_OFFSET,
            NPK_OFFSET,
            VPK_OFFSET,
            BODY_LEN - 1,
            BODY_LEN,
            PAYLOAD_LEN - 1,
        ] {
            let mut mutated = raw.clone();
            mutated[position] ^= 1;
            let code = format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(mutated));
            assert_eq!(
                PrivateReceiveCode::decode(&code, ZONE).err(),
                Some(PrivateCodecError::ChecksumMismatch)
            );
        }
    }

    #[test]
    fn unknown_version_and_suite_are_rejected_even_with_valid_checksum() {
        let mut body = sample().body();
        body[0] = 0;
        assert_eq!(
            PrivateReceiveCode::decode(&render_body(&body), ZONE).err(),
            Some(PrivateCodecError::UnsupportedVersion)
        );
        body[0] = VERSION;
        body[1] = 2;
        assert_eq!(
            PrivateReceiveCode::decode(&render_body(&body), ZONE).err(),
            Some(PrivateCodecError::UnsupportedSuite)
        );
    }

    #[test]
    fn rejects_invalid_key_with_valid_checksum() {
        let mut body = sample().body();
        // First 12-bit coefficient becomes 4095, outside the field modulus.
        body[VPK_OFFSET] = 0xff;
        body[VPK_OFFSET + 1] |= 0x0f;
        assert_eq!(
            PrivateReceiveCode::decode(&render_body(&body), ZONE).err(),
            Some(PrivateCodecError::InvalidViewingKey)
        );
        assert_eq!(
            validate_viewing_public_key(&body[VPK_OFFSET..]).err(),
            Some(PrivateCodecError::InvalidViewingKey)
        );
        let malformed = ViewingPublicKey::from_bytes(body[VPK_OFFSET..].to_vec()).unwrap();
        assert_eq!(
            PrivateReceiveCode::from_account(ZONE, sample().account_id(), NPK, &malformed).err(),
            Some(PrivateCodecError::InvalidViewingKey)
        );
    }

    #[test]
    fn legacy_key_validation_checks_length_and_modulus() {
        let k = sample().viewing_public_key().to_bytes().to_vec();
        assert!(validate_viewing_public_key(&k).is_ok());
        assert!(validate_viewing_public_key(&k[..1183]).is_err());
        assert!(validate_viewing_public_key(&[0; 1185]).is_err());
        assert!(validate_viewing_public_key(&[0xff; 1184]).is_err());
        let mut edge = k;
        edge[0] = 1;
        edge[1] = (edge[1] & 0xf0) | 0x0d; // q = 3329
        assert!(validate_viewing_public_key(&edge).is_err());
        edge[0] = 0; // q - 1 = 3328
        assert!(validate_viewing_public_key(&edge).is_ok());
        // Canonical bytes alone do not prove a key came from KeyGen.
        assert!(validate_viewing_public_key(&[0; 1184]).is_ok());
    }

    #[test]
    fn strict_text_encoding() {
        let code = sample().encode();
        for candidate in [
            format!(" {code}"),
            format!("{code} "),
            format!("{code}="),
            code.get(..code.len() - 1).unwrap().to_owned(),
            format!("{code}x"),
            format!("LEZP:{}", code.strip_prefix(PREFIX).unwrap()),
            format!("other{}", code.strip_prefix(PREFIX).unwrap()),
            format!("{PREFIX}/{}", code.get(PREFIX.len() + 1..).unwrap()),
            format!("{PREFIX} {}", code.get(PREFIX.len() + 2..).unwrap()),
            format!("{PREFIX}é{}", code.get(PREFIX.len() + 2..).unwrap()),
            "x".repeat(100_000),
        ] {
            assert!(PrivateReceiveCode::decode(&candidate, ZONE).is_err());
        }
    }

    #[test]
    fn public_and_private_formats_do_not_cross_decode() {
        use crate::{Network, ReceiveCode};
        let public = "tlez1qqqqwpc8qurswpc8qurswpc8qurswpc8qurswpc8qurswpc8qurswpcvh65hm";
        assert!(ReceiveCode::decode(public, Network::Testnet).is_ok());
        assert!(PrivateReceiveCode::decode(public, ZONE).is_err());
        assert!(ReceiveCode::decode(&sample().encode(), Network::Testnet).is_err());
    }

    #[test]
    fn substituted_valid_pair_changes_id_and_fingerprint_but_is_not_authenticated() {
        let sample = sample();
        let mut body = sample.body();
        body[NPK_OFFSET] ^= 1;
        let changed = PrivateReceiveCode::decode(&render_body(&body), ZONE).unwrap();
        assert_ne!(changed.account_id(), sample.account_id());
        assert_ne!(changed.fingerprint(), sample.fingerprint());
    }

    #[test]
    fn bounded_mutation_sweep() {
        let encoded = sample().encode();
        let raw = URL_SAFE_NO_PAD
            .decode(encoded.strip_prefix(PREFIX).unwrap())
            .unwrap();
        for position in 0..PAYLOAD_LEN {
            let mut mutated = raw.clone();
            mutated[position] ^= 0x80;
            let code = format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(mutated));
            assert!(PrivateReceiveCode::decode(&code, ZONE).is_err());
        }
    }
}
