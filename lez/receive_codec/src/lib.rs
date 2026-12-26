//! Experimental LEZ receive identifiers.
//! Version zero binds the network, but not an execution zone.
//! Not yet an agreed ecosystem standard.

use bech32::{Bech32m, Hrp, primitives::decode::CheckedHrpstring};
use lee_core::{
    account::AccountId,
    signing_key::{KeyType, SigningKeyState},
};

#[cfg(feature = "bridge")]
pub mod bridge;
pub mod private;

const VERSION: u8 = 0;
const SCHNORR: u8 = 0;
const PAYLOAD_LENGTH: usize = 34;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Network {
    Mainnet,
    Testnet,
}

impl Network {
    const fn hrp(self) -> &'static str {
        match self {
            Self::Mainnet => "lez",
            Self::Testnet => "tlez",
        }
    }
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum CodecError {
    #[error("invalid receive code")]
    InvalidEncoding,

    #[error("receive code network mismatch")]
    NetworkMismatch,

    #[error("invalid receive code payload length")]
    InvalidLength,

    #[error("unsupported receive code version")]
    UnsupportedVersion,

    #[error("unsupported signing key type")]
    UnsupportedKeyType,

    #[error("noncanonical receive code")]
    NonCanonical,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReceiveCode {
    pub network: Network,
    pub initial_key: SigningKeyState,
}

impl ReceiveCode {
    pub fn account_id(&self) -> Result<AccountId, CodecError> {
        AccountId::for_initial_key(&self.initial_key).ok_or(CodecError::UnsupportedKeyType)
    }

    pub fn encode(&self) -> Result<String, CodecError> {
        self.account_id()?;

        let mut payload = [0_u8; PAYLOAD_LENGTH];

        payload[0] = VERSION;
        payload[1] = match self.initial_key.key_type {
            KeyType::Schnorr => SCHNORR,
        };

        payload[2..].copy_from_slice(&self.initial_key.key_commitment);

        let hrp = Hrp::parse(self.network.hrp()).map_err(|_error| CodecError::InvalidEncoding)?;

        bech32::encode::<Bech32m>(hrp, &payload).map_err(|_error| CodecError::InvalidEncoding)
    }

    pub fn decode(input: &str, expected_network: Network) -> Result<Self, CodecError> {
        if !input.is_ascii() || input.len() > 90 {
            return Err(CodecError::InvalidEncoding);
        }

        let checked = CheckedHrpstring::new::<Bech32m>(input)
            .map_err(|_error| CodecError::InvalidEncoding)?;

        let hrp =
            Hrp::parse(expected_network.hrp()).map_err(|_error| CodecError::InvalidEncoding)?;

        if checked.hrp() != hrp {
            return Err(CodecError::NetworkMismatch);
        }

        let payload: Vec<u8> = checked.byte_iter().collect();

        if payload.len() != PAYLOAD_LENGTH {
            return Err(CodecError::InvalidLength);
        }

        if payload[0] != VERSION {
            return Err(CodecError::UnsupportedVersion);
        }

        if payload[1] != SCHNORR {
            return Err(CodecError::UnsupportedKeyType);
        }

        let mut commitment = [0_u8; 32];
        commitment.copy_from_slice(&payload[2..]);

        let code = Self {
            network: expected_network,
            initial_key: SigningKeyState {
                key_type: KeyType::Schnorr,
                key_commitment: commitment,
            },
        };

        if code.encode()? != input {
            return Err(CodecError::NonCanonical);
        }

        Ok(code)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(network: Network) -> ReceiveCode {
        ReceiveCode {
            network,
            initial_key: SigningKeyState {
                key_type: KeyType::Schnorr,
                key_commitment: [7; 32],
            },
        }
    }

    #[test]
    fn round_trip_preserves_initial_identity() {
        for network in [Network::Mainnet, Network::Testnet] {
            let original = fixture(network);
            let encoded = original.encode().unwrap();
            let decoded = ReceiveCode::decode(&encoded, network).unwrap();

            assert_eq!(original, decoded);
            assert_eq!(
                decoded.account_id().unwrap(),
                AccountId::for_initial_key(&original.initial_key).unwrap()
            );
        }
    }

    #[test]
    fn deterministic_interoperability_vectors() {
        let account: AccountId = "N2k68narJVM21VGmt8V6nM5o9E38ASXxAwvLZzt7XjE"
            .parse()
            .unwrap();

        for (network, expected) in [
            (
                Network::Mainnet,
                "lez1qqqqwpc8qurswpc8qurswpc8qurswpc8qurswpc8qurswpc8qurswpc95y4ls",
            ),
            (
                Network::Testnet,
                "tlez1qqqqwpc8qurswpc8qurswpc8qurswpc8qurswpc8qurswpc8qurswpcvh65hm",
            ),
        ] {
            assert_eq!(fixture(network).encode().unwrap(), expected);
            let decoded = ReceiveCode::decode(expected, network).unwrap();
            assert_eq!(decoded, fixture(network));
            assert_eq!(decoded.account_id().unwrap(), account);
        }
    }

    #[test]
    fn rejects_noncanonical_text() {
        let code = fixture(Network::Testnet).encode().unwrap();
        for invalid in [code.to_uppercase(), format!(" {code}"), format!("{code} ")] {
            assert!(ReceiveCode::decode(&invalid, Network::Testnet).is_err());
        }
    }

    #[test]
    fn rejects_wrong_network() {
        let encoded = fixture(Network::Testnet).encode().unwrap();

        assert_eq!(
            ReceiveCode::decode(&encoded, Network::Mainnet),
            Err(CodecError::NetworkMismatch)
        );
    }

    #[test]
    fn rejects_corrupted_checksum() {
        let mut encoded = fixture(Network::Testnet).encode().unwrap();

        let last = encoded.pop().unwrap();
        encoded.push(if last == 'q' { 'p' } else { 'q' });

        assert!(ReceiveCode::decode(&encoded, Network::Testnet).is_err());
    }

    #[test]
    fn rejects_legacy_bech32_checksum() {
        let hrp = Hrp::parse("tlez").unwrap();

        let encoded = bech32::encode::<bech32::Bech32>(hrp, &[0; PAYLOAD_LENGTH]).unwrap();

        assert!(ReceiveCode::decode(&encoded, Network::Testnet).is_err());
    }

    #[test]
    fn rejects_unknown_version() {
        let mut payload = [0; PAYLOAD_LENGTH];
        payload[0] = 1;

        let encoded = bech32::encode::<Bech32m>(Hrp::parse("tlez").unwrap(), &payload).unwrap();

        assert_eq!(
            ReceiveCode::decode(&encoded, Network::Testnet),
            Err(CodecError::UnsupportedVersion)
        );
    }

    #[test]
    fn rejects_unknown_key_type() {
        let mut payload = [0; PAYLOAD_LENGTH];
        payload[1] = 1;

        let encoded = bech32::encode::<Bech32m>(Hrp::parse("tlez").unwrap(), &payload).unwrap();

        assert_eq!(
            ReceiveCode::decode(&encoded, Network::Testnet),
            Err(CodecError::UnsupportedKeyType)
        );
    }

    #[test]
    fn rejects_wrong_payload_length() {
        let encoded = bech32::encode::<Bech32m>(Hrp::parse("tlez").unwrap(), &[0; 33]).unwrap();

        assert_eq!(
            ReceiveCode::decode(&encoded, Network::Testnet),
            Err(CodecError::InvalidLength)
        );
    }
}
