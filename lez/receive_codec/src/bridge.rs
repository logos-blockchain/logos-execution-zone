//! Conversion between receive codes and legacy bridge metadata.

use base58::{FromBase58 as _, ToBase58 as _};
use bridge_core::{DepositMetadata, DepositRecipient};
use lee::PublicAccountEvidence;

use crate::{CodecError, Network, ReceiveCode};

#[expect(
    clippy::multiple_inherent_impl,
    reason = "Optional bridge methods remain feature-gated in their own module"
)]
impl ReceiveCode {
    pub fn to_bridge_metadata(&self) -> Result<String, CodecError> {
        self.account_id()?;

        let metadata = DepositMetadata {
            recipient: DepositRecipient::Identified(PublicAccountEvidence::Key(self.initial_key)),
        };

        let bytes = borsh::to_vec(&metadata).map_err(|_error| CodecError::InvalidEncoding)?;

        Ok(bytes.to_base58())
    }

    pub fn from_bridge_metadata(input: &str, network: Network) -> Result<Self, CodecError> {
        if input.is_empty() || !input.is_ascii() || input.len() > 48 {
            return Err(CodecError::InvalidEncoding);
        }

        let bytes = input
            .from_base58()
            .map_err(|_error| CodecError::InvalidEncoding)?;

        let metadata: DepositMetadata =
            borsh::from_slice(&bytes).map_err(|_error| CodecError::InvalidEncoding)?;

        let PublicAccountEvidence::Key(initial_key) = metadata.recipient.evidence() else {
            return Err(CodecError::UnsupportedKeyType);
        };

        let code = Self {
            network,
            initial_key: *initial_key,
        };

        code.account_id()?;

        if code.to_bridge_metadata()? != input {
            return Err(CodecError::NonCanonical);
        }

        Ok(code)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lee_core::signing_key::{KeyType, SigningKeyState};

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
    fn bridge_metadata_matches_existing_wire_format() {
        let code = fixture(Network::Testnet);
        let encoded = code.to_bridge_metadata().unwrap();

        let mut expected = vec![1, 0, 0];
        expected.extend_from_slice(&[7; 32]);

        assert_eq!(encoded.from_base58().unwrap(), expected);

        let decoded = ReceiveCode::from_bridge_metadata(&encoded, Network::Testnet).unwrap();

        assert_eq!(decoded, code);
        assert_eq!(decoded.account_id(), code.account_id());
    }

    #[test]
    fn bridge_metadata_requires_explicit_network() {
        let mainnet = fixture(Network::Mainnet);
        let testnet = fixture(Network::Testnet);

        let metadata = mainnet.to_bridge_metadata().unwrap();

        assert_eq!(metadata, testnet.to_bridge_metadata().unwrap());

        assert_eq!(
            ReceiveCode::from_bridge_metadata(&metadata, Network::Mainnet).unwrap(),
            mainnet
        );

        assert_eq!(
            ReceiveCode::from_bridge_metadata(&metadata, Network::Testnet).unwrap(),
            testnet
        );

        assert_ne!(mainnet.encode().unwrap(), testnet.encode().unwrap());
    }

    #[test]
    fn rejects_malformed_bridge_metadata() {
        let code = fixture(Network::Testnet);
        let valid = code.to_bridge_metadata().unwrap();
        let bytes = valid.from_base58().unwrap();

        for index in 0..3 {
            let mut invalid = bytes.clone();
            invalid[index] = 255;

            assert!(
                ReceiveCode::from_bridge_metadata(&invalid.to_base58(), Network::Testnet).is_err()
            );
        }

        let mut trailing = bytes.clone();
        trailing.push(0);

        for invalid in [
            String::new(),
            format!(" {valid}"),
            bytes[..34].to_base58(),
            trailing.to_base58(),
        ] {
            assert!(ReceiveCode::from_bridge_metadata(&invalid, Network::Testnet).is_err());
        }
    }
}
