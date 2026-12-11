use base58::ToBase58 as _;
use bridge_core::{BridgeAmount, DepositMetadata, DepositRecipient};
use common::HashType;
use lee::{AccountId, PublicAccountEvidence, program::Program};

use crate::{AccountIdentity, ExecutionFailureKind, WalletCore, WalletSequencerClient};

pub struct Bridge<'wallet, C: WalletSequencerClient>(pub &'wallet WalletCore<C>);

impl<C: WalletSequencerClient> Bridge<'_, C> {
    /// Metadata for an L1 channel deposit that credits `account_id`; `None` if the wallet holds no
    /// initial key for it.
    #[must_use]
    pub fn deposit_metadata(&self, account_id: AccountId) -> Option<DepositMetadata> {
        let initial_key = self.0.get_account_initial_key(account_id)?;
        Some(DepositMetadata {
            recipient: DepositRecipient::Identified(PublicAccountEvidence::Key(initial_key)),
        })
    }

    pub async fn send_withdraw(
        &self,
        sender_account_id: AccountId,
        amount: BridgeAmount,
        bedrock_account_pk: [u8; 32],
    ) -> Result<HashType, ExecutionFailureKind> {
        let bridge_account_id = system_accounts::bridge_account_id();
        let message = bridge_core::Message::Withdraw {
            amount,
            bedrock_account_pk,
        };
        let message = Program::serialize_message(message).expect("Message should serialize");
        // The sender's signature authorizes the sender's own actor under the bridge program.
        let root = AccountIdentity::Public(sender_account_id)
            .select_program_actor_state(programs::bridge_account_id());

        self.0
            .send_pub_tx(
                vec![
                    root,
                    AccountIdentity::Public(sender_account_id).balance(),
                    AccountIdentity::PublicNoSign(bridge_account_id).balance(),
                ],
                0,
                message,
            )
            .await
    }
}

/// The base58 of the Borsh encoding, the form an L1 channel deposit carries.
#[must_use]
pub fn encode_deposit_metadata(metadata: &DepositMetadata) -> String {
    borsh::to_vec(metadata)
        .expect("Deposit metadata should serialize")
        .to_base58()
}

#[cfg(test)]
mod tests {
    use lee_core::signing_key::{KeyType, SigningKeyState};

    use super::*;

    /// Metadata of a deposit the testnet bridge credited.
    #[test]
    fn deposit_metadata_encodes_the_initial_key_as_the_bridge_reads_it() {
        let mut key_commitment = [0; 32];
        hex::decode_to_slice(
            "fb8669c2a8fce22cc3db96485fe509990db159c771f687b6e94a964ac5f128f6",
            &mut key_commitment,
        )
        .unwrap();
        let metadata = DepositMetadata {
            recipient: DepositRecipient::Identified(PublicAccountEvidence::Key(SigningKeyState {
                key_type: KeyType::Schnorr,
                key_commitment,
            })),
        };

        assert_eq!(
            encode_deposit_metadata(&metadata),
            "6nfYvPcSHvCQhD7EbHgMBVwixy8FWREmY2UYaYmt7gj26AH"
        );
        assert_eq!(
            metadata.recipient.account_id().unwrap().to_string(),
            "Fbm3JeXWKUQxJrSYTg7HfwJHWnLwziUc3Bm8uHAtmRw7"
        );
    }
}
