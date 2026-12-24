use std::collections::BTreeMap;

use borsh::{BorshDeserialize, BorshSerialize};
use lee_core::{
    RootCall,
    account::{Actor, Nonce},
    execution_state::{Authority, PublicExecutionContext},
    program::MessageData,
};

use crate::{
    AccountId, PublicAccountEvidence, TransactionMessage, error::LeeError, fees::FeeDeclaration,
    program::Program, transaction_message::MessageDomain,
};

const PREFIX: &[u8; 32] = b"/LEE/v0.3/Message/Public/\x00\x00\x00\x00\x00\x00\x00";
const KEYED_PREFIX: &[u8; 32] = b"/LEE/v0.4/KeyedMessage/Public/\x00\x00";

#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct PublicExecution {
    pub root: RootCall,
}

pub type Message = TransactionMessage<PublicExecution>;

impl Message {
    #[must_use]
    pub fn new(
        to: Actor,
        message: MessageData,
        public_actors: impl IntoIterator<Item = (Actor, Authority)>,
        nonces: BTreeMap<AccountId, Nonce>,
        fee: Option<FeeDeclaration>,
        admission_evidence: Vec<PublicAccountEvidence>,
    ) -> Self {
        Self {
            public_context: PublicExecutionContext::new(public_actors, nonces.keys().copied()),
            execution: PublicExecution {
                root: RootCall { to, message },
            },
            nonces,
            fee,
            admission_evidence,
        }
    }

    /// Builds a fee-exempt message (`fee: None`). Correct for system
    /// transactions (clock, deposits, dispatches); charged transactions use
    /// [`Self::try_new_with_fees`].
    pub fn try_new(
        to: Actor,
        public_actors: impl IntoIterator<Item = (Actor, Authority)>,
        nonces: BTreeMap<AccountId, Nonce>,
        message: impl BorshSerialize,
    ) -> Result<Self, LeeError> {
        Ok(Self::new_preserialized(
            to,
            Program::serialize_message(message)?,
            public_actors,
            nonces,
            None,
        ))
    }

    pub fn try_new_with_fees(
        to: Actor,
        public_actors: impl IntoIterator<Item = (Actor, Authority)>,
        nonces: BTreeMap<AccountId, Nonce>,
        message: impl BorshSerialize,
        fee: FeeDeclaration,
    ) -> Result<Self, LeeError> {
        Ok(Self::new_preserialized(
            to,
            Program::serialize_message(message)?,
            public_actors,
            nonces,
            Some(fee),
        ))
    }

    #[must_use]
    pub fn new_preserialized(
        to: Actor,
        message: MessageData,
        public_actors: impl IntoIterator<Item = (Actor, Authority)>,
        nonces: BTreeMap<AccountId, Nonce>,
        fee: Option<FeeDeclaration>,
    ) -> Self {
        Self::new(to, message, public_actors, nonces, fee, Vec::new())
    }
}

impl MessageDomain for PublicExecution {
    const KEYED_PREFIX: &'static [u8; 32] = KEYED_PREFIX;
    const PREFIX: &'static [u8; 32] = PREFIX;
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use hex_literal::hex;
    use lee_core::{
        account::{AccountId, Actor, Nonce},
        signing_key::SigningKeyState,
    };
    use sha2::{Digest as _, Sha256};

    use super::{Message, PREFIX};
    use crate::{Authority, signature::KeyType};

    fn key(commitment: u8) -> SigningKeyState {
        SigningKeyState {
            key_type: KeyType::Schnorr.into(),
            key_commitment: [commitment; 32],
        }
    }

    fn pinned_message() -> Message {
        let to = Actor::new(AccountId::new([42; 32]), AccountId::new([0; 32]));
        Message::new_preserialized(
            to,
            vec![0],
            [(to, Authority::Signer)],
            BTreeMap::from([(to.account_id, Nonce(1))]),
            None,
        )
    }

    #[test]
    fn a_public_message_has_a_pinned_layout_and_hash() {
        let to = Actor::new(AccountId::new([42; 32]), AccountId::new([0; 32]));
        let message = Message::new_preserialized(
            to,
            vec![0],
            [(to, Authority::Signer)],
            BTreeMap::from([(to.account_id, Nonce(1))]),
            None,
        );

        let expected: Vec<u8> = [
            &[1, 0, 0, 0][..], // public_context.actors: one actor
            &[42; 32],
            &[0; 32],
            &[1],          // Authority::Signer: its account signs
            &[1, 0, 0, 0], // public_context.authorized_accounts: the account naming a nonce
            &[42; 32],
            &[0, 0, 0, 0], // public_context.promotions: none
            &[0, 0, 0, 0], // public_context.private_signers: none
            &[42; 32],     // execution.root.to.account_id
            &[0; 32],      // execution.root.to.program_account_id: the native token program
            &[1, 0, 0, 0], // execution.root.message
            &[0],
            &[1, 0, 0, 0], // nonces: one account's nonce, a little-endian u128
            &[42; 32],
            &[1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            &[0],          // fee: None
            &[0, 0, 0, 0], // admission_evidence: none
        ]
        .concat();

        assert_eq!(message.to_bytes(), expected);
        let digest: [u8; 32] = Sha256::digest([&PREFIX[..], &expected].concat()).into();
        assert_eq!(message.hash(), digest);
    }

    #[test]
    fn message_with_keys_has_known_answers() {
        let message = pinned_message();
        assert_eq!(
            message.message_with_keys(&[0; 32], &[key(7)]),
            hex!("17129c53b9df268ef9ca62845d71543b0b13ccec7c8443cadb86b2d87e25a19d")
        );
        assert_eq!(
            message.message_with_keys(&[0; 32], &[key(1), key(2), key(3)]),
            hex!("66ff4a6c2c393beac5f738ecb4e7bc24054c8af88eb79ac270979a4e2d8c7043")
        );
    }

    #[test]
    fn message_with_keys_changes_with_the_order_of_the_next_keys() {
        let message = pinned_message();
        assert_ne!(
            message.message_with_keys(&[0; 32], &[key(1), key(2), key(3)]),
            message.message_with_keys(&[0; 32], &[key(2), key(1), key(3)])
        );
    }

    #[test]
    fn message_with_keys_changes_with_any_byte_of_any_next_key_commitment() {
        let message = pinned_message();
        let next = [key(1), key(2), key(3)];
        let signed = message.message_with_keys(&[0; 32], &next);
        for signer in 0..next.len() {
            for byte in 0..32 {
                let mut changed = next;
                changed[signer].key_commitment[byte] ^= 1;
                assert_ne!(message.message_with_keys(&[0; 32], &changed), signed);
            }
        }
    }
}
