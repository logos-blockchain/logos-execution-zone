use std::collections::{BTreeMap, HashSet};

use borsh::{BorshDeserialize, BorshSerialize};
use lee_core::{
    account::{AccountId, Nonce},
    signing_key::SigningKeyState,
};
use sha2::{Digest as _, digest::FixedOutput as _};

use super::{message::Message, witness_set::WitnessSet};
use crate::{DevProofs, InvalidTransaction, SignedTransaction, public_transaction::WitnessEntry};

#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct PrivacyPreservingTransaction {
    pub message: Message,
    pub witness_set: WitnessSet,
}

impl PrivacyPreservingTransaction {
    #[must_use]
    pub const fn new(message: Message, witness_set: WitnessSet) -> Self {
        Self {
            message,
            witness_set,
        }
    }

    #[must_use]
    pub const fn message(&self) -> &Message {
        &self.message
    }

    #[must_use]
    pub const fn witness_set(&self) -> &WitnessSet {
        &self.witness_set
    }

    #[must_use]
    pub fn hash(&self) -> [u8; 32] {
        let bytes = self.to_bytes();
        let mut hasher = sha2::Sha256::new();
        hasher.update(&bytes);
        hasher.finalize_fixed().into()
    }

    pub(crate) fn signer_account_ids(&self) -> Vec<AccountId> {
        self.message.nonces.keys().copied().collect()
    }

    #[must_use]
    pub fn affected_public_account_ids(&self) -> Vec<AccountId> {
        let mut acc_set = self
            .signer_account_ids()
            .into_iter()
            .collect::<HashSet<_>>();
        acc_set.extend(self.message.public_account_ids());

        acc_set.into_iter().collect()
    }

    /// Checks its commitments and nullifiers are new in `state`, and that it binds a new address
    /// if nothing else marks it new: the lookups a replay fails, far cheaper than the proof. A root
    /// `state` does not know yet is not checked.
    pub fn check_unseen(&self, state: &crate::V03State) -> Result<(), crate::error::LeeError> {
        let execution = &self.message.execution;
        state.check_commitments_are_new(&execution.commitments())?;
        state.check_nullifiers_are_unspent(&execution.nullifiers())?;
        state.check_recovery_bindings_bind_new(
            &execution.recovery_bindings,
            !execution.private_actions.is_empty() || !self.message.nonces.is_empty(),
        )
    }

    /// [`Self::check_unseen`], and every nullifier's commitment root is known.
    pub fn check_unspent(&self, state: &crate::V03State) -> Result<(), crate::error::LeeError> {
        self.check_unseen(state)?;
        state.check_nullifiers_are_valid(&self.message.execution.nullifiers())
    }

    /// Whether the proof verifies against the message: the part of its check that no head state
    /// changes.
    #[must_use]
    pub fn has_valid_proof(&self, dev_proofs: DevProofs) -> bool {
        self.witness_set.proof.is_valid_for(
            &self.message.public_context,
            &self.message.execution,
            dev_proofs,
        )
    }
}

impl SignedTransaction for PrivacyPreservingTransaction {
    fn check_stateless(&self) -> Result<Vec<AccountId>, InvalidTransaction> {
        let signers = self.signer_account_ids();
        if self.witness_set.entries().len() != signers.len() {
            return Err(InvalidTransaction::Nonces);
        }
        self.message.check_signers()?;
        let mut addresses = std::collections::BTreeSet::new();
        if !self
            .message
            .execution
            .recovery_bindings
            .iter()
            .all(|binding| addresses.insert(binding.address))
        {
            return Err(InvalidTransaction::DuplicateRecoveryBinding);
        }
        crate::transaction_message::check_auth_data(&signers, self.witness_set.entries())?;
        Ok(signers)
    }

    fn nonces(&self) -> &BTreeMap<AccountId, Nonce> {
        &self.message.nonces
    }

    fn witness_entries(&self) -> &[WitnessEntry] {
        self.witness_set.entries()
    }

    fn message_with_keys(&self, zone: &[u8; 32], next: &[SigningKeyState]) -> [u8; 32] {
        self.message.message_with_keys(zone, next)
    }
}

#[cfg(test)]
mod tests {
    use lee_core::account::Nonce;

    use crate::{
        PrivacyPreservingTransaction,
        privacy_preserving_transaction::{
            circuit::Proof, message::tests::message_for_tests, witness_set::WitnessSet,
        },
        test_utils::TestSigner,
    };

    fn proof_for_tests() -> Proof {
        Proof(vec![1, 2, 3, 4, 5])
    }

    fn transaction_for_tests() -> PrivacyPreservingTransaction {
        let message = message_for_tests();

        let entries = [TestSigner::new(1), TestSigner::new(2)]
            .iter()
            .map(|signer| signer.entry(Nonce(0), &message.hash()))
            .collect();
        let witness_set = WitnessSet::from_raw_parts(entries, proof_for_tests());
        PrivacyPreservingTransaction::new(message, witness_set)
    }

    #[test]
    fn privacy_preserving_transaction_encoding_bytes_roundtrip() {
        let tx = transaction_for_tests();
        let bytes = tx.to_bytes();
        let tx_from_bytes = PrivacyPreservingTransaction::from_bytes(&bytes).unwrap();
        assert_eq!(tx, tx_from_bytes);
    }
}
