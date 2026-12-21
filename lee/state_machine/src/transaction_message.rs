use std::collections::BTreeMap;

use borsh::{BorshDeserialize, BorshSerialize};
use lee_core::{
    account::{AccountId, Actor, Nonce},
    execution_state::{Authority, PublicExecutionContext},
    program::PdaSeed,
    signing_key::SigningKeyState,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::{error::LeeError, fees::FeeDeclaration, public_transaction::WitnessEntry};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, BorshSerialize, BorshDeserialize)]
#[serde(rename_all = "snake_case")]
pub enum PublicAccountEvidence {
    /// The account's initial key.
    Key(SigningKeyState),
    Pda {
        program: AccountId,
        seed: PdaSeed,
    },
}

impl PublicAccountEvidence {
    /// The account the evidence names; `None` for a key of a type that cannot be initial.
    #[must_use]
    pub fn account_id(&self) -> Option<AccountId> {
        match self {
            Self::Key(key) => AccountId::for_initial_key(key),
            Self::Pda { program, seed } => Some(AccountId::for_public_pda(program, seed)),
        }
    }
}

/// Message processed by the sequencer.
#[derive(Debug, Clone, Default, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct TransactionMessage<P> {
    /// The public context of the execution.
    pub public_context: PublicExecutionContext,
    /// Context specific to the execution.
    pub execution: P,
    /// Nonces of public accounts used.
    pub nonces: BTreeMap<AccountId, Nonce>,
    /// The fee declaration, paid by a signer; `None` for a fee-exempt transaction or a
    /// privacy-preserving one paying inside its proof.
    pub fee: Option<FeeDeclaration>,
    /// Evidence to show that claimed public accounts are indeed public.
    pub admission_evidence: Vec<PublicAccountEvidence>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum InvalidTransaction {
    #[error("Nonces do not name exactly the signers")]
    Nonces,
    #[error("Authorized accounts do not match the signers")]
    AuthorizedAccounts,
    #[error("A public transaction cannot select promotions")]
    PublicPromotions,
    #[error("A public transaction cannot declare private signers")]
    PublicPrivateSigners,
    #[error("An actor is declared twice")]
    DuplicateActor,
    #[error("A declared actor carries signer authority its account does not sign for")]
    UnsignedAuthority,
    #[error("A witness entry cannot authenticate its signer on any head")]
    AuthData,
    #[error("A recovery binding address is repeated")]
    DuplicateRecoveryBinding,
}

impl<P: BorshSerialize> TransactionMessage<P> {
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        borsh::to_vec(self).expect("Autoderived borsh serialization failure")
    }

    pub(crate) fn hash_under(&self, domain: &[u8; 32]) -> [u8; 32] {
        Sha256::new()
            .chain_update(domain)
            .chain_update(self.to_bytes())
            .finalize()
            .into()
    }
}

/// The domains a transaction kind's message is hashed under.
pub trait MessageDomain {
    const PREFIX: &'static [u8; 32];
    const KEYED_PREFIX: &'static [u8; 32];
}

impl<P: BorshSerialize + MessageDomain> TransactionMessage<P> {
    #[must_use]
    pub(crate) fn hash(&self) -> [u8; 32] {
        self.hash_under(P::PREFIX)
    }

    /// The 32-byte value each signer signs in zone `zone`.
    #[must_use]
    pub fn message_with_keys(&self, zone: &[u8; 32], next: &[SigningKeyState]) -> [u8; 32] {
        hash_with_keys(P::KEYED_PREFIX, zone, &self.hash(), next)
    }
}

/// A transaction whose public signers each have a witness entry, in `nonces` order.
pub trait SignedTransaction {
    fn check_stateless(&self) -> Result<Vec<AccountId>, InvalidTransaction>;

    fn nonces(&self) -> &BTreeMap<AccountId, Nonce>;

    fn witness_entries(&self) -> &[WitnessEntry];

    /// The 32-byte value each signer signs in zone `zone`.
    fn message_with_keys(&self, zone: &[u8; 32], next: &[SigningKeyState]) -> [u8; 32];
}

impl<P> TransactionMessage<P> {
    pub(crate) fn check_signers(&self) -> Result<(), InvalidTransaction> {
        if !self
            .nonces
            .keys()
            .eq(&self.public_context.authorized_accounts)
        {
            return Err(InvalidTransaction::AuthorizedAccounts);
        }
        if self.public_context.actors.iter().any(|(actor, authority)| {
            *authority == Authority::Signer && !self.nonces.contains_key(&actor.account_id)
        }) {
            return Err(InvalidTransaction::UnsignedAuthority);
        }
        Ok(())
    }
}

impl From<InvalidTransaction> for LeeError {
    fn from(error: InvalidTransaction) -> Self {
        Self::InvalidInput(error.to_string())
    }
}

pub fn actor_map(
    entries: impl IntoIterator<Item = (Actor, Authority)>,
) -> Result<BTreeMap<Actor, Authority>, InvalidTransaction> {
    let mut actors = BTreeMap::new();
    for (actor, authority) in entries {
        if actors.insert(actor, authority).is_some() {
            return Err(InvalidTransaction::DuplicateActor);
        }
    }
    Ok(actors)
}

/// `Sha256(domain || message_hash || next_0 || next_1 || …)`, each next key as
/// `key_type || key_commitment` (33 B), in `nonces` order.
pub fn hash_with_keys(
    domain: &[u8; 32],
    zone: &[u8; 32],
    message_hash: &[u8; 32],
    next: &[SigningKeyState],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update(zone);
    hasher.update(message_hash);
    for key in next {
        hasher.update(borsh::to_vec(key).expect("a signing key state encodes to 33 bytes"));
    }
    hasher.finalize().into()
}

/// Refuses witness entries that cannot authenticate their signers whatever the head. `entries` pair
/// with `signers` one to one.
pub fn check_auth_data(
    signers: &[AccountId],
    entries: &[WitnessEntry],
) -> Result<(), InvalidTransaction> {
    if signers
        .iter()
        .zip(entries)
        .all(|(&signer, entry)| crate::signature::is_well_formed(signer, &entry.auth_data))
    {
        Ok(())
    } else {
        Err(InvalidTransaction::AuthData)
    }
}

pub fn nonce_map(
    entries: impl IntoIterator<Item = (AccountId, Nonce)>,
) -> Result<BTreeMap<AccountId, Nonce>, InvalidTransaction> {
    let mut nonces = BTreeMap::new();
    for (account_id, nonce) in entries {
        if nonces.insert(account_id, nonce).is_some() {
            return Err(InvalidTransaction::Nonces);
        }
    }
    Ok(nonces)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use lee_core::account::{AccountId, Actor, Nonce};

    use super::{Authority, InvalidTransaction, actor_map, nonce_map};

    #[test]
    fn an_actor_map_rejects_a_repeated_actor() {
        let actor = Actor::new(AccountId::new([1; 32]), AccountId::new([2; 32]));
        assert_eq!(
            actor_map([(actor, Authority::None), (actor, Authority::Signer)]),
            Err(InvalidTransaction::DuplicateActor)
        );
    }

    #[test]
    fn a_nonce_map_rejects_a_repeated_account() {
        let account_id = AccountId::new([1; 32]);
        assert_eq!(
            nonce_map([(account_id, Nonce(2)), (account_id, Nonce(3))]),
            Err(InvalidTransaction::Nonces)
        );
        assert_eq!(
            nonce_map([(account_id, Nonce(2))]),
            Ok(BTreeMap::from([(account_id, Nonce(2))]))
        );
    }
}
