//! Manual key rotation: the signature program's guest, run privately, replaces the keys of owned
//! public accounts without their signatures.

use common::HashType;
use lee::{
    AccountId,
    error::LeeError,
    privacy_preserving_transaction::circuit::ProgramCatalog,
    signature::{KeyType, key_state},
};
use lee_core::signing_key::{SignatureState, signature_program_id};
use signature_core::{AccountRotation, Message};

use crate::{
    AccountIdentity, AsyncDelivery, ExecutionFailureKind, WalletCore, WalletSequencerClient,
};

pub struct Signature<'wallet, C: WalletSequencerClient>(pub &'wallet WalletCore<C>);

impl<C: WalletSequencerClient> Signature<'_, C> {
    /// Rotates the keys of `accounts`, public accounts this wallet holds, in one privacy
    /// transaction. `fee_payer`, a private account this wallet holds,
    /// pays the fee and runs the guest, so the accounts' secrets stay in the proof.
    pub async fn manual_rotation(
        &self,
        accounts: &[AccountId],
        fee_payer: AccountId,
    ) -> Result<HashType, ExecutionFailureKind> {
        if accounts.is_empty() {
            return Err(invalid_input(
                "A manual rotation names at least one account",
            ));
        }
        if let Some(duplicate) = first_duplicate(accounts) {
            return Err(invalid_input(&format!(
                "{duplicate} is named twice: a manual rotation sets each account's key once"
            )));
        }
        if self
            .0
            .storage()
            .key_chain()
            .managed_private_account(fee_payer)
            .is_none()
        {
            return Err(invalid_input(&format!(
                "The fee payer {fee_payer} must be a private account this wallet holds"
            )));
        }
        self.0.ensure_current_signature_guest().await?;

        let mut rotations = Vec::with_capacity(accounts.len());
        for &account in accounts {
            let secret = self
                .0
                .storage()
                .key_chain()
                .pub_account_secret(account)
                .cloned()
                .ok_or_else(|| {
                    invalid_input(&format!(
                        "This wallet holds no secret for {account}: it cannot rotate its key \
                         manually"
                    ))
                })?;
            let stored = self
                .0
                .stored_signature_state(account)
                .await
                .map_err(ExecutionFailureKind::SequencerError)?;
            let mut rotation_count = SignatureState::count_of(stored);
            rotation_count.increment();
            rotations.push(AccountRotation {
                secret: *secret.value(),
                account,
                rotation_count,
                next: key_state(&secret, KeyType::Schnorr, rotation_count),
            });
        }

        let signature = signature_program_id();
        let message = borsh::to_vec(&Message::ManualRotation { rotations })
            .expect("a manual rotation serializes");
        let mentions = std::iter::once(
            AccountIdentity::PrivateOwned(fee_payer).select_program_actor_state(signature),
        )
        .chain(accounts.iter().map(|&account| {
            AccountIdentity::PublicNoSign(account).select_program_actor_state(signature)
        }))
        .collect();
        let (tx_hash, _) = self
            .0
            .send_tx_with_pre_check(
                mentions,
                0,
                message,
                &ProgramCatalog::from([(signature, programs::signature_program())]),
                None,
                AsyncDelivery::default(),
                Some(fee_payer),
                |_| Ok(()),
            )
            .await?;
        Ok(tx_hash)
    }
}

fn first_duplicate(accounts: &[AccountId]) -> Option<AccountId> {
    let mut seen = std::collections::BTreeSet::new();
    accounts
        .iter()
        .copied()
        .find(|&account| !seen.insert(account))
}

fn invalid_input(message: &str) -> ExecutionFailureKind {
    ExecutionFailureKind::TransactionBuildError(LeeError::InvalidInput(message.to_owned()))
}
