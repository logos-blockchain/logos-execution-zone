//! Opt-in exact preclaims. No changes to the ordinary automatic native-credit sweep.
use std::collections::HashSet;

use common::HashType;
use lee::AccountId;
use lee_core::{
    Commitment, CommitmentPosition, Nullifier,
    program::{MessageBody, Publication},
};

use crate::{AccountIdentity, AccountMention, ExecutionFailureKind, PendingMessage, PrivateFee};

/// Local encrypted-journal data, never a shared receive identifier or log record.
#[derive(Clone, PartialEq, Eq)]
pub struct ExactPreclaim {
    pub position: CommitmentPosition,
    pub commitment: Commitment,
    pub receipt: Nullifier,
    pub body: MessageBody,
    pub owned_recipient: AccountId,
}

impl ExactPreclaim {
    pub fn from_pending(pending: &PendingMessage) -> Self {
        Self {
            position: pending.position,
            commitment: pending.publication.commitment(),
            receipt: pending.receipt,
            body: pending.body.clone(),
            owned_recipient: pending.recipient.account_id(),
        }
    }
}

pub(super) fn invalid(reason: &str) -> ExecutionFailureKind {
    lee::error::LeeError::InvalidInput(reason.to_owned()).into()
}

/// Select exactly the reviewed messages from freshly discovered wallet-owned messages.
/// Reject ambiguity, duplicate positions/receipts and any changed field.
pub(super) fn select(
    reviewed: &[ExactPreclaim],
    pending: Vec<PendingMessage>,
    mentions: &[AccountMention],
    slots: usize,
) -> Result<Vec<PendingMessage>, ExecutionFailureKind> {
    if reviewed.is_empty() || reviewed.len() > slots {
        return Err(invalid(
            "Exact preclaim action count is outside the permitted budget",
        ));
    }
    let mut positions = HashSet::new();
    let mut receipts = HashSet::new();
    for c in reviewed {
        if !positions.insert(c.position) || !receipts.insert(c.receipt) {
            return Err(invalid("Duplicate exact preclaim"));
        }
        if !mentions.iter().any(|m| {
            m.authorizes
                && matches!(m.identity, AccountIdentity::PrivateOwned(id) if id == c.owned_recipient)
                && m.program_account_id == c.body.to.program_account_id
        }) {
            return Err(invalid("Exact preclaim recipient is not an authorized owned actor"));
        }
    }
    let mut fresh = pending;
    let mut claims = Vec::with_capacity(reviewed.len());
    for selected in reviewed {
        let mut matches = fresh
            .iter()
            .enumerate()
            .filter(|(_, p)| p.position == selected.position);
        let (index, p) = matches
            .next()
            .ok_or_else(|| invalid("Reviewed pending message no longer available"))?;
        let commitment = match (&p.publication, p.rho) {
            (Publication::Clear(body), None) if body == &p.body => {
                Some(Commitment::for_message(body))
            }
            (Publication::Sealed(_), Some(rho)) => {
                Some(Commitment::for_sealed_message(&p.body, &rho))
            }
            _ => None,
        };
        if matches.next().is_some()
            || commitment != Some(selected.commitment)
            || ExactPreclaim::from_pending(p) != *selected
            || p.recipient.address() != p.body.to.account_id
        {
            return Err(invalid("Reviewed pending message changed or is ambiguous"));
        }
        claims.push(fresh.remove(index));
    }
    Ok(claims)
}

/// An adapter must make this callback durable before returning success.
/// No implicit fee repricing after this boundary.
pub type BeforeExactDispatch<'a> =
    &'a mut (dyn FnMut(HashType) -> Result<(), ExecutionFailureKind> + Send);

pub(super) struct ExactExecution<'a> {
    pub claims: Vec<PendingMessage>,
    pub approved_fee: Option<PrivateFee>,
    pub before_dispatch: Option<BeforeExactDispatch<'a>>,
}

impl ExactExecution<'_> {
    pub(super) fn check_fee(
        &self,
        dry_run: bool,
        actual: PrivateFee,
    ) -> Result<(), ExecutionFailureKind> {
        if dry_run && self.approved_fee.is_none() || !dry_run && self.approved_fee == Some(actual) {
            Ok(())
        } else {
            Err(invalid("Private fee reserve changed; review again"))
        }
    }

    pub(super) fn persist_attempt(&mut self, hash: HashType) -> Result<(), ExecutionFailureKind> {
        // Consume before calling. A failed callback prevents dispatch and this object cannot retry.
        let callback = self
            .before_dispatch
            .take()
            .ok_or_else(|| invalid("Missing durable dispatch callback"))?;
        callback(hash)
    }
}

/// Refuse public effects other than the expected fee boundary. This is a conservative
/// output shape check, not proof that arbitrary program bytecode is safe.
pub(super) fn check_private_forward_output(
    output: &lee_core::PrivacyPreservingCircuitOutput,
    fee_inbox: AccountId,
    fee_alias: AccountId,
    fee: PrivateFee,
) -> Result<(), ExecutionFailureKind> {
    use lee_core::{
        account::Actor,
        execution_state::{Authority, BoundaryStep},
        native_token::Message,
    };
    let ctx = &output.public_context;
    let ex = &output.execution;
    let inbox_actor = Actor::native_balance(fee_inbox);
    let fee_actor = Actor::native_balance(fee_alias);
    let expected_message = borsh::to_vec(&Message::Credit(fee.reserve))
        .map_err(|_| invalid("Could not encode fee credit"))?;
    let boundary_ok = matches!(ex.boundary.as_slice(),
        [BoundaryStep::PrivateToPublic(delivery), BoundaryStep::EndPublicSubtree]
        if delivery.envelope.from == fee_actor
            && delivery.envelope.to == inbox_actor
            && delivery.envelope.message == expected_message
            && delivery.grants.is_empty() && delivery.pda_seeds.is_empty());
    if ctx.actors.len() != 1
        || ctx.actors.get(&inbox_actor) != Some(&Authority::None)
        || !ctx.authorized_accounts.is_empty()
        || !ctx.private_signers.is_empty()
        || ex.public_root.is_some()
        || !ex.async_messages.is_empty()
        || ex.recovery_bindings.len() != 1
        || ex.recovery_bindings[0].address != fee_alias
        || !boundary_ok
        || !ex
            .proven_fee
            .as_ref()
            .is_some_and(|f| f.refund_to.is_none() && f.tip == fee.tip)
    {
        return Err(invalid(
            "Private forwarding has unexpected public effects or publication",
        ));
    }
    Ok(())
}

// Explicitly bind the selected publication's receipt nullifier in both the
// priced simulation and proven output. Other padded/nullifier actions need
// not be exposed to Field or the caller.
pub(super) fn check_selected_receipts(
    output: &lee_core::PrivacyPreservingCircuitOutput,
    claims: &[PendingMessage],
) -> Result<(), ExecutionFailureKind> {
    if claims.is_empty()
        || claims.iter().any(|claim| {
            output
                .execution
                .private_actions
                .iter()
                .filter(|a| a.nullifier == claim.receipt)
                .count()
                != 1
        })
    {
        return Err(invalid("Exact claim missing or ambiguous in output"));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
