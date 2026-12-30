//! Opt-in exact preclaims. No changes to the ordinary automatic native-credit sweep.
use std::{
    collections::{BTreeSet, HashSet},
    future::Future,
};

use common::HashType;
use lee::{AccountId, PublicAccountEvidence};
use lee_core::{
    Commitment, CommitmentPosition, Nullifier, PrivacyPreservingCircuitOutput,
    account::Actor,
    native_token::{Message as NativeMessage, NATIVE_TOKEN_PROGRAM_ID},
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

/// Only genuine public context can be read as public. Reject known private
/// identities locally, before an account view can disclose their raw IDs.
pub(super) fn allowed_public_context(
    mention: &AccountMention,
    is_known_private: impl FnOnce(AccountId) -> bool,
) -> bool {
    !mention.authorizes
        && matches!(
            mention.identity,
            AccountIdentity::Public(_) | AccountIdentity::PublicNoSign(_)
        )
        && !is_known_private(mention.identity.account_id())
}

/// Cheap validation before any potentially expensive synchronization or discovery.
/// The generalized API permits an intentionally empty selection.
pub(super) fn prevalidate_selection(
    reviewed: &[ExactPreclaim],
    mentions: &[AccountMention],
    slots: usize,
    exact_fee_payer: Option<AccountId>,
) -> Result<(), ExecutionFailureKind> {
    if (reviewed.is_empty() && exact_fee_payer.is_none()) || reviewed.len() > slots {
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
        let payer_native_credit = exact_fee_payer == Some(c.owned_recipient)
            && c.body.from.program_account_id == NATIVE_TOKEN_PROGRAM_ID
            && c.body.to.program_account_id == NATIVE_TOKEN_PROGRAM_ID
            && matches!(borsh::from_slice::<NativeMessage>(&c.body.message),
                        Ok(NativeMessage::Credit(amount)) if amount > 0);
        if !payer_native_credit && !mentions.iter().any(|m| {
            m.authorizes
                && matches!(m.identity, AccountIdentity::PrivateOwned(id) if id == c.owned_recipient)
                && m.program_account_id == c.body.to.program_account_id
        }) {
            return Err(invalid("Exact preclaim recipient is not an authorized owned actor"));
        }
    }
    Ok(())
}

/// Reject malformed review before discovery. An intentionally empty selection
/// cannot invoke the discovery callback, let alone the stock automatic sweep.
pub(super) async fn discover_selected<F, Fut>(
    reviewed: &[ExactPreclaim],
    mentions: &[AccountMention],
    slots: usize,
    exact_fee_payer: Option<AccountId>,
    discover: F,
) -> Result<Vec<PendingMessage>, ExecutionFailureKind>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<Vec<PendingMessage>, ExecutionFailureKind>>,
{
    prevalidate_selection(reviewed, mentions, slots, exact_fee_payer)?;
    if reviewed.is_empty() {
        return Ok(Vec::new());
    }
    let fresh = discover().await?;
    if exact_fee_payer.is_some() {
        select_with_policy(reviewed, fresh, mentions, slots, exact_fee_payer)
    } else {
        select(reviewed, fresh, mentions, slots)
    }
}

/// Select exactly the reviewed messages from freshly discovered wallet-owned messages.
/// Reject ambiguity, duplicate positions/receipts and any changed field.
pub(super) fn select(
    reviewed: &[ExactPreclaim],
    pending: Vec<PendingMessage>,
    mentions: &[AccountMention],
    slots: usize,
) -> Result<Vec<PendingMessage>, ExecutionFailureKind> {
    select_with_policy(reviewed, pending, mentions, slots, None)
}

/// The generalized form explicitly permits an empty selection. Only the named
/// private fee payer may receive a native credit without a root grant.
pub(super) fn select_with_policy(
    reviewed: &[ExactPreclaim],
    pending: Vec<PendingMessage>,
    mentions: &[AccountMention],
    slots: usize,
    exact_fee_payer: Option<AccountId>,
) -> Result<Vec<PendingMessage>, ExecutionFailureKind> {
    prevalidate_selection(reviewed, mentions, slots, exact_fee_payer)?;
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

/// Exact private-fee boundary facts supplied to the caller's output validator.
/// The alias is a public presentation, not the private payer account ID.
#[derive(Clone, Copy)]
pub struct ExactPrivateOutputContext {
    pub fee_inbox: AccountId,
    pub fee_alias: AccountId,
    pub fee: PrivateFee,
}

/// The caller must check the exact authorized non-fee public context and all
/// boundary steps, including grants, program images and effects, in both the
/// priced simulation and the proven output. Do not accept arbitrary app code.
pub type CheckExactPrivateOutput<'a> = &'a (
        dyn Fn(
    &PrivacyPreservingCircuitOutput,
    ExactPrivateOutputContext,
) -> Result<(), ExecutionFailureKind>
            + Send
            + Sync
    );

pub(super) enum ExactOutputPolicy<'a> {
    FeeOnly,
    Declared {
        public_actors: BTreeSet<Actor>,
        check: CheckExactPrivateOutput<'a>,
    },
}

pub(super) struct ExactExecution<'a> {
    pub claims: Vec<PendingMessage>,
    pub approved_fee: Option<PrivateFee>,
    pub before_dispatch: Option<BeforeExactDispatch<'a>>,
    pub output_policy: ExactOutputPolicy<'a>,
}

impl ExactExecution<'_> {
    pub(super) fn requires_existing_public_context(&self) -> bool {
        matches!(&self.output_policy, ExactOutputPolicy::Declared { .. })
    }

    // Admission evidence is assembled outside the proof output and cannot be
    // inspected by the declared-output validator. Restrict new exact mode to
    // existing public context rather than silently adding unreviewed metadata.
    pub(super) fn check_admission_evidence(
        &self,
        evidence: &[PublicAccountEvidence],
        admitted: &BTreeSet<AccountId>,
    ) -> Result<(), ExecutionFailureKind> {
        if let ExactOutputPolicy::Declared { public_actors, .. } = &self.output_policy
            && (!evidence.is_empty()
                || public_actors
                    .iter()
                    .any(|actor| !admitted.contains(&actor.account_id)))
        {
            return Err(invalid(
                "Exact private operation requires already admitted public context",
            ));
        }
        Ok(())
    }

    pub(super) fn check_output(
        &self,
        output: &PrivacyPreservingCircuitOutput,
        fee_inbox: AccountId,
        fee_alias: AccountId,
        fee: PrivateFee,
        claims: &[PendingMessage],
    ) -> Result<(), ExecutionFailureKind> {
        match &self.output_policy {
            ExactOutputPolicy::FeeOnly => {
                check_private_forward_output(output, fee_inbox, fee_alias, fee)?;
                check_selected_receipts(output, claims)
            }
            ExactOutputPolicy::Declared {
                public_actors,
                check,
            } => {
                let context = ExactPrivateOutputContext {
                    fee_inbox,
                    fee_alias,
                    fee,
                };
                check_declared_output(output, context, public_actors)?;
                check_exact_receipt_occurrences(output, claims)?;
                // This is before callback/dispatch, and runs for both the priced
                // unproven simulation and the actual proven output.
                check(output, context)
            }
        }
    }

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
    if claims.is_empty() {
        return Err(invalid("Exact claim missing or ambiguous in output"));
    }
    check_exact_receipt_occurrences(output, claims)
}

fn check_exact_receipt_occurrences(
    output: &PrivacyPreservingCircuitOutput,
    claims: &[PendingMessage],
) -> Result<(), ExecutionFailureKind> {
    if claims.iter().any(|claim| {
        output
            .execution
            .private_actions
            .iter()
            .filter(|a| a.nullifier == claim.receipt)
            .count()
            != 1
    }) {
        return Err(invalid("Exact claim missing or ambiguous in output"));
    }
    Ok(())
}

// General exact private operation: allow only declared non-authorizing public
// actors plus the fee inbox. Caller verifies the exact non-fee dialogue; the
// library independently guards the fee transfer, output and action padding.
fn check_declared_output(
    output: &PrivacyPreservingCircuitOutput,
    context: ExactPrivateOutputContext,
    declared: &BTreeSet<Actor>,
) -> Result<(), ExecutionFailureKind> {
    use lee_core::execution_state::{Authority, BoundaryStep};
    let ctx = &output.public_context;
    let ex = &output.execution;
    let inbox = Actor::native_balance(context.fee_inbox);
    let alias = Actor::native_balance(context.fee_alias);
    let message = borsh::to_vec(&NativeMessage::Credit(context.fee.reserve))
        .map_err(|_| invalid("Could not encode fee credit"))?;
    let fee_transfers = ex
        .boundary
        .windows(2)
        .filter(|steps| {
            matches!(steps,
        [BoundaryStep::PrivateToPublic(delivery), BoundaryStep::EndPublicSubtree]
        if delivery.envelope.from == alias && delivery.envelope.to == inbox
            && delivery.envelope.message == message && delivery.grants.is_empty()
            && delivery.pda_seeds.is_empty())
        })
        .count();
    if ctx.actors.get(&inbox) != Some(&Authority::None)
        || ctx.actors.iter().any(|(actor, authority)| {
            *authority != Authority::None || (*actor != inbox && !declared.contains(actor))
        })
        || !ctx.authorized_accounts.is_empty()
        || !ctx.private_signers.is_empty()
        || !ctx.promotions.is_empty()
        || ex.public_root.is_some()
        || !ex.async_messages.is_empty()
        || ex.recovery_bindings.len() != 1
        || ex.recovery_bindings[0].address != context.fee_alias
        || ex.private_actions.len()
            != crate::account_manager::AccountManager::PADDED_PRIVATE_ACTIONS
        || fee_transfers != 1
        || ex
            .boundary
            .iter()
            .filter(|step| {
                matches!(step,
            BoundaryStep::PrivateToPublic(delivery) if delivery.envelope.to == inbox)
            })
            .count()
            != 1
        || ex.boundary.iter().any(|step| match step {
            BoundaryStep::PrivateToPublic(delivery) => {
                !ctx.actors.contains_key(&delivery.envelope.to)
            }
            BoundaryStep::PublicToPrivate(delivery) => {
                !ctx.actors.contains_key(&delivery.envelope.from)
            }
            BoundaryStep::EndPrivateSubtree | BoundaryStep::EndPublicSubtree => false,
        })
        || !ex
            .proven_fee
            .as_ref()
            .is_some_and(|f| f.refund_to.is_none() && f.tip == context.fee.tip)
    {
        return Err(invalid(
            "Exact private operation has unexpected public or private output",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
