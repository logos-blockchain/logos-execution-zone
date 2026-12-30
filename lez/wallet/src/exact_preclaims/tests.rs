use common::HashType;
use lee::{AccountId, Recipient};
use lee_core::{
    AuthorizationSecretKey, Nullifier, NullifierPublicKey, NullifierSecretKey, PrivateAccountKind,
    account::Actor,
    encryption::ViewingPublicKey,
    program::{MessageBody, Publication},
};

use super::*;
const P: AccountId = AccountId::new([9; 32]);
fn pending(pos: u64, n: u8) -> PendingMessage {
    let nsk: NullifierSecretKey = (&AuthorizationSecretKey([2; 32])).into();
    let recipient = Recipient {
        npk: NullifierPublicKey::from(&nsk),
        vpk: ViewingPublicKey::from_seed(&[3; 32], &[4; 32]),
        kind: PrivateAccountKind::Regular,
        opening: None,
    };
    let body = MessageBody {
        from: Actor::new(AccountId::new([7; 32]), P),
        to: Actor::new(recipient.address(), P),
        message: vec![n],
    };
    let publication = Publication::Clear(body.clone());
    let receipt = Nullifier::for_message(&nsk, &publication.commitment(), pos);
    PendingMessage {
        position: pos,
        publication,
        body,
        recipient,
        rho: None,
        receipt,
    }
}
fn mention() -> AccountMention {
    AccountIdentity::PrivateOwned(pending(1, 10).recipient.account_id())
        .select_program_actor_state(P)
}
#[test]
fn exact_selection_ignores_list_order_and_other_credits() {
    let requested = ExactPreclaim::from_pending(&pending(9, 10));
    let claims = select(
        &[requested],
        vec![pending(1, 40), pending(9, 10), pending(2, 10)],
        &[mention()],
        1,
    )
    .unwrap();
    assert_eq!(claims.len(), 1);
    assert_eq!(claims[0].position, 9);
}
#[test]
fn spent_missing_changed_and_duplicate_refused() {
    let requested = ExactPreclaim::from_pending(&pending(9, 10));
    for fresh in [
        vec![],
        vec![pending(1, 10)],
        vec![pending(9, 11)],
        vec![pending(9, 10), pending(9, 10)],
    ] {
        assert!(select(&[requested.clone()], fresh, &[mention()], 1).is_err());
    }
    assert!(
        select(
            &[requested.clone(), requested.clone()],
            vec![pending(9, 10)],
            &[mention()],
            4
        )
        .is_err()
    );
    assert!(select(&[requested.clone()], vec![pending(9, 10)], &[mention()], 0).is_err());
    assert!(
        select(
            &[requested],
            vec![pending(9, 10)],
            &[mention().without_authorization()],
            4
        )
        .is_err()
    );
}
#[test]
fn changed_body_receipt_commitment_or_opening_refused() {
    let requested = ExactPreclaim::from_pending(&pending(9, 10));
    let mut corrupt = pending(9, 10);
    corrupt.body.message = vec![11];
    assert!(select(&[requested.clone()], vec![corrupt], &[mention()], 4).is_err());
    let mut corrupt = pending(9, 10);
    corrupt.receipt = pending(1, 10).receipt;
    assert!(select(&[requested.clone()], vec![corrupt], &[mention()], 4).is_err());
    let mut corrupt = pending(9, 10);
    corrupt.publication = pending(9, 11).publication;
    assert!(select(&[requested.clone()], vec![corrupt], &[mention()], 4).is_err());
    let mut corrupt = pending(9, 10);
    corrupt.recipient.opening = Some([8; 32]);
    assert!(select(&[requested], vec![corrupt], &[mention()], 4).is_err());
}
fn fee(reserve: u128) -> PrivateFee {
    PrivateFee {
        payer: AccountId::new([12; 32]),
        reserve,
        tip: 0,
        refund_to: None,
    }
}
#[test]
fn preview_and_fee_changes_require_review() {
    let preview = ExactExecution {
        claims: vec![],
        approved_fee: None,
        before_dispatch: None,
    };
    assert!(preview.check_fee(true, fee(500)).is_ok());
    assert!(preview.check_fee(false, fee(500)).is_err());
    let execute = ExactExecution {
        claims: vec![],
        approved_fee: Some(fee(500)),
        before_dispatch: None,
    };
    assert!(execute.check_fee(false, fee(500)).is_ok());
    assert!(execute.check_fee(false, fee(501)).is_err());
    let mut changed = fee(500);
    changed.tip = 1;
    assert!(execute.check_fee(false, changed).is_err());
    changed = fee(500);
    changed.refund_to = Some(P);
    assert!(execute.check_fee(false, changed).is_err());
}
#[test]
fn durable_attempt_is_once_and_bound_to_local_hash() {
    let hash = HashType([99; 32]);
    let mut calls = vec![];
    {
        let mut callback = |h| {
            calls.push(h);
            Ok(())
        };
        let mut attempt = ExactExecution {
            claims: vec![],
            approved_fee: Some(fee(500)),
            before_dispatch: Some(&mut callback),
        };
        assert!(attempt.persist_attempt(hash).is_ok());
        assert!(attempt.persist_attempt(hash).is_err()); // no second dispatch/reprice
    }
    assert_eq!(calls, vec![hash]);
    let mut callback = |_| Err(invalid("disk write failed"));
    let mut attempt = ExactExecution {
        claims: vec![],
        approved_fee: Some(fee(500)),
        before_dispatch: Some(&mut callback),
    };
    assert!(attempt.persist_attempt(hash).is_err());
    assert!(attempt.persist_attempt(hash).is_err());
}
#[test]
fn sealed_pending_uses_hidden_commitment_randomness() {
    let mut p = pending(9, 10);
    let nsk: NullifierSecretKey = (&AuthorizationSecretKey([2; 32])).into();
    let seal = lee::RecipientEncryption {
        recipient: p.recipient.clone(),
        esk: lee_core::EphemeralSecretKey([5; 32]),
    }
    .seal_message(&p.body, None)
    .unwrap();
    let (_, _, rho) = seal.open(p.recipient.npk, &[3; 32], &[4; 32]).unwrap();
    p.publication = Publication::Sealed(seal);
    p.rho = Some(rho);
    p.receipt = Nullifier::for_message(&nsk, &p.publication.commitment(), 9);
    let request = ExactPreclaim::from_pending(&p);
    let mut bad = pending(9, 10);
    bad.publication = p.publication.clone();
    bad.receipt = p.receipt;
    bad.rho = Some([12; 32]);
    assert!(select(&[request.clone()], vec![bad], &[mention()], 1).is_err());
    assert!(select(&[request], vec![p], &[mention()], 1).is_ok());
}
#[test]
fn output_shape_refuses_public_and_async_effects() {
    use std::collections::BTreeSet;

    use lee_core::{
        PrivacyPreservingCircuitOutput, ProvenExecution, ProvenFee,
        execution_state::{Authority, BoundaryStep, Delivery, PublicExecutionContext},
        native_token::Message,
    };
    let mut rec = pending(9, 10).recipient;
    rec.opening = Some([5; 32]);
    let payer = rec.account_id();
    let alias = rec.address();
    let inbox = AccountId::new([13; 32]);
    let approved = PrivateFee {
        payer,
        reserve: 500,
        tip: 0,
        refund_to: None,
    };
    let binding = lee::RecipientEncryption {
        recipient: rec,
        esk: lee_core::EphemeralSecretKey([5; 32]),
    }
    .bind_recovery();
    let output = || PrivacyPreservingCircuitOutput {
        public_context: PublicExecutionContext::new(
            [(Actor::native_balance(inbox), Authority::None)],
            [],
        ),
        execution: ProvenExecution {
            boundary: vec![
                BoundaryStep::PrivateToPublic(Delivery {
                    envelope: MessageBody {
                        from: Actor::native_balance(alias),
                        to: Actor::native_balance(inbox),
                        message: borsh::to_vec(&Message::Credit(500)).unwrap(),
                    },
                    grants: BTreeSet::new(),
                    pda_seeds: BTreeSet::new(),
                }),
                BoundaryStep::EndPublicSubtree,
            ],
            recovery_bindings: vec![binding.clone()],
            proven_fee: Some(ProvenFee {
                refund_to: None,
                tip: 0,
                fallback: None,
            }),
            ..ProvenExecution::default()
        },
    };
    assert!(check_private_forward_output(&output(), inbox, alias, approved).is_ok());
    let mut bad = output();
    bad.execution.async_messages.push(pending(1, 9).publication);
    assert!(check_private_forward_output(&bad, inbox, alias, approved).is_err());
    let mut bad = output();
    bad.public_context
        .actors
        .insert(Actor::native_balance(P), Authority::None);
    assert!(check_private_forward_output(&bad, inbox, alias, approved).is_err());
    let mut bad = output();
    bad.execution.recovery_bindings.clear();
    assert!(check_private_forward_output(&bad, inbox, alias, approved).is_err());
    let mut bad = output();
    bad.execution.boundary.push(BoundaryStep::EndPrivateSubtree);
    assert!(check_private_forward_output(&bad, inbox, alias, approved).is_err());
    let mut bad = output();
    let BoundaryStep::PrivateToPublic(ref mut delivery) = bad.execution.boundary[0] else {
        unreachable!()
    };
    delivery.envelope.from = Actor::native_balance(payer);
    assert!(check_private_forward_output(&bad, inbox, alias, approved).is_err());
}
#[test]
fn exact_selected_nullifier_must_occur_once_in_output() {
    let claim = pending(11, 7);
    let mut out = lee_core::PrivacyPreservingCircuitOutput::default();
    assert!(check_selected_receipts(&out, std::slice::from_ref(&claim)).is_err());
    let action = lee_core::PrivateAction {
        nullifier: claim.receipt,
        ..Default::default()
    };
    out.execution.private_actions.push(action.clone());
    assert!(check_selected_receipts(&out, std::slice::from_ref(&claim)).is_ok());
    out.execution.private_actions.push(action);
    assert!(check_selected_receipts(&out, std::slice::from_ref(&claim)).is_err());
}
