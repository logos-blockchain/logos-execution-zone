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
        output_policy: ExactOutputPolicy::FeeOnly,
    };
    assert!(preview.check_fee(true, fee(500)).is_ok());
    assert!(preview.check_fee(false, fee(500)).is_err());
    let execute = ExactExecution {
        claims: vec![],
        approved_fee: Some(fee(500)),
        before_dispatch: None,
        output_policy: ExactOutputPolicy::FeeOnly,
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
            output_policy: ExactOutputPolicy::FeeOnly,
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
        output_policy: ExactOutputPolicy::FeeOnly,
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

fn native_pending(pos: u64, amount: u128) -> PendingMessage {
    let mut p = pending(pos, 1);
    p.body.from = Actor::native_balance(p.body.from.account_id);
    p.body.to = Actor::native_balance(p.recipient.address());
    p.body.message = borsh::to_vec(&NativeMessage::Credit(amount)).unwrap();
    p.publication = Publication::Clear(p.body.clone());
    let nsk: NullifierSecretKey = (&AuthorizationSecretKey([2; 32])).into();
    p.receipt = Nullifier::for_message(&nsk, &p.publication.commitment(), pos);
    p
}

#[test]
fn empty_selection_is_explicit_and_late_native_credits_are_not_swept() {
    let payer = native_pending(1, 10).recipient.account_id();
    let late = || vec![native_pending(1, 10), native_pending(2, 50)];
    // The old API retains its nonempty contract.
    assert!(select(&[], late(), &[mention()], 4).is_err());
    // The new API never substitutes the largest credits, even if the caller is
    // authorized for the same recipient and a new credit arrives after review.
    assert!(
        select_with_policy(&[], late(), &[mention()], 4, Some(payer))
            .unwrap()
            .is_empty()
    );
    assert!(
        select_with_policy(&[], vec![native_pending(3, 500)], &[], 0, Some(payer))
            .unwrap()
            .is_empty()
    );
}

#[test]
fn only_exact_native_credit_to_explicit_fee_only_payer_is_eligible() {
    let p = native_pending(1, 10);
    let payer = p.recipient.account_id();
    let approved = ExactPreclaim::from_pending(&p);
    let claims = select_with_policy(
        &[approved.clone()],
        vec![native_pending(2, 100), native_pending(1, 10)],
        &[],
        1,
        Some(payer),
    )
    .unwrap();
    assert_eq!(claims.len(), 1);
    assert_eq!(claims[0].position, 1);
    assert!(select(&[approved.clone()], vec![native_pending(1, 10)], &[], 1).is_err());
    assert!(
        select_with_policy(
            &[approved.clone()],
            vec![native_pending(1, 10)],
            &[],
            1,
            Some(P)
        )
        .is_err()
    );
    assert!(
        select_with_policy(
            &[approved.clone()],
            vec![native_pending(1, 11)],
            &[],
            1,
            Some(payer)
        )
        .is_err()
    );
    assert!(select_with_policy(&[approved], vec![p], &[], 0, Some(payer)).is_err());
    for bad in [pending(1, 10), native_pending(1, 0)] {
        assert!(
            select_with_policy(
                &[ExactPreclaim::from_pending(&bad)],
                vec![bad],
                &[],
                1,
                Some(payer)
            )
            .is_err()
        );
    }
    let mut foreign = native_pending(1, 10);
    foreign.body.from.program_account_id = P;
    foreign.publication = Publication::Clear(foreign.body.clone());
    assert!(
        select_with_policy(
            &[ExactPreclaim::from_pending(&foreign)],
            vec![foreign],
            &[],
            1,
            Some(payer)
        )
        .is_err()
    );
}

fn declared_fixture() -> (
    PrivacyPreservingCircuitOutput,
    ExactPrivateOutputContext,
    BTreeSet<Actor>,
) {
    use lee_core::{
        PrivacyPreservingCircuitOutput, ProvenExecution, ProvenFee,
        execution_state::{Authority, BoundaryStep, Delivery, PublicExecutionContext},
    };
    let mut rec = pending(9, 10).recipient;
    rec.opening = Some([5; 32]);
    let payer = rec.account_id();
    let alias = rec.address();
    let inbox = AccountId::new([13; 32]);
    let declaration = Actor::new(P, AccountId::new([14; 32]));
    let context = ExactPrivateOutputContext {
        fee_inbox: inbox,
        fee_alias: alias,
        fee: PrivateFee {
            payer,
            reserve: 500,
            tip: 0,
            refund_to: None,
        },
    };
    let binding = lee::RecipientEncryption {
        recipient: rec,
        esk: lee_core::EphemeralSecretKey([5; 32]),
    }
    .bind_recovery();
    let output = PrivacyPreservingCircuitOutput {
        public_context: PublicExecutionContext::new(
            [
                (Actor::native_balance(inbox), Authority::None),
                (declaration, Authority::None),
            ],
            [],
        ),
        execution: ProvenExecution {
            boundary: vec![
                BoundaryStep::PrivateToPublic(Delivery {
                    envelope: MessageBody {
                        from: Actor::native_balance(alias),
                        to: Actor::native_balance(inbox),
                        message: borsh::to_vec(&NativeMessage::Credit(500)).unwrap(),
                    },
                    grants: BTreeSet::new(),
                    pda_seeds: BTreeSet::new(),
                }),
                BoundaryStep::EndPublicSubtree,
            ],
            recovery_bindings: vec![binding],
            private_actions: vec![
                lee_core::PrivateAction::default();
                crate::account_manager::AccountManager::PADDED_PRIVATE_ACTIONS
            ],
            proven_fee: Some(ProvenFee {
                refund_to: None,
                tip: 0,
                fallback: None,
            }),
            ..ProvenExecution::default()
        },
    };
    (output, context, BTreeSet::from([declaration]))
}

#[test]
fn exact_output_validator_is_required_for_declared_public_context_and_empty_claims() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use lee_core::execution_state::{Authority, BoundaryStep};
    let (out, ctx, public_actors) = declared_fixture();
    assert!(check_declared_output(&out, ctx, &public_actors).is_ok());
    // The original fee-only forwarding mode cannot consume an empty claim list
    // or accept unrelated public context.
    assert!(check_private_forward_output(&out, ctx.fee_inbox, ctx.fee_alias, ctx.fee).is_err());
    let checks = AtomicUsize::new(0);
    let caller = |o: &PrivacyPreservingCircuitOutput, _: ExactPrivateOutputContext| {
        checks.fetch_add(1, Ordering::SeqCst);
        if o.execution.boundary.len() == 2 {
            Ok(())
        } else {
            Err(invalid("unexpected nonfee effect"))
        }
    };
    let e = ExactExecution {
        claims: vec![],
        approved_fee: Some(ctx.fee),
        before_dispatch: None,
        output_policy: ExactOutputPolicy::Declared {
            public_actors: public_actors.clone(),
            check: &caller,
        },
    };
    assert!(
        e.check_output(&out, ctx.fee_inbox, ctx.fee_alias, ctx.fee, &[])
            .is_ok()
    );
    assert!(
        e.check_output(&out, ctx.fee_inbox, ctx.fee_alias, ctx.fee, &[])
            .is_ok()
    );
    assert_eq!(checks.load(Ordering::SeqCst), 2);
    // Library permits reviewed dialogue beyond fee, but the caller rejects any
    // unapproved nonfee step. Unapproved context/signing/extra action rejected by
    // library before invoking caller validation.
    let mut bad = out.clone();
    bad.execution.boundary.push(BoundaryStep::EndPrivateSubtree);
    assert!(
        e.check_output(&bad, ctx.fee_inbox, ctx.fee_alias, ctx.fee, &[])
            .is_err()
    );
    assert_eq!(checks.load(Ordering::SeqCst), 3);
    let mut bad = out.clone();
    bad.public_context
        .actors
        .insert(Actor::native_balance(P), Authority::None);
    assert!(
        e.check_output(&bad, ctx.fee_inbox, ctx.fee_alias, ctx.fee, &[])
            .is_err()
    );
    let mut bad = out.clone();
    bad.public_context
        .actors
        .insert(*public_actors.first().unwrap(), Authority::Signer);
    assert!(
        e.check_output(&bad, ctx.fee_inbox, ctx.fee_alias, ctx.fee, &[])
            .is_err()
    );
    let mut bad = out.clone();
    bad.execution
        .private_actions
        .push(lee_core::PrivateAction::default());
    assert!(
        e.check_output(&bad, ctx.fee_inbox, ctx.fee_alias, ctx.fee, &[])
            .is_err()
    );
    let mut bad = out.clone();
    bad.execution
        .boundary
        .extend(out.execution.boundary.clone());
    assert!(
        e.check_output(&bad, ctx.fee_inbox, ctx.fee_alias, ctx.fee, &[])
            .is_err()
    );
    let mut bad = out.clone();
    let BoundaryStep::PrivateToPublic(mut extra) = out.execution.boundary[0].clone() else {
        unreachable!()
    };
    extra.envelope.message = borsh::to_vec(&NativeMessage::Credit(501)).unwrap();
    bad.execution.boundary.extend([
        BoundaryStep::PrivateToPublic(extra.clone()),
        BoundaryStep::EndPublicSubtree,
    ]);
    assert!(
        e.check_output(&bad, ctx.fee_inbox, ctx.fee_alias, ctx.fee, &[])
            .is_err()
    );
    let mut bad = out.clone();
    extra.envelope.to = Actor::native_balance(P);
    bad.execution.boundary.extend([
        BoundaryStep::PrivateToPublic(extra),
        BoundaryStep::EndPublicSubtree,
    ]);
    assert!(
        e.check_output(&bad, ctx.fee_inbox, ctx.fee_alias, ctx.fee, &[])
            .is_err()
    );
    assert_eq!(checks.load(Ordering::SeqCst), 3);
}

#[test]
fn known_private_ids_and_authorizing_mentions_are_not_public_context() {
    use std::collections::BTreeSet;
    let owned_private = AccountId::new([31; 32]);
    let shared_private = AccountId::new([32; 32]);
    let public = AccountId::new([33; 32]);
    let known_private = BTreeSet::from([owned_private, shared_private]);
    for id in [owned_private, shared_private] {
        for identity in [
            AccountIdentity::Public(id),
            AccountIdentity::PublicNoSign(id),
        ] {
            // Construct a raw mention, including the PublicNoSign variant prior
            // to AccountManager normalization.
            let mention = AccountMention {
                identity,
                program_account_id: P,
                authorizes: false,
                address_openings: BTreeSet::new(),
            };
            assert!(!allowed_public_context(&mention, |id| known_private.contains(&id)));
        }
    }
    for identity in [
        AccountIdentity::Public(public),
        AccountIdentity::PublicNoSign(public),
    ] {
        let mut mention = AccountMention {
            identity,
            program_account_id: P,
            authorizes: false,
            address_openings: BTreeSet::new(),
        };
        assert!(allowed_public_context(&mention, |id| known_private.contains(&id)));
        mention.authorizes = true;
        assert!(!allowed_public_context(&mention, |id| known_private.contains(&id)));
    }
    assert!(!allowed_public_context(&mention(), |_| false));
}

#[test]
fn exact_declared_context_refuses_hidden_admission_metadata_or_absent_actor() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use lee::signature::{PublicAccountSecret, initial_key};
    let (_, context, declared) = declared_fixture();
    let calls = AtomicUsize::new(0);
    let checker = |_: &PrivacyPreservingCircuitOutput, _: ExactPrivateOutputContext| {
        calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    };
    let admitted: BTreeSet<_> = declared.iter().map(|actor| actor.account_id).collect();
    let e = ExactExecution {
        claims: vec![],
        approved_fee: Some(context.fee),
        before_dispatch: None,
        output_policy: ExactOutputPolicy::Declared {
            public_actors: declared,
            check: &checker,
        },
    };
    assert!(e.check_admission_evidence(&[], &admitted).is_ok());
    assert!(e.check_admission_evidence(&[], &BTreeSet::new()).is_err());
    let hidden = PublicAccountEvidence::Key(initial_key(&PublicAccountSecret::new([44; 32])));
    assert!(e.check_admission_evidence(&[hidden], &admitted).is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    // Original fee-only mode has no public context; its behavior stays intact.
    let strict = ExactExecution {
        claims: vec![],
        approved_fee: Some(context.fee),
        before_dispatch: None,
        output_policy: ExactOutputPolicy::FeeOnly,
    };
    assert!(
        strict
            .check_admission_evidence(&[], &BTreeSet::new())
            .is_ok()
    );
}

#[tokio::test]
async fn invalid_or_explicitly_empty_selection_never_calls_discovery() {
    use std::{cell::Cell, future::ready};
    let first = ExactPreclaim::from_pending(&pending(9, 10));
    let second = ExactPreclaim::from_pending(&pending(2, 11));
    let payer = first.owned_recipient;
    let calls = Cell::new(0);
    let discover = || {
        calls.set(calls.get() + 1);
        ready(Ok(vec![pending(9, 10), pending(4, 99), pending(2, 11)]))
    };
    let approved = [mention()];
    assert!(
        discover_selected(&[], &approved, 4, None, discover)
            .await
            .is_err()
    );
    assert!(
        discover_selected(&[], &approved, 4, Some(payer), discover)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        discover_selected(
            &[first.clone(), second.clone()],
            &approved,
            1,
            None,
            discover
        )
        .await
        .is_err()
    );
    assert!(
        discover_selected(
            &[first.clone(), first.clone()],
            &approved,
            4,
            None,
            discover
        )
        .await
        .is_err()
    );
    assert!(
        discover_selected(
            std::slice::from_ref(&first),
            &[mention().without_authorization()],
            4,
            None,
            discover
        )
        .await
        .is_err()
    );
    assert!(
        discover_selected(
            std::slice::from_ref(&first),
            &[],
            4,
            Some(AccountId::new([43; 32])),
            discover
        )
        .await
        .is_err()
    );
    assert_eq!(calls.get(), 0);
    // Only structurally valid requests query once; two selected positions
    // retain caller order, with a distinct unselected pending credit ignored.
    let found = discover_selected(&[second, first], &approved, 2, None, discover)
        .await
        .unwrap();
    assert_eq!(calls.get(), 1);
    assert_eq!(
        found.iter().map(|p| p.position).collect::<Vec<_>>(),
        vec![2, 9]
    );
}
