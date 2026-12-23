use lee_core::{
    RootCall,
    execution_state::{Authority, BoundaryStep},
    signing_key::{
        RotationCount, SignatureMessage, SignatureState, SigningKeyState, signature_program_id,
    },
};

use super::*;
use crate::{
    FeeDeclaration, ValidatedStateDiff, signature::program::SetKeyError,
    simulate_privacy_preserving_transaction, test_utils::assert_rotations_only,
};

// One funded private account, rooted at its scripted actor, whose native balance it may also
// address.
struct PrivateRoot {
    state: V03State,
    keys: TestPrivateKeys,
    account_id: AccountId,
    pre_account: Account,
}

impl PrivateRoot {
    fn new() -> Self {
        let keys = test_private_account_keys_1();
        let account_id = keys.account_id();
        let pre_account = Account::funded(100);
        let state = V03State::new()
            .with_test_programs()
            .with_private_account(&keys, &pre_account);
        Self {
            state,
            keys,
            account_id,
            pre_account,
        }
    }

    fn proving_input(&self, script: &Script, public_actors: Vec<Actor>) -> ProvingInput {
        let membership_proof = self
            .state
            .get_proof_for_commitment(&Commitment::new(&self.account_id, &self.pre_account))
            .expect("the account's commitment must be in state");
        ProvingInput {
            public_context: PublicExecutionContext::new(signed_by(public_actors, []), []),
            private_witnesses: vec![update_witness(
                &self.keys,
                self.pre_account.clone(),
                membership_proof,
            )],
            ..proving_input(root(Actor::new(self.account_id, scripted_id()), script))
        }
    }

    fn prove(&self, script: &Script, public_actors: Vec<Actor>) -> PrivacyPreservingTransaction {
        let proven = execute_and_prove(
            self.proving_input(script, public_actors),
            &Simulation::default(),
            &synthetic_program(crate::test_methods::scripted()),
            |_| SenderPresentation::Canonical,
            |_, _| false,
            no_seal,
        )
        .unwrap();
        private_tx(proven, vec![], &[])
    }
}

// A shielded P → A → Q statement: the public root P sends into the private actor A, whose
// transition sends to the public actor Q. The proof always assumes P delivers `inner_transition` to
// A.
struct NestedBoundary {
    state: V03State,
    outer: Actor,
    inner: Actor,
    tx: PrivacyPreservingTransaction,
}

impl NestedBoundary {
    fn prove(outer_script: &Script) -> Self {
        let keys = test_private_account_keys_1();
        let (outer, inner) = nested_actors();
        let proven = execute_and_prove_with_cross_messages(
            ProvingInput {
                public_context: PublicExecutionContext::new(signed_by(vec![outer, inner], []), []),
                private_witnesses: vec![init_witness(&keys)],
                ..proving_input(root(outer, outer_script))
            },
            vec![
                vec![Delivery {
                    envelope: MessageEnvelope {
                        from: outer,
                        to: nested_private(),
                        message: borsh::to_vec(&inner_transition()).unwrap(),
                    },
                    grants: BTreeSet::new(),
                    pda_seeds: BTreeSet::new(),
                }],
                Vec::new(),
            ],
            &synthetic_program(crate::test_methods::scripted()),
            |_| SenderPresentation::Canonical,
            |_, _| false,
            no_seal,
        )
        .unwrap();

        Self {
            state: V03State::new()
                .with_programs([crate::test_methods::scripted()])
                .with_empty_public_accounts([outer.account_id, inner.account_id]),
            outer,
            inner,
            tx: private_tx(proven, vec![], &[]),
        }
    }
}

#[test]
fn transition_from_privacy_preserving_transaction_shielded() {
    let sender_keys = test_public_account_keys_1();
    let recipient_keys = test_private_account_keys_1();

    let mut state = V03State::new().with_public_account_balances([(sender_keys.account_id(), 200)]);

    let balance_to_move = 37;

    let tx =
        shielded_balance_transfer_for_tests(&sender_keys, &recipient_keys, balance_to_move, &state);

    let expected_sender_post = {
        let mut this = state.get_account_by_id(sender_keys.account_id());
        let post_balance = this.data.native_balance().unwrap() - balance_to_move;
        this.data
            .set_actor_state(NATIVE_TOKEN_PROGRAM_ID, encode_balance(post_balance));
        this.data.set_actor_state(
            signature_program_id(),
            sender_keys.signature_state(Nonce(1)),
        );
        this.nonce.public_account_nonce_increment();
        this
    };

    let [expected_new_commitment] = tx.message().execution.commitments().try_into().unwrap();
    assert!(!state.private_state.0.contains(&expected_new_commitment));

    state
        .transition_from_privacy_preserving_transaction(&tx, 1, 0)
        .unwrap();

    let sender_post = state.get_account_by_id(sender_keys.account_id());
    assert_eq!(sender_post, expected_sender_post);
    assert!(state.private_state.0.contains(&expected_new_commitment));

    assert_eq!(
        state
            .get_account_by_id(sender_keys.account_id())
            .data
            .native_balance(),
        Ok(200 - balance_to_move)
    );
}

#[test]
fn privacy_preserving_witness_set_cannot_have_duplicate_signers() {
    let sender_keys = test_public_account_keys_1();
    let recipient_keys = test_private_account_keys_1();

    let mut state = V03State::new().with_public_account_balances([(sender_keys.account_id(), 200)]);

    let tx = shielded_balance_transfer_for_tests(&sender_keys, &recipient_keys, 37, &state);

    // Re-sign the same message with the sender twice; its nonce matches the
    // current state, so only the repeat is at fault.
    let (_, proof) = tx.witness_set.into_raw_parts();
    let message = tx.message;
    let witness_set = privacy_witness_for(&message, proof, &[&sender_keys, &sender_keys]);
    let tx = PrivacyPreservingTransaction::new(message, witness_set);

    let result = state.transition_from_privacy_preserving_transaction(&tx, 1, 0);
    assert!(matches!(
        result,
        Err(LeeError::InvalidInput(msg)) if msg == crate::InvalidTransaction::Nonces.to_string()
    ));
}

#[test]
fn transition_from_privacy_preserving_transaction_private() {
    let sender_keys = test_private_account_keys_1();
    let sender_nonce = Nonce(0xdead_beef);

    let sender_private_account = Account {
        nonce: sender_nonce,
        ..Account::funded(100)
    };
    let recipient_keys = test_private_account_keys_2();

    let mut state = V03State::new().with_private_account(&sender_keys, &sender_private_account);

    let balance_to_move = 37;

    let tx = private_balance_transfer_for_tests(
        &sender_keys,
        &sender_private_account,
        &recipient_keys,
        balance_to_move,
        &state,
    );

    let sender_account_id = sender_keys.account_id();
    let recipient_account_id = recipient_keys.account_id();
    let expected_new_commitment_1 = Commitment::new(
        &sender_account_id,
        &crate::test_utils::rotated(
            Account {
                nonce: sender_nonce.private_account_nonce_increment(&sender_keys.nsk()),
                ..Account::funded(
                    sender_private_account.data.native_balance().unwrap() - balance_to_move,
                )
            },
            &sender_keys.ask,
            1,
        ),
    );

    let sender_pre_commitment = Commitment::new(&sender_account_id, &sender_private_account);
    let expected_new_nullifier =
        Nullifier::for_account_update(&sender_pre_commitment, &sender_keys.nsk());

    let expected_new_commitment_2 = Commitment::new(
        &recipient_account_id,
        &Account {
            nonce: Nonce::default().private_account_nonce_increment(&recipient_keys.nsk()),
            ..Account::funded(balance_to_move)
        },
    );

    let previous_public_state = state.public_state.clone();
    assert!(state.private_state.0.contains(&sender_pre_commitment));
    assert!(!state.private_state.0.contains(&expected_new_commitment_1));
    assert!(!state.private_state.0.contains(&expected_new_commitment_2));
    assert!(!state.private_state.1.contains(&expected_new_nullifier));

    state
        .transition_from_privacy_preserving_transaction(&tx, 1, 0)
        .unwrap();

    assert_eq!(state.public_state, previous_public_state);
    assert!(state.private_state.0.contains(&sender_pre_commitment));
    assert!(state.private_state.0.contains(&expected_new_commitment_1));
    assert!(state.private_state.0.contains(&expected_new_commitment_2));
    assert!(state.private_state.1.contains(&expected_new_nullifier));
}

/// After a valid fully-private tx is proven, tampering with a note's epk should
/// make the shielding proof invalid.
#[test]
fn privacy_tampered_epk_is_rejected() {
    use crate::validated_state_diff::ValidatedStateDiff;

    let (state, mut tx) = valid_private_transfer_tx_and_state();

    // Baseline: the untampered tx verifies
    assert!(
        ValidatedStateDiff::from_privacy_preserving_transaction(&tx, &state, 1, 0).is_ok(),
        "the unmodified private transfer must verify"
    );

    // Flip a byte of the first note's epk
    tx.message.execution.private_actions[0]
        .encrypted_post_state
        .epk
        .0[0] ^= 0xFF;

    assert!(
        matches!(
            ValidatedStateDiff::from_privacy_preserving_transaction(&tx, &state, 1, 0),
            Err(LeeError::InvalidPrivacyPreservingProof)
        ),
        "a tampered epk must be rejected by proof verification"
    );
}

#[test]
fn a_journal_claiming_an_unsigned_account_authorized_is_rejected() {
    use crate::validated_state_diff::ValidatedStateDiff;

    let sender_keys = test_public_account_keys_1();
    let recipient_keys = test_private_account_keys_1();
    let state = V03State::new().with_public_account_balances([(sender_keys.account_id(), 100)]);
    let signed = shielded_balance_transfer_for_tests(&sender_keys, &recipient_keys, 10, &state);
    assert!(
        ValidatedStateDiff::from_privacy_preserving_transaction(&signed, &state, 1, 0).is_ok(),
        "the signed transfer must verify"
    );

    // The same proof, which claims the sender authorized it, without the sender's signature.
    let PrivacyPreservingTransaction {
        mut message,
        witness_set,
    } = signed;
    message.nonces.clear();
    let unsigned = PrivacyPreservingTransaction::new(
        message.clone(),
        privacy_witness_for(&message, witness_set.proof.clone(), &[]),
    );

    assert!(matches!(
        ValidatedStateDiff::from_privacy_preserving_transaction(&unsigned, &state, 1, 0),
        Err(LeeError::InvalidInput(msg)) if msg == "Authorized accounts do not match the signers"
    ));

    // Dropping the claim to match the missing signature detaches the statement from its proof.
    message.public_context.authorized_accounts.clear();
    for authority in message.public_context.actors.values_mut() {
        *authority = Authority::None;
    }
    let unclaimed = PrivacyPreservingTransaction::new(
        message.clone(),
        privacy_witness_for(&message, witness_set.proof, &[]),
    );

    assert!(matches!(
        ValidatedStateDiff::from_privacy_preserving_transaction(&unclaimed, &state, 1, 0),
        Err(LeeError::InvalidPrivacyPreservingProof)
    ));
}

#[test]
fn a_tampered_boundary_output_is_rejected() {
    use crate::validated_state_diff::ValidatedStateDiff;

    let sender_keys = test_private_account_keys_1();
    let sender_private_account = Account {
        nonce: Nonce(0xdead_beef),
        ..Account::funded(100)
    };
    let recipient_id = test_public_account_keys_1().account_id();
    let state = V03State::new()
        .with_public_account_balances([(recipient_id, 400)])
        .with_private_account(&sender_keys, &sender_private_account);
    let mut tx = deshielded_balance_transfer_for_tests(
        &sender_keys,
        &sender_private_account,
        &recipient_id,
        37,
        &state,
    );
    assert!(
        ValidatedStateDiff::from_privacy_preserving_transaction(&tx, &state, 1, 0).is_ok(),
        "the unmodified transfer must verify"
    );

    let BoundaryStep::PrivateToPublic(delivery) = &mut tx.message.execution.boundary[0] else {
        panic!("the transfer's boundary opens with its public call");
    };
    delivery.envelope.message[0] ^= 0xFF;

    assert!(matches!(
        ValidatedStateDiff::from_privacy_preserving_transaction(&tx, &state, 1, 0),
        Err(LeeError::InvalidPrivacyPreservingProof)
    ));
}

#[test]
fn a_failing_public_transition_leaves_the_state_untouched() {
    let program_id = scripted_id();
    let sender_keys = test_public_account_keys_1();
    let sender_id = sender_keys.account_id();
    let sender = Actor::native_balance(sender_id);
    let own = Actor::new(AccountId::new([7; 32]), program_id);
    let recipient_keys = test_private_account_keys_1();
    let recipient_id = recipient_keys.account_id();
    let mut state = V03State::new()
        .with_programs([crate::test_methods::scripted()])
        .with_public_account_balances([(sender_id, 10)])
        .with_empty_public_accounts([own.account_id]);
    let overdraft: u128 = 11;

    // The builder's snapshot funds the overdraft, so it proves and only fails once settled.
    let script = Script::write(vec![1])
        .send(SyncMessage::new(sender, &transfer(recipient_id, overdraft)).with_grants([sender]));
    let proven = execute_and_prove(
        ProvingInput {
            public_context: PublicExecutionContext::new(
                signed_by(vec![own, sender], [sender_id]),
                [sender_id],
            ),
            private_witnesses: vec![init_witness(&recipient_keys)],
            ..proving_input(root(own, &script))
        },
        &Simulation {
            public_actor_states: [(sender, encode_balance(overdraft))].into(),
            admitted_accounts: None,
        },
        &synthetic_program(crate::test_methods::scripted()),
        |_| SenderPresentation::Canonical,
        |_, _| false,
        no_seal,
    )
    .unwrap();
    let tx = private_tx(
        proven,
        vec![state.get_account_by_id(sender_id).nonce],
        &[&sender_keys],
    );
    let public_state = state.public_state.clone();

    let result = state.transition_from_privacy_preserving_transaction(&tx, 1, 0);

    assert!(
        matches!(
            result,
            Err(LeeError::InvalidProgramBehavior(
                InvalidProgramBehaviorError::NativeTransferFailed(
                    TransferError::InsufficientBalance { account_id }
                )
            )) if account_id == sender_id
        ),
        "expected the debit to fail at settlement, got {result:?}"
    );
    assert_eq!(state.public_state, public_state);
    assert!(
        !state
            .private_state
            .1
            .contains(&Nullifier::for_account_initialization(
                &recipient_id,
                &recipient_keys.nsk()
            ))
    );
}

#[test]
fn transition_from_privacy_preserving_transaction_deshielded() {
    let sender_keys = test_private_account_keys_1();
    let sender_nonce = Nonce(0xdead_beef);

    let sender_private_account = Account {
        nonce: sender_nonce,
        ..Account::funded(100)
    };
    let recipient_keys = test_public_account_keys_1();
    let recipient_initial_balance = 400;
    let mut state = V03State::new()
        .with_public_account_balances([(recipient_keys.account_id(), recipient_initial_balance)])
        .with_private_account(&sender_keys, &sender_private_account);

    let balance_to_move = 37;

    let expected_recipient_post = {
        let mut this = state.get_account_by_id(recipient_keys.account_id());
        let post_balance = this.data.native_balance().unwrap() + balance_to_move;
        this.data
            .set_actor_state(NATIVE_TOKEN_PROGRAM_ID, encode_balance(post_balance));
        this
    };

    let tx = deshielded_balance_transfer_for_tests(
        &sender_keys,
        &sender_private_account,
        &recipient_keys.account_id(),
        balance_to_move,
        &state,
    );

    let sender_account_id = sender_keys.account_id();
    let expected_new_commitment = Commitment::new(
        &sender_account_id,
        &crate::test_utils::rotated(
            Account {
                nonce: sender_nonce.private_account_nonce_increment(&sender_keys.nsk()),
                ..Account::funded(
                    sender_private_account.data.native_balance().unwrap() - balance_to_move,
                )
            },
            &sender_keys.ask,
            1,
        ),
    );

    let sender_pre_commitment = Commitment::new(&sender_account_id, &sender_private_account);
    let expected_new_nullifier =
        Nullifier::for_account_update(&sender_pre_commitment, &sender_keys.nsk());

    assert!(state.private_state.0.contains(&sender_pre_commitment));
    assert!(!state.private_state.0.contains(&expected_new_commitment));
    assert!(!state.private_state.1.contains(&expected_new_nullifier));

    state
        .transition_from_privacy_preserving_transaction(&tx, 1, 0)
        .unwrap();

    let recipient_post = state.get_account_by_id(recipient_keys.account_id());
    assert_eq!(recipient_post, expected_recipient_post);
    assert!(state.private_state.0.contains(&sender_pre_commitment));
    assert!(state.private_state.0.contains(&expected_new_commitment));
    assert!(state.private_state.1.contains(&expected_new_nullifier));
    assert_eq!(
        state
            .get_account_by_id(recipient_keys.account_id())
            .data
            .native_balance(),
        Ok(recipient_initial_balance + balance_to_move)
    );
}

#[test]
fn an_unauthorized_public_debit_proves_but_is_refused_at_settlement() {
    let sender_id = test_public_account_keys_1().account_id();
    let sender = Actor::native_balance(sender_id);
    let recipient_keys = test_private_account_keys_1();
    let recipient_id = recipient_keys.account_id();
    let mut state = V03State::new().with_public_account_balances([(sender_id, 100)]);

    // An honest prover would refuse the debit; this one assumes its credit without running it.
    let proven = execute_and_prove_with_cross_messages(
        ProvingInput {
            public_context: PublicExecutionContext::new(signed_by(vec![sender], []), []),
            private_witnesses: vec![init_witness(&recipient_keys)],
            ..proving_input(root(sender, &transfer(recipient_id, 10)))
        },
        vec![vec![credit(
            sender,
            Actor::native_balance(recipient_id),
            10,
        )]],
        &ProgramCatalog::default(),
        |_| SenderPresentation::Canonical,
        |_, _| false,
        no_seal,
    )
    .expect("the proof does not cover the public debit");
    let tx = private_tx(proven, vec![], &[]);

    let result = state.transition_from_privacy_preserving_transaction(&tx, 1, 0);

    assert!(
        matches!(
            result,
            Err(LeeError::InvalidProgramBehavior(
                InvalidProgramBehaviorError::NativeTransferFailed(
                    TransferError::UnauthorizedSender { account_id }
                )
            )) if account_id == sender_id
        ),
        "expected an unauthorized sender rejection, got {result:?}"
    );
}

#[test]
fn two_deshielded_transfers_to_one_recipient_compose_at_settlement() {
    let recipient_id = test_public_account_keys_1().account_id();
    let senders = [
        (test_private_account_keys_1(), 37_u128),
        (test_private_account_keys_2(), 11),
    ];
    let sender_account = Account {
        nonce: Nonce(0xdead_beef),
        ..Account::funded(100)
    };

    let mut state = V03State::new().with_public_account_balances([(recipient_id, 400)]);
    for (keys, _) in &senders {
        state = state.with_private_account(keys, &sender_account);
    }

    let transactions: Vec<_> = senders
        .iter()
        .map(|(keys, amount)| {
            deshielded_balance_transfer_for_tests(
                keys,
                &sender_account,
                &recipient_id,
                *amount,
                &state,
            )
        })
        .collect();

    let mut expected = 400;
    for (tx, (_, amount)) in transactions.iter().zip(&senders) {
        state
            .transition_from_privacy_preserving_transaction(tx, 1, 0)
            .unwrap();
        expected += amount;
        assert_eq!(
            state.get_account_by_id(recipient_id).data.native_balance(),
            Ok(expected)
        );
    }
}

#[test]
fn a_private_roots_public_outputs_settle_against_live_state() {
    let mut root = PrivateRoot::new();
    let written_to = Actor::new(AccountId::new([77; 32]), scripted_id());
    let recipient = Actor::native_balance(AccountId::new([88; 32]));
    for actor in [written_to, recipient] {
        root.state
            .force_insert_account(actor.account_id, Account::default());
    }
    let amount: u128 = 30;

    let tx = root.prove(
        &Script::default()
            .send_sync(written_to, &Script::write(vec![5; 4]))
            .send(
                SyncMessage::new(
                    Actor::native_balance(root.account_id),
                    &transfer(recipient.account_id, amount),
                )
                .with_grants([Actor::native_balance(root.account_id)]),
            ),
        vec![written_to, recipient],
    );

    root.state
        .transition_from_privacy_preserving_transaction(&tx, 1, 0)
        .expect("the public outputs settle");

    // The scripted actor's own actor state was written by its live transition at settlement.
    assert_eq!(
        root.state
            .get_account_by_id(written_to.account_id)
            .data
            .actor_state(scripted_id())
            .as_ref(),
        &[5_u8; 4]
    );
    // The native leg of the same transaction settled alongside it.
    assert_eq!(
        root.state
            .get_account_by_id(recipient.account_id)
            .data
            .native_balance(),
        Ok(amount)
    );
}

fn assert_forged_field_is_refused(forge_field: ForgeField) {
    let mut root = PrivateRoot::new();
    let program_id = AccountId::for_test_program(crate::test_methods::forges_echo().id());
    let forger = Actor::new(AccountId::new([77; 32]), program_id);
    root.state
        .force_insert_account(forger.account_id, Account::default());

    // The prover assumes the forger delivers nothing back, without running it.
    let proven = execute_and_prove_with_cross_messages(
        root.proving_input(
            &Script::default().send_sync(forger, &forge_field),
            vec![forger],
        ),
        vec![Vec::new()],
        &synthetic_program(crate::test_methods::scripted()),
        |_| SenderPresentation::Canonical,
        |_, _| false,
        no_seal,
    )
    .unwrap();
    let tx = private_tx(proven, vec![], &[]);

    let result = root
        .state
        .transition_from_privacy_preserving_transaction(&tx, 1, 0);

    assert!(
        matches!(
            &result,
            Err(LeeError::InvalidProgramBehavior(
                InvalidProgramBehaviorError::Execution(ExecutionError::TransitionInputMismatch {
                    program_account_id,
                    ..
                })
            )) if *program_account_id == program_id
        ),
        "expected the echo binding to refuse the forged transition, got {result:?}"
    );
    assert_eq!(
        root.state.get_account_by_id(forger.account_id),
        Account::default()
    );
}

#[test]
fn a_public_transition_forging_any_echoed_field_is_refused() {
    for field in [
        ForgeField::Receiver,
        ForgeField::Sender,
        ForgeField::Grants,
        ForgeField::PreState,
        ForgeField::Message,
    ] {
        assert_forged_field_is_refused(field);
    }
}

fn nested_actors() -> (Actor, Actor) {
    (
        Actor::new(AccountId::new([1; 32]), scripted_id()),
        Actor::new(AccountId::new([2; 32]), scripted_id()),
    )
}

fn inner_transition() -> Script {
    Script::default().send_sync(nested_actors().1, &Script::write(vec![2; 4]))
}

fn nested_private() -> Actor {
    let keys = test_private_account_keys_1();
    Actor::new(keys.account_id(), scripted_id())
}

fn outer_transition(delivered: &Script) -> Script {
    Script::write(vec![1; 4]).send_sync(nested_private(), delivered)
}

#[test]
fn a_nested_boundary_settles_both_public_writes() {
    let mut nested = NestedBoundary::prove(&outer_transition(&inner_transition()));

    assert!(matches!(
        nested.tx.message.execution.boundary.as_slice(),
        [
            BoundaryStep::PublicToPrivate(_),
            BoundaryStep::PrivateToPublic(_),
            BoundaryStep::EndPublicSubtree,
            BoundaryStep::EndPrivateSubtree,
        ]
    ));

    nested
        .state
        .transition_from_privacy_preserving_transaction(&nested.tx, 1, 0)
        .expect("the live public transitions reproduce the proven boundary");

    for (actor, written) in [(nested.outer, [1; 4]), (nested.inner, [2; 4])] {
        assert_eq!(
            nested
                .state
                .get_account_by_id(actor.account_id)
                .data
                .actor_state(scripted_id())
                .as_ref(),
            written
        );
    }
}

#[test]
fn a_tampered_cross_message_or_public_root_is_rejected() {
    use crate::validated_state_diff::ValidatedStateDiff;

    let nested = NestedBoundary::prove(&outer_transition(&inner_transition()));
    let verify = |tx: &PrivacyPreservingTransaction| {
        ValidatedStateDiff::from_privacy_preserving_transaction(tx, &nested.state, 1, 0)
    };
    assert!(
        verify(&nested.tx).is_ok(),
        "the unmodified statement must verify"
    );
    let mut cross_message_tampered = nested.tx.clone();
    let BoundaryStep::PublicToPrivate(cross_message) =
        &mut cross_message_tampered.message.execution.boundary[0]
    else {
        panic!("the nested boundary opens by entering the private transition");
    };
    cross_message.envelope.message[0] ^= 0xFF;
    let mut root_tampered = nested.tx.clone();
    let Some(RootCall { message, .. }) = &mut root_tampered.message.execution.public_root else {
        panic!("the nested statement starts with a public call");
    };
    message[0] ^= 0xFF;

    for tampered in [cross_message_tampered, root_tampered] {
        assert!(matches!(
            verify(&tampered),
            Err(LeeError::InvalidPrivacyPreservingProof)
        ));
    }
}

#[test]
fn a_public_transition_departing_from_its_predicted_cross_message_is_rejected_and_applies_nothing()
{
    // The outer transition's live script delivers something other than the assumed message.
    let undeclared = Actor::new(AccountId::new([3; 32]), scripted_id());
    let mut nested = NestedBoundary::prove(
        &outer_transition(&Script::default()).send_async(undeclared, &Script::default()),
    );
    let public_state = nested.state.public_state.clone();

    let result = nested
        .state
        .transition_from_privacy_preserving_transaction(&nested.tx, 1, 0);

    assert!(
        matches!(
            execution_error(result),
            ExecutionError::CrossMessageMismatch { index: 0 }
        ),
        "the live delivery must be checked against the assumed one"
    );
    assert_eq!(nested.state.public_state, public_state);
    assert!(
        nested
            .state
            .get_proof_for_commitment(&nested.tx.message.execution.commitments()[0])
            .is_none()
    );
    assert!(nested.state.publications_from(0).next().is_none());
}

/// A state holding `victim` at nonce and rotation count 3, and a private payer that can run a
/// planted guest at the signature address.
fn set_key_setup(victim: &TestSigner) -> (V03State, TestPrivateKeys, Account) {
    let keys = test_private_account_keys_1();
    let pre_account = Account::funded(100);
    let mut state = V03State::new()
        .with_test_programs()
        .with_programs_at([(
            signature_program_id(),
            crate::test_methods::scripted(),
            false,
        )])
        .with_private_account(&keys, &pre_account);
    state.force_insert_account(
        victim.account_id(),
        Account {
            nonce: Nonce(3),
            ..Account::default()
        }
        .with_actor_state(signature_program_id(), victim.signature_state(Nonce(3))),
    );
    (state, keys, pre_account)
}

/// The input and simulation of a privacy transaction whose planted guest sends
/// `SetKey { rotation_count, next }` to the victim's signature actor, with `signers` as its
/// public signers.
fn private_set_key_input(
    state: &V03State,
    keys: &TestPrivateKeys,
    pre_account: Account,
    victim: &TestSigner,
    (rotation_count, next): (RotationCount, SigningKeyState),
    signers: &[AccountId],
) -> (ProvingInput, Simulation) {
    let payer = keys.account_id();
    let target = Actor::new(victim.account_id(), signature_program_id());
    let script = Script::default().send_sync(
        target,
        &SignatureMessage::SetKey {
            rotation_count,
            next,
        },
    );
    let membership_proof = state
        .get_proof_for_commitment(&Commitment::new(&payer, &pre_account))
        .expect("the payer's commitment must be in state");
    let input = ProvingInput {
        public_context: PublicExecutionContext::new(
            signed_by(vec![target], signers.iter().copied()),
            signers.iter().copied(),
        ),
        // Unsigned: the planted guest would take the payer's authorization.
        private_witnesses: vec![PrivateWitness {
            kind: WitnessKind::Regular {
                initial_key: keys.initial_key(),
                key: RegularKey::Nullifying(keys.nsk()),
            },
            ..update_witness(keys, pre_account, membership_proof)
        }],
        ..proving_input(root(Actor::new(payer, signature_program_id()), &script))
    };
    let simulation = Simulation {
        public_actor_states: HashMap::from([(
            target,
            state
                .get_account_by_id(victim.account_id())
                .data
                .actor_state(signature_program_id())
                .clone(),
        )]),
        ..Simulation::default()
    };
    (input, simulation)
}

fn set_key_catalog() -> ProgramCatalog {
    ProgramCatalog::from([(signature_program_id(), crate::test_methods::scripted())])
}

/// A privacy transaction whose planted guest sends `SetKey { rotation_count, next }` to the
/// victim's signature actor, proven against `state`, with `signers` as its public signers.
fn private_set_key(
    state: &V03State,
    keys: &TestPrivateKeys,
    pre_account: Account,
    victim: &TestSigner,
    set_key: (RotationCount, SigningKeyState),
    signers: &[(&TestSigner, Nonce)],
) -> PrivacyPreservingTransaction {
    let signer_ids: Vec<AccountId> = signers
        .iter()
        .map(|(signer, _)| signer.account_id())
        .collect();
    let (input, simulation) =
        private_set_key_input(state, keys, pre_account, victim, set_key, &signer_ids);
    let proven = execute_and_prove(
        input,
        &simulation,
        &set_key_catalog(),
        |_| SenderPresentation::Canonical,
        |_, _| false,
        no_seal,
    )
    .unwrap();
    let (signers, nonces): (Vec<&TestSigner>, Vec<Nonce>) = signers.iter().copied().unzip();
    private_tx(proven, nonces, &signers)
}

/// `tx` re-signed with a fee its first signer declares, so a chargeable failure reverts to the
/// signers' rotations instead of failing.
fn with_declared_fee(
    tx: PrivacyPreservingTransaction,
    signers: &[&TestSigner],
) -> PrivacyPreservingTransaction {
    let mut message = tx.message;
    message.fee = Some(FeeDeclaration::new(
        signers[0].account_id(),
        1_000,
        0,
        1_000,
    ));
    let witness_set = privacy_witness_for(&message, tx.witness_set.proof, signers);
    PrivacyPreservingTransaction::new(message, witness_set)
}

fn settled_with_revert(
    tx: &PrivacyPreservingTransaction,
    state: &V03State,
    error: SetKeyError,
) -> ValidatedStateDiff {
    let (diff, charge) = ValidatedStateDiff::from_privacy_preserving_transaction_metered(
        tx,
        state,
        1,
        0,
        crate::program::DEFAULT_PUBLIC_CYCLE_BUDGET,
    )
    .expect("a declared fee turns a chargeable failure into a revert");
    assert_eq!(
        charge.revert,
        Some(
            LeeError::InvalidProgramBehavior(InvalidProgramBehaviorError::SetKeyFailed(error))
                .to_string()
        )
    );
    diff
}

#[test]
fn a_private_set_key_from_the_signature_address_rotates_without_a_nonce_bump() {
    let victim = TestSigner::new(2);
    let (mut state, keys, pre_account) = set_key_setup(&victim);
    let next = victim.key_state(Nonce(4));
    let tx = private_set_key(
        &state,
        &keys,
        pre_account,
        &victim,
        (RotationCount(4), next),
        &[],
    );
    state
        .transition_from_privacy_preserving_transaction(&tx, 1, 0)
        .expect("the SetKey settles");

    let account = state.get_account_by_id(victim.account_id());
    assert_eq!(account.nonce, Nonce(3));
    assert_eq!(
        account.data.actor_state(signature_program_id()),
        &SignatureState {
            key: next,
            rotation_count: RotationCount(4),
        }
        .encode()
    );
}

#[test]
fn a_set_key_proven_before_a_signed_transaction_landed_is_refused() {
    let victim = TestSigner::new(2);
    let (mut state, keys, pre_account) = set_key_setup(&victim);
    let rotation = private_set_key(
        &state,
        &keys,
        pre_account,
        &victim,
        (RotationCount(4), victim.key_state(Nonce(4))),
        &[],
    );

    // The victim signs a transaction that lands first: its nonce and rotation count reach 4.
    let own = Actor::new(victim.account_id(), scripted_id());
    let signed = public_tx(
        own,
        vec![own],
        vec![Nonce(3)],
        Script::default(),
        &[&victim],
    );
    state
        .transition_from_public_transaction(&signed, 1, 0)
        .expect("the signed transaction lands");
    let landed = state.get_account_by_id(victim.account_id());
    assert_eq!(
        landed.data.actor_state(signature_program_id()),
        &victim.signature_state(Nonce(4))
    );

    let error = state
        .transition_from_privacy_preserving_transaction(&rotation, 2, 0)
        .expect_err("a SetKey at a spent rotation count must be refused");
    assert!(
        matches!(
            error,
            LeeError::InvalidProgramBehavior(InvalidProgramBehaviorError::SetKeyFailed(
                SetKeyError::StaleRotationCount {
                    sent: RotationCount(4),
                    stored: RotationCount(4),
                }
            ))
        ),
        "expected a stale rotation count, got {error:?}"
    );
    assert_eq!(state.get_account_by_id(victim.account_id()), landed);
}

#[test]
fn a_set_key_to_a_signer_of_the_same_transaction_is_refused() {
    let victim = TestSigner::new(2);
    let (mut state, keys, pre_account) = set_key_setup(&victim);
    let before = state.get_account_by_id(victim.account_id());
    let tx = private_set_key(
        &state,
        &keys,
        pre_account,
        &victim,
        (RotationCount(4), victim.key_state(Nonce(4))),
        &[(&victim, Nonce(3))],
    );

    // The message moves the count first, so the signer's own rotation finds it stale.
    let error = state
        .transition_from_privacy_preserving_transaction(&tx, 1, 0)
        .expect_err("a SetKey to one of the transaction's signers must be refused");
    assert!(
        matches!(
            error,
            LeeError::InvalidProgramBehavior(InvalidProgramBehaviorError::SetKeyFailed(
                SetKeyError::StaleRotationCount {
                    sent: RotationCount(4),
                    stored: RotationCount(4)
                }
            ))
        ),
        "expected the signer's rotation to find its count stale, got {error:?}"
    );
    assert_eq!(state.get_account_by_id(victim.account_id()), before);
}

#[test]
fn a_simulated_set_key_to_its_own_signer_fails_as_settlement_does() {
    let victim = TestSigner::new(2);
    let (state, keys, pre_account) = set_key_setup(&victim);
    let signers = [victim.account_id()];
    let (input, simulation) = private_set_key_input(
        &state,
        &keys,
        pre_account,
        &victim,
        (RotationCount(4), victim.key_state(Nonce(4))),
        &signers,
    );
    let simulate = |signers: &[AccountId]| {
        simulate_privacy_preserving_transaction(
            &input,
            &simulation,
            &set_key_catalog(),
            signers.iter().copied(),
            |_| SenderPresentation::Canonical,
            |_, _| false,
        )
    };

    simulate(&[]).expect("the SetKey alone runs");
    let error = simulate(&signers).expect_err("the signer's rotation must find its count stale");
    assert!(
        matches!(
            error,
            LeeError::InvalidProgramBehavior(InvalidProgramBehaviorError::SetKeyFailed(
                SetKeyError::StaleRotationCount {
                    sent: RotationCount(4),
                    stored: RotationCount(4)
                }
            ))
        ),
        "expected the signer's rotation to find its count stale, got {error:?}"
    );
}

// The message's key is dropped with the revert; the signer's own rotation is rerun from the
// count before the transaction.
#[test]
fn a_set_key_to_its_own_signer_under_a_declared_fee_reverts_and_still_rotates_the_signer() {
    let victim = TestSigner::new(2);
    let (mut state, keys, pre_account) = set_key_setup(&victim);
    let tx = with_declared_fee(
        private_set_key(
            &state,
            &keys,
            pre_account,
            &victim,
            (RotationCount(4), TestSigner::new(9).key_state(Nonce(4))),
            &[(&victim, Nonce(3))],
        ),
        &[&victim],
    );

    let diff = settled_with_revert(
        &tx,
        &state,
        SetKeyError::StaleRotationCount {
            sent: RotationCount(4),
            stored: RotationCount(4),
        },
    );
    assert_rotations_only(&diff, &state, &[victim.account_id()]);
    state.apply_state_diff(diff).unwrap();

    let account = state.get_account_by_id(victim.account_id());
    assert_eq!(account.nonce, Nonce(4));
    assert_eq!(
        account.data.actor_state(signature_program_id()),
        &victim.signature_state(Nonce(4))
    );
}

#[test]
fn a_manual_rotation_gone_stale_under_a_declared_fee_keeps_its_target_and_rotates_the_signer() {
    let victim = TestSigner::new(2);
    let signer = TestSigner::new(5);
    let (mut state, keys, pre_account) = set_key_setup(&victim);
    let tx = with_declared_fee(
        private_set_key(
            &state,
            &keys,
            pre_account,
            &victim,
            (RotationCount(4), victim.key_state(Nonce(4))),
            &[(&signer, Nonce(0))],
        ),
        &[&signer],
    );
    let own = Actor::new(victim.account_id(), scripted_id());
    state
        .transition_from_public_transaction(
            &public_tx(
                own,
                vec![own],
                vec![Nonce(3)],
                Script::default(),
                &[&victim],
            ),
            1,
            0,
        )
        .expect("the victim's own transaction lands first");
    let landed = state.get_account_by_id(victim.account_id());

    let diff = settled_with_revert(
        &tx,
        &state,
        SetKeyError::StaleRotationCount {
            sent: RotationCount(4),
            stored: RotationCount(4),
        },
    );
    assert_rotations_only(&diff, &state, &[signer.account_id()]);
    state.apply_state_diff(diff).unwrap();

    assert_eq!(state.get_account_by_id(victim.account_id()), landed);
    let account = state.get_account_by_id(signer.account_id());
    assert_eq!(account.nonce, Nonce(1));
    assert_eq!(
        account.data.actor_state(signature_program_id()),
        &signer.signature_state(Nonce(1))
    );
}

#[test]
fn a_set_key_beside_another_signer_settles() {
    let victim = TestSigner::new(2);
    let other = TestSigner::new(5);
    let (mut state, keys, pre_account) = set_key_setup(&victim);
    let next = victim.key_state(Nonce(4));
    let tx = private_set_key(
        &state,
        &keys,
        pre_account,
        &victim,
        (RotationCount(4), next),
        &[(&other, Nonce(0))],
    );

    state
        .transition_from_privacy_preserving_transaction(&tx, 1, 0)
        .expect("a SetKey to an account that does not sign settles");
    let account = state.get_account_by_id(victim.account_id());
    assert_eq!(account.nonce, Nonce(3));
    assert_eq!(
        account.data.actor_state(signature_program_id()),
        &SignatureState {
            key: next,
            rotation_count: RotationCount(4),
        }
        .encode()
    );
    assert_eq!(state.get_account_by_id(other.account_id()).nonce, Nonce(1));
}

#[test]
fn admission_leaves_an_unknown_root_to_settlement_and_refuses_a_spent_nullifier() {
    let action = lee_core::PrivateAction::default();
    let nullifier = action.nullifier;
    let message = crate::privacy_preserving_transaction::Message {
        execution: lee_core::ProvenExecution {
            private_actions: vec![action],
            ..lee_core::ProvenExecution::default()
        },
        ..crate::privacy_preserving_transaction::Message::default()
    };
    let tx = crate::PrivacyPreservingTransaction::new(
        message,
        crate::privacy_preserving_transaction::WitnessSet::from_raw_parts(
            vec![],
            crate::privacy_preserving_transaction::circuit::Proof::from_inner(vec![]),
        ),
    );
    let mut state = V03State::new();

    tx.check_unseen(&state).unwrap();
    assert!(tx.check_unspent(&state).is_err());

    state.private_state.1.extend(&[nullifier]);
    assert!(tx.check_unseen(&state).is_err());
}

#[test]
fn a_repeated_binding_address_is_invalid_not_seen() {
    use crate::SignedTransaction as _;

    let binding = crate::RecoveryBinding {
        address: AccountId::new([7; 32]),
        note: crate::EncryptedNote::default(),
    };
    let message = crate::privacy_preserving_transaction::Message {
        execution: lee_core::ProvenExecution {
            recovery_bindings: vec![binding.clone(), binding],
            ..lee_core::ProvenExecution::default()
        },
        ..crate::privacy_preserving_transaction::Message::default()
    };
    let tx = crate::PrivacyPreservingTransaction::new(
        message,
        crate::privacy_preserving_transaction::WitnessSet::from_raw_parts(
            vec![],
            crate::privacy_preserving_transaction::circuit::Proof::from_inner(vec![]),
        ),
    );

    tx.check_unseen(&V03State::new()).unwrap();
    assert_eq!(
        tx.check_stateless(),
        Err(crate::InvalidTransaction::DuplicateRecoveryBinding)
    );
}
