use lee_core::{
    EncryptionScheme, EphemeralPublicKey, ML_KEM_768_CIPHERTEXT_LEN, NoteEncapsulation,
    ProgramImageClaim, SharedSecretKey,
    execution_state::{Authority, BoundaryStep, Delivery},
    program::{PrivateAccountKind, ProgramHeader, immutable_mirror_commitment},
};
use program_loader_core::Message as LoaderMessage;

use super::*;

const DELEGATED_SEED: PdaSeed = PdaSeed::new([77; 32]);

fn shadow_scripted() -> (AccountId, ProgramCatalog) {
    let program = crate::test_methods::scripted();
    let shadow_id = AccountId::for_shadow_program(&program.id());
    (
        shadow_id,
        ProgramCatalog::from([(shadow_id, program)]).with_shadow(shadow_id),
    )
}

fn authorized() -> Script {
    Script::default().authorized()
}

// Proves `script` as the root call of the `scripted` actor of `account_id`.
fn prove_root_of(
    account_id: AccountId,
    witness: PrivateWitness,
    script: &Script,
) -> Result<lee_core::PrivacyPreservingCircuitOutput, LeeError> {
    execute_and_prove(
        ProvingInput {
            private_witnesses: vec![witness],
            ..proving_input(root(Actor::new(account_id, scripted_id()), script))
        },
        &Simulation::default(),
        &synthetic_program(crate::test_methods::scripted()),
        |_| SenderPresentation::Canonical,
        |_, _| false,
        no_seal,
    )
    .map(|(output, _proof)| output)
}

// A seeded account of `keys`, and a membership proof for its commitment.
fn seeded_account(keys: &TestPrivateAccount) -> (Account, lee_core::MembershipProof) {
    let account = Account {
        nonce: Nonce(9),
        ..Account::funded(42)
    };
    let state = V03State::new().with_private_account(keys, &account);
    let proof = state
        .get_proof_for_commitment(&Commitment::new(&keys.account_id(), &account))
        .expect("the shared account's commitment must be in state");
    (account, proof)
}

#[test]
fn a_host_encapsulated_witness_proves_the_output_the_guest_would() {
    let keys = test_private_account_keys_1();
    let (account, membership_proof) = seeded_account(&keys);
    let witness = PrivateWitness {
        signer_programs: BTreeSet::from([scripted_id()]),
        ..keys.update_witness(account, membership_proof)
    };

    let guest = prove_root_of(keys.account_id(), witness.clone(), &authorized()).unwrap();
    let host = prove_root_of(
        keys.account_id(),
        witness.with_host_encapsulation(),
        &authorized(),
    )
    .unwrap();

    assert_eq!(guest, host);
}

#[test]
fn a_shared_witness_bringing_its_own_encapsulation_is_refused() {
    let keys = test_private_account_keys_1().shared();
    let (account, membership_proof) = seeded_account(&keys);
    let witness = PrivateWitness {
        encapsulation: NoteEncapsulation::Host {
            shared_secret: SharedSecretKey([0; 32]),
            epk: EphemeralPublicKey(vec![0; ML_KEM_768_CIPHERTEXT_LEN]),
        },
        ..keys.update_witness(account, membership_proof)
    };

    assert!(matches!(
        execution_error(prove_root_of(keys.account_id(), witness, &Script::default())),
        ExecutionError::HostEncapsulationNotAllowed { account_id } if account_id == keys.account_id()
    ));
}

#[test]
fn a_shared_account_initializes_with_a_note_of_shared_kind_under_the_shared_id() {
    let keys = test_private_account_keys_1().shared();
    let account_id = keys.account_id();

    let output = prove_root_of(account_id, keys.init_witness(), &Script::default()).unwrap();

    let [action] = <[_; 1]>::try_from(output.execution.private_actions).unwrap();
    let expected = Account {
        nonce: Nonce::default().private_account_nonce_increment(&keys.nsk()),
        ..Account::default()
    };
    let shared_secret = keys
        .decapsulate(&action.encrypted_post_state.epk)
        .expect("the emitted epk is a well-formed ML-KEM ciphertext");
    assert_eq!(
        EncryptionScheme::decrypt(
            &action.encrypted_post_state.ciphertext,
            &shared_secret,
            &action.commitment,
        )
        .unwrap(),
        (PrivateAccountKind::Shared, expected.clone())
    );
    assert_eq!(action.commitment, Commitment::new(&account_id, &expected));
}

#[test]
fn a_shared_witness_authorizes_the_actors_it_marks() {
    let keys = test_private_account_keys_1().shared();
    let (account, membership_proof) = seeded_account(&keys);
    let witness = PrivateWitness {
        signer_programs: BTreeSet::from([scripted_id()]),
        ..keys.update_witness(account.clone(), membership_proof.clone())
    };

    prove_root_of(keys.account_id(), witness, &authorized()).unwrap();

    let nullifying = keys.nullifying_update_witness(account, membership_proof);
    assert!(matches!(
        prove_root_of(keys.account_id(), nullifying, &authorized()),
        Err(LeeError::ProgramExecutionFailed(_))
    ));
}

#[test]
fn a_regular_witness_cannot_act_for_a_shared_account() {
    let keys = test_private_account_keys_1();
    let shared_keys = keys.clone().shared();
    let (account, membership_proof) = seeded_account(&shared_keys);
    let shared = Actor::new(shared_keys.account_id(), scripted_id());

    let result = prove_root_of(
        shared_keys.account_id(),
        keys.update_witness(account, membership_proof),
        &Script::default(),
    );

    assert!(matches!(
        execution_error(result),
        ExecutionError::UndeclaredActor { actor } if actor == shared
    ));
}

#[test]
fn a_private_account_keeps_a_stranger_actor_state_through_an_own_actor_state_write() {
    let program_id = scripted_id();
    let stranger = AccountId::new([9; 32]);
    let stranger_data: ActorState = b"stranger".to_vec().into();
    let replaced: ActorState = b"replaced".to_vec().into();
    let written = vec![7; 4];
    let keys = test_private_account_keys_1();
    let account_id = keys.account_id();
    let pre_account = Account {
        nonce: Nonce(9),
        ..Account::funded(42)
            .with_actor_state(stranger, stranger_data.clone())
            .with_actor_state(program_id, replaced)
    };
    let state = V03State::new().with_private_account(&keys, &pre_account);
    let membership_proof = state
        .get_proof_for_commitment(&Commitment::new(&account_id, &pre_account))
        .expect("the account's commitment must be in state");

    let (output, _proof) = execute_and_prove(
        ProvingInput {
            private_witnesses: vec![keys.update_witness(pre_account.clone(), membership_proof)],
            ..proving_input(root(
                Actor::new(account_id, program_id),
                &Script::write(written.clone()),
            ))
        },
        &Simulation::default(),
        &synthetic_program(crate::test_methods::scripted()),
        |_| SenderPresentation::Canonical,
        |_, _| false,
        no_seal,
    )
    .unwrap();

    let [action] = <[_; 1]>::try_from(output.execution.private_actions).unwrap();
    let expected = Account {
        nonce: pre_account
            .nonce
            .private_account_nonce_increment(&keys.nsk()),
        ..Account::funded(42)
            .with_actor_state(stranger, stranger_data)
            .with_actor_state(program_id, written.into())
    };
    let shared_secret = keys
        .decapsulate(&action.encrypted_post_state.epk)
        .expect("the emitted epk is a well-formed ML-KEM ciphertext");

    assert_eq!(
        EncryptionScheme::decrypt(
            &action.encrypted_post_state.ciphertext,
            &shared_secret,
            &action.commitment,
        )
        .unwrap(),
        (PrivateAccountKind::Regular, expected.clone())
    );
    assert_eq!(action.commitment, Commitment::new(&account_id, &expected));
}

#[test]
fn a_private_account_may_act_under_two_actor_states_in_one_transaction() {
    let program_id = scripted_id();
    let stranger = AccountId::new([9; 32]);
    let stranger_data: ActorState = b"stranger".to_vec().into();
    let written = vec![7; 4];
    let amount: u128 = 30;
    let keys = test_private_account_keys_1();
    let sender_id = keys.account_id();
    let recipient = Actor::native_balance(AccountId::new([88; 32]));
    let pre_account = Account {
        nonce: Nonce(9),
        ..Account::funded(100).with_actor_state(stranger, stranger_data.clone())
    };
    let state = V03State::new().with_private_account(&keys, &pre_account);
    let membership_proof = state
        .get_proof_for_commitment(&Commitment::new(&sender_id, &pre_account))
        .expect("the account's commitment must be in state");
    let credit = borsh::to_vec(&NativeMessage::Credit(amount)).unwrap();

    let (output, _proof) = execute_and_prove(
        ProvingInput {
            public_context: PublicExecutionContext::new(signed_by(vec![recipient], []), []),
            private_witnesses: vec![keys.update_witness(pre_account.clone(), membership_proof)],
            ..proving_input(root(
                Actor::new(sender_id, program_id),
                &Script::write(written.clone()).send(
                    SyncMessage::new(
                        Actor::native_balance(sender_id),
                        &transfer(recipient.account_id, amount),
                    )
                    .with_grants([Actor::native_balance(sender_id)]),
                ),
            ))
        },
        &Simulation::default(),
        &synthetic_program(crate::test_methods::scripted()),
        |_| SenderPresentation::Canonical,
        |_, _| false,
        no_seal,
    )
    .unwrap();

    let [action] = <[_; 1]>::try_from(output.execution.private_actions).unwrap();
    let expected = Account {
        nonce: pre_account
            .nonce
            .private_account_nonce_increment(&keys.nsk()),
        ..Account::funded(100 - amount)
            .with_actor_state(stranger, stranger_data)
            .with_actor_state(program_id, written.into())
    };
    let shared_secret = keys
        .decapsulate(&action.encrypted_post_state.epk)
        .expect("the emitted epk is a well-formed ML-KEM ciphertext");

    assert_eq!(
        EncryptionScheme::decrypt(
            &action.encrypted_post_state.ciphertext,
            &shared_secret,
            &action.commitment,
        )
        .unwrap(),
        (PrivateAccountKind::Regular, expected.clone())
    );
    assert_eq!(action.commitment, Commitment::new(&sender_id, &expected));

    assert_eq!(
        output.execution.boundary,
        vec![
            BoundaryStep::PrivateToPublic(Delivery {
                envelope: MessageEnvelope {
                    from: Actor::native_balance(sender_id),
                    to: recipient,
                    message: credit,
                },
                grants: BTreeSet::new(),
                pda_seeds: BTreeSet::new(),
            }),
            BoundaryStep::EndPublicSubtree,
        ]
    );
}

/// Happy path for a private PDA at the root: the witness carries `binding: (authority, seed)`,
/// so the circuit derives `AccountId::for_private_pda(authority, seed, npk, vpk)` and
/// treats exactly that address as the witness's own.
#[test]
fn private_pda_witness_binding_succeeds() {
    let keys = test_private_account_keys_1();
    let seed = PdaSeed::new([42; 32]);

    let account_id = keys.clone().pda(scripted_id(), seed).account_id();

    let (output, _proof) = execute_and_prove(
        ProvingInput {
            private_witnesses: vec![init_pda_witness(&keys, (scripted_id(), seed))],
            ..proving_input(root(
                Actor::new(account_id, scripted_id()),
                &Script::default(),
            ))
        },
        &Simulation::default(),
        &synthetic_program(crate::test_methods::scripted()),
        |_| SenderPresentation::Canonical,
        |_, _| false,
        no_seal,
    )
    .expect("witness-bound private PDA should succeed");

    assert_eq!(output.execution.private_actions.len(), 1);
    assert!(output.execution.boundary.is_empty());
}

#[test]
fn private_pda_npk_mismatch_fails() {
    let keys_a = test_private_account_keys_1();
    let keys_b = test_private_account_keys_2();
    let seed = PdaSeed::new([42; 32]);

    let account_id = keys_a.pda(scripted_id(), seed).account_id();

    let result = execute_and_prove(
        ProvingInput {
            private_witnesses: vec![init_pda_witness(&keys_b, (scripted_id(), seed))],
            ..proving_input(root(
                Actor::new(account_id, scripted_id()),
                &Script::default(),
            ))
        },
        &Simulation::default(),
        &synthetic_program(crate::test_methods::scripted()),
        |_| SenderPresentation::Canonical,
        |_, _| false,
        no_seal,
    );

    assert!(matches!(
        execution_error(result),
        ExecutionError::UndeclaredActor { actor } if actor.account_id == account_id
    ));
}

// The delegated PDA's actor under `program`.
fn delegated_pda(program: AccountId) -> Actor {
    let keys = test_private_account_keys_1();
    Actor::new(
        keys.pda(scripted_id(), DELEGATED_SEED).account_id(),
        program,
    )
}

// The PDA's `scripted` actor is the root.
fn prove_delegation(script: &Script) -> Result<(PrivacyPreservingCircuitOutput, Proof), LeeError> {
    execute_and_prove(
        ProvingInput {
            private_witnesses: vec![init_pda_witness(
                &test_private_account_keys_1(),
                (scripted_id(), DELEGATED_SEED),
            )],
            ..proving_input(root(delegated_pda(scripted_id()), script))
        },
        &Simulation::default(),
        &scripted_programs(),
        |_| SenderPresentation::Canonical,
        |_, _| false,
        no_seal,
    )
}

/// Happy path for the caller-seeds authorization of a private PDA. The delegator sends to the
/// PDA's callee actor with the account's own seed in `SyncMessage.pda_seeds`. In the callee's
/// transition, the actor's authorization is established via the private derivation
/// `AccountId::for_private_pda(delegator, seed, npk) == actor.account_id`.
#[test]
fn caller_pda_seeds_authorize_private_pda_for_callee() {
    let (output, _proof) = prove_delegation(&Script::default().send(
        SyncMessage::new(delegated_pda(TWIN), &authorized()).with_pda_seeds(vec![DELEGATED_SEED]),
    ))
    .expect("caller-seeds authorization of private PDA should succeed");

    assert_eq!(output.execution.private_actions.len(), 1);
}

/// The delegator sends a different seed than the one the account was derived under. In the
/// callee's transition, neither public nor private caller-seeds authorization matches, so the PDA
/// stays unauthorized and the callee's own guest rejects it.
#[test]
fn caller_pda_seeds_with_wrong_seed_rejects_private_pda_for_callee() {
    let wrong_delegated_seed = PdaSeed::new([88; 32]);

    let result = prove_delegation(
        &Script::default().send(
            SyncMessage::new(delegated_pda(TWIN), &authorized())
                .with_pda_seeds(vec![wrong_delegated_seed]),
        ),
    );

    assert!(matches!(result, Err(LeeError::ProgramExecutionFailed(_))));
}

fn prove_public_outputs(
    script: &Script,
    public_actors: Vec<Actor>,
    signers: HashSet<AccountId>,
) -> (PrivacyPreservingCircuitOutput, Proof) {
    let keys = test_private_account_keys_1();
    // Assumes each public output delivers nothing back, without running it.
    execute_and_prove_with_cross_messages(
        ProvingInput {
            public_context: PublicExecutionContext::new(
                signed_by(public_actors, signers.clone()),
                signers,
            ),
            private_witnesses: vec![keys.init_witness()],
            ..proving_input(root(Actor::new(keys.account_id(), scripted_id()), script))
        },
        vec![Vec::new(); script.response.sync_messages.len()],
        &scripted_programs(),
        |_| SenderPresentation::Canonical,
        |_, _| false,
        no_seal,
    )
    .unwrap()
}

#[test]
fn a_delegated_public_pda_is_authorized_at_settlement_but_not_exported_as_a_grant() {
    let account_id = AccountId::for_public_pda(&scripted_id(), &DELEGATED_SEED);
    let callee = Actor::new(account_id, TWIN);

    let (output, proof) = prove_public_outputs(
        &Script::default()
            .send(SyncMessage::new(callee, &authorized()).with_pda_seeds(vec![DELEGATED_SEED])),
        vec![callee],
        HashSet::new(),
    );

    // The statement carries the seed, not a grant: a seed grant is not a signer-backed claim, so
    // settlement re-derives it.
    let [
        BoundaryStep::PrivateToPublic(delegated),
        BoundaryStep::EndPublicSubtree,
    ] = output.execution.boundary.as_slice()
    else {
        panic!("the statement makes exactly one public call");
    };
    assert_eq!(delegated.envelope.to, callee);
    assert!(delegated.grants.is_empty());
    assert_eq!(delegated.pda_seeds, BTreeSet::from([DELEGATED_SEED]));

    V03State::new()
        .with_test_programs()
        .transition_from_privacy_preserving_transaction(
            &private_tx((output, proof), vec![], &[]),
            1,
            0,
        )
        .expect("the seed must authorize the public PDA at settlement");
}

#[test]
fn a_wrong_seed_leaves_an_attached_signer_grant_in_force() {
    let signer_keys = test_public_account_keys_1();
    let signer_id = signer_keys.account_id();
    let callee = Actor::new(signer_id, TWIN);
    let wrong_seed = PdaSeed::new([88; 32]);

    let proven = prove_public_outputs(
        &Script::default().send(
            SyncMessage::new(callee, &authorized())
                .with_pda_seeds(vec![wrong_seed])
                .with_grants([callee]),
        ),
        vec![callee],
        [signer_id].into(),
    );

    V03State::new()
        .with_test_programs()
        .transition_from_privacy_preserving_transaction(
            &private_tx(proven, vec![Nonce(0)], &[&signer_keys]),
            1,
            0,
        )
        .expect("an unmatched seed must leave the attached grant in force");
}

#[test]
fn a_public_pda_seed_from_a_private_transition_does_not_extend_to_a_sibling_output() {
    let account_id = AccountId::for_public_pda(&scripted_id(), &DELEGATED_SEED);
    let callee = Actor::new(account_id, TWIN);

    let proven = prove_public_outputs(
        &Script::default()
            .send(SyncMessage::new(callee, &authorized()).with_pda_seeds(vec![DELEGATED_SEED]))
            .send_sync(callee, &authorized()),
        vec![callee],
        HashSet::new(),
    );

    let result = V03State::new()
        .with_test_programs()
        .transition_from_privacy_preserving_transaction(&private_tx(proven, vec![], &[]), 1, 0);

    assert!(
        matches!(result, Err(LeeError::ProgramExecutionFailed(_))),
        "a sibling output handed the public PDA but no pda_seeds must not see it as authorized, \
         but got: {result:?}"
    );
}

/// Exploit-scenario pin. A single `(program_id, seed)` pair can derive a family of
/// `AccountId`s, one public PDA and one private PDA per distinct npk. Without the tx-wide
/// family-binding check, one transaction could bind `PDA_alice` (`alice_npk`) and
/// `PDA_bob` (`bob_npk`) under the same seed, and a later send could delegate both
/// to a callee via `pda_seeds: [S]` and mix balances across them. The binding check rejects
/// the setup here: after the first witness binding records `(program, seed) → PDA_alice`, the
/// second tries to record `(program, seed) → PDA_bob` and fails.
#[test]
fn two_private_pdas_bound_under_same_seed_are_rejected() {
    let program_id = scripted_id();
    let keys_a = test_private_account_keys_1();
    let keys_b = test_private_account_keys_2();
    let seed = PdaSeed::new([55; 32]);

    let account_a = keys_a.clone().pda(program_id, seed).account_id();
    let account_b = keys_b.clone().pda(program_id, seed).account_id();

    let result = execute_and_prove(
        ProvingInput {
            private_witnesses: vec![
                init_pda_witness(&keys_a, (program_id, seed)),
                init_pda_witness(&keys_b, (program_id, seed)),
            ],
            ..proving_input(root(Actor::new(account_a, program_id), &Script::default()))
        },
        &Simulation::default(),
        &synthetic_program(crate::test_methods::scripted()),
        |_| SenderPresentation::Canonical,
        |_, _| false,
        no_seal,
    );

    assert!(matches!(
        execution_error(result),
        ExecutionError::FamilyBindingConflict { existing, account_id }
            if existing == account_a && account_id == account_b
    ));
}

#[test]
fn private_accounts_can_only_be_initialized_once() {
    let sender_keys = test_private_account_keys_1();
    let sender_nonce = Nonce(0xdead_beef);

    let sender_private_account = Account {
        nonce: sender_nonce,
        ..Account::funded(100)
    };
    let recipient_keys = test_private_account_keys_2();

    let mut state = V03State::new().with_private_account(&sender_keys, &sender_private_account);

    let balance_to_move = 37;
    let balance_to_move_2 = 30;

    let tx = private_balance_transfer_for_tests(
        &sender_keys,
        &sender_private_account,
        &recipient_keys,
        balance_to_move,
        &state,
    );

    state
        .transition_from_privacy_preserving_transaction(&tx, 1, 0)
        .unwrap();

    let sender_private_account = Account {
        nonce: sender_nonce,
        ..Account::funded(100)
    };

    let tx = private_balance_transfer_for_tests(
        &sender_keys,
        &sender_private_account,
        &recipient_keys,
        balance_to_move_2,
        &state,
    );

    let result = state.transition_from_privacy_preserving_transaction(&tx, 1, 0);

    assert!(matches!(result, Err(LeeError::InvalidInput(_))));
    let LeeError::InvalidInput(error_message) = result.err().unwrap() else {
        panic!("Incorrect message error");
    };
    let expected_error_message = "Nullifier already seen".to_owned();
    assert_eq!(error_message, expected_error_message);
}

#[test]
fn circuit_should_fail_if_there_are_repeated_ids() {
    let sender_keys = test_private_account_keys_1();
    let sender_id = sender_keys.account_id();
    let witness = sender_keys.update_witness(Account::funded(100), (1, vec![]));

    let result = execute_and_prove(
        ProvingInput {
            private_witnesses: vec![witness.clone(), witness],
            ..proving_input(root(Actor::native_balance(sender_id), &Script::default()))
        },
        &Simulation::default(),
        &synthetic_program(crate::test_methods::scripted()),
        |_| SenderPresentation::Canonical,
        |_, _| false,
        no_seal,
    );

    assert!(matches!(
        execution_error(result),
        ExecutionError::DuplicateWitness { account_id } if account_id == sender_id
    ));
}

fn prove_scripted_init(keys: &TestPrivateAccount, script: &Script) -> PrivacyPreservingTransaction {
    prove_scripted_at(keys.account_id(), keys.init_witness(), script)
}

// Proves `script` run by the scripted program at `to`, an address of `witness`'s account.
fn prove_scripted_at(
    to: AccountId,
    witness: PrivateWitness,
    script: &Script,
) -> PrivacyPreservingTransaction {
    let to = Actor::new(to, scripted_id());
    let proven = execute_and_prove(
        ProvingInput {
            private_witnesses: vec![witness],
            ..proving_input(root(to, script))
        },
        &Simulation::default(),
        &synthetic_program(crate::test_methods::scripted()),
        |_| SenderPresentation::Canonical,
        |_, _| false,
        no_seal,
    )
    .unwrap();
    private_tx(proven, vec![], &[])
}

#[test]
fn an_account_initializes_once_even_emptied_and_addressed_through_an_alias() {
    let mut state = V03State::new().with_programs([crate::test_methods::scripted()]);
    let keys = test_private_account_keys_1();
    let account_id = keys.account_id();
    state
        .transition_from_privacy_preserving_transaction(
            &prove_scripted_init(&keys, &Script::write(vec![7; 4])),
            1,
            0,
        )
        .unwrap();
    let written = Account {
        nonce: Nonce::default().private_account_nonce_increment(&keys.nsk()),
        ..Account::default().with_actor_state(scripted_id(), vec![7; 4].into())
    };
    let membership_proof = state
        .get_proof_for_commitment(&Commitment::new(&account_id, &written))
        .unwrap();
    state
        .transition_from_privacy_preserving_transaction(
            &prove_scripted_at(
                account_id,
                keys.update_witness(written, membership_proof),
                &Script::write(Vec::new()),
            ),
            2,
            0,
        )
        .unwrap();

    let before = state.clone();

    assert!(matches!(
        state.transition_from_privacy_preserving_transaction(
            &prove_scripted_at(
                account_id.blinded(&[6; 32]),
                PrivateWitness {
                    address_openings: BTreeSet::from([[6; 32]]),
                    ..keys.init_witness()
                },
                &Script::default(),
            ),
            3,
            0,
        ),
        Err(LeeError::InvalidInput(message)) if message == "Nullifier already seen"
    ));
    assert_eq!(state, before);
}

#[test]
fn a_witness_under_another_key_never_reaches_the_account() {
    let keys = test_private_account_keys_1();
    let account_id = keys.account_id();
    let under_another_key = PrivateWitness {
        vpk: keys.vpk(),
        ..test_private_account_keys_2().init_witness()
    };
    assert_ne!(under_another_key.account_id(), account_id);

    let result = execute_and_prove(
        ProvingInput {
            private_witnesses: vec![under_another_key],
            ..proving_input(root(
                Actor::new(account_id, scripted_id()),
                &Script::default(),
            ))
        },
        &Simulation::default(),
        &synthetic_program(crate::test_methods::scripted()),
        |_| SenderPresentation::Canonical,
        |_, _| false,
        no_seal,
    );

    assert!(matches!(
        execution_error(result),
        ExecutionError::UndeclaredActor { actor } if actor.account_id == account_id
    ));
}

#[test]
fn an_update_from_a_predecessor_never_committed_is_refused() {
    let mut state = V03State::new().with_programs([crate::test_methods::scripted()]);
    let keys = test_private_account_keys_1();
    let account_id = keys.account_id();
    state
        .transition_from_privacy_preserving_transaction(
            &prove_scripted_init(&keys, &Script::write(vec![7; 4])),
            1,
            0,
        )
        .unwrap();
    let written = Account {
        nonce: Nonce::default().private_account_nonce_increment(&keys.nsk()),
        ..Account::default().with_actor_state(scripted_id(), vec![7; 4].into())
    };
    let membership_proof = state
        .get_proof_for_commitment(&Commitment::new(&account_id, &written))
        .unwrap();
    let fabricated = Account::funded(1_000).with_actor_state(scripted_id(), vec![7; 4].into());
    let before = state.clone();

    let result = state.transition_from_privacy_preserving_transaction(
        &prove_scripted_at(
            account_id,
            keys.update_witness(fabricated, membership_proof),
            &Script::default(),
        ),
        2,
        0,
    );

    assert!(matches!(
        result,
        Err(LeeError::InvalidInput(message)) if message == "Unrecognized commitment set digest"
    ));
    assert_eq!(state, before);
}

#[test]
fn two_private_pda_family_members_receive_and_spend() {
    let funder_keys = test_public_account_keys_1();
    let alice_keys = test_private_account_keys_1();
    let bob_keys = test_private_account_keys_2();

    let proxy_id = scripted_id();
    let seed = PdaSeed::new([42; 32]);
    let amount: u128 = 100;

    let funder_id = funder_keys.account_id();
    let funder = Actor::native_balance(funder_id);
    let alice_pda_id = alice_keys.clone().pda(proxy_id, seed).account_id();
    let bob_pda_id = bob_keys.clone().pda(proxy_id, seed).account_id();
    let recipient_id = test_public_account_keys_2().account_id();
    let recipient = Actor::native_balance(recipient_id);
    let recipient_signing_key = test_public_account_keys_2();

    let mut state = V03State::new()
        .with_public_account_balances([(funder_id, 500)])
        .with_programs([crate::test_methods::scripted()]);

    let alice_pda_account = Account {
        nonce: Nonce::default().private_account_nonce_increment(&alice_keys.nsk()),
        ..Account::funded(amount)
    };
    let bob_pda_account = Account {
        nonce: Nonce::default().private_account_nonce_increment(&bob_keys.nsk()),
        ..Account::funded(amount)
    };

    // A shielding native transfer from `from` into the private PDA.
    let shield = |from: Actor, witness: PrivateWitness, pda_id: AccountId| {
        execute_and_prove(
            ProvingInput {
                public_context: PublicExecutionContext::new(
                    signed_by(vec![from], [from.account_id]),
                    [from.account_id],
                ),
                private_witnesses: vec![witness],
                ..proving_input(root(from, &transfer(pda_id, amount)))
            },
            &Simulation {
                public_actor_states: [(from, encode_balance(amount))].into(),
                admitted_accounts: None,
            },
            &ProgramCatalog::default(),
            |_| SenderPresentation::Canonical,
            |_, _| true,
            no_seal,
        )
        .unwrap()
    };
    // The proxy spends the private PDA's native balance by its seed, into the public recipient.
    let spend = |witness: PrivateWitness, pda_id: AccountId, signers: HashSet<AccountId>| {
        execute_and_prove(
            ProvingInput {
                public_context: PublicExecutionContext::new(
                    signed_by(vec![recipient], signers.clone()),
                    signers,
                ),
                private_witnesses: vec![witness],
                ..proving_input(root(
                    Actor::new(pda_id, proxy_id),
                    &Script::default().send(
                        SyncMessage::new(
                            Actor::native_balance(pda_id),
                            &transfer(recipient.account_id, amount),
                        )
                        .with_pda_seeds(vec![seed]),
                    ),
                ))
            },
            &Simulation::default(),
            &synthetic_program(crate::test_methods::scripted()),
            |_| SenderPresentation::Canonical,
            |_, _| false,
            no_seal,
        )
        .unwrap()
    };
    // Fund Alice's PDA via a plain native transfer directly.
    let proven = shield(
        funder,
        init_pda_witness(&alice_keys, (proxy_id, seed)),
        alice_pda_id,
    );
    state
        .transition_from_privacy_preserving_transaction(
            &private_tx(proven, vec![Nonce(0)], &[&funder_keys]),
            1,
            0,
        )
        .unwrap();

    // Fund Bob's, the family's member under his keys, the same way.
    let proven = shield(
        funder,
        init_pda_witness(&bob_keys, (proxy_id, seed)),
        bob_pda_id,
    );
    state
        .transition_from_privacy_preserving_transaction(
            &private_tx(proven, vec![Nonce(1)], &[&funder_keys]),
            2,
            0,
        )
        .unwrap();

    let alice_commitment = Commitment::new(&alice_pda_id, &alice_pda_account);
    let bob_commitment = Commitment::new(&bob_pda_id, &bob_pda_account);

    assert!(state.get_proof_for_commitment(&alice_commitment).is_some());
    assert!(state.get_proof_for_commitment(&bob_commitment).is_some());

    // Alice spends her PDA into the public recipient.
    let proven = spend(
        update_pda_witness(
            &alice_keys,
            (proxy_id, seed),
            alice_pda_account,
            state
                .get_proof_for_commitment(&alice_commitment)
                .expect("Alice's PDA must be in state"),
        ),
        alice_pda_id,
        [recipient_id].into(),
    );
    state
        .transition_from_privacy_preserving_transaction(
            &private_tx(proven, vec![Nonce(0)], &[&recipient_signing_key]),
            3,
            0,
        )
        .unwrap();

    // Bob spends his into the same public recipient.
    let proven = spend(
        update_pda_witness(
            &bob_keys,
            (proxy_id, seed),
            bob_pda_account.clone(),
            state
                .get_proof_for_commitment(&bob_commitment)
                .expect("Bob's PDA must be in state"),
        ),
        bob_pda_id,
        HashSet::new(),
    );
    state
        .transition_from_privacy_preserving_transaction(&private_tx(proven, vec![], &[]), 4, 0)
        .unwrap();

    assert_eq!(
        state.get_account_by_id(recipient_id).data.native_balance(),
        Ok(2 * amount)
    );

    // Re-fund Bob's PDA from the recipient via a native transfer using a private-PDA update.
    let bob_pda_account_after_spend = Account {
        nonce: bob_pda_account
            .nonce
            .private_account_nonce_increment(&bob_keys.nsk()),
        ..Account::funded(0)
    };
    let bob_commitment_after_spend = Commitment::new(&bob_pda_id, &bob_pda_account_after_spend);
    let proven = shield(
        recipient,
        update_pda_witness(
            &bob_keys,
            (proxy_id, seed),
            bob_pda_account_after_spend,
            state
                .get_proof_for_commitment(&bob_commitment_after_spend)
                .expect("Bob's PDA after its spend must be in state"),
        ),
        bob_pda_id,
    );
    state
        .transition_from_privacy_preserving_transaction(
            &private_tx(
                proven,
                vec![state.get_account_by_id(recipient_id).nonce],
                &[&recipient_signing_key],
            ),
            5,
            0,
        )
        .unwrap();

    assert_eq!(
        state.get_account_by_id(recipient_id).data.native_balance(),
        Ok(amount)
    );
}

/// Unauthorized balance decrease is refused.
#[test]
fn a_private_balance_decrease_without_the_credential_is_refused_when_proving() {
    let sender_keys = test_private_account_keys_1();
    let recipient_keys = test_private_account_keys_2();
    let sender_account = Account::funded(100);
    let state = V03State::new().with_private_account(&sender_keys, &sender_account);
    let sender_id = sender_keys.account_id();
    let recipient_id = recipient_keys.account_id();
    let membership_proof = state
        .get_proof_for_commitment(&Commitment::new(&sender_id, &sender_account))
        .expect("sender's commitment must be in state");

    let result = execute_and_prove(
        ProvingInput {
            private_witnesses: vec![
                sender_keys.nullifying_update_witness(sender_account, membership_proof),
                recipient_keys.nullifying_init_witness(),
            ],
            ..proving_input(root(
                Actor::native_balance(sender_id),
                &transfer(recipient_id, 10),
            ))
        },
        &Simulation::default(),
        &ProgramCatalog::default(),
        |_| SenderPresentation::Canonical,
        |_, _| false,
        no_seal,
    );

    assert!(matches!(
        result,
        Err(LeeError::InvalidProgramBehavior(
            InvalidProgramBehaviorError::NativeTransferFailed(
                TransferError::UnauthorizedSender { account_id }
            )
        )) if account_id == sender_id
    ));
}

#[test]
fn a_forged_echo_is_caught_before_proving() {
    let program_id = AccountId::for_test_program(crate::test_methods::forges_echo().id());
    let keys = test_private_account_keys_1();

    for field in [
        ForgeField::Receiver,
        ForgeField::Sender,
        ForgeField::Grants,
        ForgeField::PreState,
        ForgeField::Message,
    ] {
        let result = execute_and_prove(
            ProvingInput {
                private_witnesses: vec![keys.init_witness()],
                ..proving_input(root(Actor::new(keys.account_id(), program_id), &field))
            },
            &Simulation::default(),
            &synthetic_program(crate::test_methods::forges_echo()),
            |_| SenderPresentation::Canonical,
            |_, _| false,
            no_seal,
        );

        assert!(matches!(
            execution_error(result),
            ExecutionError::TransitionInputMismatch {
                program_account_id,
                ..
            } if program_account_id == program_id
        ));
    }
}

/// A program never deployed anywhere, dispatched as a shadow program instead — its identity is
/// established fresh, in this one proof, from its elf supplied as a witness. Confirms the
/// shadow-resolved dispatch address flows into the same private-PDA mechanics every other
/// program uses, and that it never appears in the circuit's `program_image_claims` output.
#[test]
fn shadow_program_claims_a_private_pda_it_legitimately_owns() {
    let keys = test_private_account_keys_1();
    let seed = PdaSeed::new([42; 32]);

    let (shadow_id, programs) = shadow_scripted();

    let account_id = keys.clone().pda(shadow_id, seed).account_id();

    let result = execute_and_prove(
        ProvingInput {
            private_witnesses: vec![init_pda_witness(&keys, (shadow_id, seed))],
            ..proving_input(root(Actor::new(account_id, shadow_id), &Script::default()))
        },
        &Simulation::default(),
        &programs,
        |_| SenderPresentation::Canonical,
        |_, _| false,
        no_seal,
    );

    let (output, _proof) = result.expect("shadow program's private PDA claim should succeed");
    assert_eq!(output.execution.private_actions.len(), 1);
    assert!(output.execution.boundary.is_empty());
    assert!(
        output.execution.program_image_claims.is_empty(),
        "a shadow program must never appear in the circuit's program_image_claims output"
    );
}

/// Same shape as `shadow_program_claims_a_private_pda_it_legitimately_owns`, but for a
/// standalone `Regular` private account instead of a program-derived PDA — `Regular` addresses
/// never depend on the calling program's identity, so this exercises a disjoint code path. Lets
/// a future regression narrow down to the PDA-binding check vs. shadow-identity resolution.
#[test]
fn shadow_program_claims_a_regular_private_account_it_legitimately_owns() {
    let keys = test_private_account_keys_1();

    let account_id = keys.account_id();
    let (shadow_id, programs) = shadow_scripted();

    let result = execute_and_prove(
        ProvingInput {
            private_witnesses: vec![keys.init_witness()],
            ..proving_input(root(Actor::new(account_id, shadow_id), &Script::default()))
        },
        &Simulation::default(),
        &programs,
        |_| SenderPresentation::Canonical,
        |_, _| false,
        no_seal,
    );

    let (output, _proof) =
        result.expect("shadow program's regular private account claim should succeed");
    assert_eq!(output.execution.private_actions.len(), 1);
    assert!(output.execution.boundary.is_empty());
    assert!(
        output.execution.program_image_claims.is_empty(),
        "a shadow program must never appear in the circuit's program_image_claims output"
    );
}

/// A shadow program is never deployed, so settlement cannot run it on a public account.
#[test]
fn a_shadow_programs_public_effect_is_refused_at_settlement() {
    let (shadow_id, programs) = shadow_scripted();
    let public = Actor::new(AccountId::new([7; 32]), shadow_id);
    // A private transaction must nullify or commit something.
    let keys = test_private_account_keys_1();

    let (output, proof) = execute_and_prove(
        ProvingInput {
            public_context: PublicExecutionContext::new(signed_by(vec![public], []), []),
            private_witnesses: vec![keys.init_witness()],
            ..proving_input(root(public, &Script::write(vec![7; 4])))
        },
        &Simulation::default(),
        &programs,
        |_| SenderPresentation::Canonical,
        |_, _| false,
        no_seal,
    )
    .unwrap();
    assert!(
        output.execution.program_image_claims.is_empty(),
        "a shadow program must never appear in the circuit's program_image_claims output"
    );

    let tx = private_tx((output, proof), vec![], &[]);

    let result = V03State::new()
        .with_empty_public_accounts([public.account_id])
        .transition_from_privacy_preserving_transaction(&tx, 1, 0);
    assert!(
        matches!(result, Err(LeeError::UnknownProgram { at_root: true })),
        "expected the shadow program to be unknown at settlement, got {result:?}"
    );
}

fn deploy_immutable_header(state: &mut V03State) -> (AccountId, ProgramHeader) {
    let program = crate::test_methods::scripted();
    let segment_account_ids = force_insert_segment_chain(state, program.elf(), 0x04);

    let header_key = TestSigner::new(0x11);
    let header_account_id = header_key.account_id();
    let header = Actor::new(header_account_id, PROGRAM_LOADER_ACCOUNT_ID);
    let create_tx = public_tx(
        header,
        vec![header],
        vec![Nonce(0)],
        &LoaderMessage::CreateHeader {
            first_segment: segment_account_ids[0],
            immutable: true,
        },
        &[&header_key],
    );
    state
        .transition_from_public_transaction(&create_tx, 1, 0)
        .expect("deploying the immutable header should succeed");

    (
        header_account_id,
        ProgramHeader {
            image_id: program.id(),
            program_first_segment: segment_account_ids[0],
            immutable: true,
        },
    )
}

fn prove_undisclosed(
    header_account_id: AccountId,
    program_header: ProgramHeader,
    membership_proof: MembershipProof,
) -> PrivacyPreservingTransaction {
    let keys = test_private_account_keys_1();
    let seed = PdaSeed::new([42; 32]);
    let account_id = keys.clone().pda(header_account_id, seed).account_id();
    let programs = ProgramCatalog::from([(header_account_id, crate::test_methods::scripted())])
        .with_undisclosed(header_account_id, program_header, membership_proof);

    let proven = execute_and_prove(
        ProvingInput {
            private_witnesses: vec![init_pda_witness(&keys, (header_account_id, seed))],
            ..proving_input(root(
                Actor::new(account_id, header_account_id),
                &Script::default(),
            ))
        },
        &Simulation::default(),
        &programs,
        |_| SenderPresentation::Canonical,
        |_, _| false,
        no_seal,
    )
    .expect("the circuit has no live chain state to check the proof against, so proving succeeds");
    private_tx(proven, vec![], &[])
}

/// Deploys a program with an immutable header (landing the private mirror commitment via
/// `CreateHeader`), then references it in a privacy-preserving transaction through a
/// `ProgramImageClaim::Undisclosed` claim instead of a `Disclosed` one. The circuit checks the
/// supplied membership proof against the real commitment itself, so the transaction succeeds
/// without the sequencer ever doing a public lookup for this program.
#[test]
fn private_claim_matching_a_real_commitment_passes_verification() {
    let mut state = V03State::new();
    let (header_account_id, program_header) = deploy_immutable_header(&mut state);

    let membership_proof = state
        .get_proof_for_commitment(&immutable_mirror_commitment(
            header_account_id,
            &program_header,
        ))
        .expect("the header's immutable mirror commitment should be in private state");
    let tx = prove_undisclosed(header_account_id, program_header, membership_proof);

    state
        .transition_from_privacy_preserving_transaction(&tx, 2, 0)
        .expect("the sequencer should verify the Private claim against the real commitment");
}

/// Same shape as `private_claim_matching_a_real_commitment_passes_verification`, but the header
/// was never actually deployed, so there's no real membership proof to supply — a fabricated one
/// is used instead. Proving still succeeds, since the circuit has no live chain state to check
/// against; the fabricated proof's implied root just won't be one the tree has ever actually had.
#[test]
fn private_claim_with_no_matching_commitment_is_rejected() {
    let mut state = V03State::new();

    let header_account_id = AccountId::new([0x22; 32]);
    let program_header = ProgramHeader {
        image_id: crate::test_methods::scripted().id(),
        program_first_segment: AccountId::new([1; 32]),
        immutable: true,
    };

    let fabricated_membership_proof = (0, vec![[0xab; 32]; 4]);
    let tx = prove_undisclosed(
        header_account_id,
        program_header,
        fabricated_membership_proof,
    );

    let err = state
        .transition_from_privacy_preserving_transaction(&tx, 1, 0)
        .expect_err("a Private claim with a fabricated membership proof must be rejected");
    assert!(
        err.to_string()
            .contains("Unrecognized commitment set digest"),
        "rejection should cite the unrecognized root, got: {err}"
    );
}

#[test]
fn a_disclosed_image_claim_must_name_its_accounts_live_image() {
    let mut state = V03State::new().with_programs([crate::test_methods::scripted()]);
    let tx = prove_scripted_init(&test_private_account_keys_1(), &Script::default());
    let mut altered = tx.clone();
    let [ProgramImageClaim::Disclosed { image_id, .. }] = altered
        .message
        .execution
        .program_image_claims
        .as_mut_slice()
    else {
        panic!("the private part runs one program, at its own address");
    };
    image_id[0] ^= 1;

    assert!(matches!(
        state.transition_from_privacy_preserving_transaction(&altered, 1, 0),
        Err(LeeError::InvalidPrivacyPreservingProof)
    ));
    state
        .transition_from_privacy_preserving_transaction(&tx, 1, 0)
        .unwrap();
}

#[test]
fn a_proof_binds_its_messages_context() {
    let mut state = V03State::new().with_programs([crate::test_methods::scripted()]);
    let mut tx = prove_scripted_init(&test_private_account_keys_1(), &Script::default());
    tx.message.public_context.actors.insert(
        Actor::native_balance(AccountId::new([1; 32])),
        Authority::None,
    );

    assert!(matches!(
        state.transition_from_privacy_preserving_transaction(&tx, 1, 0),
        Err(LeeError::InvalidPrivacyPreservingProof)
    ));
}
