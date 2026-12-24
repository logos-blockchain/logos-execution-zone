//! A manual rotation end to end: the signature guest proven privately, its `SetKey` crossing to
//! public execution, the native handler, and the applied state.

#![cfg(feature = "artifacts")]

use std::collections::BTreeMap;

use lee::{
    Account, AccountId, PrivacyPreservingTransaction, PublicAccountEvidence, PublicTransaction,
    V03State,
    error::{InvalidProgramBehaviorError, LeeError},
    privacy_preserving_transaction::{
        Message, WitnessSet,
        circuit::{ProgramCatalog, Simulation},
    },
    public_transaction,
    signature::{
        INITIAL_KEY_TYPE, KeyType, PrivateSigner, PublicAccountSecret, Signer, initial_key,
        key_state, private_key_state, program::SetKeyError,
    },
    test_utils::{
        TestPrivateKeys, TestSigner, execute_and_prove, init_witness, no_seal, private_witness,
        update_witness,
    },
};
use lee_core::{
    AuthorizationSecretKey, Commitment, Nullifier, NullifierWitness, ProvingInput, RegularKey,
    RootCall, SenderPresentation, WitnessKind,
    account::{Actor, ActorState, Nonce},
    execution_state::{Authority, BoundaryStep, PublicExecutionContext, TransactionEntry},
    signing_key::{RotationCount, SignatureState, signature_program_id},
};
use programs::signature_program;
use signature_core::{AccountRotation, Message as SignatureGuestMessage, PrivateAccountRotation};
use test_guest_core::Script;

/// Where the guest runs: the root actor's private account, and how it enters the proof.
enum Root {
    /// An existing private account, whose commitment the proof spends.
    Existing(Account),
    /// A fresh private account, initialized by the proof.
    Fresh,
}

fn private_keys(seed: u8) -> TestPrivateKeys {
    TestPrivateKeys {
        ask: AuthorizationSecretKey([seed; 32]),
        d: [seed.wrapping_add(1); 32],
        z: [seed.wrapping_add(2); 32],
    }
}

fn scripted_id() -> AccountId {
    AccountId::for_test_program(test_programs::scripted().id())
}

/// The signature guest deployed at its address, a scripted program for ordinary transactions,
/// and the root's private account if it exists.
fn state(keys: &TestPrivateKeys, root: &Root) -> V03State {
    let state = V03State::new()
        .with_programs([test_programs::scripted()])
        .with_programs_at([(signature_program_id(), signature_program(), false)]);
    match root {
        Root::Existing(account) => state.with_private_accounts([(
            Commitment::new(&keys.account_id(), account),
            Nullifier::for_account_initialization(&keys.account_id(), &keys.nsk()),
        )]),
        Root::Fresh => state,
    }
}

/// The signature state holding `secret`'s key at `rotation_count`.
fn signature_state(secret: &PublicAccountSecret, rotation_count: RotationCount) -> ActorState {
    SignatureState {
        key: key_state(secret, KeyType::Schnorr, rotation_count),
        rotation_count,
    }
    .encode()
}

/// `secret`'s account at `nonce`, never rotated manually: its rotation count is its nonce.
fn account_at(secret: &PublicAccountSecret, nonce: Nonce) -> Account {
    Account {
        nonce,
        ..Account::default()
    }
    .with_actor_state(
        signature_program_id(),
        signature_state(secret, RotationCount(nonce.0)),
    )
}

struct Proven {
    tx: PrivacyPreservingTransaction,
    root_nullifier: Nullifier,
}

/// Proves `ManualRotation` at the root's signature actor, rotating each account to its key at the
/// given rotation count, with `signers` as the transaction's public signers and `evidence`
/// admitting accounts not yet in state.
fn prove(
    state: &V03State,
    keys: &TestPrivateKeys,
    root: &Root,
    rotations: &[(&PublicAccountSecret, RotationCount)],
    signers: &[(&TestSigner, Nonce)],
    evidence: Vec<PublicAccountEvidence>,
    presentation: SenderPresentation,
) -> Proven {
    let payer = keys.account_id();
    let targets: Vec<Actor> = rotations
        .iter()
        .map(|&(secret, _)| {
            Actor::new(
                lee::signature::public_account_id(secret),
                signature_program_id(),
            )
        })
        .collect();
    let message = SignatureGuestMessage::ManualRotation {
        rotations: rotations
            .iter()
            .map(|&(secret, rotation_count)| AccountRotation {
                secret: *secret.value(),
                account: lee::signature::public_account_id(secret),
                rotation_count,
                next: key_state(secret, KeyType::Schnorr, rotation_count),
            })
            .collect(),
    };
    let (witness, root_nullifier) = match root {
        Root::Existing(account) => {
            let commitment = Commitment::new(&payer, account);
            let proof = state
                .get_proof_for_commitment(&commitment)
                .expect("the root's commitment is in state");
            (
                update_witness(keys, account.clone(), proof),
                Nullifier::for_account_update(&commitment, &keys.nsk()),
            )
        }
        Root::Fresh => (
            init_witness(keys),
            Nullifier::for_account_initialization(&payer, &keys.nsk()),
        ),
    };
    let (output, proof) = execute_and_prove(
        ProvingInput {
            claims: Vec::new(),
            root: TransactionEntry::Sync(RootCall {
                to: Actor::new(payer, signature_program_id()),
                message: borsh::to_vec(&message).unwrap(),
            }),
            public_context: PublicExecutionContext::new(
                lee::test_utils::signed_by(
                    targets.clone(),
                    signers.iter().map(|(signer, _)| signer.account_id()),
                ),
                signers.iter().map(|(signer, _)| signer.account_id()),
            ),
            private_witnesses: vec![witness],
            dummy_inputs: Vec::new(),
            ciphertext_padding: None,
            recoveries: Vec::new(),
            private_promotions: std::collections::BTreeSet::new(),
            fee: None,
        },
        &Simulation {
            public_actor_states: targets
                .iter()
                .filter_map(|&target| {
                    state
                        .get_account_by_id_ref(target.account_id)
                        .map(|account| {
                            (
                                target,
                                account.data.actor_state(target.program_account_id).clone(),
                            )
                        })
                })
                .collect(),
            ..Simulation::default()
        },
        &ProgramCatalog::from([(signature_program_id(), signature_program())]),
        |_| presentation,
        |_, _| false,
        no_seal,
    )
    .unwrap();
    let nonces: BTreeMap<AccountId, Nonce> = signers
        .iter()
        .map(|(signer, nonce)| (signer.account_id(), *nonce))
        .collect();
    let mut message = Message::from_circuit_output(nonces, output);
    message.admission_evidence = evidence;
    let signing: Vec<Signer> = signers
        .iter()
        .map(|(signer, nonce)| signer.signer(*nonce))
        .collect();
    Proven {
        tx: PrivacyPreservingTransaction::new(
            message.clone(),
            WitnessSet::sign(&message, proof, &[0; 32], &signing),
        ),
        root_nullifier,
    }
}

/// A no-op public transaction signed by `signer` at `nonce`.
fn signed_by(signer: Signer, nonce: Nonce) -> PublicTransaction {
    let account = signer.account_id();
    let to = Actor::new(account, scripted_id());
    let message = public_transaction::Message::try_new(
        to,
        [(to, Authority::Signer)],
        BTreeMap::from([(account, nonce)]),
        Script::default(),
    )
    .unwrap();
    let witness = public_transaction::WitnessSet::sign(&message, &[0; 32], &[signer]);
    PublicTransaction::new(message, witness)
}

fn stored_key(state: &V03State, account: AccountId) -> &ActorState {
    state
        .get_account_by_id_ref(account)
        .expect("the account is in state")
        .data
        .actor_state(signature_program_id())
}

fn existing_root() -> (TestPrivateKeys, Root) {
    (private_keys(13), Root::Existing(Account::funded(100)))
}

#[test]
fn manual_rotation_installs_next_without_a_nonce_bump() {
    let (keys, root) = existing_root();
    let secret = PublicAccountSecret::new([21; 32]);
    let account = lee::signature::public_account_id(&secret);
    let mut state = state(&keys, &root);
    state.force_insert_account(account, account_at(&secret, Nonce(3)));

    let proven = prove(
        &state,
        &keys,
        &root,
        &[(&secret, RotationCount(4))],
        &[],
        Vec::new(),
        SenderPresentation::Canonical,
    );
    state
        .transition_from_privacy_preserving_transaction(&proven.tx, 1, 0)
        .unwrap();

    assert_eq!(state.get_account_by_id(account).nonce, Nonce(3));
    assert_eq!(
        stored_key(&state, account),
        &signature_state(&secret, RotationCount(4))
    );
    assert!(state.is_spent(&proven.root_nullifier));
}

#[test]
fn the_next_transaction_signs_with_the_manually_rotated_key() {
    let (keys, root) = existing_root();
    let secret = PublicAccountSecret::new([22; 32]);
    let account = lee::signature::public_account_id(&secret);
    let mut state = state(&keys, &root);
    state.force_insert_account(account, account_at(&secret, Nonce(3)));
    let proven = prove(
        &state,
        &keys,
        &root,
        &[(&secret, RotationCount(4))],
        &[],
        Vec::new(),
        SenderPresentation::Canonical,
    );
    state
        .transition_from_privacy_preserving_transaction(&proven.tx, 1, 0)
        .unwrap();
    assert_eq!(
        stored_key(&state, account),
        &signature_state(&secret, RotationCount(4))
    );

    // Signed at nonce 3 with the key at rotation count 4, rotating to the key at count 5.
    let signer = Signer::new(
        &secret,
        RotationCount(4),
        KeyType::Schnorr,
        KeyType::Schnorr,
    );
    state
        .transition_from_public_transaction(&signed_by(signer, Nonce(3)), 2, 0)
        .expect("the manually rotated key signs");
    assert_eq!(state.get_account_by_id(account).nonce, Nonce(4));
    assert_eq!(
        stored_key(&state, account),
        &signature_state(&secret, RotationCount(5))
    );
}

#[test]
fn an_old_key_fails_after_a_manual_rotation() {
    let (keys, root) = existing_root();
    let secret = PublicAccountSecret::new([23; 32]);
    let account = lee::signature::public_account_id(&secret);
    let mut state = state(&keys, &root);
    state.force_insert_account(account, account_at(&secret, Nonce(3)));
    let proven = prove(
        &state,
        &keys,
        &root,
        &[(&secret, RotationCount(4))],
        &[],
        Vec::new(),
        SenderPresentation::Canonical,
    );
    state
        .transition_from_privacy_preserving_transaction(&proven.tx, 1, 0)
        .unwrap();

    let old = Signer::new(
        &secret,
        RotationCount(3),
        KeyType::Schnorr,
        KeyType::Schnorr,
    );
    assert!(
        state
            .transition_from_public_transaction(&signed_by(old, Nonce(3)), 2, 0)
            .is_err()
    );
    assert_eq!(state.get_account_by_id(account).nonce, Nonce(3));
}

#[test]
fn manual_rotation_at_nonce_zero() {
    let (keys, root) = existing_root();
    let secret = PublicAccountSecret::new([24; 32]);
    let account = lee::signature::public_account_id(&secret);
    let mut state = state(&keys, &root);

    let proven = prove(
        &state,
        &keys,
        &root,
        &[(&secret, RotationCount(1))],
        &[],
        vec![PublicAccountEvidence::Key(initial_key(&secret))],
        SenderPresentation::Canonical,
    );
    state
        .transition_from_privacy_preserving_transaction(&proven.tx, 1, 0)
        .unwrap();
    assert_eq!(state.get_account_by_id(account).nonce, Nonce(0));
    assert_eq!(
        stored_key(&state, account),
        &signature_state(&secret, RotationCount(1))
    );

    // The stored key is the current one, so the entry carries no initial-key prefix.
    let signer = Signer::new(
        &secret,
        RotationCount(1),
        KeyType::Schnorr,
        KeyType::Schnorr,
    );
    state
        .transition_from_public_transaction(&signed_by(signer, Nonce(0)), 2, 0)
        .expect("the manually rotated key signs at nonce 0");
    assert_eq!(state.get_account_by_id(account).nonce, Nonce(1));
    assert_eq!(
        stored_key(&state, account),
        &signature_state(&secret, RotationCount(2))
    );
}

#[test]
fn an_unadmitted_account_cannot_be_rotated() {
    let (keys, root) = existing_root();
    let secret = PublicAccountSecret::new([25; 32]);
    let mut state = state(&keys, &root);

    let proven = prove(
        &state,
        &keys,
        &root,
        &[(&secret, RotationCount(1))],
        &[],
        Vec::new(),
        SenderPresentation::Canonical,
    );

    assert!(
        state
            .transition_from_privacy_preserving_transaction(&proven.tx, 1, 0)
            .is_err()
    );
    assert!(
        state
            .get_account_by_id_ref(lee::signature::public_account_id(&secret))
            .is_none()
    );
}

#[test]
fn manual_rotation_batches_two_accounts() {
    let (keys, root) = existing_root();
    let first = PublicAccountSecret::new([26; 32]);
    let second = PublicAccountSecret::new([27; 32]);
    let mut state = state(&keys, &root);
    for secret in [&first, &second] {
        state.force_insert_account(
            lee::signature::public_account_id(secret),
            account_at(secret, Nonce(2)),
        );
    }

    let proven = prove(
        &state,
        &keys,
        &root,
        &[(&first, RotationCount(3)), (&second, RotationCount(3))],
        &[],
        Vec::new(),
        SenderPresentation::Canonical,
    );
    state
        .transition_from_privacy_preserving_transaction(&proven.tx, 1, 0)
        .unwrap();

    for secret in [&first, &second] {
        let account = lee::signature::public_account_id(secret);
        assert_eq!(
            stored_key(&state, account),
            &signature_state(secret, RotationCount(3))
        );
        assert_eq!(state.get_account_by_id(account).nonce, Nonce(2));
    }
    assert!(state.is_spent(&proven.root_nullifier));
}

#[test]
fn a_replayed_manual_rotation_is_refused() {
    let (keys, root) = existing_root();
    let secret = PublicAccountSecret::new([28; 32]);
    let account = lee::signature::public_account_id(&secret);
    let mut state = state(&keys, &root);
    state.force_insert_account(account, account_at(&secret, Nonce(3)));
    let proven = prove(
        &state,
        &keys,
        &root,
        &[(&secret, RotationCount(4))],
        &[],
        Vec::new(),
        SenderPresentation::Canonical,
    );

    state
        .transition_from_privacy_preserving_transaction(&proven.tx, 1, 0)
        .unwrap();
    assert!(
        state
            .transition_from_privacy_preserving_transaction(&proven.tx, 2, 0)
            .is_err()
    );
}

fn assert_stale(error: &LeeError, sent: RotationCount, stored: RotationCount) {
    assert!(
        matches!(
            error,
            LeeError::InvalidProgramBehavior(InvalidProgramBehaviorError::SetKeyFailed(
                SetKeyError::StaleRotationCount { sent: s, stored: t }
            )) if *s == sent && *t == stored
        ),
        "expected a stale rotation count, got {error:?}"
    );
}

/// A manual rotation proven at rotation count 3 loses the race to a signed transaction: the
/// signed one moves the count to 4 first, so the rotation is refused instead of installing a key
/// for a spent count. A rotation at the current count then goes through.
#[test]
fn a_signed_transaction_that_lands_first_refuses_the_manual_rotation() {
    let (keys, root) = existing_root();
    let secret = PublicAccountSecret::new([32; 32]);
    let account = lee::signature::public_account_id(&secret);
    let mut state = state(&keys, &root);
    state.force_insert_account(account, account_at(&secret, Nonce(3)));
    let late = prove(
        &state,
        &keys,
        &root,
        &[(&secret, RotationCount(4))],
        &[],
        Vec::new(),
        SenderPresentation::Canonical,
    );

    let signer = Signer::new(
        &secret,
        RotationCount(3),
        KeyType::Schnorr,
        KeyType::Schnorr,
    );
    state
        .transition_from_public_transaction(&signed_by(signer, Nonce(3)), 1, 0)
        .expect("the signed transaction lands");
    let signed = state.get_account_by_id(account);
    assert_eq!(signed.nonce, Nonce(4));
    assert_eq!(
        stored_key(&state, account),
        &signature_state(&secret, RotationCount(4))
    );

    let error = state
        .transition_from_privacy_preserving_transaction(&late.tx, 2, 0)
        .expect_err("a rotation at a spent count is refused");
    assert_stale(&error, RotationCount(4), RotationCount(4));
    assert_eq!(state.get_account_by_id(account), signed);

    let fresh_keys = private_keys(15);
    let retry = prove(
        &state,
        &fresh_keys,
        &Root::Fresh,
        &[(&secret, RotationCount(5))],
        &[],
        Vec::new(),
        SenderPresentation::Canonical,
    );
    state
        .transition_from_privacy_preserving_transaction(&retry.tx, 3, 0)
        .expect("a rotation at the current count goes through");
    assert_eq!(state.get_account_by_id(account).nonce, Nonce(4));
    assert_eq!(
        stored_key(&state, account),
        &signature_state(&secret, RotationCount(5))
    );
}

/// Two manual rotations proven at the same count, say from two devices: the first installs its
/// key and the second is refused.
#[test]
fn of_two_manual_rotations_at_one_count_only_the_first_lands() {
    let secret = PublicAccountSecret::new([33; 32]);
    let account = lee::signature::public_account_id(&secret);
    let (first_keys, second_keys) = (private_keys(16), private_keys(17));
    let mut state = state(&first_keys, &Root::Fresh);
    state.force_insert_account(account, account_at(&secret, Nonce(3)));
    let [first, second] = [&first_keys, &second_keys].map(|keys| {
        prove(
            &state,
            keys,
            &Root::Fresh,
            &[(&secret, RotationCount(4))],
            &[],
            Vec::new(),
            SenderPresentation::Canonical,
        )
    });

    state
        .transition_from_privacy_preserving_transaction(&first.tx, 1, 0)
        .unwrap();
    let error = state
        .transition_from_privacy_preserving_transaction(&second.tx, 2, 0)
        .expect_err("the second rotation at count 4 is refused");
    assert_stale(&error, RotationCount(4), RotationCount(4));
    assert_eq!(
        stored_key(&state, account),
        &signature_state(&secret, RotationCount(4))
    );
    assert_eq!(state.get_account_by_id(account).nonce, Nonce(3));
}

/// The manual rotation moves the count first, so the account's own signer rotation, which runs
/// last, finds it stale and settlement refuses the transaction.
#[test]
fn a_manual_rotation_of_one_of_its_own_signers_is_refused() {
    let (keys, root) = existing_root();
    let secret = PublicAccountSecret::new([34; 32]);
    // Signs with the Schnorr key `account_at` stores.
    let signer = TestSigner::new(34).rotating_to(KeyType::Schnorr, Nonce(1));
    let account = lee::signature::public_account_id(&secret);
    assert_eq!(signer.account_id(), account);
    let mut state = state(&keys, &root);
    state.force_insert_account(account, account_at(&secret, Nonce(3)));
    let before = state.get_account_by_id(account);

    let proven = prove(
        &state,
        &keys,
        &root,
        &[(&secret, RotationCount(4))],
        &[(&signer, Nonce(3))],
        Vec::new(),
        SenderPresentation::Canonical,
    );
    let error = state
        .transition_from_privacy_preserving_transaction(&proven.tx, 1, 0)
        .expect_err("rotating one of the transaction's own signers is refused");
    assert!(
        matches!(
            &error,
            LeeError::InvalidProgramBehavior(InvalidProgramBehaviorError::SetKeyFailed(
                SetKeyError::StaleRotationCount {
                    sent: RotationCount(4),
                    stored: RotationCount(4)
                }
            ))
        ),
        "expected the signer's rotation to find its count stale, got {error:?}"
    );
    assert_eq!(state.get_account_by_id(account), before);
    assert!(!state.is_spent(&proven.root_nullifier));
}

/// The public-payer mode: a fresh private account runs the guest, and a public signer is the
/// transaction's only other participant. Replay fails on the root's initialization nullifier and
/// on the signer's nonce.
#[test]
fn a_manual_rotation_with_a_fresh_private_root_and_a_public_signer() {
    let keys = private_keys(14);
    let root = Root::Fresh;
    let secret = PublicAccountSecret::new([29; 32]);
    let account = lee::signature::public_account_id(&secret);
    let payer = TestSigner::new(30);
    let mut state = state(&keys, &root);
    state.force_insert_account(account, account_at(&secret, Nonce(3)));
    state.force_insert_account(
        payer.account_id(),
        Account {
            nonce: Nonce(1),
            ..Account::default()
        }
        .with_actor_state(signature_program_id(), payer.signature_state(Nonce(1))),
    );

    let proven = prove(
        &state,
        &keys,
        &root,
        &[(&secret, RotationCount(4))],
        &[(&payer, Nonce(1))],
        Vec::new(),
        SenderPresentation::Blinded([5; 32]),
    );
    state
        .transition_from_privacy_preserving_transaction(&proven.tx, 1, 0)
        .unwrap();

    assert_eq!(
        stored_key(&state, account),
        &signature_state(&secret, RotationCount(4))
    );
    assert_eq!(state.get_account_by_id(account).nonce, Nonce(3));
    assert_eq!(state.get_account_by_id(payer.account_id()).nonce, Nonce(2));
    assert!(state.is_spent(&proven.root_nullifier));
    assert!(
        state
            .transition_from_privacy_preserving_transaction(&proven.tx, 2, 0)
            .is_err()
    );
}

/// The signature actor sees a sender of its own program either way; a blinded presentation keeps
/// the root's private account id out of the transaction.
#[test]
fn the_disclosed_sender_is_the_signature_program() {
    for (presentation, discloses_the_root) in [
        (SenderPresentation::Canonical, true),
        (SenderPresentation::Blinded([5; 32]), false),
    ] {
        let (keys, root) = existing_root();
        let secret = PublicAccountSecret::new([31; 32]);
        let account = lee::signature::public_account_id(&secret);
        let mut state = state(&keys, &root);
        state.force_insert_account(account, account_at(&secret, Nonce(3)));
        let proven = prove(
            &state,
            &keys,
            &root,
            &[(&secret, RotationCount(4))],
            &[],
            Vec::new(),
            presentation,
        );

        let senders: Vec<Actor> = proven
            .tx
            .message
            .execution
            .boundary
            .iter()
            .filter_map(|step| match step {
                BoundaryStep::PrivateToPublic(delivery) => Some(delivery.envelope.from),
                _ => None,
            })
            .collect();
        assert_eq!(senders.len(), 1);
        assert_eq!(senders[0].program_account_id, signature_program_id());
        assert_eq!(
            senders[0].account_id == keys.account_id(),
            discloses_the_root
        );

        state
            .transition_from_privacy_preserving_transaction(&proven.tx, 1, 0)
            .unwrap();
        assert_eq!(
            stored_key(&state, account),
            &signature_state(&secret, RotationCount(4))
        );
    }
}

/// Both private accounts in state at their initialization commitments.
fn private_state(accounts: &[(&TestPrivateKeys, &Account)]) -> V03State {
    V03State::new()
        .with_programs([test_programs::scripted()])
        .with_programs_at([(signature_program_id(), signature_program(), false)])
        .with_private_accounts(accounts.iter().map(|(keys, account)| {
            (
                Commitment::new(&keys.account_id(), account),
                Nullifier::for_account_initialization(&keys.account_id(), &keys.nsk()),
            )
        }))
}

fn membership(
    state: &V03State,
    keys: &TestPrivateKeys,
    account: &Account,
) -> lee_core::MembershipProof {
    state
        .get_proof_for_commitment(&Commitment::new(&keys.account_id(), account))
        .expect("the account's commitment is in state")
}

/// `account` after a spend by `keys` whose signature actor ends at `key` and `rotation_count`.
fn private_after(
    keys: &TestPrivateKeys,
    account: &Account,
    key: lee_core::signing_key::SigningKeyState,
    rotation_count: RotationCount,
) -> Account {
    Account {
        nonce: account.nonce.private_account_nonce_increment(&keys.nsk()),
        ..account.clone()
    }
    .with_actor_state(
        signature_program_id(),
        SignatureState {
            key,
            rotation_count,
        }
        .encode(),
    )
}

fn holds(state: &V03State, keys: &TestPrivateKeys, account: &Account) -> bool {
    state
        .get_proof_for_commitment(&Commitment::new(&keys.account_id(), account))
        .is_some()
}

/// Proves `input` with the signature guest and the scripted program, with no public signers.
fn prove_private(state_input: ProvingInput) -> PrivacyPreservingTransaction {
    let (output, proof) = execute_and_prove(
        state_input,
        &Simulation::default(),
        &ProgramCatalog::from([
            (signature_program_id(), signature_program()),
            (scripted_id(), test_programs::scripted()),
        ]),
        |_| SenderPresentation::Canonical,
        |_, _| false,
        no_seal,
    )
    .unwrap();
    let message = Message::from_circuit_output(BTreeMap::new(), output);
    PrivacyPreservingTransaction::new(
        message.clone(),
        WitnessSet::sign(&message, proof, &[0; 32], &[]),
    )
}

fn private_rotation_input(
    payer_witness: lee_core::PrivateWitness,
    payer: &TestPrivateKeys,
    rotated: Vec<lee_core::PrivateWitness>,
    rotations: Vec<PrivateAccountRotation>,
) -> ProvingInput {
    let mut private_witnesses = vec![payer_witness];
    private_witnesses.extend(rotated);
    ProvingInput {
        claims: Vec::new(),
        root: TransactionEntry::Sync(RootCall {
            to: Actor::new(payer.account_id(), signature_program_id()),
            message: borsh::to_vec(&SignatureGuestMessage::PrivateManualRotation { rotations })
                .unwrap(),
        }),
        public_context: PublicExecutionContext::default(),
        private_witnesses,
        dummy_inputs: Vec::new(),
        ciphertext_padding: None,
        recoveries: Vec::new(),
        private_promotions: std::collections::BTreeSet::new(),
        fee: None,
    }
}

fn rotation_of(keys: &TestPrivateKeys, rotation_count: RotationCount) -> PrivateAccountRotation {
    PrivateAccountRotation {
        ask: keys.ask.0,
        vpk: keys.vpk(),
        account: keys.account_id(),
        rotation_count,
        next: private_key_state(&keys.ask, KeyType::Schnorr, rotation_count),
    }
}

#[test]
fn a_private_manual_rotation_rewrites_the_private_signature_actor() {
    let (payer, payer_account) = (private_keys(13), Account::funded(100));
    let (target, target_account) = (private_keys(31), Account::funded(50));
    let mut state = private_state(&[(&payer, &payer_account), (&target, &target_account)]);

    let target_witness = private_witness(
        &target,
        RegularKey::Nullifying(target.nsk()),
        NullifierWitness::Update {
            account: target_account.clone(),
            membership_proof: membership(&state, &target, &target_account),
        },
    );
    let tx = prove_private(private_rotation_input(
        update_witness(
            &payer,
            payer_account.clone(),
            membership(&state, &payer, &payer_account),
        ),
        &payer,
        vec![target_witness],
        vec![rotation_of(&target, RotationCount(1))],
    ));
    state
        .transition_from_privacy_preserving_transaction(&tx, 1, 0)
        .unwrap();

    let next = private_key_state(&target.ask, KeyType::Schnorr, RotationCount(1));
    assert!(holds(
        &state,
        &target,
        &private_after(&target, &target_account, next, RotationCount(1))
    ));
}

#[test]
fn the_rotated_private_account_signs_with_its_new_key_next() {
    let (payer, payer_account) = (private_keys(13), Account::funded(100));
    let (target, target_account) = (private_keys(31), Account::funded(50));
    let mut state = private_state(&[(&payer, &payer_account), (&target, &target_account)]);
    let target_witness = private_witness(
        &target,
        RegularKey::Nullifying(target.nsk()),
        NullifierWitness::Update {
            account: target_account.clone(),
            membership_proof: membership(&state, &target, &target_account),
        },
    );
    let rotation = prove_private(private_rotation_input(
        update_witness(
            &payer,
            payer_account.clone(),
            membership(&state, &payer, &payer_account),
        ),
        &payer,
        vec![target_witness],
        vec![rotation_of(&target, RotationCount(1))],
    ));
    state
        .transition_from_privacy_preserving_transaction(&rotation, 1, 0)
        .unwrap();
    let rotated = private_after(
        &target,
        &target_account,
        private_key_state(&target.ask, KeyType::Schnorr, RotationCount(1)),
        RotationCount(1),
    );

    // The target authorizes a root call: the guest verifies its signature under the key the
    // rotation wrote, at count 1, and moves it to count 2.
    let mut witness = update_witness(
        &target,
        rotated.clone(),
        membership(&state, &target, &rotated),
    );
    witness.signer_programs = std::collections::BTreeSet::from([scripted_id()]);
    let spend = prove_private(ProvingInput {
        root: TransactionEntry::Sync(RootCall {
            to: Actor::new(target.account_id(), scripted_id()),
            message: borsh::to_vec(&Script::default()).unwrap(),
        }),
        ..private_rotation_input(witness, &target, Vec::new(), Vec::new())
    });
    state
        .transition_from_privacy_preserving_transaction(&spend, 2, 0)
        .unwrap();

    assert!(holds(
        &state,
        &target,
        &private_after(
            &target,
            &rotated,
            private_key_state(&target.ask, INITIAL_KEY_TYPE, RotationCount(2)),
            RotationCount(2),
        )
    ));
}

#[test]
fn a_payer_rotating_itself_must_sign_with_the_new_key() {
    let (payer, payer_account) = (private_keys(13), Account::funded(100));
    let state = private_state(&[(&payer, &payer_account)]);
    let input = || {
        private_rotation_input(
            update_witness(
                &payer,
                payer_account.clone(),
                membership(&state, &payer, &payer_account),
            ),
            &payer,
            Vec::new(),
            vec![rotation_of(&payer, RotationCount(1))],
        )
    };

    // Signed under the key it held before: the `Authorize` entry runs last, after the
    // rotation's `SetKey`, and verifies under the new key.
    let stale = execute_and_prove(
        input(),
        &Simulation::default(),
        &ProgramCatalog::from([(signature_program_id(), signature_program())]),
        |_| SenderPresentation::Canonical,
        |_, _| false,
        no_seal,
    );
    assert!(stale.is_err());

    // Signed under the rotated-in key, the transaction proves and lands at count 2.
    let mut signed = input();
    let signer = PrivateSigner::new(
        &payer.ask,
        RotationCount(1),
        KeyType::Schnorr,
        KeyType::Schnorr,
    );
    let WitnessKind::Regular {
        key: RegularKey::Authorized { auth, .. },
        ..
    } = &mut signed.private_witnesses[0].kind
    else {
        panic!("the payer's witness signs");
    };
    auth.next = signer.next();
    let digest = signed.private_authorization_digest();
    let WitnessKind::Regular {
        key: RegularKey::Authorized { auth, .. },
        ..
    } = &mut signed.private_witnesses[0].kind
    else {
        panic!("the payer's witness signs");
    };
    auth.auth_data = signer.auth_data(&digest);
    let mut state = state;
    let tx = prove_private(signed);
    state
        .transition_from_privacy_preserving_transaction(&tx, 1, 0)
        .unwrap();
    assert!(holds(
        &state,
        &payer,
        &private_after(&payer, &payer_account, signer.next(), RotationCount(2))
    ));
}
