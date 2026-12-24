use std::collections::{BTreeMap, BTreeSet};

use lee_core::{
    account::{AccountId, Actor, Nonce},
    execution_state::ExecutionError,
    program::SyncMessage,
    signing_key::signature_program_id,
};
use test_guest_core::Script;

use crate::{
    V03State,
    error::{InvalidProgramBehaviorError, LeeError},
    state::tests::{TWIN, public_tx, scripted_id, transfer},
    test_utils::TestSigner,
    validated_state_diff::ValidatedStateDiff,
};

const SENDS: usize = 3;
const SEGMENT_A: AccountId = AccountId::new([0xa0; 32]);
const SEGMENT_B: AccountId = AccountId::new([0xb0; 32]);

#[test]
fn public_diff_reflects_a_successful_transfer() {
    // A successful native transfer must record the debited sender in
    // `public_diff()`.  Catches the mutation that replaces `public_diff` with
    // `HashMap::new()` (which would hide every account change).
    let from_key = TestSigner::new(1);
    let from = from_key.account_id();
    let to_key = TestSigner::new(2);
    let to = to_key.account_id();

    let state = V03State::new().with_public_account_balances([(from, 100)]);
    let tx = public_tx(
        Actor::native_balance(from),
        vec![Actor::native_balance(from), Actor::native_balance(to)],
        vec![Nonce(0), Nonce(0)],
        transfer(to, 5),
        &[&from_key, &to_key],
    );

    let diff = ValidatedStateDiff::from_public_transaction(&tx, &state, 1, 0)
        .expect("a valid native transfer must validate");
    let public_diff = diff.public_diff();

    assert!(
        public_diff.contains_key(&from),
        "public_diff must contain the debited sender",
    );
    assert_eq!(
        public_diff[&from].data.native_balance(),
        Ok(95),
        "sender balance in the diff must reflect the debit",
    );
}

/// Regression test: a `PrivacyPreservingTransaction` carrying a structurally invalid
/// proof must be rejected with a clean `Err`.
#[test]
fn privacy_garbage_proof_is_rejected() {
    use lee_core::{
        Commitment, EncryptedNote, Nullifier, PrivateAction, ProvenExecution,
        account::Account,
        encryption::{Ciphertext, EphemeralPublicKey},
        execution_state::{Boundary, PublicExecutionContext},
        program::ValidityWindows,
    };

    use crate::{
        PrivacyPreservingTransaction,
        privacy_preserving_transaction::{circuit::Proof, message::Message},
        test_utils::privacy_witness_for,
    };

    let state = V03State::new();

    // Minimal message that passes every check up to proof verification: a single
    // commitment satisfies the non-empty requirement, no signers makes the
    // nonce/signature checks vacuously true, and unbounded validity windows are valid
    // for any block/timestamp.
    let account_id = TestSigner::new(1).account_id();
    let commitment = Commitment::new(&account_id, &Account::default());
    let message = Message {
        public_context: PublicExecutionContext::default(),
        execution: ProvenExecution {
            boundary: Boundary::default(),
            async_messages: Vec::new(),
            recovery_bindings: Vec::new(),
            public_root: None,
            private_actions: vec![PrivateAction {
                nullifier: Nullifier::for_dummy(&[0; 32]),
                root: state.commitment_set_digest(),
                commitment,
                encrypted_post_state: EncryptedNote {
                    ciphertext: Ciphertext::from_inner(vec![]),
                    epk: EphemeralPublicKey(vec![]),
                },
            }],
            validity: ValidityWindows::new_unbounded(),
            program_image_claims: vec![],
            proven_fee: None,
        },
        nonces: BTreeMap::new(),
        fee: None,
        admission_evidence: vec![],
    };

    // Garbage proof bytes: not a valid borsh-encoded `InnerReceipt`.
    let garbage_proof = Proof::from_inner(vec![0xff_u8; 64]);
    let witness_set = privacy_witness_for(&message, garbage_proof, &[]);
    let tx = PrivacyPreservingTransaction::new(message, witness_set);

    let result = ValidatedStateDiff::from_privacy_preserving_transaction(&tx, &state, 1, 0);

    match result {
        Err(LeeError::InvalidPrivacyPreservingProof) => {}
        Err(other) => panic!("expected InvalidPrivacyPreservingProof, got {other:?}"),
        Ok(_) => panic!("garbage proof was accepted instead of rejected"),
    }
}

fn signer() -> (TestSigner, AccountId) {
    let key = TestSigner::new(1);
    let account_id = key.account_id();
    (key, account_id)
}

fn metering_write_fixture() -> (V03State, crate::PublicTransaction) {
    let (from_key, from) = signer();
    let to_key = TestSigner::new(2);

    let state = V03State::new()
        .with_public_account_balances([(from, 100)])
        .with_programs([crate::test_methods::scripted()]);
    let writer = Actor::new(from, scripted_id());
    let tx = public_tx(
        writer,
        vec![writer],
        vec![Nonce(0), Nonce(0)],
        Script::write(vec![7_u8; 4]),
        &[&from_key, &to_key],
    );
    (state, tx)
}

#[test]
fn budgeted_execution_reports_cycles_and_matching_diff() {
    // The same tx through both entry points: identical diff, nonzero cycles.
    let (state, tx) = metering_write_fixture();
    let (diff, charge) = ValidatedStateDiff::from_public_transaction_with_cycle_budget(
        &tx,
        &state,
        1,
        0,
        crate::program::DEFAULT_PUBLIC_CYCLE_BUDGET,
    )
    .expect("executes");
    let unbudgeted =
        ValidatedStateDiff::from_public_transaction(&tx, &state, 1, 0).expect("executes");
    assert_eq!(diff.public_diff(), unbudgeted.public_diff());
    assert!(charge.cycles > 0);
    assert!(charge.cycles <= crate::program::DEFAULT_PUBLIC_CYCLE_BUDGET);
}

#[test]
fn exhausted_budget_surfaces_out_of_gas() {
    let (state, tx) = metering_write_fixture();
    let result =
        ValidatedStateDiff::from_public_transaction_with_cycle_budget(&tx, &state, 1, 0, 1_024);
    assert!(matches!(result, Err(LeeError::OutOfGas { budget: 1_024 })));
}

fn resolution_cycles() -> u64 {
    crate::test_methods::scripted().resolution_cycles()
}

#[test]
fn resolution_cycles_follow_their_formula() {
    let program = crate::test_methods::scripted();
    let user_elf = program.user_elf().unwrap();
    let (_, memory) = program_loader_core::loadable_memory(&user_elf).unwrap();
    assert_eq!(
        program.resolution_cycles(),
        crate::program::RESOLVE_BASE + u64::try_from(user_elf.len()).unwrap().div_ceil(32) + memory
    );
}

#[test]
fn exhausted_budget_inside_the_program_surfaces_out_of_gas() {
    let (state, tx) = metering_write_fixture();
    let budget = resolution_cycles() + 1_024;
    let result =
        ValidatedStateDiff::from_public_transaction_with_cycle_budget(&tx, &state, 1, 0, budget);
    assert!(matches!(result, Err(LeeError::OutOfGas { budget: 1_024 })));
    assert_eq!(
        charged_alike(&tx, &state, &scripted_catalog(), budget),
        (budget, true)
    );
}

#[test]
fn a_resolution_over_the_remaining_budget_is_out_of_gas_at_the_whole_budget() {
    let (state, tx) = metering_write_fixture();
    let budget = resolution_cycles() - 1;
    let result =
        ValidatedStateDiff::from_public_transaction_with_cycle_budget(&tx, &state, 1, 0, budget);
    assert!(matches!(result, Err(LeeError::OutOfGas { budget: b }) if b == budget));
    assert_eq!(
        charged_alike(&tx, &state, &scripted_catalog(), budget),
        (budget, true)
    );
}

#[test]
fn resolution_is_charged_once_per_program_address() {
    const CALLEE: AccountId = AccountId::new([7; 32]);
    let (from_key, from) = signer();
    let state = V03State::new()
        .with_public_account_balances([(from, 1_000)])
        .with_empty_public_accounts([CALLEE])
        .with_programs([crate::test_methods::scripted()])
        .with_programs_at([(TWIN, crate::test_methods::scripted(), true)]);
    let sender = Actor::new(from, scripted_id());
    let catalog = [
        (scripted_id(), crate::test_methods::scripted()),
        (TWIN, crate::test_methods::scripted()),
    ];
    // The same bytecode runs the same cycles at either address, so the difference is resolution.
    let charge = |callee_program: AccountId, sends: usize| {
        let callee = Actor::new(CALLEE, callee_program);
        let script = (0..sends).fold(Script::default(), |script, _| {
            script.send(SyncMessage::new(callee, &Script::default()))
        });
        let tx = public_tx(
            sender,
            vec![sender, callee],
            vec![Nonce(0)],
            script,
            &[&from_key],
        );
        let (cycles, reverts) = charged_alike(
            &tx,
            &state,
            &catalog,
            crate::program::DEFAULT_PUBLIC_CYCLE_BUDGET,
        );
        assert!(!reverts);
        cycles
    };

    for sends in [1, SENDS] {
        assert_eq!(
            charge(TWIN, sends) - charge(scripted_id(), sends),
            resolution_cycles(),
            "{sends} send(s): one more address is one more resolution, however many calls"
        );
    }
}

#[test]
fn the_resolution_charge_does_not_depend_on_cache_warmth() {
    let (state, tx) = metering_write_fixture();
    let charge = || {
        ValidatedStateDiff::from_public_transaction_metered(
            &tx,
            &state,
            1,
            0,
            crate::program::DEFAULT_PUBLIC_CYCLE_BUDGET,
        )
        .0
        .cycles
    };
    crate::program::image_cache::clear();
    let cold = charge();
    let warm = charge();
    crate::program::image_cache::clear();
    assert_eq!((cold, warm), (charge(), charge()));
    assert_eq!(cold, warm);
}

#[test]
fn repeat_calls_in_a_transaction_reuse_the_built_image() {
    let (from_key, from) = signer();
    let state = V03State::new()
        .with_public_account_balances([(from, 1_000)])
        .with_programs([crate::test_methods::scripted()]);
    let sender = Actor::new(from, scripted_id());
    let callee = SyncMessage::new(sender, &Script::default());
    let script = (0..SENDS).fold(Script::default(), |script, _| script.send(callee.clone()));
    let tx = public_tx(sender, vec![sender], vec![Nonce(0)], script, &[&from_key]);
    crate::program::CACHE_LOOKUPS.with(|lookups| lookups.set(0));
    ValidatedStateDiff::from_public_transaction(&tx, &state, 1, 0).expect("the chain settles");
    assert_eq!(crate::program::CACHE_LOOKUPS.with(std::cell::Cell::get), 1);
}

#[test]
fn transitions_share_one_budget() {
    // A sending tx must exhaust when the budget covers less than all of its transitions, even
    // though each individual transition would fit.
    let (from_key, from) = signer();
    let state = V03State::new()
        .with_public_account_balances([(from, 1_000)])
        .with_programs([crate::test_methods::scripted()]);
    let sender = Actor::new(from, scripted_id());
    let callee = SyncMessage::new(sender, &Script::default());
    let sending = |sends: usize| {
        let script = (0..sends).fold(Script::default(), |script, _| script.send(callee.clone()));
        public_tx(sender, vec![sender], vec![Nonce(0)], script, &[&from_key])
    };
    let one_callee = sending(1);
    let chain = sending(SENDS);
    let cycles_under = |tx, budget| {
        ValidatedStateDiff::from_public_transaction_with_cycle_budget(tx, &state, 1, 0, budget)
    };
    let spent = |tx| {
        cycles_under(tx, crate::program::DEFAULT_PUBLIC_CYCLE_BUDGET)
            .expect("executes under the default budget")
            .1
            .cycles
    };

    let budget = spent(&one_callee);

    assert!(
        cycles_under(&one_callee, budget).is_ok(),
        "the budget must cover the root transition and a whole sent transition"
    );
    assert!(
        budget < spent(&chain),
        "the budget must not cover every transition"
    );
    assert!(matches!(
        cycles_under(&chain, budget),
        Err(LeeError::OutOfGas { budget: remaining }) if remaining < budget
    ));
}

#[test]
fn free_charge_is_zero_cycles() {
    assert_eq!(crate::ExecutionCharge::FREE.cycles, 0);
}

#[test]
fn metered_guest_panic_is_charged_the_full_budget() {
    // An unauthorized receiver panics the guest mid-execution — a chargeable
    // failure that is not OutOfGas. It still pays the whole declared budget:
    // metering written back on an error path must never undercharge.
    let (from_key, from) = signer();
    let unsigned = Actor::new(AccountId::new([2_u8; 32]), scripted_id());
    let state = V03State::new()
        .with_public_account_balances([(from, 100)])
        .with_empty_public_accounts([unsigned.account_id])
        .with_programs([crate::test_methods::scripted()]);
    let tx = public_tx(
        unsigned,
        vec![unsigned],
        vec![Nonce(0)],
        Script::default().authorized(),
        &[&from_key],
    );

    let budget = crate::program::DEFAULT_PUBLIC_CYCLE_BUDGET;
    let (charge, result) =
        ValidatedStateDiff::from_public_transaction_metered(&tx, &state, 1, 0, budget);
    assert_eq!(
        charge.cycles, budget,
        "a panic pays its full declared budget"
    );
    result.expect("a charged revert still yields an applicable diff");
}

#[test]
fn metered_nonzero_exit_is_charged_its_metered_cycles() {
    // Unlike a panic, `env::exit(n)` keeps the session, so the revert pays what
    // it actually ran rather than the whole budget.
    let (from_key, from) = signer();
    let program_id = AccountId::from_builtin_program(crate::test_methods::exits_nonzero().id());
    let state = V03State::new()
        .with_public_account_balances([(from, 100)])
        .with_programs_at(std::iter::once((
            program_id,
            crate::test_methods::exits_nonzero(),
            true,
        )));
    let exiting = Actor::new(from, program_id);
    let tx = public_tx(exiting, vec![exiting], vec![Nonce(0)], (), &[&from_key]);

    let budget = crate::program::DEFAULT_PUBLIC_CYCLE_BUDGET;
    let (charge, result) =
        ValidatedStateDiff::from_public_transaction_metered(&tx, &state, 1, 0, budget);
    assert!(
        charge.cycles > 0 && charge.cycles < budget,
        "a non-zero exit is metered, not charged the full budget: {}",
        charge.cycles
    );
    let diff = result.expect("a charged revert still yields an applicable diff");
    assert!(
        diff.public_diff().is_empty(),
        "a reverted action moves no balances"
    );
}

#[test]
fn a_sent_transitions_nonzero_exit_adds_its_cycles_to_its_senders() {
    // The accumulation branch only matters once the sender has burned cycles: a sent transition's
    // non-zero exit must charge sender + receiver, not just the receiver.
    let (from_key, from) = signer();
    let exits_id = AccountId::from_builtin_program(crate::test_methods::exits_nonzero().id());
    let state = V03State::new()
        .with_public_account_balances([(from, 1_000)])
        .with_programs([
            crate::test_methods::scripted(),
            crate::test_methods::exits_nonzero(),
        ]);
    let budget = crate::program::DEFAULT_PUBLIC_CYCLE_BUDGET;
    let sender = Actor::new(from, scripted_id());
    let exiting = Actor::new(from, exits_id);
    let run = |sends: usize| {
        let script = (0..sends).fold(Script::default(), |script, _| {
            script.send(SyncMessage {
                to: exiting,
                message: Vec::new(),
                pda_seeds: BTreeSet::new(),
                grants: BTreeSet::new(),
            })
        });
        let tx = public_tx(
            sender,
            vec![sender, exiting],
            vec![Nonce(0)],
            script,
            &[&from_key],
        );
        ValidatedStateDiff::from_public_transaction_metered(&tx, &state, 1, 0, budget)
    };

    let (sender_only, ok) = run(0);
    ok.expect("the sender alone succeeds");

    // The receiver alone, so the assertion below fails if its cycles are never folded in: a
    // sender with one send burns only marginally more than with none.
    let receiver_tx = public_tx(exiting, vec![exiting], vec![Nonce(0)], (), &[&from_key]);
    let (receiver_alone, _) =
        ValidatedStateDiff::from_public_transaction_metered(&receiver_tx, &state, 1, 0, budget);

    let (charge, result) = run(1);
    assert!(
        charge.cycles >= sender_only.cycles.saturating_add(receiver_alone.cycles)
            && charge.cycles < budget,
        "sender + receiver cycles are metered: {} vs sender-only {} + receiver-only {}",
        charge.cycles,
        sender_only.cycles,
        receiver_alone.cycles
    );
    let diff = result.expect("a charged revert still yields an applicable diff");
    assert!(
        diff.public_diff().is_empty(),
        "a reverted action moves no balances"
    );
}

#[test]
fn metered_revert_reports_cycles_and_yields_a_nonce_only_diff() {
    let (mut state, tx) = metering_write_fixture();
    let (from_key, from) = signer();
    let to = TestSigner::new(2).account_id();
    let from_before = state.get_account_by_id(from);

    // A budget too small to finish the write: the action runs out of gas.
    let (charge, result) =
        ValidatedStateDiff::from_public_transaction_metered(&tx, &state, 1, 0, 1_024);
    assert_eq!(
        charge.cycles, 1_024,
        "out-of-gas is metered at the whole budget"
    );

    // The revert is buried as a successful return: the diff carries no effects,
    // only the signers' nonce advances and key rotations, so the charged tx cannot
    // be replayed.
    let diff = result.expect("a reverted action still yields an applicable diff");
    assert!(
        diff.public_diff().is_empty(),
        "a reverted action writes no actor state"
    );
    state
        .apply_state_diff(diff)
        .expect("the validated diff applies");
    assert_eq!(
        state.get_account_by_id(from).data,
        from_before.data.with_actor_state(
            signature_program_id(),
            from_key.key_state(Nonce(1)).encode()
        ),
        "the write was reverted"
    );
    assert_eq!(state.get_account_by_id(from).nonce.0, 1);
    assert_eq!(state.get_account_by_id(to).nonce.0, 1);
}

#[test]
fn an_undeclared_root_actor_is_invalid_input_and_not_charged() {
    let (from_key, from) = signer();
    let state = V03State::new()
        .with_public_account_balances([(from, 100)])
        .with_programs([crate::test_methods::scripted()]);
    let root = Actor::new(from, scripted_id());
    let tx = public_tx(
        root,
        vec![Actor::native_balance(from)],
        vec![Nonce(0)],
        Script::default(),
        &[&from_key],
    );

    let (_, result) = ValidatedStateDiff::from_public_transaction_metered(
        &tx,
        &state,
        1,
        0,
        crate::program::DEFAULT_PUBLIC_CYCLE_BUDGET,
    );

    let Err(error) = result else {
        panic!("an undeclared root actor must reject the block");
    };
    assert!(
        matches!(&error, LeeError::InvalidInput(message) if message == "Root actor is not declared"),
        "expected the undeclared root to be invalid input, got {error:?}"
    );
    assert!(!error.is_chargeable());
}

#[test]
fn a_send_to_an_undeclared_actor_from_a_later_transition_is_charged() {
    let (from_key, from) = signer();
    let state = V03State::new()
        .with_public_account_balances([(from, 100)])
        .with_programs([crate::test_methods::scripted()]);
    let sender = Actor::new(from, scripted_id());
    let undeclared = Actor::new(AccountId::new([2_u8; 32]), scripted_id());
    let tx = public_tx(
        sender,
        vec![sender],
        vec![Nonce(0)],
        Script::write(vec![7_u8; 4]).send_sync(undeclared, &Script::default()),
        &[&from_key],
    );

    let error = ValidatedStateDiff::from_public_transaction(&tx, &state, 1, 0)
        .err()
        .expect("a send to an undeclared actor must fail");
    assert!(
        matches!(
            &error,
            LeeError::InvalidProgramBehavior(InvalidProgramBehaviorError::Execution(
                ExecutionError::UndeclaredActor { actor }
            )) if *actor == undeclared
        ),
        "expected the undeclared send to be rejected, got {error:?}"
    );
    assert!(error.is_chargeable());

    // Charged and reverted: the block stays valid and only the signer's nonce advances.
    let (_, result) = ValidatedStateDiff::from_public_transaction_metered(
        &tx,
        &state,
        1,
        0,
        crate::program::DEFAULT_PUBLIC_CYCLE_BUDGET,
    );
    let diff = result.expect("a charged failure still yields an applicable diff");
    assert!(diff.public_diff().is_empty());
}

/// A signed `WriteSegment` linking to a `next_len`-byte segment, and that segment's stored size.
fn loader_write_fixture(next_len: usize) -> (V03State, crate::PublicTransaction, u64) {
    use lee_core::{
        account::{Account, ActorState},
        program::PROGRAM_LOADER_ACCOUNT_ID,
    };
    use program_loader_core::{LoaderActorState as _, ProgramSegment};

    let next = AccountId::new([9; 32]);
    let next_state = ProgramSegment {
        bytecode: vec![7; next_len],
        next_segment: None,
    }
    .to_loader_actor_state();
    let next_state_len = u64::try_from(next_state.len()).unwrap();
    let state = V03State::new().with_public_accounts([(
        next,
        Account::default()
            .with_actor_state(PROGRAM_LOADER_ACCOUNT_ID, ActorState::from(next_state)),
    )]);

    let key = TestSigner::new(3);
    let target = Actor::new(key.account_id(), PROGRAM_LOADER_ACCOUNT_ID);
    let tx = public_tx(
        target,
        vec![target],
        vec![Nonce(0)],
        program_loader_core::Message::WriteSegment {
            bytecode: vec![1, 2, 3],
            next_segment: Some(next),
        },
        &[&key],
    );
    (state, tx, next_state_len)
}

#[test]
fn loader_is_charged_for_the_actor_state_bytes_it_reads() {
    let (state, tx, next_state_len) = loader_write_fixture(10_000);

    let (_diff, charge) = ValidatedStateDiff::from_public_transaction_with_cycle_budget(
        &tx,
        &state,
        1,
        0,
        crate::program::DEFAULT_PUBLIC_CYCLE_BUDGET,
    )
    .expect("a signed segment write validates");

    assert_eq!(
        charge.cycles,
        next_state_len * super::LOADER_CYCLES_PER_BYTE
    );
}

#[test]
fn loader_reads_beyond_the_budget_are_out_of_gas() {
    let (state, tx, next_state_len) = loader_write_fixture(10_000);
    let budget = next_state_len * super::LOADER_CYCLES_PER_BYTE - 1;

    let result =
        ValidatedStateDiff::from_public_transaction_with_cycle_budget(&tx, &state, 1, 0, budget);

    assert!(matches!(result, Err(LeeError::OutOfGas { budget: b }) if b == budget));
}

#[test]
fn a_simulated_loader_read_is_charged_as_settled() {
    use lee_core::program::PROGRAM_LOADER_ACCOUNT_ID;

    use crate::privacy_preserving_transaction::circuit::{
        ProgramCatalog, Simulation, simulate_public_transaction,
    };

    let (state, tx, next_state_len) = loader_write_fixture(10_000);
    let budget = crate::program::DEFAULT_PUBLIC_CYCLE_BUDGET;
    let (settled, settled_result) =
        ValidatedStateDiff::from_public_transaction_metered(&tx, &state, 1, 0, budget);
    let next = Actor::new(AccountId::new([9; 32]), PROGRAM_LOADER_ACCOUNT_ID);
    let simulation = Simulation {
        public_actor_states: [(
            next,
            state
                .get_account_by_id(next.account_id)
                .data
                .actor_state(PROGRAM_LOADER_ACCOUNT_ID)
                .clone(),
        )]
        .into(),
        admitted_accounts: None,
    };
    let (simulated, simulated_result) =
        simulate_public_transaction(&tx, &simulation, &ProgramCatalog::default(), budget);

    assert!(settled_result.is_ok() && simulated_result.is_ok());
    assert_eq!(
        settled.cycles,
        next_state_len * super::LOADER_CYCLES_PER_BYTE
    );
    assert_eq!(simulated, settled.cycles);
}

/// Charges `tx` both as settlement does and as a wallet simulates it, over the same state, and
/// returns the charge both agree on: its cycles, and whether it reverts.
fn charged_alike(
    tx: &crate::PublicTransaction,
    state: &V03State,
    programs: &[(AccountId, crate::program::Program)],
    budget: u64,
) -> (u64, bool) {
    use crate::privacy_preserving_transaction::circuit::{
        Dependency, ProgramCatalog, ProgramKind, Simulation, simulate_public_transaction,
    };

    let (settled, settled_result) =
        ValidatedStateDiff::from_public_transaction_metered(tx, state, 1, 0, budget);
    let simulation = Simulation {
        public_actor_states: tx
            .message()
            .public_context
            .actors
            .keys()
            .map(|actor| {
                let account = state.get_account_by_id(actor.account_id);
                (
                    *actor,
                    account.data.actor_state(actor.program_account_id).clone(),
                )
            })
            .collect(),
        admitted_accounts: None,
    };
    let catalog = ProgramCatalog {
        programs: programs
            .iter()
            .map(|(account_id, program)| {
                (
                    *account_id,
                    Dependency {
                        program: program.clone(),
                        kind: ProgramKind::Disclosed,
                    },
                )
            })
            .collect(),
    };
    let (simulated, simulated_result) =
        simulate_public_transaction(tx, &simulation, &catalog, budget);
    // Settlement turns a chargeable failure into a revert it still applies.
    let settled_charge = (
        settled.cycles,
        settled_result.is_err() || settled.revert.is_some(),
    );
    assert_eq!(settled_charge, (simulated, simulated_result.is_err()));
    settled_charge
}

fn scripted_catalog() -> [(AccountId, crate::program::Program); 1] {
    [(scripted_id(), crate::test_methods::scripted())]
}

#[test]
fn a_simulated_write_is_charged_as_settled_and_runs_out_of_a_small_budget_alike() {
    let (state, tx) = metering_write_fixture();
    let budget = crate::program::DEFAULT_PUBLIC_CYCLE_BUDGET;
    assert!(!charged_alike(&tx, &state, &scripted_catalog(), budget).1);
    assert_eq!(
        charged_alike(&tx, &state, &scripted_catalog(), 1_024),
        (1_024, true)
    );
}

#[test]
fn simulated_sends_share_the_budget_as_settled() {
    let (from_key, from) = signer();
    let state = V03State::new()
        .with_public_account_balances([(from, 1_000)])
        .with_programs([crate::test_methods::scripted()]);
    let sender = Actor::new(from, scripted_id());
    let callee = SyncMessage::new(sender, &Script::default());
    let script = (0..SENDS).fold(Script::default(), |script, _| script.send(callee.clone()));
    let chain = public_tx(sender, vec![sender], vec![Nonce(0)], script, &[&from_key]);
    let (cycles, reverts) = charged_alike(
        &chain,
        &state,
        &scripted_catalog(),
        crate::program::DEFAULT_PUBLIC_CYCLE_BUDGET,
    );
    assert!(!reverts && cycles > 0);
}

#[test]
fn a_simulated_guest_panic_pays_the_whole_budget_as_settled() {
    let (from_key, from) = signer();
    let unsigned = Actor::new(AccountId::new([2_u8; 32]), scripted_id());
    let state = V03State::new()
        .with_public_account_balances([(from, 100)])
        .with_empty_public_accounts([unsigned.account_id])
        .with_programs([crate::test_methods::scripted()]);
    let panics = public_tx(
        unsigned,
        vec![unsigned],
        vec![Nonce(0)],
        Script::default().authorized(),
        &[&from_key],
    );
    let budget = crate::program::DEFAULT_PUBLIC_CYCLE_BUDGET;
    assert_eq!(
        charged_alike(&panics, &state, &scripted_catalog(), budget),
        (budget, true)
    );
}

#[test]
fn a_simulated_nonzero_exit_pays_what_it_ran_as_settled() {
    let (from_key, from) = signer();
    let exits = AccountId::from_builtin_program(crate::test_methods::exits_nonzero().id());
    let state = V03State::new()
        .with_public_account_balances([(from, 100)])
        .with_programs([crate::test_methods::exits_nonzero()]);
    let exiting = Actor::new(from, exits);
    let tx = public_tx(exiting, vec![exiting], vec![Nonce(0)], (), &[&from_key]);
    let budget = crate::program::DEFAULT_PUBLIC_CYCLE_BUDGET;
    let (cycles, reverts) = charged_alike(
        &tx,
        &state,
        &[(exits, crate::test_methods::exits_nonzero())],
        budget,
    );
    assert!(reverts && cycles < budget);
}

#[test]
fn a_simulated_loader_call_runs_as_rust_at_no_cycles_as_settled() {
    let (from_key, from) = signer();
    let state = V03State::new().with_public_account_balances([(from, 100)]);
    let loader = Actor::new(from, lee_core::program::PROGRAM_LOADER_ACCOUNT_ID);
    let write = public_tx(
        loader,
        vec![loader],
        vec![Nonce(0)],
        program_loader_core::Message::WriteSegment {
            bytecode: vec![1, 2, 3],
            next_segment: None,
        },
        &[&from_key],
    );
    assert_eq!(
        charged_alike(
            &write,
            &state,
            &[],
            crate::program::DEFAULT_PUBLIC_CYCLE_BUDGET
        ),
        (0, false)
    );
}

/// A minimal RISC-V executable whose one `PT_LOAD` carries 24 file bytes and `bss` zeroed bytes.
fn minimal_elf(bss: u32) -> Vec<u8> {
    const VADDR: u32 = 0x0001_0000;
    const CODE: u32 = 24;
    let mut elf = vec![0x7f, b'E', b'L', b'F', 1, 1, 1];
    elf.resize(16, 0);
    for half in [2_u16, 0xf3] {
        elf.extend_from_slice(&half.to_le_bytes());
    }
    for word in [1_u32, VADDR, 52, 0, 0] {
        elf.extend_from_slice(&word.to_le_bytes());
    }
    for half in [52_u16, 32, 1, 0, 0, 0] {
        elf.extend_from_slice(&half.to_le_bytes());
    }
    for word in [
        1,
        84,
        VADDR,
        VADDR,
        CODE,
        CODE.checked_add(bss).unwrap(),
        5,
        4,
    ] {
        elf.extend_from_slice(&u32::to_le_bytes(word));
    }
    elf.resize(108, 0x13);
    elf
}

fn segment_account(elf: Vec<u8>) -> lee_core::account::Account {
    use program_loader_core::{LoaderActorState as _, ProgramSegment};
    lee_core::account::Account::default().with_actor_state(
        lee_core::program::PROGRAM_LOADER_ACCOUNT_ID,
        ProgramSegment {
            bytecode: elf,
            next_segment: None,
        }
        .to_loader_actor_state()
        .into(),
    )
}

fn create_header_charge(bss: u32) -> (u64, bool) {
    use lee_core::program::PROGRAM_LOADER_ACCOUNT_ID;

    let key = TestSigner::new(3);
    let header = Actor::new(key.account_id(), PROGRAM_LOADER_ACCOUNT_ID);
    let segment = Actor::new(SEGMENT_A, PROGRAM_LOADER_ACCOUNT_ID);
    let state =
        V03State::new().with_public_accounts([(SEGMENT_A, segment_account(minimal_elf(bss)))]);
    let tx = public_tx(
        header,
        vec![header, segment],
        vec![Nonce(0)],
        program_loader_core::Message::CreateHeader {
            first_segment: SEGMENT_A,
            immutable: false,
        },
        &[&key],
    );
    charged_alike(
        &tx,
        &state,
        &[],
        crate::program::DEFAULT_PUBLIC_CYCLE_BUDGET,
    )
}

#[test]
fn a_header_write_pays_its_image_build_by_loadable_memory() {
    let bss = (1 << 20) - 24;
    let (lean, lean_reverts) = create_header_charge(0);
    let (at_cap, at_cap_reverts) = create_header_charge(bss);
    assert_eq!(
        (lean_reverts, at_cap_reverts),
        (false, false),
        "1 MiB deploys"
    );
    assert_eq!(
        at_cap - lean,
        u64::from(bss) * super::DEPLOY_CYCLES_PER_LOADABLE_BYTE
    );
    assert!(lean >= super::header_build_cycles(24));
}

#[test]
fn an_unaffordable_header_build_is_out_of_gas_at_the_whole_budget() {
    use lee_core::program::PROGRAM_LOADER_ACCOUNT_ID;

    let key = TestSigner::new(3);
    let header = Actor::new(key.account_id(), PROGRAM_LOADER_ACCOUNT_ID);
    let state =
        V03State::new().with_public_accounts([(SEGMENT_A, segment_account(minimal_elf(1 << 19)))]);
    let tx = public_tx(
        header,
        vec![header],
        vec![Nonce(0)],
        program_loader_core::Message::CreateHeader {
            first_segment: SEGMENT_A,
            immutable: false,
        },
        &[&key],
    );
    let budget = super::header_build_cycles(24 + (1 << 19)) - 1;
    let result =
        ValidatedStateDiff::from_public_transaction_with_cycle_budget(&tx, &state, 1, 0, budget);
    assert!(matches!(result, Err(LeeError::OutOfGas { budget: b }) if b == budget));
    let (charge, _) =
        ValidatedStateDiff::from_public_transaction_metered(&tx, &state, 1, 0, budget);
    assert_eq!(charge.cycles, budget);
}

fn header_update_state(key: &TestSigner, bss: u32) -> V03State {
    use lee_core::program::{PROGRAM_LOADER_ACCOUNT_ID, ProgramHeader};
    use program_loader_core::LoaderActorState as _;

    V03State::new()
        .with_programs([crate::test_methods::scripted()])
        .with_public_accounts([
            (SEGMENT_A, segment_account(minimal_elf(0))),
            (SEGMENT_B, segment_account(minimal_elf(bss))),
            (
                key.account_id(),
                lee_core::account::Account::default().with_actor_state(
                    PROGRAM_LOADER_ACCOUNT_ID,
                    ProgramHeader {
                        image_id: [0; 8],
                        program_first_segment: SEGMENT_A,
                        immutable: false,
                    }
                    .to_loader_actor_state()
                    .into(),
                ),
            ),
        ])
}

fn update_headers_charge(
    state: &V03State,
    key: &TestSigner,
    first_segment: AccountId,
    updates: usize,
) -> u64 {
    use lee_core::program::PROGRAM_LOADER_ACCOUNT_ID;

    let header = Actor::new(key.account_id(), PROGRAM_LOADER_ACCOUNT_ID);
    let root = Actor::new(key.account_id(), scripted_id());
    let update = SyncMessage::new(
        header,
        &program_loader_core::Message::UpdateHeader {
            first_segment,
            immutable: false,
        },
    )
    .with_grants([header]);
    let script = (0..updates).fold(Script::default(), |script, _| script.send(update.clone()));
    let tx = public_tx(
        root,
        vec![
            root,
            header,
            Actor::new(SEGMENT_A, PROGRAM_LOADER_ACCOUNT_ID),
            Actor::new(SEGMENT_B, PROGRAM_LOADER_ACCOUNT_ID),
        ],
        vec![Nonce(0)],
        script,
        &[key],
    );
    let (cycles, reverts) = charged_alike(
        &tx,
        state,
        &scripted_catalog(),
        crate::program::DEFAULT_PUBLIC_CYCLE_BUDGET,
    );
    assert!(!reverts);
    cycles
}

#[test]
fn every_update_header_in_a_transaction_pays_its_image_build() {
    let bss = 1 << 19;
    let (key, _) = signer();
    let state = header_update_state(&key, bss);
    for updates in [1, SENDS] {
        assert_eq!(
            update_headers_charge(&state, &key, SEGMENT_B, updates)
                - update_headers_charge(&state, &key, SEGMENT_A, updates),
            u64::try_from(updates).unwrap()
                * u64::from(bss)
                * super::DEPLOY_CYCLES_PER_LOADABLE_BYTE,
        );
    }
}

#[test]
fn every_update_header_over_a_tiny_chain_pays_the_build_base() {
    use lee_core::program::PROGRAM_LOADER_ACCOUNT_ID;

    let (key, from) = signer();
    let state = header_update_state(&key, 0);
    let loader_state = |account_id| {
        u64::try_from(
            state
                .get_account_by_id(account_id)
                .data
                .actor_state(PROGRAM_LOADER_ACCOUNT_ID)
                .len(),
        )
        .unwrap()
    };
    let one_update = (loader_state(from) + loader_state(SEGMENT_A)) * super::LOADER_CYCLES_PER_BYTE
        + super::HEADER_BUILD_BASE
        + 24 * super::DEPLOY_CYCLES_PER_LOADABLE_BYTE;

    let header = Actor::new(from, PROGRAM_LOADER_ACCOUNT_ID);
    let direct = public_tx(
        header,
        vec![header, Actor::new(SEGMENT_A, PROGRAM_LOADER_ACCOUNT_ID)],
        vec![Nonce(0)],
        program_loader_core::Message::UpdateHeader {
            first_segment: SEGMENT_A,
            immutable: false,
        },
        &[&key],
    );
    assert_eq!(
        charged_alike(
            &direct,
            &state,
            &[],
            crate::program::DEFAULT_PUBLIC_CYCLE_BUDGET
        ),
        (one_update, false)
    );

    // Two more sends add the root's own cycles for them, well under one build base.
    let two_more = update_headers_charge(&state, &key, SEGMENT_A, SENDS)
        - update_headers_charge(&state, &key, SEGMENT_A, 1);
    assert!(two_more >= 2 * one_update, "{two_more}");
    assert!(
        3 * two_more < 3 * 2 * one_update + super::HEADER_BUILD_BASE,
        "{two_more}"
    );
}
