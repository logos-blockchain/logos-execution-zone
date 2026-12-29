use lee_core::{EphemeralSecretKey, PrivateAccountKind, Recipient, RecipientEncryption};

use super::*;
use crate::ValidatedStateDiff;

fn recipient(opening: [u8; 32]) -> Recipient {
    let keys = test_private_account_keys_1();
    Recipient {
        npk: keys.npk(),
        vpk: keys.vpk(),
        kind: PrivateAccountKind::Regular,
        opening: Some(opening),
    }
}

fn recovery(opening: [u8; 32], esk: u8) -> RecipientEncryption {
    RecipientEncryption {
        recipient: recipient(opening),
        esk: EphemeralSecretKey([esk; 32]),
    }
}

#[test]
fn a_binding_proved_without_any_private_account_is_kept_for_its_recipient() {
    let mut state = V03State::new().with_test_programs();
    let input = recovery([7; 32], 5);
    let tx = binding(&Script::default(), vec![input.clone()]);
    let instance = &tx.message().execution;
    let [bound] = instance.recovery_bindings.as_slice() else {
        panic!("the proof binds exactly one address");
    };

    state
        .transition_from_privacy_preserving_transaction(&tx, 1, 0)
        .unwrap();

    let keys = test_private_account_keys_1();
    assert!(instance.private_actions.is_empty());
    assert_eq!(bound, &input.bind_recovery());
    assert_eq!(bound.address, recipient([7; 32]).address());
    assert_eq!(
        Recipient::recover(bound.address, &bound.note, &keys.d, &keys.z),
        Some(recipient([7; 32]))
    );
    assert_eq!(state.recovery_binding(bound.address), Some(&bound.note));
}

#[test]
fn a_bound_address_keeps_its_first_note_and_a_binding_only_replay_is_refused() {
    let mut state = V03State::new().with_test_programs();
    let first = binding(&Script::default(), vec![recovery([7; 32], 5)]);
    let again = binding(&Script::default(), vec![recovery([7; 32], 6)]);
    let twice = binding(
        &Script::default(),
        vec![recovery([8; 32], 5), recovery([8; 32], 6)],
    );
    let widened = binding(
        &Script::default(),
        vec![recovery([7; 32], 6), recovery([9; 32], 5)],
    );
    let validated_before_the_first =
        ValidatedStateDiff::from_privacy_preserving_transaction(&again, &state, 1, 0).unwrap();
    state
        .transition_from_privacy_preserving_transaction(&first, 1, 0)
        .unwrap();
    let before = state.clone();

    for tx in [&first, &again] {
        assert!(matches!(
            state.transition_from_privacy_preserving_transaction(tx, 2, 0),
            Err(LeeError::InvalidInput(message))
                if message == "The recovery bindings bind no new address"
        ));
    }
    assert!(matches!(
        state.transition_from_privacy_preserving_transaction(&twice, 2, 0),
        Err(LeeError::InvalidInput(message))
            if message == crate::InvalidTransaction::DuplicateRecoveryBinding.to_string()
    ));
    assert!(matches!(
        state.apply_state_diff(validated_before_the_first),
        Err(LeeError::InvalidInput(message))
            if message == "The recovery bindings bind no new address"
    ));
    assert_eq!(state, before);

    state
        .transition_from_privacy_preserving_transaction(&widened, 2, 0)
        .unwrap();

    let address = recipient([7; 32]).address();
    assert_eq!(
        state.recovery_binding(address),
        before.recovery_binding(address)
    );
    assert_eq!(
        state.recovery_binding(recipient([9; 32]).address()),
        Some(&recovery([9; 32], 5).bind_recovery().note)
    );
}

#[test]
fn a_proof_with_neither_private_actions_nor_bindings_is_refused() {
    let mut state = V03State::new().with_test_programs();

    let result = state.transition_from_privacy_preserving_transaction(
        &binding(&Script::default(), Vec::new()),
        1,
        0,
    );

    assert!(matches!(
        result,
        Err(LeeError::InvalidInput(message))
            if message == "Empty commitments, nullifiers and recovery bindings found in message"
    ));
}

#[test]
fn a_signed_transaction_binding_only_bound_addresses_is_accepted() {
    let mut state = V03State::new().with_test_programs();
    state
        .transition_from_privacy_preserving_transaction(
            &binding(&Script::default(), vec![recovery([7; 32], 5)]),
            1,
            0,
        )
        .unwrap();
    let address = recipient([7; 32]).address();
    let stored = state.recovery_binding(address).cloned();
    let keys = test_public_account_keys_1();
    let public = Actor::new(keys.account_id(), scripted_id());
    let proven = execute_and_prove(
        ProvingInput {
            public_context: PublicExecutionContext::new(
                signed_by(vec![public], [keys.account_id()]),
                [keys.account_id()],
            ),
            recoveries: vec![recovery([7; 32], 6)],
            ..proving_input(root(public, &Script::default()))
        },
        &Simulation::default(),
        &scripted_programs(),
        |_| SenderPresentation::Canonical,
        |_, _| false,
        no_seal,
    )
    .unwrap();

    state
        .transition_from_privacy_preserving_transaction(
            &private_tx(proven, vec![Nonce(0)], &[&keys]),
            2,
            0,
        )
        .unwrap();

    assert_eq!(state.recovery_binding(address).cloned(), stored);
    assert_eq!(state.get_account_by_id(keys.account_id()).nonce, Nonce(1));
}
