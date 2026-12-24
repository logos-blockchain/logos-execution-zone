use hex_literal::hex;
use lee_core::{EncryptedNote, RecoveryBinding};

use super::*;

#[test]
fn every_part_of_the_state_changes_its_root() {
    let account_id = AccountId::new([1; 32]);
    let [first, second] = [[2; 32], [3; 32]].map(Commitment::from_byte_array);
    let state = V03State::new().with_public_account_balances([(account_id, 100)]);

    let mut with_commitments = state.clone();
    with_commitments.private_state.0.extend(&[first, second]);
    // The same commitments, under one more past root.
    let mut with_past_root = state.clone();
    with_past_root.private_state.0.extend(&[first]);
    with_past_root.private_state.0.extend(&[second]);
    assert_eq!(
        with_past_root.commitment_root(),
        with_commitments.commitment_root()
    );
    let mut with_nullifier = state.clone();
    with_nullifier.private_state.1.insert(
        Nullifier::for_account_initialization(&account_id, &[4; 32]),
        (),
    );

    let states = [
        state
            .clone()
            .with_public_account_balances([(account_id, 101)]),
        state
            .clone()
            .with_empty_public_accounts([AccountId::new([5; 32])]),
        with_commitments,
        with_past_root,
        with_nullifier,
        state.clone().with_recovery_bindings([RecoveryBinding {
            address: account_id,
            note: EncryptedNote::default(),
        }]),
        state.clone().with_zone([6; 32]),
        state,
    ];
    let roots: BTreeSet<[u8; 32]> = states.iter().map(V03State::state_root).collect();
    assert_eq!(roots.len(), states.len());
}

/// The expected root was computed outside this crate.
#[test]
fn a_known_root() {
    let nullifier: Nullifier = borsh::from_slice(&[3; 32]).unwrap();
    let state = V03State::new()
        .with_public_account_balances([
            (AccountId::new([1; 32]), 100),
            (AccountId::new([2; 32]), 200),
        ])
        .with_private_accounts([(Commitment::from_byte_array([4; 32]), nullifier)])
        .with_recovery_bindings([RecoveryBinding {
            address: AccountId::new([5; 32]),
            note: EncryptedNote::default(),
        }])
        .with_zone([6; 32]);
    assert_eq!(
        state.state_root(),
        hex!("42edd3af8f4f8275fd238db405f2d607ce727d79e41ba56d7aea36e8aaabf37c")
    );
}

#[test]
fn a_stored_state_keeps_its_root() {
    let account_id = AccountId::new([1; 32]);
    let mut state = V03State::new().with_public_account_balances([(account_id, 100)]);
    for byte in 0..5 {
        state
            .private_state
            .0
            .extend(&[Commitment::from_byte_array([byte; 32])]);
    }

    let stored: V03State = borsh::from_slice(&borsh::to_vec(&state).unwrap()).unwrap();
    assert_eq!(stored.state_root(), state.state_root());
}
