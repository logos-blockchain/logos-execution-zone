use super::*;

#[test]
fn past_roots_are_kept_in_order_and_once_each() {
    let mut state = V03State::new();
    let mut expected = vec![state.commitment_root()];
    for byte in 0..9 {
        state
            .private_state
            .0
            .extend(&[Commitment::from_byte_array([byte; 32])]);
        expected.push(state.commitment_root());
        // A transaction that adds no leaves leaves the root as it was.
        state.private_state.0.append(&[], &[]);
    }

    let loaded: V03State = borsh::from_slice(&borsh::to_vec(&state).unwrap()).unwrap();
    assert_eq!(loaded, state);
    for state in [state, loaded] {
        assert_eq!(
            state.private_state.0.past_roots.merkle_tree.leaves(),
            expected
        );
        assert!(
            expected
                .iter()
                .all(|root| state.is_known_commitment_root(root))
        );
        assert!(!state.is_known_commitment_root(&[7; 32]));
    }
}
