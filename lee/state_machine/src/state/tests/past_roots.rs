use super::*;

#[test]
fn each_block_records_the_root_it_leaves() {
    let mut state = V03State::new();
    let mut expected = vec![state.commitment_root()];
    for byte in 0..9_u8 {
        // Two transactions in one block.
        for commitment in [[byte; 32], [!byte; 32]] {
            let commitments = [Commitment::from_byte_array(commitment)];
            state.private_state.0.append(&commitments, &[]);
        }
        state.close_block();
        expected.push(state.commitment_root());
    }
    // A block that adds no commitments records the same root again.
    state.close_block();
    expected.push(state.commitment_root());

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
