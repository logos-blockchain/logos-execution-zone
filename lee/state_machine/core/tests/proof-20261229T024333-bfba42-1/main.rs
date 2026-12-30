//! Finding 20261229T024333-bfba42/1.
//!
//! Spec, Programs > Native token program: "Any other encoding is rejected: an actor state whose
//! length is neither 0 nor 16 bytes, and 16 zero bytes" and "Insufficient balance, overflow, an
//! undecodable message or a non-canonical balance fails the transaction."
//!
//! `Transfer` and `Credit` decode the pre-state and fail on a non-canonical one; `ReadState`
//! replies with it unchecked, so a non-canonical native balance reaches the reader instead of
//! failing the transaction.

use std::collections::BTreeSet;

use lee_core::{
    account::{AccountId, Actor, ActorState},
    native_token::{self, Message},
    program::ReceiveInput,
};

fn read_state_with_pre_state(bytes: Vec<u8>) -> ReceiveInput {
    let reader = Actor::new(AccountId::new([9; 32]), AccountId::new([8; 32]));
    ReceiveInput {
        receiver: Actor::native_balance(AccountId::new([1; 32])),
        from: Some(reader),
        grants: BTreeSet::new(),
        pre_state: ActorState::from(bytes),
        message: borsh::to_vec(&Message::ReadState).unwrap(),
    }
}

#[test]
fn transfer_rejects_a_non_canonical_balance() {
    // Control: the debit path enforces the canonical encoding.
    let mut input = read_state_with_pre_state(vec![0; 16]);
    input.grants.insert(input.receiver);
    input.message = borsh::to_vec(&Message::Transfer {
        to: AccountId::new([2; 32]),
        amount: 0,
    })
    .unwrap();
    assert!(native_token::handle_message(&input).is_err());
}

#[test]
fn read_state_of_a_non_canonical_balance_fails() {
    for bytes in [vec![0_u8; 16], vec![1_u8; 15], vec![1_u8; 17]] {
        let result = native_token::handle_message(&read_state_with_pre_state(bytes.clone()));
        assert!(
            result.is_err(),
            "ReadState over non-canonical native balance {bytes:?} succeeded and replied with it: \
             {:?}",
            result.map(|transition| transition.response.sync_messages)
        );
    }
}
