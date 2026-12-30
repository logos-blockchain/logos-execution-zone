//! Proof for finding 20261229T023302-d2d125/1.
//!
//! Spec (Accounts / Actor states): "If an account has no entry for a program in its
//! `actor_states` map, that program's actor state is empty bytes. Writing empty bytes to an
//! actor state removes its entry, so the `actor_states` map never stores an empty value."
//!
//! `set_actor_state` prunes, but the derived borsh and serde decoders accept an entry whose
//! value is empty, so a decoded `Account` can store an empty value. That account reads the same
//! actor states as the default account, yet it is not equal to it and commits differently.

use lee_core::{
    Commitment,
    account::{Account, AccountData, AccountId, ActorState},
};

/// borsh(Account { nonce: 0, actor_states: { [9; 32] => [] } })
fn account_with_empty_entry_borsh() -> Vec<u8> {
    let mut bytes = vec![0_u8; 16]; // nonce 0, u128 LE
    bytes.extend_from_slice(&1_u32.to_le_bytes()); // one entry
    bytes.extend_from_slice(&[9_u8; 32]); // program AccountId
    bytes.extend_from_slice(&0_u32.to_le_bytes()); // empty actor state
    bytes
}

#[test]
fn borsh_decoding_never_yields_an_empty_actor_state_value() {
    let decoded: Result<Account, _> = borsh::from_slice(&account_with_empty_entry_borsh());
    if let Ok(account) = decoded {
        let program = AccountId::new([9; 32]);
        // The account is observably the default account: every actor state reads empty.
        assert_eq!(account.data.actor_state(program), &ActorState::empty());
        assert!(
            account.data.actor_states.values().all(|v| !v.is_empty()),
            "decoded Account stores an empty actor-state value: {:?}; it differs from \
             Account::default() (equal: {}) and its commitment differs (equal: {})",
            account.data.actor_states,
            account == Account::default(),
            Commitment::new(&program, &account) == Commitment::new(&program, &Account::default()),
        );
    }
}

#[test]
fn json_decoding_never_yields_an_empty_actor_state_value() {
    let json = r#"{"actor_states":{"11111111111111111111111111111112":[]}}"#;
    if let Ok(data) = serde_json::from_str::<AccountData>(json) {
        assert!(
            data.actor_states.values().all(|v| !v.is_empty()),
            "decoded AccountData stores an empty actor-state value: {:?}",
            data.actor_states
        );
    }
}
