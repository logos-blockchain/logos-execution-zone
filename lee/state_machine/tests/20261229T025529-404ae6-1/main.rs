//! Finding 20261229T025529-404ae6/1.
//!
//! Spec (Messages / Recovery bindings): "Recovery bindings are introduced by privacy-preserving
//! transactions and at genesis. Each address is bound at most once: a binding for an address
//! already bound, in state or earlier in the same transaction, fails the transaction."
//!
//! `GenesisBuilder::with_recovery_bindings` (via `V03State::with_recovery_bindings`) inserts each
//! binding with `insert_mut`, so a second binding for an already-bound address silently replaces
//! the first instead of being refused. The genesis state ends up binding the address to a note the
//! address's owner cannot open.

use std::panic::{AssertUnwindSafe, catch_unwind};

use lee::{GenesisBuilder, Recipient, RecipientEncryption, RecoveryBinding, V03State};
use lee_core::{
    EphemeralSecretKey, NullifierPublicKey, PrivateAccountKind, encryption::ViewingPublicKey,
};

const D: [u8; 32] = [1; 32];
const Z: [u8; 32] = [2; 32];

fn owner() -> Recipient {
    Recipient {
        npk: NullifierPublicKey([3; 32]),
        vpk: ViewingPublicKey::from_seed(&D, &Z),
        kind: PrivateAccountKind::Regular,
        opening: None,
    }
}

fn first_binding() -> RecoveryBinding {
    RecipientEncryption {
        recipient: owner(),
        esk: EphemeralSecretKey([4; 32]),
    }
    .bind_recovery()
}

// A second binding at the same address whose note is encrypted to someone else's viewing key.
fn second_binding_for_same_address() -> RecoveryBinding {
    let other = RecipientEncryption {
        recipient: Recipient {
            vpk: ViewingPublicKey::from_seed(&[9; 32], &[9; 32]),
            ..owner()
        },
        esk: EphemeralSecretKey([5; 32]),
    }
    .bind_recovery();
    RecoveryBinding {
        address: owner().address(),
        note: other.note,
    }
}

#[test]
fn genesis_refuses_a_second_recovery_binding_for_an_already_bound_address() {
    let address = owner().address();
    let first = first_binding();
    assert_eq!(first.address, address);
    assert_eq!(
        Recipient::recover(address, &first.note, &D, &Z),
        Some(owner()),
        "sanity: the first binding opens to its owner"
    );

    let built = catch_unwind(AssertUnwindSafe(|| {
        GenesisBuilder::new()
            .with_recovery_bindings([first.clone(), second_binding_for_same_address()])
            .build()
    }));

    // Conforming behaviour: building genesis with a duplicate address is refused (here: panics,
    // as genesis has no transaction to fail). If it is not refused, the address must at least
    // still be bound only once, to the note first bound to it.
    if let Ok(state) = built {
        let stored = state
            .recovery_binding(address)
            .cloned()
            .expect("the address is bound");
        assert!(
            stored == first.note,
            "Each address is bound at most once: genesis silently re-bound {address} to a second \
             note, replacing the first"
        );
    }
}

#[test]
fn a_state_refuses_to_rebind_an_address_it_already_binds() {
    let address = owner().address();
    let first = first_binding();
    let state = V03State::new().with_recovery_bindings([first.clone()]);

    let rebound = catch_unwind(AssertUnwindSafe(|| {
        state
            .clone()
            .with_recovery_bindings([second_binding_for_same_address()])
    }));

    if let Ok(state) = rebound {
        let stored = state
            .recovery_binding(address)
            .cloned()
            .expect("the address is bound");
        assert!(
            stored == first.note,
            "Each address is bound at most once: the state silently re-bound {address}"
        );
        assert!(
            Recipient::recover(address, &stored, &D, &Z).is_some(),
            "the owner can no longer recover its own address"
        );
    }
}
