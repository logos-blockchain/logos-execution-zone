use lee_core::{FeeTransfer, account::Cycles};

use super::*;
use crate::{
    privacy_preserving_transaction::circuit::simulate_privacy_preserving_transaction,
    test_utils::{
        authorized_key, private_witness, rotated, sign_private_witnesses, with_signature_program,
    },
};

const FEE: Balance = 5;
const FEE_INBOX: AccountId = AccountId::new([0xFE; 32]);

// `pre` after a spend by `keys` that rotated its key to the one at `rotation_count`.
fn spent(keys: &TestPrivateKeys, pre: &Account, balance: Balance, rotation_count: u128) -> Account {
    let account = Account {
        nonce: pre.nonce.private_account_nonce_increment(&keys.nsk()),
        ..pre.clone()
    }
    .with_actor_state(NATIVE_TOKEN_PROGRAM_ID, encode_balance(balance));
    rotated(account, &keys.ask, rotation_count)
}

fn holds(state: &V03State, keys: &TestPrivateKeys, account: &Account) -> bool {
    state
        .get_proof_for_commitment(&Commitment::new(&keys.account_id(), account))
        .is_some()
}

// A private transfer of `amount` from `keys`'s `pre` to `recipient`'s fresh account, its witnesses
// unsigned.
fn unsigned_transfer(
    state: &V03State,
    keys: &TestPrivateKeys,
    pre: &Account,
    recipient: &TestPrivateKeys,
    amount: Balance,
) -> ProvingInput {
    let membership_proof = state
        .get_proof_for_commitment(&Commitment::new(&keys.account_id(), pre))
        .expect("the sender's commitment is in state");
    ProvingInput {
        private_witnesses: vec![
            update_witness(keys, pre.clone(), membership_proof),
            init_witness(recipient),
        ],
        ..proving_input(root(
            Actor::native_balance(keys.account_id()),
            &transfer(recipient.account_id(), amount),
        ))
    }
}

fn simulate_signed(input: &ProvingInput) -> Result<Cycles, LeeError> {
    simulate_privacy_preserving_transaction(
        input,
        &Simulation::default(),
        &with_signature_program(ProgramCatalog::default()),
        [],
        |_| SenderPresentation::Canonical,
        |_, _| true,
    )
}

fn transfer_tx(
    state: &V03State,
    keys: &TestPrivateKeys,
    pre: &Account,
    recipient: &TestPrivateKeys,
    amount: Balance,
) -> PrivacyPreservingTransaction {
    let proven = execute_and_prove(
        unsigned_transfer(state, keys, pre, recipient, amount),
        &Simulation::default(),
        &ProgramCatalog::default(),
        |_| SenderPresentation::Canonical,
        |_, _| true,
        no_seal,
    )
    .unwrap();
    private_tx(proven, vec![], &[])
}

#[test]
fn a_private_transfer_rotates_the_sender_key() {
    let keys = test_private_account_keys_1();
    let pre = Account::funded(100);
    let mut state = V03State::new().with_private_account(&keys, &pre);

    let tx = transfer_tx(&state, &keys, &pre, &test_private_account_keys_2(), 37);
    state
        .transition_from_privacy_preserving_transaction(&tx, 1, 0)
        .unwrap();

    assert!(holds(&state, &keys, &spent(&keys, &pre, 63, 1)));
}

#[test]
fn a_second_transfer_signs_with_the_rotated_key() {
    let keys = test_private_account_keys_1();
    let pre = Account::funded(100);
    let mut state = V03State::new().with_private_account(&keys, &pre);
    let first = transfer_tx(&state, &keys, &pre, &test_private_account_keys_2(), 37);
    state
        .transition_from_privacy_preserving_transaction(&first, 1, 0)
        .unwrap();
    let rotated = spent(&keys, &pre, 63, 1);

    let other_recipient = TestPrivateKeys {
        ask: AuthorizationSecretKey([51; 32]),
        d: [52; 32],
        z: [53; 32],
    };
    let second = transfer_tx(&state, &keys, &rotated, &other_recipient, 13);
    state
        .transition_from_privacy_preserving_transaction(&second, 2, 0)
        .unwrap();

    assert!(holds(&state, &keys, &spent(&keys, &rotated, 50, 2)));
}

#[test]
fn a_wrong_signature_fails_the_simulation() {
    let keys = test_private_account_keys_1();
    let pre = Account::funded(100);
    let state = V03State::new().with_private_account(&keys, &pre);
    let recipient = test_private_account_keys_2();
    let mut input = unsigned_transfer(&state, &keys, &pre, &recipient, 37);
    sign_private_witnesses(&mut input);
    assert!(simulate_signed(&input).is_ok());

    let WitnessKind::Regular {
        key: RegularKey::Authorized { auth, .. },
        ..
    } = &mut input.private_witnesses[0].kind
    else {
        panic!("the sender's witness signs");
    };
    auth.auth_data[0] ^= 1;

    assert!(simulate_signed(&input).is_err());
}

#[test]
fn a_signature_over_another_root_fails() {
    let keys = test_private_account_keys_1();
    let pre = Account::funded(100);
    let state = V03State::new().with_private_account(&keys, &pre);
    let recipient = test_private_account_keys_2();
    let mut signed = unsigned_transfer(&state, &keys, &pre, &recipient, 37);
    sign_private_witnesses(&mut signed);

    let other_root = ProvingInput {
        private_witnesses: signed.private_witnesses,
        ..unsigned_transfer(&state, &keys, &pre, &recipient, 38)
    };

    assert!(simulate_signed(&other_root).is_err());
}

#[test]
fn a_public_root_with_a_private_signer_authorizes() {
    let sender = test_public_account_keys_1();
    let recipient = test_private_account_keys_1();
    let mut state = V03State::new()
        .with_signature_program()
        .with_public_account_balances([(sender.account_id(), 200)]);

    let sender_actor = Actor::native_balance(sender.account_id());
    let proven = execute_and_prove(
        ProvingInput {
            public_context: PublicExecutionContext::new(
                signed_by(vec![sender_actor], [sender.account_id()]),
                [sender.account_id()],
            ),
            private_witnesses: vec![private_witness(
                &recipient,
                authorized_key(&recipient.ask, &Account::default()),
                NullifierWitness::Init {
                    commitment_root: DUMMY_COMMITMENT_HASH,
                },
            )],
            ..proving_input(root(sender_actor, &transfer(recipient.account_id(), 37)))
        },
        &Simulation {
            public_actor_states: [(sender_actor, encode_balance(37))].into(),
            admitted_accounts: None,
        },
        &ProgramCatalog::default(),
        |_| SenderPresentation::Canonical,
        |_, _| true,
        no_seal,
    )
    .unwrap();
    let tx = private_tx(
        proven,
        vec![state.get_account_by_id(sender.account_id()).nonce],
        &[&sender],
    );
    state
        .transition_from_privacy_preserving_transaction(&tx, 1, 0)
        .unwrap();

    assert!(holds(
        &state,
        &recipient,
        &spent(&recipient, &Account::default(), 37, 1)
    ));
}

#[test]
fn a_fee_only_payer_signs() {
    let signer = test_public_account_keys_1();
    let payer = test_private_account_keys_1();
    let payer_account = Account::funded(100);
    let recipient = AccountId::new([0x77; 32]);
    let mut state = V03State::new()
        .with_private_account(&payer, &payer_account)
        .with_public_account_balances([(signer.account_id(), 30), (recipient, 0), (FEE_INBOX, 0)]);
    let sender = Actor::native_balance(signer.account_id());
    let membership_proof = state
        .get_proof_for_commitment(&Commitment::new(&payer.account_id(), &payer_account))
        .expect("the payer's commitment is in state");
    let RegularKey::Authorized { nsk, auth } = authorized_key(&payer.ask, &payer_account) else {
        unreachable!("an authorized key");
    };
    let proven = execute_and_prove(
        ProvingInput {
            public_context: PublicExecutionContext::new(
                signed_by(
                    vec![
                        sender,
                        Actor::native_balance(recipient),
                        Actor::native_balance(FEE_INBOX),
                    ],
                    [signer.account_id()],
                ),
                [signer.account_id()],
            ),
            private_witnesses: vec![PrivateWitness {
                kind: WitnessKind::Regular {
                    initial_key: payer.initial_key(),
                    key: RegularKey::FeeOnly { nsk, auth },
                },
                ..update_witness(&payer, payer_account.clone(), membership_proof)
            }],
            fee: Some(FeeTransfer {
                payer: payer.account_id(),
                recipient: FEE_INBOX,
                amount: FEE,
                refund_to: None,
                tip: 0,
            }),
            ..proving_input(root(sender, &transfer(recipient, 30)))
        },
        &Simulation {
            public_actor_states: [(sender, encode_balance(30))].into(),
            admitted_accounts: None,
        },
        &ProgramCatalog::default(),
        |_| SenderPresentation::Canonical,
        |_, _| false,
        no_seal,
    )
    .unwrap();
    let tx = private_tx(
        proven,
        vec![state.get_account_by_id(signer.account_id()).nonce],
        &[&signer],
    );

    state
        .transition_from_privacy_preserving_transaction(&tx, 1, 0)
        .unwrap();

    assert!(holds(&state, &payer, &spent(&payer, &payer_account, 95, 1)));
}
