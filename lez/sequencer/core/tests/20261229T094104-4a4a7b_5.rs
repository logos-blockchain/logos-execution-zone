use common::{test_utils::test_fee_declaration, transaction::LeeTransaction};
use lee::{
    AccountId, Actor, PublicTransaction, V03State,
    public_transaction::{Message, WitnessSet},
};
use sequencer_core::{fees::screen, is_sequencer_only_program};
use std::collections::BTreeMap;

#[test]
fn an_explicit_payer_must_sign_even_on_an_exempt_call() {
    let config = Actor::new(
        system_accounts::sequencer_stake_config_account_id(),
        programs::sequencer_stake_account_id(),
    );
    assert!(!is_sequencer_only_program(config.program_account_id));
    let sequencer_key = (1..=255)
        .find_map(|n| sequencer_stake_core::SequencerKey::new([n; 32]))
        .unwrap();
    let mut message = Message::try_new(
        config,
        [(config, lee::Authority::None)],
        BTreeMap::new(),
        sequencer_stake_core::Message::FinalizeUnstake { sequencer_key },
    )
    .unwrap();
    let state = V03State::new();
    let wrap = |msg| {
        LeeTransaction::Public(PublicTransaction::new(
            msg,
            WitnessSet::from_raw_parts(vec![]),
        ))
        .transaction_stateless_check()
        .unwrap()
    };
    screen(&wrap(message.clone()), &state).expect("control: no declared fee");
    message.fee = Some(test_fee_declaration(AccountId::new([71; 32])));
    let tx = wrap(message);
    assert!(!tx.is_fee_authorized());
    tx.authenticate_at_head(&state, |_, _| None).unwrap();
    assert!(
        screen(&tx, &state).is_err(),
        "fee screen accepted a declaration naming an unsigned payer"
    );
}
