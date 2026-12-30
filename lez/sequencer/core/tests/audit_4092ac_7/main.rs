// 20261228T235256-4092ac/7
use chain_state::{Tip, apply_block, full_stake_releases::stake_entries};
use common::{test_utils::produce_dummy_block, transaction::LeeTransaction};
use lee::{
    Account, AccountId, Actor, PublicTransaction, V03State,
    test_utils::{TestSigner, signer_nonces, witness_for_zone},
};
use logos_blockchain_zone_sdk::key_management_system_service::keys::Ed25519Key;

// Signed fixtures from sequencer/core/src/tests.rs.
const TEST_INSCRIPTION: [u8; 32] = [0xA1; 32];
/// The channel the slash fixtures are staked and signed on.
const TEST_CHANNEL_ID: [u8; 32] = [0xC1; 32];
/// The salt `system_accounts::sequencer_stake_config_account` leaves in the config.
const TEST_STAKE_SALT: [u8; 32] = [0; 32];
fn test_sequencer_key(seed: u8) -> sequencer_stake_core::SequencerKey {
    let bytes = Ed25519Key::from_bytes(&[seed; 32]).public_key().to_bytes();
    sequencer_stake_core::SequencerKey::new(bytes)
        .expect("a channel signing public key is a valid Ed25519 public key")
}
fn stake_transaction(
    state: &V03State,
    funding: (AccountId, &TestSigner),
    ownership: (AccountId, &TestSigner),
    sequencer_key: sequencer_stake_core::SequencerKey,
    amount: u128,
) -> PublicTransaction {
    let (funding_id, funding_key) = funding;
    let (ownership_id, ownership_key) = ownership;
    let sequencer_stake_program_id = programs::sequencer_stake_account_id();
    let has_record = !state
        .get_account_by_id(ownership_id)
        .data
        .actor_state(sequencer_stake_program_id)
        .is_empty();
    let ownership = Actor::new(ownership_id, sequencer_stake_program_id);
    let message = lee::public_transaction::Message {
        admission_evidence: vec![stake_funds_evidence(&ownership_id)],
        ..lee::public_transaction::Message::try_new(
            ownership,
            lee::test_utils::signed_by(
                vec![
                    ownership,
                    Actor::native_balance(system_accounts::stake_funds_account_id(&ownership_id)),
                    Actor::native_balance(funding_id),
                    Actor::new(
                        system_accounts::sequencer_stake_config_account_id(),
                        sequencer_stake_program_id,
                    ),
                ],
                signer_nonces(
                    &[funding_key, ownership_key],
                    vec![
                        state.get_account_by_id(funding_id).nonce,
                        state.get_account_by_id(ownership_id).nonce,
                    ],
                )
                .keys()
                .copied(),
            ),
            signer_nonces(
                &[funding_key, ownership_key],
                vec![
                    state.get_account_by_id(funding_id).nonce,
                    state.get_account_by_id(ownership_id).nonce,
                ],
            ),
            sequencer_stake_core::Message::Stake {
                sequencer_key,
                amount,
                has_record,
                funding: funding_id,
            },
        )
        .unwrap()
    };
    let witness_set = witness_for_zone(&message, &state.zone(), &[funding_key, ownership_key]);
    PublicTransaction::new(message, witness_set)
}

fn stake_funds_evidence(ownership_id: &AccountId) -> lee::PublicAccountEvidence {
    lee::PublicAccountEvidence::Pda {
        program: programs::sequencer_stake_account_id(),
        seed: sequencer_stake_core::stake_funds_seed(ownership_id),
    }
}
fn test_approval(
    seed: u8,
    sequencer_key: sequencer_stake_core::SequencerKey,
) -> sequencer_stake_core::SlashApproval {
    test_approval_on(TEST_CHANNEL_ID, TEST_STAKE_SALT, seed, sequencer_key)
}

/// The same, over `channel_id` and `salt` instead of the chain's own.
fn test_approval_on(
    channel_id: [u8; 32],
    salt: [u8; 32],
    seed: u8,
    sequencer_key: sequencer_stake_core::SequencerKey,
) -> sequencer_stake_core::SlashApproval {
    let key = Ed25519Key::from_bytes(&[seed; 32]);
    let message = sequencer_stake_core::slash_approval_message(
        channel_id,
        salt,
        sequencer_key,
        TEST_INSCRIPTION,
    );
    sequencer_stake_core::SlashApproval {
        signer: sequencer_stake_core::SequencerKey::new(key.public_key().to_bytes())
            .expect("a channel signing public key is a valid Ed25519 public key"),
        signature: key.sign_payload(&message).to_bytes().to_vec(),
    }
}

fn slash_transaction(
    ownership_id: AccountId,
    sequencer_key: sequencer_stake_core::SequencerKey,
    approvals: Vec<sequencer_stake_core::SlashApproval>,
) -> PublicTransaction {
    let LeeTransaction::Public(tx) = sequencer_slasher_actor::build_slash_tx(
        ownership_id,
        &sequencer_slasher_actor::protocol::Offence {
            offender: sequencer_key,
            inscription: TEST_INSCRIPTION,
        },
        approvals,
    )
    .expect("Slash tx should build") else {
        unreachable!("build_slash_tx builds a public transaction")
    };
    tx
}

#[test]
fn slash_replay_must_not_burn_replacement_stake() {
    let mut state = testnet_initial_state::initial_state();
    let amount = system_accounts::DEFAULT_MINIMUM_SEQUENCER_STAKE;
    let funding = TestSigner::new(41);
    state.force_insert_account(funding.account_id(), Account::funded(5 * amount));
    let program = programs::sequencer_stake_account_id();
    state.force_insert_account(
        system_accounts::sequencer_stake_config_account_id(),
        system_accounts::sequencer_stake_config_account(
            Some(sequencer_core::config::default_channel_params()),
            Some(TEST_CHANNEL_ID),
        ),
    );
    let mut scratch = state.clone();
    let mut stakes = vec![];
    for seed in [0x44, 0x45, 0x46] {
        let owner = TestSigner::new(seed);
        let stake = stake_transaction(
            &scratch,
            (funding.account_id(), &funding),
            (owner.account_id(), &owner),
            test_sequencer_key(seed),
            amount,
        );
        scratch
            .transition_from_public_transaction(&stake, 1, 100)
            .unwrap();
        stakes.push(LeeTransaction::Public(stake));
    }
    let genesis = produce_dummy_block(1, None, stakes);
    apply_block(None, &genesis, &mut state).unwrap();
    let key = test_sequencer_key(0x44);
    let owner = TestSigner::new(0x44);
    let slash = LeeTransaction::Public(slash_transaction(
        owner.account_id(),
        key,
        vec![test_approval(0x45, key), test_approval(0x46, key)],
    ));
    let first = produce_dummy_block(2, Some(genesis.header.hash), vec![slash.clone()]);
    apply_block(Some(&Tip::from(&genesis)), &first, &mut state).unwrap();
    assert!(!stake_entries(&state).contains_key(&key));
    let restake = stake_transaction(
        &state,
        (funding.account_id(), &funding),
        (owner.account_id(), &owner),
        key,
        amount,
    );
    let replacement = produce_dummy_block(
        3,
        Some(first.header.hash),
        vec![LeeTransaction::Public(restake)],
    );
    apply_block(Some(&Tip::from(&first)), &replacement, &mut state).unwrap();
    assert_eq!(stake_entries(&state)[&key].total_staked, amount);
    let repeated = produce_dummy_block(4, Some(replacement.header.hash), vec![slash]);
    assert_eq!(first.body.transactions[0], repeated.body.transactions[0]);
    let result = apply_block(Some(&Tip::from(&replacement)), &repeated, &mut state);
    if result.is_ok() {
        assert!(!stake_entries(&state).contains_key(&key));
        let sink = sequencer_stake_core::slash_sink_account_id(program);
        assert_eq!(
            state.get_account_by_id(sink).data.native_balance().unwrap(),
            2 * amount
        );
        panic!("identical Slash accepted twice, burning both stakes for the same inscription");
    }
}
