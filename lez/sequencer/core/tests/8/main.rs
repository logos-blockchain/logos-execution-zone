include!("../finality_support/setup.rs");
use kameo::message::{Context, Message};
use kameo_actors::pubsub::{Publish, Subscribe};
use lee::{
    AccountId, Actor, PublicTransaction, V03State,
    test_utils::{TestSigner, signer_nonces, witness_for_zone},
};
use logos_blockchain_zone_sdk::key_management_system_service::keys::Ed25519Key;
use sequencer_core::StakeConfigUpdate;
#[derive(kameo::Actor)]
struct Listener(tokio::sync::mpsc::UnboundedSender<StakeConfigUpdate>);
impl Message<StakeConfigUpdate> for Listener {
    type Reply = ();
    async fn handle(&mut self, update: StakeConfigUpdate, _ctx: &mut Context<Self, Self::Reply>) {
        self.0.send(update).unwrap();
    }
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
#[tokio::test]
async fn local_production_refreshes_stake_view() {
    let bus = PubSub::spawn(PubSub::new(DeliveryStrategy::Guaranteed));
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let subscriber = Listener::spawn(Listener(tx));
    bus.ask(Subscribe(subscriber.clone())).await.unwrap();
    let (mut core, pool) = start_sequencer_bare_on(
        bus.clone(),
        setup_sequencer_config(),
        CannedChannel::empty().share(),
    )
    .await;
    let genesis = entry_of(&block_at(&core, 1).await.unwrap(), MsgId::root());
    core.on_channel_update(&ChannelUpdate {
        view: ViewChange::Extension(vec![genesis]),
        ..empty_channel_update()
    })
    .await;
    let keys = testnet_initial_state::initial_pub_accounts_private_keys();
    let funding = TestSigner::from(&keys[0].secret);
    let owner = TestSigner::from(&keys[1].secret);
    let key = sequencer_stake_core::SequencerKey::new(
        Ed25519Key::from_bytes(&[44; 32]).public_key().to_bytes(),
    )
    .unwrap();
    let stake = core
        .with_state(|s| {
            stake_transaction(
                s,
                (funding.account_id(), &funding),
                (owner.account_id(), &owner),
                key,
                system_accounts::DEFAULT_MINIMUM_SEQUENCER_STAKE,
            )
        })
        .await;
    let tx = LeeTransaction::Public(stake);
    core.admit(&tx).await.unwrap();
    pool.try_push((TransactionOrigin::User, tx)).unwrap();
    let height = core.run_production_turn().await.unwrap();
    assert_eq!(height, 2);
    assert!(
        core.with_state(|s| sequencer_core::committee_discovery::read_config(s)
            .unwrap()
            .entries
            .contains_key(&key))
            .await,
        "stake must have landed"
    );
    // A marker on the same FIFO drains all earlier publications without relying on a sleep.
    bus.ask(Publish(StakeConfigUpdate::default()))
        .await
        .unwrap();
    let mut seen = Vec::new();
    loop {
        let event = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .unwrap()
            .unwrap();
        if event == StakeConfigUpdate::default() {
            break;
        }
        seen.push(event);
    }
    assert!(!seen.is_empty(), "genesis refresh must reach subscriber");
    assert!(
        seen.last().unwrap().staked.contains(&key.to_bytes()),
        "local head contains a new stake but the committee subscriber still has the genesis keys"
    );
}
