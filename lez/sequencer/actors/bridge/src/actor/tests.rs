use std::{
    collections::HashSet,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use bridge_core::{DepositMetadata, DepositRecipient, PdaSeed};
use common::HashType;
use kameo::{
    actor::{ActorRef, Spawn as _},
    supervision::RestartPolicy,
};
use lee::{Account, AccountId, ActorState, PublicAccountEvidence};
use logos_blockchain_zone_sdk::core::{
    events::{DepositNote, DepositRecreatedNotes},
    mantle::{
        Note, TxHash,
        ledger::{Inputs, Utxo},
        ops::channel::{deposit::Metadata, withdraw::ChannelWithdrawOp},
    },
};
use sequencer_bedrock_actor::{
    error::Error as BedrockError,
    mock::{CannedChannel, MockBedrockActor},
    protocol::{Ed25519Key, L1Order, ZkPublicKey},
};
use sequencer_storage_actor::{
    mock::{MockStorageActor, StoredValues},
    protocol::{Get, GetRange},
};
use sharding_pool_actor::RestartConfig;

use super::*;

const AT: L1Order = L1Order { slot: 1, index: 0 };

type TestBridge = BridgeActor<MockStorageActor, MockBedrockActor>;

fn channel_id() -> ChannelId {
    ChannelId::from([0; 32])
}

async fn spawn_bridge(
    storage_ref: ActorRef<MockStorageActor>,
    channel: CannedChannel,
) -> ActorRef<TestBridge> {
    let channel = channel.share();
    spawn_bridge_on(storage_ref, move || channel.mock()).await
}

/// A bridge whose Bedrock actors `bedrock` builds.
async fn spawn_bridge_on(
    storage_ref: ActorRef<MockStorageActor>,
    bedrock: impl Fn() -> MockBedrockActor + Send + Sync + 'static,
) -> ActorRef<TestBridge> {
    let bedrock_pool_ref = ShardingPoolActor::spawn(ShardingPoolActor::new(
        RestartConfig {
            policy: RestartPolicy::Never,
            limit: 0,
            within: Duration::ZERO,
        },
        move |_channel_id| bedrock(),
    ));
    let channel_signer_ref = ChannelSigningActor::spawn(ChannelSigningActor::new(
        Ed25519Key::from_bytes(&[1; 32]),
        channel_id(),
        sequencer_bridge::inscribed_block_deposits,
    ));
    TestBridge::spawn(
        TestBridge::new(
            channel_id(),
            storage_ref,
            bedrock_pool_ref,
            channel_signer_ref,
        )
        .await
        .expect("Failed to load the bridge"),
    )
}

/// A deposit of `byte` to a public account, re-created as the channel notes `notes`.
fn deposit(byte: u8, notes: &[NoteId]) -> DepositInfo {
    deposit_to(
        byte,
        PublicAccountEvidence::Pda {
            program: AccountId::new([5; 32]),
            seed: PdaSeed::new([byte; 32]),
        },
        notes,
    )
}

/// A deposit of `byte` to the account `recipient` names, re-created as the channel notes `notes`.
fn deposit_to(byte: u8, recipient: PublicAccountEvidence, notes: &[NoteId]) -> DepositInfo {
    let recipient = DepositRecipient::Identified(recipient);
    let metadata = borsh::to_vec(&DepositMetadata { recipient }).expect("metadata encodes");
    let notes: Vec<DepositNote> = notes
        .iter()
        .map(|&note_id| DepositNote {
            note_id,
            value: u64::from(byte),
            pk: ZkPublicKey::from(num_bigint::BigUint::from(1_u8)),
        })
        .collect();
    DepositInfo {
        op_id: [byte; 32],
        tx_hash: TxHash::from([byte; 32]),
        channel_id: channel_id(),
        inputs: Inputs::empty(),
        amount: u64::from(byte),
        metadata: Metadata::new_unchecked(metadata),
        notes: DepositRecreatedNotes::try_from(notes).expect("deposit notes fit"),
    }
}

/// `deposit` with metadata no mint builds from.
fn unmintable(deposit: DepositInfo) -> DepositInfo {
    DepositInfo {
        metadata: Metadata::new_unchecked(vec![0xff]),
        ..deposit
    }
}

fn note(byte: u8) -> NoteId {
    Utxo::new(
        [byte; 32],
        0,
        Note::new(1, ZkPublicKey::from(num_bigint::BigUint::from(1_u8))),
    )
    .id()
}

fn withdrawal(notes: &[NoteId]) -> WithdrawInfo {
    WithdrawInfo {
        tx_hash: TxHash::from([0; 32]),
        op: ChannelWithdrawOp {
            channel_id: channel_id(),
            inputs: Inputs::try_new(notes.to_vec()).expect("the notes fit"),
        },
    }
}

fn mint_hash(deposit: &DepositInfo) -> HashType {
    deposit_mint(deposit).expect("the mint builds").hash()
}

async fn hand_events(
    bridge: &ActorRef<TestBridge>,
    deposits: Vec<DepositInfo>,
    observed: Vec<DepositInfo>,
    withdrawals: Vec<WithdrawInfo>,
) -> Vec<L1Deposit> {
    bridge
        .ask(L1Events {
            final_deposits: deposits.into_iter().map(|deposit| (AT, deposit)).collect(),
            non_final_deposits: observed,
            final_withdrawals: withdrawals,
        })
        .await
        .expect("Failed to hand the bridge L1 events")
}

/// A store already holding the records of `records` and the withdraw intents of `intents`.
fn stored(records: &[PendingDepositEventRecord], intents: &[NoteId]) -> ActorRef<MockStorageActor> {
    let values = StoredValues::default();
    for record in records {
        values
            .store(&record.deposit_op_id, record)
            .expect("Failed to store a deposit record");
    }
    for note in intents {
        values
            .store(&reconciliation_key(note), &PendingWithdrawalRecord)
            .expect("Failed to store a withdraw intent");
    }
    MockStorageActor::spawn(MockStorageActor::with_values(values))
}

/// The record of `deposit(byte)`, final on L1 at slot `byte`.
fn record(byte: u8) -> PendingDepositEventRecord {
    PendingDepositEventRecord::of(
        L1Order {
            slot: u64::from(byte),
            index: 0,
        },
        &deposit(byte, &[]),
    )
}

/// A state holding the mints of the deposits `op_ids`.
fn minted(op_ids: &[DepositOpId]) -> lee::V03State {
    let bridge_program_id = programs::bridge_account_id();
    let mut state = lee::V03State::new();
    for op_id in op_ids {
        state.force_insert_account(
            bridge_core::deposit_receipt_account_id(bridge_program_id, *op_id),
            Account::default().with_actor_state(bridge_program_id, ActorState::from(vec![1])),
        );
    }
    state
}

async fn final_deposits(
    bridge: &ActorRef<TestBridge>,
    final_state: lee::V03State,
) -> Vec<L1Deposit> {
    bridge
        .ask(FinalDeposits { final_state })
        .await
        .expect("Failed to ask the bridge for final deposits")
}

async fn chain_moved(bridge: &ActorRef<TestBridge>) -> HashSet<[u8; 32]> {
    bridge
        .ask(ChainMoved {
            final_state: lee::V03State::new(),
            head_state: lee::V03State::new(),
        })
        .await
        .expect("Failed to tell the bridge the chain moved")
}

async fn chain_moved_to(
    bridge: &ActorRef<TestBridge>,
    final_state: lee::V03State,
    head_state: lee::V03State,
) -> HashSet<[u8; 32]> {
    bridge
        .ask(ChainMoved {
            final_state,
            head_state,
        })
        .await
        .expect("Failed to tell the bridge the chain moved")
}

async fn proposed(
    bridge: &ActorRef<TestBridge>,
    state: lee::V03State,
    pins: Pins,
) -> Vec<Candidate> {
    bridge
        .ask(ProposeTxs { state, pins })
        .await
        .expect("Failed to ask the bridge for mints")
}

async fn proposed_pins(bridge: &ActorRef<TestBridge>, pins: Pins) -> Vec<Vec<NoteId>> {
    proposed(bridge, lee::V03State::new(), pins)
        .await
        .into_iter()
        .map(|candidate| candidate.pin)
        .collect()
}

async fn stored_deposits(storage_ref: &ActorRef<MockStorageActor>) -> Vec<DepositOpId> {
    storage_ref
        .ask(GetRange::<PendingDepositEventRecord>::new(None, None, 64))
        .await
        .expect("Failed to read the deposit records")
        .into_iter()
        .map(|(op_id, _record)| op_id)
        .collect()
}

async fn holds_intent(storage_ref: &ActorRef<MockStorageActor>, note: &NoteId) -> bool {
    storage_ref
        .ask(Get::<PendingWithdrawalRecord>::new(reconciliation_key(
            note,
        )))
        .await
        .expect("Failed to read a withdraw intent")
        .is_some()
}

/// Each deposit comes back with the mint it backs and its finality.
#[tokio::test]
async fn l1_events_answer_each_deposit_with_its_mint() {
    let storage_ref = MockStorageActor::spawn(MockStorageActor::new());
    let bridge = spawn_bridge(storage_ref, CannedChannel::empty()).await;

    let deposits = hand_events(
        &bridge,
        vec![deposit(1, &[])],
        vec![deposit(2, &[note(2)])],
        Vec::new(),
    )
    .await;

    assert_eq!(
        deposits,
        vec![
            L1Deposit {
                op_id: [1; 32],
                mint: mint_hash(&deposit(1, &[])),
                notes: Vec::new(),
                finality: DepositFinality::Final { at: AT },
            },
            L1Deposit {
                op_id: [2; 32],
                mint: mint_hash(&deposit(2, &[])),
                notes: vec![note_key(&note(2))],
                finality: DepositFinality::NotFinal,
            },
        ]
    );
}

/// A re-delivered deposit is recorded once.
#[tokio::test]
async fn a_final_deposit_is_recorded_once() {
    let storage_ref = MockStorageActor::spawn(MockStorageActor::new());
    let bridge = spawn_bridge(storage_ref.clone(), CannedChannel::empty()).await;

    hand_events(
        &bridge,
        vec![deposit(1, &[]), deposit(2, &[]), deposit(2, &[])],
        Vec::new(),
        Vec::new(),
    )
    .await;
    hand_events(
        &bridge,
        vec![deposit(2, &[]), deposit(3, &[])],
        Vec::new(),
        Vec::new(),
    )
    .await;

    assert_eq!(
        stored_deposits(&storage_ref).await,
        vec![[1; 32], [2; 32], [3; 32]]
    );
    assert_eq!(
        proposed_pins(&bridge, Pins::Allowed).await,
        vec![Vec::new(); 3]
    );
}

/// A restarted node learns the final deposits its stored view may lack.
#[tokio::test]
async fn a_restarted_bridge_answers_with_the_stored_final_deposits() {
    let storage_ref = MockStorageActor::spawn(MockStorageActor::new());
    let bridge = spawn_bridge(storage_ref.clone(), CannedChannel::empty()).await;
    hand_events(&bridge, vec![deposit(1, &[])], Vec::new(), Vec::new()).await;

    let restarted = spawn_bridge(storage_ref, CannedChannel::empty()).await;

    assert_eq!(
        final_deposits(&restarted, lee::V03State::new()).await,
        vec![L1Deposit {
            op_id: [1; 32],
            mint: mint_hash(&deposit(1, &[])),
            notes: Vec::new(),
            finality: DepositFinality::Final { at: AT },
        }]
    );
}

/// The records stay until their mints are final.
#[tokio::test]
async fn a_record_stays_while_its_mint_is_not_final() {
    let storage_ref = MockStorageActor::spawn(MockStorageActor::new());
    let bridge = spawn_bridge(storage_ref.clone(), CannedChannel::empty()).await;
    hand_events(&bridge, vec![deposit(1, &[])], Vec::new(), Vec::new()).await;

    chain_moved(&bridge).await;

    assert_eq!(stored_deposits(&storage_ref).await, vec![[1; 32]]);
}

/// An observed deposit mints pinned on its notes while they are on the branch, and is forgotten
/// once they leave it.
#[tokio::test]
async fn an_observed_deposit_is_forgotten_once_its_notes_leave_the_branch() {
    let storage_ref = MockStorageActor::spawn(MockStorageActor::new());
    let channel = CannedChannel {
        channel_notes: HashSet::from([note(1)]),
        ..CannedChannel::empty()
    };
    let bridge = spawn_bridge(storage_ref.clone(), channel).await;
    hand_events(
        &bridge,
        Vec::new(),
        vec![deposit(1, &[note(1)]), deposit(2, &[note(2)])],
        Vec::new(),
    )
    .await;

    assert_eq!(
        proposed_pins(&bridge, Pins::Allowed).await,
        vec![vec![note(1)]]
    );
    assert_eq!(chain_moved(&bridge).await, HashSet::from([[1; 32]]));
}

/// A final deposit mints from its record, not pinned.
#[tokio::test]
async fn an_observed_deposit_mints_unpinned_once_final() {
    let storage_ref = MockStorageActor::spawn(MockStorageActor::new());
    let channel = CannedChannel {
        channel_notes: HashSet::from([note(1)]),
        ..CannedChannel::empty()
    };
    let bridge = spawn_bridge(storage_ref, channel).await;
    hand_events(
        &bridge,
        Vec::new(),
        vec![deposit(1, &[note(1)])],
        Vec::new(),
    )
    .await;

    hand_events(
        &bridge,
        vec![deposit(1, &[note(1)])],
        Vec::new(),
        Vec::new(),
    )
    .await;

    assert_eq!(
        proposed_pins(&bridge, Pins::Allowed).await,
        vec![Vec::new()]
    );
    assert!(chain_moved(&bridge).await.is_empty());
}

/// A deposit whose pin failed waits for finality, and stays known meanwhile.
#[tokio::test]
async fn a_deposit_whose_pin_failed_is_not_proposed_again() {
    let storage_ref = MockStorageActor::spawn(MockStorageActor::new());
    let channel = CannedChannel {
        channel_notes: HashSet::from([note(1)]),
        ..CannedChannel::empty()
    };
    let bridge = spawn_bridge(storage_ref, channel).await;
    hand_events(
        &bridge,
        Vec::new(),
        vec![deposit(1, &[note(1)])],
        Vec::new(),
    )
    .await;

    bridge
        .tell(PinFailed {
            notes: vec![note(1)],
        })
        .await
        .expect("Failed to tell the bridge of a failed pin");

    assert!(proposed_pins(&bridge, Pins::Allowed).await.is_empty());
    assert_eq!(chain_moved(&bridge).await, HashSet::from([[1; 32]]));
}

/// An intent has to outlive the publishes after it, up to its Bedrock event.
#[tokio::test]
async fn withdraw_intents_survive_later_publishes() {
    let storage_ref = MockStorageActor::spawn(MockStorageActor::new());
    let bridge = spawn_bridge(storage_ref.clone(), CannedChannel::empty()).await;

    for byte in 1..=3 {
        bridge
            .tell(Published {
                released_notes: vec![note(byte)],
            })
            .await
            .expect("Failed to tell the bridge of a publish");
    }
    hand_events(&bridge, Vec::new(), Vec::new(), Vec::new()).await;

    for byte in 1..=3 {
        assert!(holds_intent(&storage_ref, &note(byte)).await);
    }
}

/// A Bedrock event settles the intent it reports, and only that one.
#[tokio::test]
async fn a_withdraw_event_settles_only_its_own_intent() {
    let storage_ref = MockStorageActor::spawn(MockStorageActor::new());
    let bridge = spawn_bridge(storage_ref.clone(), CannedChannel::empty()).await;
    bridge
        .tell(Published {
            released_notes: vec![note(1), note(2)],
        })
        .await
        .expect("Failed to tell the bridge of a publish");

    hand_events(
        &bridge,
        Vec::new(),
        Vec::new(),
        vec![withdrawal(&[note(1), note(3)])],
    )
    .await;

    assert!(!holds_intent(&storage_ref, &note(1)).await);
    assert!(holds_intent(&storage_ref, &note(2)).await);
    assert!(!holds_intent(&storage_ref, &note(3)).await);
}

/// Every stored record is loaded, over more than one page.
#[tokio::test]
async fn a_started_bridge_loads_every_stored_record() {
    let records: Vec<_> = (1..=u8::try_from(2 * RECORDS_PAGE + 1).expect("the count fits a byte"))
        .map(record)
        .collect();
    let bridge = spawn_bridge(stored(&records, &[]), CannedChannel::empty()).await;

    assert_eq!(
        final_deposits(&bridge, lee::V03State::new()).await,
        records
            .iter()
            .map(|record| L1Deposit {
                op_id: record.deposit_op_id,
                mint: record.mint().expect("the mint builds").hash(),
                notes: Vec::new(),
                finality: DepositFinality::Final { at: record.at },
            })
            .collect::<Vec<_>>()
    );
}

/// A stored deposit delivered again keeps its record, and mints from it.
#[tokio::test]
async fn a_stored_deposit_delivered_again_keeps_its_record() {
    let storage_ref = stored(&[record(1)], &[]);
    let bridge = spawn_bridge(storage_ref.clone(), CannedChannel::empty()).await;

    hand_events(&bridge, vec![deposit(1, &[])], Vec::new(), Vec::new()).await;

    assert_eq!(
        storage_ref
            .ask(Get::<PendingDepositEventRecord>::new([1; 32]))
            .await
            .expect("Failed to read a deposit record"),
        Some(record(1))
    );
    assert_eq!(
        proposed_pins(&bridge, Pins::Allowed).await,
        vec![Vec::new()]
    );
}

/// A record is dropped once its mint is final, and the others stay.
#[tokio::test]
async fn a_stored_record_is_dropped_once_its_mint_is_final() {
    let storage_ref = stored(&[record(1), record(2)], &[]);
    let bridge = spawn_bridge(storage_ref.clone(), CannedChannel::empty()).await;

    chain_moved_to(&bridge, minted(&[[1; 32]]), minted(&[[1; 32]])).await;

    assert_eq!(stored_deposits(&storage_ref).await, vec![[2; 32]]);
    assert_eq!(
        final_deposits(&bridge, lee::V03State::new())
            .await
            .iter()
            .map(|deposit| deposit.op_id)
            .collect::<Vec<_>>(),
        vec![[2; 32]]
    );
}

/// A stored record whose mint is on the given final state is left out of the final deposits, and
/// stays stored.
#[tokio::test]
async fn a_stored_record_minted_on_the_final_state_is_not_a_final_deposit() {
    let storage_ref = stored(&[record(1), record(2)], &[]);
    let bridge = spawn_bridge(storage_ref.clone(), CannedChannel::empty()).await;

    let final_deposits = final_deposits(&bridge, minted(&[[1; 32]])).await;

    assert_eq!(
        final_deposits
            .iter()
            .map(|deposit| deposit.op_id)
            .collect::<Vec<_>>(),
        vec![[2; 32]]
    );
    assert_eq!(stored_deposits(&storage_ref).await, vec![[1; 32], [2; 32]]);
}

/// A stored deposit the head already mints is not proposed again.
#[tokio::test]
async fn a_stored_deposit_minted_on_the_head_is_not_proposed() {
    let bridge = spawn_bridge(stored(&[record(1), record(2)], &[]), CannedChannel::empty()).await;

    let proposed = proposed(&bridge, minted(&[[1; 32]]), Pins::Allowed).await;

    assert_eq!(
        proposed
            .iter()
            .map(|candidate| candidate.tx.hash())
            .collect::<Vec<_>>(),
        vec![record(2).mint().expect("the mint builds").hash()]
    );
}

/// An intent stored before the start is settled by its Bedrock event.
#[tokio::test]
async fn a_withdraw_event_settles_an_intent_stored_before_the_start() {
    let storage_ref = stored(&[], &[note(1), note(2)]);
    let bridge = spawn_bridge(storage_ref.clone(), CannedChannel::empty()).await;

    hand_events(
        &bridge,
        Vec::new(),
        Vec::new(),
        vec![withdrawal(&[note(1)])],
    )
    .await;

    assert!(!holds_intent(&storage_ref, &note(1)).await);
    assert!(holds_intent(&storage_ref, &note(2)).await);
}

/// An observed deposit whose mint is final leaves the observed deposits.
#[tokio::test]
async fn an_observed_deposit_minted_final_is_no_longer_observed() {
    let channel = CannedChannel {
        channel_notes: HashSet::from([note(1), note(2)]),
        ..CannedChannel::empty()
    };
    let bridge = spawn_bridge(stored(&[], &[]), channel).await;
    hand_events(
        &bridge,
        Vec::new(),
        vec![deposit(1, &[note(1)]), deposit(2, &[note(2)])],
        Vec::new(),
    )
    .await;

    let kept = chain_moved_to(&bridge, minted(&[[1; 32]]), minted(&[[1; 32]])).await;

    assert_eq!(kept, HashSet::from([[2; 32]]));
    assert_eq!(
        proposed_pins(&bridge, Pins::Allowed).await,
        vec![vec![note(2)]]
    );
}

/// An observed deposit the head mints stays observed after its notes leave the branch.
#[tokio::test]
async fn an_observed_deposit_minted_on_the_head_stays_when_its_notes_leave() {
    let channel = CannedChannel {
        channel_notes: HashSet::from([note(1)]),
        ..CannedChannel::empty()
    }
    .share();
    let bridge = spawn_bridge_on(stored(&[], &[]), {
        let channel = channel.clone();
        move || channel.mock()
    })
    .await;
    hand_events(
        &bridge,
        Vec::new(),
        vec![deposit(1, &[note(1)]), deposit(2, &[note(1)])],
        Vec::new(),
    )
    .await;

    channel.serve(CannedChannel::empty());
    let kept = chain_moved_to(&bridge, lee::V03State::new(), minted(&[[1; 32]])).await;

    assert_eq!(kept, HashSet::from([[1; 32]]));
}

/// An observed deposit the head already mints is not pinned again.
#[tokio::test]
async fn an_observed_deposit_minted_on_the_head_is_not_pinned() {
    let channel = CannedChannel {
        channel_notes: HashSet::from([note(1), note(2)]),
        ..CannedChannel::empty()
    };
    let bridge = spawn_bridge(stored(&[], &[]), channel).await;
    hand_events(
        &bridge,
        Vec::new(),
        vec![deposit(1, &[note(1)]), deposit(2, &[note(2)])],
        Vec::new(),
    )
    .await;

    let pins: Vec<_> = proposed(&bridge, minted(&[[1; 32]]), Pins::Allowed)
        .await
        .into_iter()
        .map(|candidate| candidate.pin)
        .collect();

    assert_eq!(pins, vec![vec![note(2)]]);
}

/// An observed deposit with no notes has nothing to pin, so it waits for finality.
#[tokio::test]
async fn an_observed_deposit_without_notes_is_not_pinned() {
    let bridge = spawn_bridge(stored(&[], &[]), CannedChannel::empty()).await;
    hand_events(&bridge, Vec::new(), vec![deposit(1, &[])], Vec::new()).await;

    assert!(proposed_pins(&bridge, Pins::Allowed).await.is_empty());
    assert_eq!(chain_moved(&bridge).await, HashSet::from([[1; 32]]));
}

/// An observed deposit delivered again is pinned once.
#[tokio::test]
async fn an_observed_deposit_delivered_again_is_pinned_once() {
    let channel = CannedChannel {
        channel_notes: HashSet::from([note(1)]),
        ..CannedChannel::empty()
    };
    let bridge = spawn_bridge(stored(&[], &[]), channel).await;

    for _ in 0..2 {
        hand_events(
            &bridge,
            Vec::new(),
            vec![deposit(1, &[note(1)]), deposit(1, &[note(1)])],
            Vec::new(),
        )
        .await;
    }

    assert_eq!(
        proposed_pins(&bridge, Pins::Allowed).await,
        vec![vec![note(1)]]
    );
}

/// A recorded deposit reported again before finality mints from its record, not pinned.
#[tokio::test]
async fn a_recorded_deposit_reported_as_not_final_is_not_pinned() {
    let channel = CannedChannel {
        channel_notes: HashSet::from([note(1)]),
        ..CannedChannel::empty()
    };
    let bridge = spawn_bridge(stored(&[record(1)], &[]), channel).await;

    hand_events(
        &bridge,
        Vec::new(),
        vec![deposit(1, &[note(1)])],
        Vec::new(),
    )
    .await;

    assert_eq!(
        proposed_pins(&bridge, Pins::Allowed).await,
        vec![Vec::new()]
    );
    assert!(chain_moved(&bridge).await.is_empty());
}

/// A deposit whose mint does not build is left out of every answer.
#[tokio::test]
async fn a_deposit_whose_mint_does_not_build_is_skipped() {
    let channel = CannedChannel {
        channel_notes: HashSet::from([note(2)]),
        ..CannedChannel::empty()
    };
    let bridge = spawn_bridge(stored(&[], &[]), channel).await;

    let deposits = hand_events(
        &bridge,
        vec![unmintable(deposit(1, &[]))],
        vec![unmintable(deposit(2, &[note(2)]))],
        Vec::new(),
    )
    .await;

    assert!(deposits.is_empty());
    assert!(
        final_deposits(&bridge, lee::V03State::new())
            .await
            .is_empty()
    );
    assert!(proposed_pins(&bridge, Pins::Allowed).await.is_empty());
}

/// A mint to a restricted account can never settle, so it is not proposed.
#[tokio::test]
async fn a_mint_to_a_restricted_account_is_not_proposed() {
    let bridge = spawn_bridge(stored(&[], &[]), CannedChannel::empty()).await;
    let restricted = deposit_to(
        1,
        PublicAccountEvidence::Pda {
            program: programs::fee_account_id(),
            seed: fee_core::fee_state_seed(),
        },
        &[],
    );
    hand_events(
        &bridge,
        vec![restricted, deposit(2, &[])],
        Vec::new(),
        Vec::new(),
    )
    .await;

    assert_eq!(
        proposed(&bridge, lee::V03State::new(), Pins::Allowed)
            .await
            .iter()
            .map(|candidate| candidate.tx.hash())
            .collect::<Vec<_>>(),
        vec![mint_hash(&deposit(2, &[]))]
    );
}

/// Without the channel's notes, observed deposits are neither pinned nor dropped.
#[tokio::test]
async fn without_the_channel_notes_observed_deposits_are_kept_and_not_pinned() {
    let bridge = spawn_bridge_on(stored(&[], &[]), || {
        let mut mock = MockBedrockActor::default();
        mock.expect_handle_get_channel_notes()
            .returning(|_msg, _ctx| {
                Err(BedrockError::NodeRequestFailed(anyhow!(
                    "The node is unreachable"
                )))
            });
        mock
    })
    .await;
    hand_events(
        &bridge,
        Vec::new(),
        vec![deposit(1, &[note(1)])],
        Vec::new(),
    )
    .await;

    assert!(proposed_pins(&bridge, Pins::Allowed).await.is_empty());
    assert_eq!(chain_moved(&bridge).await, HashSet::from([[1; 32]]));
}

/// Without pins, only final deposits mint, and the channel's notes are not read.
#[tokio::test]
async fn without_pins_only_final_deposits_are_proposed() {
    let notes_read = Arc::new(AtomicBool::new(false));
    let bridge = spawn_bridge_on(stored(&[record(2)], &[]), {
        let notes_read = Arc::clone(&notes_read);
        move || {
            let notes_read = Arc::clone(&notes_read);
            let mut mock = MockBedrockActor::default();
            mock.expect_handle_get_channel_notes()
                .returning(move |_msg, _ctx| {
                    notes_read.store(true, Ordering::SeqCst);
                    Ok(HashSet::from([note(1)]))
                });
            mock
        }
    })
    .await;
    hand_events(
        &bridge,
        Vec::new(),
        vec![deposit(1, &[note(1)])],
        Vec::new(),
    )
    .await;

    assert_eq!(proposed_pins(&bridge, Pins::None).await, vec![Vec::new()]);
    assert!(!notes_read.load(Ordering::SeqCst));
    assert_eq!(
        proposed_pins(&bridge, Pins::Allowed).await,
        vec![Vec::new(), vec![note(1)]],
        "the observed deposit has to be pinnable"
    );
}
