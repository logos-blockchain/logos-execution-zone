//! Finding 20261229T024049-2a9896/1.
//!
//! Spec, Programs / Message processing / Entries: "Entries run in the order claims, root, fee
//! transfer". A privacy-preserving transaction whose root is public and whose claim's private
//! handler calls a declared public actor runs claims-before-root in the prover's whole execution,
//! but at settlement (`PublicPart`) the public root runs first and the claim's proven crossing is
//! replayed only after the root's subtree.

use std::collections::{BTreeSet, HashMap};

use lee_core::{
    NullifierPublicKey, NullifierSecretKey, NullifierWitness, PrivateWitness, RegularKey, RootCall,
    SenderPresentation, WitnessKind,
    account::{AccountId, Actor, ActorState},
    encryption::ViewingPublicKey,
    execution_state::{
        Authority, ExecutionEnvironment, ExecutionError, PrivatePart, PublicExecutionContext,
        PublicPart, TransactionEntry, TransitionView, WholeExecution,
    },
    program::{MessageBody, ReceiveInput, Response, SyncMessage, Transition},
};

const PUB: Actor = Actor::new(AccountId::new([1; 32]), AccountId::new([9; 32]));

type Handler = Box<dyn FnMut(&ReceiveInput) -> Transition>;

#[derive(Default)]
struct Env {
    handlers: HashMap<Actor, Handler>,
    log: Vec<(Actor, Vec<u8>)>,
}

impl ExecutionEnvironment for Env {
    type Error = ExecutionError;

    fn handle_message(
        &mut self,
        input: &ReceiveInput,
        _view: &TransitionView<'_>,
    ) -> Result<Transition, ExecutionError> {
        self.log.push((input.receiver, input.message.clone()));
        let handler = self
            .handlers
            .get_mut(&input.receiver)
            .unwrap_or_else(|| panic!("no handler for {:?}", input.receiver));
        Ok(handler(input))
    }

    fn public_actor_state(&mut self, _actor: Actor) -> Result<ActorState, ExecutionError> {
        Ok(ActorState::empty())
    }

    fn present(&mut self, _sender: Actor) -> Result<SenderPresentation, ExecutionError> {
        Ok(SenderPresentation::Canonical)
    }

    fn admits(&mut self, _account_id: AccountId) -> Result<bool, ExecutionError> {
        Ok(true)
    }
}

fn witness() -> (PrivateWitness, AccountId) {
    let nsk = NullifierSecretKey::from(&lee_core::AuthorizationSecretKey([1; 32]));
    let vpk = ViewingPublicKey::from_seed(&[1; 32], &[1; 32]);
    let npk = NullifierPublicKey::from(&nsk);
    let account_id = AccountId::for_regular_private_account(&npk, &vpk);
    (
        PrivateWitness {
            vpk,
            random_seed: [0; 32],
            kind: WitnessKind::Regular(RegularKey::Nullifying(nsk)),
            nullifier: NullifierWitness::Init {
                commitment_root: [8; 32],
            },
            address_openings: BTreeSet::new(),
            signer_programs: BTreeSet::new(),
        },
        account_id,
    )
}

fn env(claimant: Actor) -> Env {
    let mut env = Env::default();
    // The public actor appends every message it receives to its state.
    env.handlers.insert(
        PUB,
        Box::new(|input: &ReceiveInput| {
            let mut state = input.pre_state.to_vec();
            state.extend_from_slice(&input.message);
            state.push(b';');
            Response::set_state(state).into_transition(input.clone())
        }),
    );
    // The claimant, a private actor, calls the declared public actor when it receives its claim.
    env.handlers.insert(
        claimant,
        Box::new(|input: &ReceiveInput| {
            Response::keep_state()
                .send(SyncMessage {
                    to: PUB,
                    message: b"claim".to_vec(),
                    pda_seeds: BTreeSet::new(),
                    grants: BTreeSet::new(),
                })
                .into_transition(input.clone())
        }),
    );
    env
}

#[test]
fn settlement_runs_claims_before_a_public_root() {
    let (witness, account_id) = witness();
    let witnesses = [witness];
    let claimant = Actor::new(account_id, AccountId::new([8; 32]));
    let context = PublicExecutionContext::new([(PUB, Authority::None)], []);
    let root = RootCall {
        to: PUB,
        message: b"root".to_vec(),
    };
    let claim = MessageBody {
        from: Actor::new(AccountId::new([5; 32]), AccountId::new([8; 32])),
        to: claimant,
        message: b"stored".to_vec(),
    };

    // Prover: the whole execution.
    let mut whole_env = env(claimant);
    let whole = WholeExecution::new(
        context.clone(),
        TransactionEntry::Sync(root.clone()),
        vec![claim.clone()],
        None,
        &witnesses,
    )
    .unwrap()
    .execute(&mut whole_env)
    .unwrap();

    // Circuit: the private part.
    let mut private_env = env(claimant);
    let private = PrivatePart::new(
        context.clone(),
        TransactionEntry::Sync(root.clone()),
        vec![claim],
        None,
        &witnesses,
        whole.predicted_cross_messages.clone(),
    )
    .unwrap()
    .execute(&mut private_env)
    .unwrap();

    // Settlement: the public part.
    let mut public_env = env(claimant);
    let public = PublicPart::new(context, Some(root), private.boundary)
        .unwrap()
        .execute(&mut public_env)
        .unwrap();

    let public_deliveries = |env: &Env| -> Vec<Vec<u8>> {
        env.log
            .iter()
            .filter(|(receiver, _)| *receiver == PUB)
            .map(|(_, message)| message.clone())
            .collect()
    };
    let state = |accounts: &std::collections::BTreeMap<AccountId, lee_core::account::AccountData>| {
        accounts[&PUB.account_id]
            .actor_state(PUB.program_account_id)
            .to_vec()
    };

    // Claims run before the root: the claim's call reaches PUB first.
    assert_eq!(
        public_deliveries(&whole_env),
        vec![b"claim".to_vec(), b"root".to_vec()],
        "the whole execution runs claims, then the root"
    );
    assert_eq!(
        public_deliveries(&public_env),
        public_deliveries(&whole_env),
        "settlement must deliver the claim's public call before the public root (claims, root, fee)"
    );
    assert_eq!(
        String::from_utf8(state(&public.accounts)).unwrap(),
        String::from_utf8(state(&whole.public.accounts)).unwrap(),
        "settlement's public post-state must match the proven execution order"
    );
}
