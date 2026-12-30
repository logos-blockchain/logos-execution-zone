use lee_core::{
    AuthorizationSecretKey, NullifierWitness, PrivateWitness, RegularKey, RootCall, WitnessKind,
    account::{AccountId, Actor, ActorState},
    encryption::ViewingPublicKey,
    execution_state::{
        Authority, ExecutionEnvironment, ExecutionError, PublicExecutionContext, TransactionEntry,
        TransitionView, WholeExecution,
    },
    program::{ReceiveInput, Response, SyncMessage, Transition},
};
use std::collections::BTreeSet;

fn witness(tag: u8) -> PrivateWitness {
    PrivateWitness {
        vpk: ViewingPublicKey::from_seed(&[tag; 32], &[tag; 32]),
        random_seed: [tag; 32],
        kind: WitnessKind::Regular(RegularKey::Authorized(AuthorizationSecretKey([tag; 32]))),
        nullifier: NullifierWitness::Init {
            commitment_root: [8; 32],
        },
        address_openings: BTreeSet::new(),
        signer_programs: BTreeSet::new(),
    }
}

struct Script {
    root: Actor,
    relay: Actor,
    sink: Actor,
    aliases: BTreeSet<Actor>,
    received: Option<BTreeSet<Actor>>,
}

impl ExecutionEnvironment for Script {
    type Error = ExecutionError;
    fn admits(&mut self, _: AccountId) -> Result<bool, Self::Error> {
        Ok(true)
    }
    fn public_actor_state(&mut self, _: Actor) -> Result<ActorState, Self::Error> {
        Ok(ActorState::empty())
    }
    fn handle_message(
        &mut self,
        input: &ReceiveInput,
        _: &TransitionView<'_>,
    ) -> Result<Transition, Self::Error> {
        let mut response = Response::keep_state();
        if input.receiver == self.root {
            assert_eq!(input.grants, self.aliases);
            response =
                response.send(SyncMessage::new(self.relay, &()).with_grants(input.grants.clone()));
        } else if input.receiver == self.relay {
            assert_eq!(input.grants, self.aliases);
            let selected = *input.grants.last().unwrap();
            response = response.send(SyncMessage::new(self.sink, &()).with_grants([selected]));
        } else {
            assert_eq!(input.receiver, self.sink);
            self.received = Some(input.grants.clone());
        }
        Ok(response.into_transition(input.clone()))
    }
}

#[test]
fn forwarding_one_held_alias_preserves_the_selected_actor() {
    let mut owner = witness(1);
    let other = witness(2);
    let program = AccountId::new([9; 32]);
    owner.signer_programs.insert(program);
    owner.address_openings.extend([[3; 32], [4; 32]]);
    let aliases: BTreeSet<_> = owner
        .address_openings
        .iter()
        .map(|f| Actor::new(owner.account_id().blinded(f), program))
        .collect();
    assert_eq!(aliases.len(), 2);
    let root = Actor::new(AccountId::new([5; 32]), program);
    let mut context = PublicExecutionContext::new([(root, Authority::None)], []);
    context.private_signers = aliases.clone();
    let mut script = Script {
        root,
        relay: Actor::new(other.account_id(), program),
        sink: Actor::new(other.account_id(), AccountId::new([6; 32])),
        aliases,
        received: None,
    };
    WholeExecution::new(
        context,
        TransactionEntry::Sync(RootCall {
            to: root,
            message: vec![],
        }),
        vec![],
        None,
        &[owner, other],
    )
    .unwrap()
    .execute(&mut script)
    .unwrap();
    assert_eq!(
        script.received.unwrap(),
        BTreeSet::from([*script.aliases.last().unwrap()]),
        "private relay selected the larger alias but attachment substituted the smaller one"
    );
}
