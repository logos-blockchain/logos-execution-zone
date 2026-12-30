use lee::{
    execute_unproven_with_cross_messages, privacy_preserving_transaction::circuit::ProgramCatalog,
};
use lee_core::{
    DummyOutput, MessageWitness, NullifierWitness, PrivateWitness, ProvingInput, RegularKey,
    RootCall, SenderPresentation, WitnessKind,
    account::{AccountId, Actor, ActorState},
    encryption::ViewingPublicKey,
    execution_state::*,
    native_token::{self, Message},
    program::{MessageBody, ReceiveInput, Response, Transition},
};

// A public reader previously sent ReadState to a private native balance.
// Its reply crosses back during the claim. The public root either transfers
// to that private balance or writes to the same reader as the reply.
#[derive(Default)]
pub struct Live;
impl ExecutionEnvironment for Live {
    type Error = ExecutionError;
    fn admits(&mut self, _: AccountId) -> Result<bool, Self::Error> {
        Ok(true)
    }
    fn public_actor_state(&mut self, _: Actor) -> Result<ActorState, Self::Error> {
        Ok(ActorState::empty())
    }
    fn promote(&mut self, _: Placement, _: u64, _: &MessageBody) -> Result<bool, Self::Error> {
        Ok(true)
    }
    fn handle_message(
        &mut self,
        i: &ReceiveInput,
        _: &TransitionView<'_>,
    ) -> Result<Transition, Self::Error> {
        if i.receiver.program_account_id == native_token::NATIVE_TOKEN_PROGRAM_ID {
            return Ok(native_token::handle_message(i).unwrap());
        }
        // Deterministic public program stores 1 on a reply and 2 on root invocation.
        let byte = if i.from.is_some() { 1u8 } else { 2u8 };
        Ok(Response::set_state(ActorState::from(vec![byte])).into_transition(i.clone()))
    }
}
pub fn run(transfer: bool) -> (PublicOutcome, lee_core::PrivacyPreservingCircuitOutput) {
    let w = PrivateWitness {
        vpk: ViewingPublicKey::from_seed(&[1; 32], &[2; 32]),
        random_seed: [3; 32],
        kind: WitnessKind::Regular(RegularKey::Nullifying([4; 32])),
        nullifier: NullifierWitness::Init {
            commitment_root: [0; 32],
        },
        address_openings: Default::default(),
        signer_programs: Default::default(),
    };
    let reader = Actor::new(AccountId::new([7; 32]), AccountId::new([8; 32]));
    let payer = Actor::native_balance(AccountId::new([9; 32]));
    let claim = MessageBody {
        from: reader,
        to: Actor::native_balance(w.account_id()),
        message: borsh::to_vec(&Message::ReadState).unwrap(),
    };
    let root = if transfer {
        RootCall {
            to: payer,
            message: borsh::to_vec(&Message::Transfer {
                to: w.account_id(),
                amount: 0,
            })
            .unwrap(),
        }
    } else {
        RootCall {
            to: reader,
            message: vec![2],
        }
    };
    let mut ctx = PublicExecutionContext::new([(reader, Authority::None)], []);
    if transfer {
        ctx.actors.insert(payer, Authority::Signer);
        ctx.authorized_accounts.insert(payer.account_id);
        ctx.promotions.insert(0);
    }
    let whole = WholeExecution::new(
        ctx.clone(),
        TransactionEntry::Sync(root.clone()),
        vec![claim.clone()],
        None,
        std::slice::from_ref(&w),
    )
    .unwrap()
    .execute(&mut Live)
    .unwrap();
    let segments = whole.predicted_cross_messages;
    assert_eq!(segments.len(), 2);
    assert!(segments[0].is_empty());
    assert_eq!(segments[1].len(), usize::from(transfer));
    let input = ProvingInput {
        root: TransactionEntry::Sync(root),
        claims: vec![MessageWitness {
            body: claim,
            rho: None,
            membership_proof: (0, vec![]),
            filler: DummyOutput::default(),
        }],
        private_witnesses: vec![w],
        public_context: ctx,
        fee: None,
        dummy_inputs: vec![],
        ciphertext_padding: None,
        recoveries: vec![],
        private_promotions: Default::default(),
    };
    let output = execute_unproven_with_cross_messages(
        input,
        segments,
        &ProgramCatalog::default(),
        |_: Actor| SenderPresentation::Canonical,
        |_, _| false,
        |_| Ok(vec![]),
    )
    .unwrap();
    (whole.public, output)
}
