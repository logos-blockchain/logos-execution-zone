//! Proof for finding 20261229T034613-cdfb28/1.
//!
//! Spec, Mixed execution / In the circuit: "A public root opens a segment in the same way. [...]
//! Each such delivery's subtree is closed by `EndPrivateSubtree`, and the segment by
//! `EndPublicSubtree`."
//!
//! A segment opened by a private-to-public delivery is closed by `EndPublicSubtree`, but the
//! segment a public root opens is never closed: the circuit records no end marker for it.

use std::collections::BTreeSet;

use lee::{
    AccountId, Actor, Authority, BoundaryStep, MessageBody, ProvingInput, PublicExecutionContext,
    RootCall, SenderPresentation, TransactionEntry, execute_unproven_with_cross_messages,
    privacy_preserving_transaction::circuit::ProgramCatalog,
};
use lee_core::{
    execution_state::{ExecutionEnvironment, ExecutionError, PrivatePart, TransitionView},
    program::{ReceiveInput, Transition},
};

fn public_root_input() -> (Actor, ProvingInput) {
    let public = Actor::new(AccountId::new([7; 32]), AccountId::new([8; 32]));
    let input = ProvingInput {
        root: TransactionEntry::Sync(RootCall {
            to: public,
            message: b"m".to_vec(),
        }),
        claims: Vec::new(),
        fee: None,
        public_context: PublicExecutionContext::new([(public, Authority::None)], []),
        private_witnesses: Vec::new(),
        dummy_inputs: Vec::new(),
        ciphertext_padding: None,
        recoveries: Vec::new(),
        private_promotions: BTreeSet::new(),
    };
    (public, input)
}

struct NoTransitions;

impl ExecutionEnvironment for NoTransitions {
    type Error = ExecutionError;

    fn handle_message(
        &mut self,
        _input: &ReceiveInput,
        _view: &TransitionView<'_>,
    ) -> Result<Transition, ExecutionError> {
        panic!("no private transition is scheduled");
    }
}

/// Guest source path (lee_core's shared executor, `PrivatePart`).
#[test]
fn source_public_root_segment_is_closed_by_end_public_subtree() {
    let (public, input) = public_root_input();
    let outcome = PrivatePart::new(
        input.public_context.clone(),
        TransactionEntry::Sync(RootCall {
            to: public,
            message: b"m".to_vec(),
        }),
        Vec::new(),
        None,
        &[],
        vec![Vec::new()],
    )
    .expect("the private part starts")
    .execute(&mut NoTransitions)
    .expect("the private part runs");
    assert_eq!(
        outcome.boundary,
        vec![BoundaryStep::EndPublicSubtree],
        "spec: the segment a public root opens is closed by EndPublicSubtree"
    );
}

/// Committed ELF path (circuit executed in RISC0 dev mode).
#[test]
fn elf_public_root_segment_is_closed_by_end_public_subtree() {
    let (_, input) = public_root_input();
    let output = execute_unproven_with_cross_messages(
        input,
        vec![Vec::new()],
        &ProgramCatalog::default(),
        |_: Actor| SenderPresentation::Canonical,
        |_, _: &MessageBody| false,
        |_: &[MessageBody]| Ok(Vec::new()),
    )
    .expect("the circuit runs");
    assert_eq!(
        output.execution.boundary,
        vec![BoundaryStep::EndPublicSubtree],
        "spec: the segment a public root opens is closed by EndPublicSubtree"
    );
}
