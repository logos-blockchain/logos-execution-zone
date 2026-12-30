use lee_core::{
    RootCall,
    account::{AccountId, Actor, ActorState},
    execution_state::{
        Authority, ExecutionEnvironment, ExecutionError, PublicExecutionContext, TransactionEntry,
        TransitionView, WholeExecution,
    },
    program::{ReceiveInput, Response, Transition},
};

struct Guest(Response);
impl ExecutionEnvironment for Guest {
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
        Ok(self.0.clone().into_transition(input.clone()))
    }
}

#[test]
fn empty_unsigned_window_fails_execution() {
    let to = Actor::new(AccountId::new([1; 32]), AccountId::new([2; 32]));
    let execute = |response| {
        WholeExecution::new(
            PublicExecutionContext::new([(to, Authority::None)], []),
            TransactionEntry::Sync(RootCall {
                to,
                message: vec![],
            }),
            vec![],
            None,
            &[],
        )
        .unwrap()
        .execute(&mut Guest(response))
    };
    assert!(execute(Response::keep_state().timestamp_window(..1)).is_ok());
    let outcomes = [
        Response::keep_state().block_window(..0),
        Response::keep_state().timestamp_window(..0),
    ]
    .map(|response| {
        assert!(!response.validity.is_valid_at(0, 0));
        execute(response).map(|_| ())
    });
    assert!(
        outcomes
            .iter()
            .all(|result| matches!(result, Err(ExecutionError::EmptyValidityWindowIntersection))),
        "no u64 is below zero, got block and timestamp results {outcomes:?}"
    );
}
