use std::{
    collections::{BTreeMap, BTreeSet, btree_map::Entry},
    sync::Arc,
};

use lee_core::{
    Commitment,
    account::{AccountId, Actor, ActorState, Cycles},
    execution_state::{ExecutionEnvironment, ExecutionError, Placement, TransitionView},
    native_token::{self, NATIVE_TOKEN_PROGRAM_ID},
    program::{MessageBody, PROGRAM_LOADER_ACCOUNT_ID, ReceiveInput, Transition},
    signing_key::signature_program_id,
};
use risc0_binfmt::MemoryImage;
use tracing::debug;

use super::{loader_actor_state, run_program_loader};
use crate::{
    V03State,
    error::{InvalidProgramBehaviorError, LeeError},
    program::{Program, charge, load_program},
    signature,
};

pub(super) struct PublicBackend<'state> {
    state: &'state V03State,
    cycle_budget: Cycles,
    cycles_used: &'state mut Cycles,
    program_commitments: Vec<Commitment>,
    promotions: BTreeSet<u64>,
    evidence: BTreeSet<AccountId>,
    /// Each address pays its resolution and cache lookup once per transaction.
    resolved: BTreeMap<AccountId, (Program, Option<Arc<MemoryImage>>)>,
}

impl<'state> PublicBackend<'state> {
    pub(super) const fn new(
        state: &'state V03State,
        cycle_budget: Cycles,
        cycles_used: &'state mut Cycles,
        promotions: BTreeSet<u64>,
        evidence: BTreeSet<AccountId>,
    ) -> Self {
        Self {
            state,
            cycle_budget,
            cycles_used,
            program_commitments: Vec::new(),
            promotions,
            evidence,
            resolved: BTreeMap::new(),
        }
    }

    pub(super) const fn state(&self) -> &'state V03State {
        self.state
    }

    pub(super) fn finish(self) -> Result<Vec<Commitment>, LeeError> {
        if let Some(&index) = self.promotions.first() {
            return Err(ExecutionError::UnreachedPromotion { index }.into());
        }
        Ok(self.program_commitments)
    }
}

impl ExecutionEnvironment for PublicBackend<'_> {
    type Error = LeeError;

    fn handle_message(
        &mut self,
        input: &ReceiveInput,
        view: &TransitionView<'_>,
    ) -> Result<Transition, LeeError> {
        let state = self.state;
        let program_account_id = input.receiver.program_account_id;
        debug!(program = ?program_account_id, ?input, "Program input");
        let transition = if program_account_id == signature_program_id() {
            signature::program::handle_message(input)
                .map_err(InvalidProgramBehaviorError::SetKeyFailed)?
        } else if program_account_id == PROGRAM_LOADER_ACCOUNT_ID {
            const ABSENT: &ActorState = &ActorState::empty();
            // Any loader message may change what this address resolves to.
            self.resolved.remove(&input.receiver.account_id);
            let (transition, new_commitment) = run_program_loader(
                input,
                |account_id| loader_actor_state(view, state, account_id).unwrap_or(ABSENT),
                self.cycle_budget,
                self.cycles_used,
            )?;
            self.program_commitments.extend(new_commitment);
            transition
        } else if program_account_id == NATIVE_TOKEN_PROGRAM_ID {
            native_token::handle_message(input)
                .map_err(InvalidProgramBehaviorError::NativeTransferFailed)?
        } else {
            let (program, image) = match self.resolved.entry(program_account_id) {
                Entry::Occupied(resolved) => resolved.into_mut(),
                Entry::Vacant(slot) => {
                    let program = load_program(program_account_id, |account_id| {
                        loader_actor_state(view, state, account_id)
                    })
                    .ok_or(LeeError::UnknownProgram {
                        at_root: view.at_root(),
                    })?;
                    charge(
                        program.resolution_cycles(),
                        self.cycle_budget,
                        self.cycles_used,
                    )?;
                    slot.insert((program, None))
                }
            };
            program.handle_message_metered(input, self.cycle_budget, self.cycles_used, image)?
        };
        debug!(program = ?program_account_id, ?transition, "Program transition");
        Ok(transition)
    }

    fn public_actor_state(&mut self, actor: Actor) -> Result<ActorState, LeeError> {
        Ok(self
            .state
            .get_account_by_id_ref(actor.account_id)
            .map_or_else(ActorState::empty, |account| {
                account.data.actor_state(actor.program_account_id).clone()
            }))
    }

    fn admits(&mut self, account_id: AccountId) -> Result<bool, LeeError> {
        Ok(self.state.get_account_by_id_ref(account_id).is_some()
            || self.evidence.contains(&account_id))
    }

    fn promote(
        &mut self,
        placement: Placement,
        index: u64,
        _body: &MessageBody,
    ) -> Result<bool, LeeError> {
        Ok(placement == Placement::Public && self.promotions.remove(&index))
    }
}
