use std::collections::{BTreeSet, HashMap};

use borsh::{BorshDeserialize, BorshSerialize};
use lee_core::{
    MembershipProof, PrivacyPreservingCircuitInput, PrivacyPreservingCircuitOutput,
    ProgramImageWitness, ProvenExecution, ProvingInput, PublicationMode, SenderPresentation,
    ShadowProgramWitness,
    account::{AccountId, Actor, ActorState, Cycles},
    execution_state::{
        ExecutionEnvironment, ExecutionError, Placement, PredictedCrossMessages, PrivatePart,
        PublicExecutionContext, TransactionEntry, TransitionView, WholeExecution,
    },
    from_frame,
    native_token::{self, NATIVE_TOKEN_PROGRAM_ID},
    program::{
        MessageBody, PROGRAM_LOADER_ACCOUNT_ID, ProgramHeader, ReceiveInput, Response, Transition,
    },
    signing_key::{
        KeyType, SignatureRotation, SignatureState, SigningKeyState, signature_program_id,
    },
    to_frame,
};
use risc0_zkvm::{
    AssumptionReceipt, ExecutorEnv, ExecutorEnvBuilder, InnerReceipt, MaybePruned, ProverOpts,
    Receipt, SessionStats, default_executor, default_prover, sha::Digestible as _,
};

use crate::{
    PRIVACY_PRESERVING_CIRCUIT_ELF, PRIVACY_PRESERVING_CIRCUIT_ID, PublicTransaction,
    error::{InvalidProgramBehaviorError, LeeError},
    program::{DEFAULT_PUBLIC_CYCLE_BUDGET, Program, check_exit_code, transition_journal},
    validated_state_diff::{charged_cycles, run_program_loader},
};

/// Borsh tag of `InnerReceipt::Composite`, the only receipt variant that nests in risc0-zkvm 3.1.0.
const COMPOSITE_RECEIPT_TAG: u8 = 0;

/// Proof of the privacy preserving execution circuit.
#[derive(Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Proof(pub(crate) Vec<u8>);

impl std::fmt::Debug for Proof {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[proof redacted for brevity ({} bytes)]", self.0.len())
    }
}

impl Proof {
    #[must_use]
    pub fn into_inner(self) -> Vec<u8> {
        self.0
    }

    /// The proof's length in bytes.
    #[must_use]
    pub const fn size(&self) -> usize {
        self.0.len()
    }

    #[must_use]
    pub const fn from_inner(inner: Vec<u8>) -> Self {
        Self(inner)
    }

    pub(crate) fn is_valid_for(
        &self,
        public_context: &PublicExecutionContext,
        execution: &ProvenExecution,
    ) -> bool {
        // Refused by tag: decoding a composite receipt recurses without bound.
        if self.0.first() == Some(&COMPOSITE_RECEIPT_TAG) {
            return false;
        }
        let Ok(inner) = borsh::from_slice::<InnerReceipt>(&self.0) else {
            return false;
        };
        // One encoding per proof: a succinct receipt, or a fake one that only a dev-mode verifier
        // accepts, with its claim pruned to the digest verification compares.
        let canonical = match &inner {
            InnerReceipt::Succinct(receipt) => matches!(receipt.claim, MaybePruned::Pruned(_)),
            InnerReceipt::Fake(receipt) => matches!(receipt.claim, MaybePruned::Pruned(_)),
            InnerReceipt::Composite(_) | InnerReceipt::Groth16(_) | _ => false,
        };
        if !canonical {
            return false;
        }
        let receipt = Receipt::new(
            inner,
            lee_core::to_borsh_frame(&(public_context, execution)),
        );
        receipt.verify(PRIVACY_PRESERVING_CIRCUIT_ID).is_ok()
    }
}

#[derive(Clone)]
pub enum ProgramKind {
    /// Publicly disclosed.
    Disclosed,
    /// Never deployed to LEZ's public state.
    Shadow,
    /// An immutable program executed without disclosing which one it is.
    Undisclosed {
        program_header: ProgramHeader,
        membership_proof: MembershipProof,
    },
}

#[derive(Clone)]
pub struct Dependency {
    pub program: Program,
    pub kind: ProgramKind,
}

#[derive(Clone, Default)]
pub struct ProgramCatalog {
    // TODO: avoid having a copy of the bytecode of each program.
    /// Every program this execution may dispatch, keyed by the account address it's deployed at
    /// — never its bytecode identity, since the same bytecode may be deployed more than once at
    /// different addresses. The caller building this off-chain (e.g. the wallet) already knows
    /// which program lives where; there's no live state to look it up against inside a pure
    /// proving function.
    pub programs: HashMap<AccountId, Dependency>,
}

impl FromIterator<(AccountId, Program)> for ProgramCatalog {
    fn from_iter<I: IntoIterator<Item = (AccountId, Program)>>(iter: I) -> Self {
        Self {
            programs: iter
                .into_iter()
                .map(|(account_id, program)| {
                    (
                        account_id,
                        Dependency {
                            program,
                            kind: ProgramKind::Disclosed,
                        },
                    )
                })
                .collect(),
        }
    }
}

impl<const N: usize> From<[(AccountId, Program); N]> for ProgramCatalog {
    fn from(entries: [(AccountId, Program); N]) -> Self {
        entries.into_iter().collect()
    }
}

impl ProgramCatalog {
    /// Resolves the program at `account_id`, which must be
    /// `AccountId::for_shadow_program(&program.id())`, via a fresh [`ShadowProgramWitness`]
    /// instead of a public claim.
    #[must_use]
    pub fn with_shadow(mut self, account_id: AccountId) -> Self {
        if let Some(dependency) = self.programs.get_mut(&account_id) {
            dependency.kind = ProgramKind::Shadow;
        }
        self
    }

    /// `ProgramImageClaim::Undisclosed` instead of `Disclosed`.
    #[must_use]
    pub fn with_undisclosed(
        mut self,
        account_id: AccountId,
        program_header: ProgramHeader,
        membership_proof: MembershipProof,
    ) -> Self {
        if let Some(dependency) = self.programs.get_mut(&account_id) {
            dependency.kind = ProgramKind::Undisclosed {
                program_header,
                membership_proof,
            };
        }
        self
    }
}

/// Public states assumed for simulation purposes of a private part of a transaction.
#[derive(Clone, Default)]
pub struct Simulation {
    pub public_actor_states: HashMap<Actor, ActorState>,
    /// The public accounts settlement admits, or `None` to admit every one.
    pub admitted_accounts: Option<BTreeSet<AccountId>>,
}

impl Simulation {
    /// Each signer's rotation, one past the signature state stored here, as settlement runs it.
    fn rotations(
        &self,
        signers: impl IntoIterator<Item = AccountId>,
    ) -> Result<Vec<SignatureRotation>, LeeError> {
        // The next key is signed only after simulation, and nothing reads it.
        const NEXT: SigningKeyState = SigningKeyState {
            key_type: KeyType::Schnorr,
            key_commitment: [0; 32],
        };
        signers
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(|signer| {
                let stored = self
                    .public_actor_states
                    .get(&Actor::new(signer, signature_program_id()))
                    .map(SignatureState::stored)
                    .transpose()?
                    .flatten();
                let mut rotation_count = SignatureState::count_of(stored);
                rotation_count.increment();
                Ok(SignatureRotation {
                    signer,
                    rotation_count,
                    next: NEXT,
                })
            })
            .collect()
    }
}

/// What a private actor is presented as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Presenting {
    Sender,
    Grant,
}

/// Chooses how a private actor is presented; a closure presents a grant as it would a sender.
pub trait Presenter {
    fn present(&mut self, presenting: Presenting, actor: Actor) -> SenderPresentation;
}

impl<F: FnMut(Actor) -> SenderPresentation> Presenter for F {
    fn present(&mut self, _presenting: Presenting, actor: Actor) -> SenderPresentation {
        self(actor)
    }
}

/// A recorder deriving the presentations of private senders and grants.
struct SenderPresentationRecorder<'present> {
    choose: &'present mut dyn FnMut(Presenting, Actor) -> Option<SenderPresentation>,
    recorded: Vec<SenderPresentation>,
}

impl SenderPresentationRecorder<'_> {
    fn present(
        &mut self,
        presenting: Presenting,
        actor: Actor,
    ) -> Result<SenderPresentation, LeeError> {
        let presentation = (self.choose)(presenting, actor)
            .ok_or(ExecutionError::MissingSenderPresentation { sender: actor })?;
        self.recorded.push(presentation);
        Ok(presentation)
    }
}

/// A selector of which asynchronous messages will be delivered atomically.
struct PromotionSelector<'select> {
    select: &'select mut dyn FnMut(Placement, &MessageBody) -> bool,
    from_public: PromotionSelection,
    from_private: PromotionSelection,
}

/// The selection of async messages to be delivered atomically and which are left.
struct PromotionSelection {
    remaining_requested: BTreeSet<u64>,
    selected: BTreeSet<u64>,
}

impl PromotionSelection {
    const fn new(requested: BTreeSet<u64>) -> Self {
        Self {
            remaining_requested: requested,
            selected: BTreeSet::new(),
        }
    }

    fn finish(self) -> Result<BTreeSet<u64>, LeeError> {
        match self.remaining_requested.first() {
            Some(&index) => Err(ExecutionError::UnreachedPromotion { index }.into()),
            None => Ok(self.selected),
        }
    }
}

/// A simulator recording the data for private execution by running thins in plaintext.
struct Simulator<'input> {
    programs: &'input HashMap<AccountId, Dependency>,
    public_actor_states: &'input HashMap<Actor, ActorState>,
    admitted_accounts: Option<&'input BTreeSet<AccountId>>,
    recorder: SenderPresentationRecorder<'input>,
    selector: PromotionSelector<'input>,
    cycle_budget: Cycles,
    cycles_used: Cycles,
}

impl ExecutionEnvironment for Simulator<'_> {
    type Error = LeeError;

    fn handle_message(
        &mut self,
        input: &ReceiveInput,
        view: &TransitionView<'_>,
    ) -> Result<Transition, LeeError> {
        // The loader runs as Rust and is charged as in settlement, and only in a transaction
        // without private accounts; it reads the declared accounts' loader states.
        if input.receiver.program_account_id == PROGRAM_LOADER_ACCOUNT_ID {
            const ABSENT: &ActorState = &ActorState::empty();
            let states = self.public_actor_states;
            let (transition, _) = run_program_loader(
                input,
                |account_id| {
                    let actor = Actor::new(account_id, PROGRAM_LOADER_ACCOUNT_ID);
                    view.staged_state(actor)
                        .or_else(|| states.get(&actor))
                        .unwrap_or(ABSENT)
                },
                self.cycle_budget,
                &mut self.cycles_used,
            )?;
            return Ok(transition);
        }
        // A private transition is bounded only by what its prover can prove, as when it is proven.
        let runs_privately = view.runs_privately(input.receiver.account_id);
        // Publicly, a signature actor is native, as in settlement; privately, it runs the guest.
        if input.receiver.program_account_id == signature_program_id() && !runs_privately {
            return Ok(
                crate::signature::program::handle_message(input, view.at_root())
                    .map_err(InvalidProgramBehaviorError::SetKeyFailed)?,
            );
        }
        handle_message_with(self.programs, input, |program| {
            if runs_privately {
                Ok(program.handle_message(input, Cycles::MAX)?.0)
            } else {
                program.handle_message_metered(input, self.cycle_budget, &mut self.cycles_used)
            }
        })
    }

    fn public_actor_state(&mut self, actor: Actor) -> Result<ActorState, LeeError> {
        Ok(self
            .public_actor_states
            .get(&actor)
            .map_or_else(ActorState::empty, Clone::clone))
    }

    fn present(&mut self, sender: Actor) -> Result<SenderPresentation, LeeError> {
        self.recorder.present(Presenting::Sender, sender)
    }

    fn present_grant(&mut self, grant: Actor) -> Result<SenderPresentation, LeeError> {
        self.recorder.present(Presenting::Grant, grant)
    }

    fn admits(&mut self, account_id: AccountId) -> Result<bool, LeeError> {
        Ok(self
            .admitted_accounts
            .is_none_or(|admitted| admitted.contains(&account_id)))
    }

    fn promote(
        &mut self,
        placement: Placement,
        index: u64,
        body: &MessageBody,
    ) -> Result<bool, LeeError> {
        let PromotionSelector {
            select,
            from_public,
            from_private,
        } = &mut self.selector;
        let selection = match placement {
            Placement::Public => from_public,
            Placement::Private => from_private,
        };
        let selected = selection.remaining_requested.remove(&index) || select(placement, body);
        if selected {
            selection.selected.insert(index);
        }
        Ok(selected)
    }
}

/// What a whole simulation derives for the prover.
struct Simulated {
    predicted_cross_messages: PredictedCrossMessages,
    public_promotions: BTreeSet<u64>,
    private_promotions: BTreeSet<u64>,
    presented: Vec<SenderPresentation>,
    cycles_used: Cycles,
}

/// The prover handling the generation of the proof of a private part of a transaction.
struct Prover<'programs> {
    programs: &'programs HashMap<AccountId, Dependency>,
    env_builder: ExecutorEnvBuilder<'static>,
    responses: Vec<Response>,
    invoked: BTreeSet<AccountId>,
    recorder: SenderPresentationRecorder<'programs>,
    select: &'programs mut dyn FnMut(u64, &MessageBody) -> bool,
    promotions: BTreeSet<u64>,
    proving: bool,
}

impl ExecutionEnvironment for Prover<'_> {
    type Error = LeeError;

    fn handle_message(
        &mut self,
        input: &ReceiveInput,
        _view: &TransitionView<'_>,
    ) -> Result<Transition, LeeError> {
        handle_message_with(self.programs, input, |program| {
            let (journal, assumption) = run_session(self.proving, program, |env| {
                Program::write_receive_input(input, env)
            })?;
            let transition = transition_journal(&journal)?;
            self.env_builder.add_assumption(assumption);
            self.responses.push(transition.response.clone());
            self.invoked.insert(input.receiver.program_account_id);
            Ok(transition)
        })
    }

    fn present(&mut self, sender: Actor) -> Result<SenderPresentation, LeeError> {
        self.recorder.present(Presenting::Sender, sender)
    }

    fn present_grant(&mut self, grant: Actor) -> Result<SenderPresentation, LeeError> {
        self.recorder.present(Presenting::Grant, grant)
    }

    fn promote(
        &mut self,
        placement: Placement,
        index: u64,
        body: &MessageBody,
    ) -> Result<bool, LeeError> {
        let selected = placement == Placement::Private && (self.select)(index, body);
        if selected {
            self.promotions.insert(index);
        }
        Ok(selected)
    }
}

type PublicationChooser<'choose> =
    dyn FnMut(&[MessageBody]) -> Result<Vec<PublicationMode>, LeeError> + 'choose;

fn handle_message_with(
    programs: &HashMap<AccountId, Dependency>,
    input: &ReceiveInput,
    run: impl FnOnce(&Program) -> Result<Transition, LeeError>,
) -> Result<Transition, LeeError> {
    let program_account_id = input.receiver.program_account_id;
    // The native token program is recomputed by the circuit from the protocol's own
    // implementation, so it has neither an ELF to prove nor a transition to carry.
    if program_account_id == NATIVE_TOKEN_PROGRAM_ID {
        return Ok(native_token::handle_message(input)
            .map_err(InvalidProgramBehaviorError::NativeTransferFailed)?);
    }
    run(&programs
        .get(&program_account_id)
        .ok_or(InvalidProgramBehaviorError::UndeclaredProgramDependency { program_account_id })?
        .program)
}

/// Generates a proof of the execution of a LEE program inside the privacy preserving execution
/// circuit.
///
/// It assumes of public execution what running it against `simulation.public_actor_states`
/// delivers, and executes at once each async message to an undeclared destination that `input`
/// selects or `select_promotion` accepts.
pub fn execute_and_prove(
    input: ProvingInput,
    simulation: &Simulation,
    programs: &ProgramCatalog,
    present_sender: impl Presenter,
    select_promotion: impl FnMut(Placement, &MessageBody) -> bool,
    choose_publications: impl FnMut(&[MessageBody]) -> Result<Vec<PublicationMode>, LeeError>,
) -> Result<(PrivacyPreservingCircuitOutput, Proof), LeeError> {
    execute_and_prove_with_stats(
        input,
        simulation,
        programs,
        present_sender,
        select_promotion,
        choose_publications,
    )
    .map(|(output, proof, _)| (output, proof))
}

/// Like [`execute_and_prove`], and also returns the cycle statistics of the circuit's run.
pub fn execute_and_prove_with_stats(
    input: ProvingInput,
    simulation: &Simulation,
    programs: &ProgramCatalog,
    mut present_sender: impl Presenter,
    mut select_promotion: impl FnMut(Placement, &MessageBody) -> bool,
    mut choose_publications: impl FnMut(&[MessageBody]) -> Result<Vec<PublicationMode>, LeeError>,
) -> Result<(PrivacyPreservingCircuitOutput, Proof, SessionStats), LeeError> {
    simulate_and_run(
        input,
        simulation,
        programs,
        &mut present_sender,
        &mut select_promotion,
        &mut choose_publications,
        true,
    )
    .map(|(output, proven)| {
        let (proof, stats) = proven.expect("a proving run returns its proof");
        (output, proof, stats)
    })
}

/// Runs [`execute_and_prove`] without proving: the circuit's output, for measuring the
/// transaction before proving it.
pub fn execute_unproven(
    input: ProvingInput,
    simulation: &Simulation,
    programs: &ProgramCatalog,
    mut present_sender: impl Presenter,
    mut select_promotion: impl FnMut(Placement, &MessageBody) -> bool,
    mut choose_publications: impl FnMut(&[MessageBody]) -> Result<Vec<PublicationMode>, LeeError>,
) -> Result<PrivacyPreservingCircuitOutput, LeeError> {
    simulate_and_run(
        input,
        simulation,
        programs,
        &mut present_sender,
        &mut select_promotion,
        &mut choose_publications,
        false,
    )
    .map(|(output, _)| output)
}

fn simulate_and_run(
    mut input: ProvingInput,
    simulation: &Simulation,
    programs: &ProgramCatalog,
    present_sender: &mut dyn Presenter,
    select_promotion: &mut dyn FnMut(Placement, &MessageBody) -> bool,
    choose_publications: &mut PublicationChooser<'_>,
    proving: bool,
) -> Result<
    (
        PrivacyPreservingCircuitOutput,
        Option<(Proof, SessionStats)>,
    ),
    LeeError,
> {
    let Simulated {
        predicted_cross_messages,
        public_promotions,
        private_promotions,
        presented,
        cycles_used: _,
    } = simulate_whole(
        &input,
        simulation,
        programs,
        Vec::new(),
        &mut |presenting, actor| Some(present_sender.present(presenting, actor)),
        select_promotion,
    )?;
    input.public_context.promotions = public_promotions;
    input.private_promotions = private_promotions;
    let recorded = input.private_promotions.clone();
    let mut presented = presented.into_iter();
    // Given the simulated outputs, use them to prove the private part of the transaction.
    prove(
        input,
        predicted_cross_messages,
        programs,
        &mut |_, _| presented.next(),
        &mut |index, _| recorded.contains(&index),
        choose_publications,
        proving,
    )
}

fn claim_bodies(input: &ProvingInput) -> Vec<MessageBody> {
    input
        .claims
        .iter()
        .map(|witness| witness.body.clone())
        .collect()
}

/// Simulates the whole transaction as settlement runs it, `signers` rotating last, and returns
/// the cycles its public transitions metered, for pricing the fee before proving.
pub fn simulate_privacy_preserving_transaction(
    input: &ProvingInput,
    simulation: &Simulation,
    programs: &ProgramCatalog,
    signers: impl IntoIterator<Item = AccountId>,
    mut present_sender: impl Presenter,
    mut select_promotion: impl FnMut(Placement, &MessageBody) -> bool,
) -> Result<Cycles, LeeError> {
    simulate_whole(
        input,
        simulation,
        programs,
        simulation.rotations(signers)?,
        &mut |presenting, actor| Some(present_sender.present(presenting, actor)),
        &mut select_promotion,
    )
    .map(|simulated| simulated.cycles_used)
}

/// Runs a public transaction's action against `simulation`, its signers rotating last, as
/// settlement charges it.
///
/// Returns the cycles it would be charged within `cycle_budget` and, if it fails, why. Its
/// signatures, nonces and validity windows are not checked.
pub fn simulate_public_transaction(
    tx: &PublicTransaction,
    simulation: &Simulation,
    programs: &ProgramCatalog,
    cycle_budget: Cycles,
) -> (Cycles, Result<(), LeeError>) {
    let message = tx.message();
    let mut choose = |_, _| None;
    let mut select = |_, _: &MessageBody| false;
    let mut simulator = Simulator {
        programs: &programs.programs,
        public_actor_states: &simulation.public_actor_states,
        admitted_accounts: simulation.admitted_accounts.as_ref(),
        recorder: SenderPresentationRecorder {
            choose: &mut choose,
            recorded: Vec::new(),
        },
        selector: PromotionSelector {
            select: &mut select,
            from_public: PromotionSelection::new(message.public_context.promotions.clone()),
            from_private: PromotionSelection::new(BTreeSet::new()),
        },
        cycle_budget,
        cycles_used: 0,
    };
    let root = message.execution.root.clone();
    let result = if message.public_context.runs_publicly(root.to) {
        simulation
            .rotations(tx.signer_account_ids())
            .and_then(|rotations| {
                WholeExecution::new(
                    message.public_context.clone(),
                    TransactionEntry::Sync(root),
                    Vec::new(),
                    None,
                    rotations,
                    &[],
                )
                .map_err(|error| LeeError::InvalidInput(error.to_string()))
            })
            .and_then(|request| request.execute(&mut simulator).map(drop))
    } else {
        Err(LeeError::InvalidInput("Root actor is not declared".into()))
    };
    let cycles = charged_cycles(&result, simulator.cycles_used, cycle_budget);
    (cycles, result)
}

fn simulate_whole(
    input: &ProvingInput,
    simulation: &Simulation,
    programs: &ProgramCatalog,
    rotations: Vec<SignatureRotation>,
    choose: &mut dyn FnMut(Presenting, Actor) -> Option<SenderPresentation>,
    select: &mut dyn FnMut(Placement, &MessageBody) -> bool,
) -> Result<Simulated, LeeError> {
    // Build a simulator to generate the parameters to generate the proof with.
    let mut simulator = Simulator {
        programs: &programs.programs,
        public_actor_states: &simulation.public_actor_states,
        admitted_accounts: simulation.admitted_accounts.as_ref(),
        recorder: SenderPresentationRecorder {
            choose,
            recorded: Vec::new(),
        },
        selector: PromotionSelector {
            select,
            from_public: PromotionSelection::new(input.public_context.promotions.clone()),
            from_private: PromotionSelection::new(input.private_promotions.clone()),
        },
        cycle_budget: DEFAULT_PUBLIC_CYCLE_BUDGET,
        cycles_used: 0,
    };

    // Given the initial context and top level call, simulate a whole transaction and record
    // predicted public-private messages.
    let predicted_cross_messages = WholeExecution::new(
        input.public_context.clone(),
        input.root.clone().map(|witness| witness.body),
        claim_bodies(input),
        input.fee,
        rotations,
        &input.private_witnesses,
    )?
    .execute(&mut simulator)?
    .predicted_cross_messages;
    let Simulator {
        recorder,
        selector,
        cycles_used,
        ..
    } = simulator;
    Ok(Simulated {
        predicted_cross_messages,
        public_promotions: selector.from_public.finish()?,
        private_promotions: selector.from_private.finish()?,
        presented: recorder.recorded,
        cycles_used,
    })
}

/// Like [`execute_and_prove`], but under the given predicted cross messages and the promotions
/// `input` selects, with any further private async messages `select_promotion` chooses.
///
/// Settlement matches them against live public execution; a prover that did not derive them may
/// produce a proof settlement refuses.
pub fn execute_and_prove_with_cross_messages(
    input: ProvingInput,
    predicted_cross_messages: PredictedCrossMessages,
    programs: &ProgramCatalog,
    mut present_sender: impl Presenter,
    mut select_promotion: impl FnMut(Placement, &MessageBody) -> bool,
    mut choose_publications: impl FnMut(&[MessageBody]) -> Result<Vec<PublicationMode>, LeeError>,
) -> Result<(PrivacyPreservingCircuitOutput, Proof), LeeError> {
    run_with_cross_messages(
        input,
        predicted_cross_messages,
        programs,
        &mut present_sender,
        &mut select_promotion,
        &mut choose_publications,
        true,
    )
    .map(|(output, proven)| (output, proven.expect("a proving run returns its proof").0))
}

/// Runs [`execute_and_prove_with_cross_messages`] without proving: the circuit's output, for
/// measuring the transaction before proving it.
pub fn execute_unproven_with_cross_messages(
    input: ProvingInput,
    predicted_cross_messages: PredictedCrossMessages,
    programs: &ProgramCatalog,
    mut present_sender: impl Presenter,
    mut select_promotion: impl FnMut(Placement, &MessageBody) -> bool,
    mut choose_publications: impl FnMut(&[MessageBody]) -> Result<Vec<PublicationMode>, LeeError>,
) -> Result<PrivacyPreservingCircuitOutput, LeeError> {
    run_with_cross_messages(
        input,
        predicted_cross_messages,
        programs,
        &mut present_sender,
        &mut select_promotion,
        &mut choose_publications,
        false,
    )
    .map(|(output, _)| output)
}

fn run_with_cross_messages(
    input: ProvingInput,
    mut predicted_cross_messages: PredictedCrossMessages,
    programs: &ProgramCatalog,
    present_sender: &mut dyn Presenter,
    select_promotion: &mut dyn FnMut(Placement, &MessageBody) -> bool,
    choose_publications: &mut PublicationChooser<'_>,
    proving: bool,
) -> Result<
    (
        PrivacyPreservingCircuitOutput,
        Option<(Proof, SessionStats)>,
    ),
    LeeError,
> {
    // The fee's credit reaches a native actor, which calls nothing back.
    if input.fee.is_some() {
        predicted_cross_messages.push(Vec::new());
    }
    let requested = input.private_promotions.clone();
    prove(
        input,
        predicted_cross_messages,
        programs,
        &mut |presenting, actor| Some(present_sender.present(presenting, actor)),
        &mut |index, body| requested.contains(&index) || select_promotion(Placement::Private, body),
        choose_publications,
        proving,
    )
}

fn prove(
    mut input: ProvingInput,
    predicted_cross_messages: PredictedCrossMessages,
    programs: &ProgramCatalog,
    choose: &mut dyn FnMut(Presenting, Actor) -> Option<SenderPresentation>,
    select: &mut dyn FnMut(u64, &MessageBody) -> bool,
    choose_publications: &mut PublicationChooser<'_>,
    proving: bool,
) -> Result<
    (
        PrivacyPreservingCircuitOutput,
        Option<(Proof, SessionStats)>,
    ),
    LeeError,
> {
    let ProgramCatalog { programs } = programs;

    let mut backend = Prover {
        programs,
        env_builder: ExecutorEnv::builder(),
        responses: Vec::new(),
        invoked: BTreeSet::new(),
        recorder: SenderPresentationRecorder {
            choose,
            recorded: Vec::new(),
        },
        select,
        promotions: BTreeSet::new(),
        proving,
    };
    let outcome = PrivatePart::new(
        input.public_context.clone(),
        input.root.clone().map(|witness| witness.body),
        claim_bodies(&input),
        input.fee,
        &input.private_witnesses,
        predicted_cross_messages.clone(),
    )?
    .execute(&mut backend)?;
    if let Some(&index) = input
        .private_promotions
        .difference(&backend.promotions)
        .next()
    {
        return Err(ExecutionError::UnreachedPromotion { index }.into());
    }
    let publication_modes = choose_publications(&outcome.async_messages)?;
    let Prover {
        mut env_builder,
        responses,
        invoked,
        recorder,
        promotions,
        ..
    } = backend;
    input.private_promotions = promotions;

    // Every program actually invoked, claimed against its real bytecode identity — the guest
    // circuit uses these for `env::verify`, unchecked; the sequencer verifies each `Disclosed` one
    // against real chain state before accepting the proof, while `Undisclosed` is checked
    // in-circuit — unless it's resolved as shadow instead.
    let mut program_image_witnesses = Vec::new();
    let mut shadow_program_witnesses = Vec::new();
    for account_id in &invoked {
        let Dependency { program, kind } = &programs[account_id];
        match kind {
            ProgramKind::Disclosed => {
                program_image_witnesses.push(ProgramImageWitness::Disclosed {
                    account_id: *account_id,
                    image_id: program.id(),
                });
            }
            ProgramKind::Undisclosed {
                program_header,
                membership_proof,
            } => program_image_witnesses.push(ProgramImageWitness::Undisclosed {
                account_id: *account_id,
                program_header: *program_header,
                membership_proof: membership_proof.clone(),
            }),
            ProgramKind::Shadow => shadow_program_witnesses.push(ShadowProgramWitness {
                image_id: program.id(),
            }),
        }
    }

    let circuit_input = PrivacyPreservingCircuitInput {
        input,
        program_image_witnesses,
        shadow_program_witnesses,
        responses,
        sender_presentations: recorder.recorded,
        publication_modes,
        predicted_cross_messages,
    };

    let circuit_input_payload = borsh::to_vec(&circuit_input)?;
    env_builder.write_slice(&to_frame(&circuit_input_payload));
    let env = env_builder.build().unwrap();
    let (journal, proof) = if proving {
        let prove_info = default_prover()
            .prove_with_opts(env, PRIVACY_PRESERVING_CIRCUIT_ELF, &ProverOpts::succinct())
            .map_err(|e| LeeError::CircuitProvingError(e.to_string()))?;
        let proof = Proof(borsh::to_vec(&pruned(prove_info.receipt.inner))?);
        (
            prove_info.receipt.journal.bytes,
            Some((proof, prove_info.stats)),
        )
    } else {
        let session = default_executor()
            .execute(env, PRIVACY_PRESERVING_CIRCUIT_ELF)
            .map_err(|e| LeeError::CircuitProvingError(e.to_string()))?;
        (session.journal.bytes, None)
    };

    let circuit_output: PrivacyPreservingCircuitOutput =
        borsh::from_slice(from_frame(&journal).ok_or_else(|| {
            LeeError::CircuitOutputDeserializationError(
                "malformed circuit journal frame".to_owned(),
            )
        })?)
        .map_err(|e| LeeError::CircuitOutputDeserializationError(e.to_string()))?;

    Ok((circuit_output, proof))
}

/// `inner` with its claim pruned to its digest, which is all verification compares, so the proof
/// does not carry a second copy of the journal the message holds.
fn pruned(inner: InnerReceipt) -> InnerReceipt {
    match inner {
        InnerReceipt::Succinct(mut receipt) => {
            receipt.claim = MaybePruned::Pruned(receipt.claim.digest());
            InnerReceipt::Succinct(receipt)
        }
        InnerReceipt::Fake(mut receipt) => {
            receipt.claim = MaybePruned::Pruned(receipt.claim.digest());
            InnerReceipt::Fake(receipt)
        }
        other @ (InnerReceipt::Composite(_) | InnerReceipt::Groth16(_) | _) => other,
    }
}

/// Proves `program`'s session, or only executes it when not `proving`: its journal and the
/// assumption the circuit verifies it by.
fn run_session(
    proving: bool,
    program: &Program,
    write: impl FnOnce(&mut ExecutorEnvBuilder) -> Result<(), LeeError>,
) -> Result<(Vec<u8>, AssumptionReceipt), LeeError> {
    if proving {
        let receipt = prove_session(program, write)?;
        return Ok((receipt.journal.bytes.clone(), receipt.into()));
    }
    let mut env_builder = ExecutorEnv::builder();
    write(&mut env_builder)?;
    let env = env_builder.build().unwrap();
    let session = default_executor()
        .execute(env, program.elf())
        .map_err(|e| LeeError::ProgramProveFailed(e.to_string()))?;
    check_exit_code(
        session.exit_code,
        session.cycles(),
        LeeError::ProgramProveFailed,
    )?;
    let claim = session.receipt_claim.ok_or_else(|| {
        LeeError::ProgramProveFailed("the executor returned no receipt claim".to_owned())
    })?;
    Ok((session.journal.bytes, claim.into()))
}

fn prove_session(
    program: &Program,
    write: impl FnOnce(&mut ExecutorEnvBuilder) -> Result<(), LeeError>,
) -> Result<Receipt, LeeError> {
    let mut env_builder = ExecutorEnv::builder();
    write(&mut env_builder)?;
    let env = env_builder.build().unwrap();

    // Prove the program
    let prover = default_prover();
    let prove_info = prover
        .prove(env, program.elf())
        .map_err(|e| LeeError::ProgramProveFailed(e.to_string()))?;

    // The local prover proves any exit code, and the circuit's `env::verify` only resolves a
    // `Halted(0)` claim, so gate here for a typed error before the expensive circuit proof.
    let exit_code = prove_info
        .receipt
        .claim()
        .map_err(|e| LeeError::ProgramProveFailed(e.to_string()))?
        .as_value()
        .map_err(|e| LeeError::ProgramProveFailed(e.to_string()))?
        .exit_code;
    check_exit_code(
        exit_code,
        prove_info.stats.user_cycles,
        LeeError::ProgramProveFailed,
    )?;
    Ok(prove_info.receipt)
}

#[cfg(test)]
mod tests;
