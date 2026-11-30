use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, hash_map::Entry};

use borsh::{BorshDeserialize, BorshSerialize};
use serde::{Deserialize, Serialize};

use crate::{
    FeeTransfer, PrivateWitness, RootCall, SenderPresentation,
    account::{AccountData, AccountId, Actor, ActorState},
    native_token,
    program::{
        AsyncMessage, InvalidWindow, MessageBody, MessageData, MessageEnvelope,
        PROGRAM_LOADER_ACCOUNT_ID, PdaSeed, ProgramEvent, ReceiveInput, SyncMessage, Transition,
        ValidityWindows,
    },
};

/// The wrapper carrying metadata of the top-level message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, BorshSerialize, BorshDeserialize)]
pub enum TransactionEntry<R> {
    Sync(RootCall),
    Async(R),
}

impl<R> TransactionEntry<R> {
    #[must_use]
    pub fn map<T>(self, f: impl FnOnce(R) -> T) -> TransactionEntry<T> {
        match self {
            Self::Sync(call) => TransactionEntry::Sync(call),
            Self::Async(record) => TransactionEntry::Async(f(record)),
        }
    }
}

impl TransactionEntry<MessageBody> {
    #[must_use]
    pub const fn destination(&self) -> Actor {
        match self {
            Self::Sync(call) => call.to,
            Self::Async(body) => body.to,
        }
    }
}

/// Whether the transaction's signatures authorize a declared public actor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum Authority {
    None,
    Signer,
}

/// The public context representation of the private transaction part proof.
#[derive(Clone, Default, BorshSerialize, BorshDeserialize)]
#[cfg_attr(any(feature = "host", test), derive(Debug, PartialEq, Eq))]
pub struct PublicExecutionContext {
    pub actors: BTreeMap<Actor, Authority>,
    pub authorized_accounts: BTreeSet<AccountId>,
    pub promotions: BTreeSet<u64>,
    /// Presented private actors whose grants a public root holds.
    pub private_signers: BTreeSet<Actor>,
}

impl PublicExecutionContext {
    pub fn new(
        actors: impl IntoIterator<Item = (Actor, Authority)>,
        authorized_accounts: impl IntoIterator<Item = AccountId>,
    ) -> Self {
        Self {
            actors: actors.into_iter().collect(),
            authorized_accounts: authorized_accounts.into_iter().collect(),
            ..Self::default()
        }
    }

    #[must_use]
    pub fn runs_publicly(&self, actor: Actor) -> bool {
        self.actors.contains_key(&actor)
    }
}

/// An execution environment running the entire message passing through
/// public and private actors.
pub struct WholeExecution<'witnesses> {
    executor: Executor<'witnesses, WholeMode>,
    mode: WholeMode,
}

/// An execution environment running only the private message passings
/// given the assumed public context.
pub struct PrivatePart<'witnesses> {
    executor: Executor<'witnesses, PrivateMode>,
    mode: PrivateMode,
}

/// An execution environment running only the public message passings
/// given the assumed private deliveries.
pub struct PublicPart {
    executor: Executor<'static, PublicMode>,
    mode: PublicMode,
}

/// The outcome of public actor message-passing.
pub struct PublicOutcome {
    pub validity: ValidityWindows,
    /// Resulting public account post-states.
    pub accounts: BTreeMap<AccountId, AccountData>,
    /// Emitted events in the course of execution.
    pub events: Vec<(Actor, ProgramEvent)>,
    /// Emitted async messages in the course of execution.
    pub async_messages: Vec<MessageBody>,
}

/// Outcome for proving a private or hybrid transaction.
pub struct WholeExecutionOutcome {
    pub public: PublicOutcome,
    /// What its public transitions sent to private actors and issued grants under.
    pub predictions: Predictions,
}

/// Outcomes of private message-passing.
pub struct PrivatePartOutcome {
    pub validity: ValidityWindows,
    /// Resulting private account post-states.
    pub private_accounts: HashMap<AccountId, AccountData>,
    /// Recording of passing messages between private and public actors.
    pub boundary: Boundary,
    /// Emitted async messages in the course of execution.
    pub async_messages: Vec<MessageBody>,
    /// The private PDA bindings attested to public execution.
    pub pda_bindings: BTreeSet<PdaBinding>,
}

/// A message envelope with an authorization context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, BorshSerialize, BorshDeserialize)]
pub struct Delivery<S> {
    pub envelope: MessageEnvelope<S>,
    pub grants: BTreeSet<Actor>,
    pub pda_seeds: BTreeSet<PdaSeed>,
}

/// A record of message passing context between private and public actors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, BorshSerialize, BorshDeserialize)]
pub enum BoundaryStep {
    PrivateToPublic(Delivery<Actor>),
    PublicToPrivate(Delivery<Actor>),
    EndPrivateSubtree,
    EndPublicSubtree,
}

pub type Boundary = Vec<BoundaryStep>;

pub type PredictedCrossMessages = Vec<Vec<Delivery<Actor>>>;

/// An address a proof attests as a private PDA of a program under a seed.
///
/// A public transition of that program may issue grants over the address's actors.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Serialize,
    Deserialize,
    BorshSerialize,
    BorshDeserialize,
)]
pub struct PdaBinding {
    pub program_account_id: AccountId,
    pub seed: PdaSeed,
    pub account_id: AccountId,
}

/// What a proof assumes of public execution, which settlement checks against it.
#[derive(Clone, Default, BorshSerialize, BorshDeserialize)]
pub struct Predictions {
    /// The messages its public transitions send to private actors.
    pub cross_messages: PredictedCrossMessages,
    /// The private PDA bindings its public transitions issue grants under.
    pub pda_bindings: BTreeSet<PdaBinding>,
}

impl From<PredictedCrossMessages> for Predictions {
    fn from(cross_messages: PredictedCrossMessages) -> Self {
        Self {
            cross_messages,
            pda_bindings: BTreeSet::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Placement {
    Public,
    Private,
}

pub trait ExecutionEnvironment {
    type Error: From<ExecutionError>;

    fn handle_message(
        &mut self,
        input: &ReceiveInput,
        view: &TransitionView<'_>,
    ) -> Result<Transition, Self::Error>;

    /// Returns [`ExecutionError::PublicActorStateUnavailable`] by default.
    fn public_actor_state(&mut self, actor: Actor) -> Result<ActorState, Self::Error> {
        Err(ExecutionError::PublicActorStateUnavailable { actor }.into())
    }

    /// Returns [`ExecutionError::MissingSenderPresentation`] by default.
    fn present(&mut self, sender: Actor) -> Result<SenderPresentation, Self::Error> {
        Err(ExecutionError::MissingSenderPresentation { sender }.into())
    }

    /// Presents `grant` as a sender by default.
    fn present_grant(&mut self, grant: Actor) -> Result<SenderPresentation, Self::Error> {
        self.present(grant)
    }

    /// Admits no account by default.
    fn admits(&mut self, _account_id: AccountId) -> Result<bool, Self::Error> {
        Ok(false)
    }

    /// Publishes every candidate async message by default.
    fn promote(
        &mut self,
        _placement: Placement,
        _index: u64,
        _body: &MessageBody,
    ) -> Result<bool, Self::Error> {
        Ok(false)
    }
}

/// A view of accounts at the point of message handling by the execution environment.
pub struct TransitionView<'executor> {
    accounts: &'executor HashMap<AccountId, AccountEntry>,
    at_root: bool,
}

impl TransitionView<'_> {
    #[must_use]
    pub const fn at_root(&self) -> bool {
        self.at_root
    }

    #[must_use]
    pub fn runs_privately(&self, account_id: AccountId) -> bool {
        self.accounts
            .get(&account_id)
            .is_some_and(AccountEntry::is_private)
    }

    #[must_use]
    pub fn staged_state(&self, actor: Actor) -> Option<&ActorState> {
        self.accounts
            .get(&actor.account_id)?
            .staged(actor.program_account_id)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ExecutionError {
    #[error("No public actor state was supplied for {actor:?}")]
    PublicActorStateUnavailable { actor: Actor },

    #[error("Two witnesses derive the same private account {account_id}")]
    DuplicateWitness { account_id: AccountId },

    #[error(
        "Two different accounts resolved under the same (program, seed) in one transaction: existing {existing}, new {account_id}"
    )]
    FamilyBindingConflict {
        existing: AccountId,
        account_id: AccountId,
    },

    #[error("The public member {account_id} of a private PDA family is declared")]
    PublicFamilyMemberDeclared { account_id: AccountId },

    #[error("Alias {alias} is a declared account or names two different accounts")]
    AliasCollision { alias: AccountId },

    #[error("No presentation was supplied for a message from {sender:?}")]
    MissingSenderPresentation { sender: Actor },

    #[error(
        "The program loader runs only in a wholly public execution, but {actor:?} was reached in a private or mixed one"
    )]
    LoaderOutsidePublicExecution { actor: Actor },

    #[error("A delivery named {actor:?}, which is neither a declared public actor nor private")]
    UndeclaredActor { actor: Actor },

    #[error("A delivery named {actor:?}, whose account is declared public but not admitted")]
    UnadmittedPublicActor { actor: Actor },

    #[error("Promotion {index} selects a candidate the execution never emitted")]
    UnreachedPromotion { index: u64 },

    #[error(
        "Program {program_account_id} echoed an input it was not given: expected {expected:?}, actual {actual:?}"
    )]
    TransitionInputMismatch {
        program_account_id: AccountId,
        expected: Box<ReceiveInput>,
        actual: Box<ReceiveInput>,
    },

    #[error("There should be non empty intersection in the program output validity windows")]
    EmptyValidityWindowIntersection,

    #[error("Account {account_id} is declared public but has a private witness")]
    PublicAndPrivate { account_id: AccountId },

    #[error("No predicted cross messages were supplied for public segment {index}")]
    MissingPredictedCrossMessages { index: usize },

    #[error("Private signer {actor:?} is not an actor its account's authorized witness marks")]
    UnmarkedPrivateSigner { actor: Actor },

    #[error("A sync message attaches a grant over {actor:?} that its sender does not hold")]
    UnheldGrant { actor: Actor },

    #[error("{binding:?} does not bind a witnessed private PDA")]
    UnwitnessedPdaBinding { binding: PdaBinding },

    #[error("{binding:?} was attested, but no public transition issued a grant under it")]
    UnusedPdaBinding { binding: PdaBinding },

    #[error(
        "Predicted cross messages were supplied for public segments the execution never entered"
    )]
    UnusedPredictedCrossMessages,
    #[error("fee payer {account_id} is not a witnessed private account")]
    UnwitnessedFeePayer { account_id: AccountId },

    #[error("fee payer {account_id}'s witness does not hold its authorization key")]
    FeePayerWithoutAuthorization { account_id: AccountId },

    #[error("Predicted cross message sender {actor:?} is not a declared public actor")]
    UndeclaredCrossMessageSender { actor: Actor },

    #[error("Boundary step {index} does not match the execution")]
    BoundaryMismatch { index: usize },

    #[error("The cross message at boundary step {index} does not match the executed delivery")]
    CrossMessageMismatch { index: usize },

    #[error("Boundary was not consumed exactly by the execution")]
    IncompleteBoundary,
}

enum AccountEntry {
    Public {
        loaded: BTreeMap<AccountId, ActorState>,
    },
    Private {
        witness_index: usize,
        data: AccountData,
    },
}

impl AccountEntry {
    const fn is_private(&self) -> bool {
        matches!(self, Self::Private { .. })
    }

    fn staged(&self, program_account_id: AccountId) -> Option<&ActorState> {
        match self {
            Self::Public { loaded, .. } => loaded.get(&program_account_id),
            Self::Private { data, .. } => Some(data.actor_state(program_account_id)),
        }
    }

    fn stage(&mut self, program_account_id: AccountId, state: ActorState) {
        match self {
            Self::Public { loaded, .. } => {
                loaded.insert(program_account_id, state);
            }
            Self::Private { data, .. } => data.set_actor_state(program_account_id, state),
        }
    }
}

/// Designates the work the executor is tasked with.
enum WorkItem<C> {
    /// Process a delivered message.
    Deliver(Box<Delivery<Sender>>),
    /// Finalize an execution subtree and resume the next branch.
    Resume(C),
}

#[derive(Clone, Copy)]
enum Sender {
    Root { from: Option<Actor> },
    Call(Actor),
}

impl Sender {
    const fn actor(self) -> Option<Actor> {
        match self {
            Self::Call(actor) => Some(actor),
            Self::Root { .. } => None,
        }
    }

    const fn source(self) -> Option<Actor> {
        match self {
            Self::Root { from } => from,
            Self::Call(actor) => Some(actor),
        }
    }

    const fn issuer(self) -> Option<AccountId> {
        match self {
            Self::Call(actor) => Some(actor.program_account_id),
            Self::Root { .. } => None,
        }
    }
}

impl<S> Delivery<S> {
    fn with_from<T>(&self, from: T) -> Delivery<T> {
        Delivery {
            envelope: MessageEnvelope {
                from,
                to: self.envelope.to,
                message: self.envelope.message.clone(),
            },
            grants: self.grants.clone(),
            pda_seeds: self.pda_seeds.clone(),
        }
    }
}

impl Delivery<Sender> {
    const fn entry(envelope: MessageEnvelope<Sender>) -> Self {
        Self {
            envelope,
            grants: BTreeSet::new(),
            pda_seeds: BTreeSet::new(),
        }
    }

    const fn sent(
        from: Actor,
        to: Actor,
        message: MessageData,
        grants: BTreeSet<Actor>,
        pda_seeds: BTreeSet<PdaSeed>,
    ) -> Self {
        Self {
            envelope: MessageEnvelope {
                from: Sender::Call(from),
                to,
                message,
            },
            grants,
            pda_seeds,
        }
    }
}

/// An engine running an execution in a given mode.
struct Executor<'witnesses, M: Mode> {
    witnesses: &'witnesses [PrivateWitness],
    public_context: PublicExecutionContext,
    accounts: HashMap<AccountId, AccountEntry>,
    /// The hidden private addresses.
    aliases: HashMap<AccountId, AccountId>,
    pda_family_binding: HashMap<(AccountId, PdaSeed), AccountId>,
    /// LIFO stack of deliveries and continuations. Each transition runs in order
    /// and its subtree completes before the next sibling starts.
    work_stack: Vec<WorkItem<M::Continuation>>,
    validity: ValidityWindows,
    events: Vec<(Actor, ProgramEvent)>,
    /// Asynchronous messages to be stored in the global mailbox.
    async_messages: Vec<MessageBody>,
    /// Numbers each async message offered for promotion, per sender placement.
    candidates: PromotionCounters,
    /// Public accounts admitted so far in this transaction.
    admitted_public_accounts: HashSet<AccountId>,
    /// The private PDA bindings the proof attests to public execution.
    pda_bindings: BTreeSet<PdaBinding>,
    /// Those a public transition has issued a grant under.
    used_pda_bindings: BTreeSet<PdaBinding>,
}

/// Per sender placement, numbers every async message whose destination is not declared in the
/// public context.
#[derive(Default)]
struct PromotionCounters {
    from_public: u64,
    from_private: u64,
}

impl PromotionCounters {
    const fn next(&mut self, placement: Placement) -> u64 {
        let counter = match placement {
            Placement::Public => &mut self.from_public,
            Placement::Private => &mut self.from_private,
        };
        let index = *counter;
        *counter = index
            .checked_add(1)
            .expect("bounded by the async messages one transaction emits");
        index
    }
}

trait Mode: Sized {
    type Continuation;
    type Outcome;

    const EMITS_EVENTS: bool;
    const CHECKS_ADMISSION: bool;

    fn executes_transaction_root(runs_publicly: bool) -> bool;

    fn admits_loader(executor: &Executor<'_, Self>) -> bool;

    fn start_without_transaction_root(
        &mut self,
        executor: &mut Executor<'_, Self>,
    ) -> Result<(), ExecutionError>;

    /// Queues what runs once the transaction root's subtree completes.
    fn start_with_transaction_root(
        &mut self,
        _executor: &mut Executor<'_, Self>,
    ) -> Result<(), ExecutionError> {
        Ok(())
    }

    fn deliver_to_public<E: ExecutionEnvironment>(
        &mut self,
        executor: &mut Executor<'_, Self>,
        delivery: Delivery<Sender>,
        environment: &mut E,
    ) -> Result<(), E::Error>;

    fn deliver_to_private<E: ExecutionEnvironment>(
        &mut self,
        executor: &mut Executor<'_, Self>,
        delivery: Delivery<Sender>,
        environment: &mut E,
    ) -> Result<(), E::Error>;

    fn resume(
        &mut self,
        executor: &mut Executor<'_, Self>,
        continuation: Self::Continuation,
    ) -> Result<(), ExecutionError>;

    fn finish(self, executor: Executor<'_, Self>) -> Result<Self::Outcome, ExecutionError>;
}

/// The mode for the whole execution includes predicted messages between private and
/// public actors as well as the stack of open public segments.
#[derive(Default)]
struct WholeMode {
    /// Messages delivered between public and private actors.
    predicted_cross_messages: PredictedCrossMessages,
    /// A public segment is a segment of the execution graph processed publicly. Either root
    /// message to public actor or a call from private actor to a public one.
    open_public_segments: Vec<usize>,
}

enum WholeContinuation {
    EndPublicSubtree,
}

/// The mode for private executions includes the prediced messages coming into
/// the private environment, alongside the next public segment to deliver and the
/// emitted boundary for the public side to consume.
struct PrivateMode {
    /// Messages coming into the private environment.
    predicted_cross_messages: PredictedCrossMessages,
    /// Index into `predicted_cross_messages` of the next public segment to deliver.
    next_public_segment: usize,
    /// The emitted boundary constructed in the process.
    boundary: Boundary,
}

enum PrivateContinuation {
    EndPublicSubtree,
    EndPrivateSubtree,
}

/// The mode for public execution has the entire boundary between private and public
/// actors and the cursor which boundary step to process.
struct PublicMode {
    /// The public-private boundary communication.
    boundary: Boundary,
    /// Which boundary to process.
    cursor: usize,
}

enum PublicContinuation {
    EndPublicSubtree,
    EndPrivateSubtree,
    ReplayProvenCalls { at_root: bool },
}

impl<'witnesses> WholeExecution<'witnesses> {
    pub fn new(
        public_context: PublicExecutionContext,
        root: TransactionEntry<MessageBody>,
        claims: Vec<MessageBody>,
        fee: Option<FeeTransfer>,
        witnesses: &'witnesses [PrivateWitness],
    ) -> Result<Self, ExecutionError> {
        let mut mode = WholeMode::default();
        let executor = Executor::start(
            public_context,
            witnesses,
            Some(root),
            claims,
            fee,
            BTreeSet::new(),
            &mut mode,
        )?;
        Ok(Self { executor, mode })
    }

    pub fn execute<E: ExecutionEnvironment>(
        self,
        environment: &mut E,
    ) -> Result<WholeExecutionOutcome, E::Error> {
        self.executor.run(self.mode, environment)
    }
}

impl<'witnesses> PrivatePart<'witnesses> {
    pub fn new(
        public_context: PublicExecutionContext,
        root: TransactionEntry<MessageBody>,
        claims: Vec<MessageBody>,
        fee: Option<FeeTransfer>,
        witnesses: &'witnesses [PrivateWitness],
        predictions: impl Into<Predictions>,
    ) -> Result<Self, ExecutionError> {
        let Predictions {
            cross_messages: predicted_cross_messages,
            pda_bindings,
        } = predictions.into();
        let mut mode = PrivateMode {
            predicted_cross_messages,
            next_public_segment: 0,
            boundary: Boundary::new(),
        };
        let executor = Executor::start(
            public_context,
            witnesses,
            Some(root),
            claims,
            fee,
            pda_bindings,
            &mut mode,
        )?;
        Ok(Self { executor, mode })
    }

    pub fn execute<E: ExecutionEnvironment>(
        self,
        environment: &mut E,
    ) -> Result<PrivatePartOutcome, E::Error> {
        self.executor.run(self.mode, environment)
    }
}

impl PublicPart {
    pub fn new(
        public_context: PublicExecutionContext,
        root: Option<RootCall>,
        boundary: Boundary,
        pda_bindings: BTreeSet<PdaBinding>,
    ) -> Result<Self, ExecutionError> {
        let mut mode = PublicMode {
            boundary,
            cursor: 0,
        };
        let executor = Executor::start(
            public_context,
            &[],
            root.map(TransactionEntry::Sync),
            Vec::new(),
            None,
            pda_bindings,
            &mut mode,
        )?;
        Ok(Self { executor, mode })
    }

    pub fn execute<E: ExecutionEnvironment>(
        self,
        environment: &mut E,
    ) -> Result<PublicOutcome, E::Error> {
        self.executor.run(self.mode, environment)
    }
}

impl Mode for WholeMode {
    type Continuation = WholeContinuation;
    type Outcome = WholeExecutionOutcome;

    const CHECKS_ADMISSION: bool = true;
    const EMITS_EVENTS: bool = true;

    fn executes_transaction_root(_runs_publicly: bool) -> bool {
        true
    }

    fn admits_loader(executor: &Executor<'_, Self>) -> bool {
        executor.witnesses.is_empty()
    }

    fn start_without_transaction_root(
        &mut self,
        _executor: &mut Executor<'_, Self>,
    ) -> Result<(), ExecutionError> {
        Ok(())
    }

    // The root and each delivery from a private transition open a public segment, whose
    // deliveries into private actors form its group of predicted cross messages.
    fn deliver_to_public<E: ExecutionEnvironment>(
        &mut self,
        executor: &mut Executor<'_, Self>,
        delivery: Delivery<Sender>,
        environment: &mut E,
    ) -> Result<(), E::Error> {
        if executor.opens_public_subtree(&delivery) {
            self.open_public_segments
                .push(self.predicted_cross_messages.len());
            self.predicted_cross_messages.push(Vec::new());
            executor
                .work_stack
                .push(WorkItem::Resume(WholeContinuation::EndPublicSubtree));
        }
        executor.process_actor_message(delivery, environment)
    }

    fn deliver_to_private<E: ExecutionEnvironment>(
        &mut self,
        executor: &mut Executor<'_, Self>,
        delivery: Delivery<Sender>,
        environment: &mut E,
    ) -> Result<(), E::Error> {
        executor.require_private(delivery.envelope.to)?;
        if let Some(cross_message) = executor.cross_message(&delivery) {
            let segment_index = *self
                .open_public_segments
                .last()
                .expect("a public sender runs within an open call");
            self.predicted_cross_messages[segment_index].push(cross_message);
        }
        executor.process_actor_message(delivery, environment)
    }

    fn resume(
        &mut self,
        _executor: &mut Executor<'_, Self>,
        continuation: WholeContinuation,
    ) -> Result<(), ExecutionError> {
        match continuation {
            WholeContinuation::EndPublicSubtree => {
                self.open_public_segments.pop();
            }
        }
        Ok(())
    }

    fn finish(self, executor: Executor<'_, Self>) -> Result<WholeExecutionOutcome, ExecutionError> {
        Ok(WholeExecutionOutcome {
            predictions: Predictions {
                cross_messages: self.predicted_cross_messages,
                pda_bindings: executor.used_pda_bindings.clone(),
            },
            public: executor.public(),
        })
    }
}

impl PrivateMode {
    fn deliver_predicted_cross_messages(
        &mut self,
        executor: &mut Executor<'_, Self>,
    ) -> Result<(), ExecutionError> {
        let index = self.next_public_segment;
        let cross_messages = self
            .predicted_cross_messages
            .get(index)
            .ok_or(ExecutionError::MissingPredictedCrossMessages { index })?;
        step_past(&mut self.next_public_segment);
        for cross_message in cross_messages.iter().rev() {
            let sender = cross_message.envelope.from;
            if !executor.public_context.runs_publicly(sender) {
                return Err(ExecutionError::UndeclaredCrossMessageSender { actor: sender });
            }
            // A prediction is a public call into the private part. Aimed at a public actor it
            // would be recorded as a proven call and replayed publicly unchecked.
            executor.require_private(cross_message.envelope.to)?;
            // Its grants are published on the boundary, where settlement checks that the public
            // sender held each.
            executor.work_stack.push(WorkItem::Deliver(Box::new(
                cross_message.with_from(Sender::Call(sender)),
            )));
        }
        Ok(())
    }
}

impl Mode for PrivateMode {
    type Continuation = PrivateContinuation;
    type Outcome = PrivatePartOutcome;

    const CHECKS_ADMISSION: bool = false;
    const EMITS_EVENTS: bool = false;

    fn executes_transaction_root(runs_publicly: bool) -> bool {
        !runs_publicly
    }

    fn admits_loader(_executor: &Executor<'_, Self>) -> bool {
        false
    }

    fn start_without_transaction_root(
        &mut self,
        executor: &mut Executor<'_, Self>,
    ) -> Result<(), ExecutionError> {
        self.deliver_predicted_cross_messages(executor)
    }

    fn deliver_to_public<E: ExecutionEnvironment>(
        &mut self,
        executor: &mut Executor<'_, Self>,
        delivery: Delivery<Sender>,
        _environment: &mut E,
    ) -> Result<(), E::Error> {
        let sender = delivery
            .envelope
            .from
            .actor()
            .expect("only a call from a private transition crosses into public execution");
        self.boundary
            .push(BoundaryStep::PrivateToPublic(delivery.with_from(sender)));
        executor
            .work_stack
            .push(WorkItem::Resume(PrivateContinuation::EndPublicSubtree));
        Ok(self.deliver_predicted_cross_messages(executor)?)
    }

    fn deliver_to_private<E: ExecutionEnvironment>(
        &mut self,
        executor: &mut Executor<'_, Self>,
        delivery: Delivery<Sender>,
        environment: &mut E,
    ) -> Result<(), E::Error> {
        executor.require_private(delivery.envelope.to)?;
        if let Some(cross_message) = executor.cross_message(&delivery) {
            self.boundary
                .push(BoundaryStep::PublicToPrivate(cross_message));
            executor
                .work_stack
                .push(WorkItem::Resume(PrivateContinuation::EndPrivateSubtree));
        }
        executor.process_actor_message(delivery, environment)
    }

    fn resume(
        &mut self,
        _executor: &mut Executor<'_, Self>,
        continuation: PrivateContinuation,
    ) -> Result<(), ExecutionError> {
        self.boundary.push(match continuation {
            PrivateContinuation::EndPublicSubtree => BoundaryStep::EndPublicSubtree,
            PrivateContinuation::EndPrivateSubtree => BoundaryStep::EndPrivateSubtree,
        });
        Ok(())
    }

    fn finish(self, executor: Executor<'_, Self>) -> Result<PrivatePartOutcome, ExecutionError> {
        if self.predicted_cross_messages.len() > self.next_public_segment {
            return Err(ExecutionError::UnusedPredictedCrossMessages);
        }
        // A binding may name an address its account presents only as this part runs.
        if let Some(&binding) = executor
            .pda_bindings
            .iter()
            .find(|binding| !executor.witnesses_pda(binding))
        {
            return Err(ExecutionError::UnwitnessedPdaBinding { binding });
        }
        Ok(executor.private_part(self.boundary))
    }
}

impl PublicMode {
    fn end_subtree(&mut self, marker: &BoundaryStep) -> Result<(), ExecutionError> {
        if self.boundary.get(self.cursor) != Some(marker) {
            return Err(ExecutionError::BoundaryMismatch { index: self.cursor });
        }
        step_past(&mut self.cursor);
        Ok(())
    }

    fn replay_proven_calls(
        &mut self,
        executor: &mut Executor<'_, Self>,
        at_root: bool,
    ) -> Result<(), ExecutionError> {
        match (self.boundary.get(self.cursor), at_root) {
            (Some(BoundaryStep::PrivateToPublic(proven)), _) => {
                let delivery = proven.with_from(Sender::Call(proven.envelope.from));
                step_past(&mut self.cursor);
                executor
                    .work_stack
                    .push(WorkItem::Resume(PublicContinuation::ReplayProvenCalls {
                        at_root,
                    }));
                executor
                    .work_stack
                    .push(WorkItem::Resume(PublicContinuation::EndPublicSubtree));
                executor
                    .work_stack
                    .push(WorkItem::Deliver(Box::new(delivery)));
                Ok(())
            }
            // At the top level the replay ends at anything but a proven call; `finish` rejects
            // whatever the public part then leaves unconsumed.
            (_, true) | (Some(BoundaryStep::EndPrivateSubtree), false) => Ok(()),
            (
                None | Some(BoundaryStep::PublicToPrivate(_) | BoundaryStep::EndPublicSubtree),
                false,
            ) => Err(ExecutionError::BoundaryMismatch { index: self.cursor }),
        }
    }
}

impl Mode for PublicMode {
    type Continuation = PublicContinuation;
    type Outcome = PublicOutcome;

    const CHECKS_ADMISSION: bool = true;
    const EMITS_EVENTS: bool = true;

    fn executes_transaction_root(runs_publicly: bool) -> bool {
        runs_publicly
    }

    fn admits_loader(_executor: &Executor<'_, Self>) -> bool {
        false
    }

    fn start_without_transaction_root(
        &mut self,
        executor: &mut Executor<'_, Self>,
    ) -> Result<(), ExecutionError> {
        executor
            .work_stack
            .push(WorkItem::Resume(PublicContinuation::ReplayProvenCalls {
                at_root: true,
            }));
        Ok(())
    }

    // The proven calls of a fee transfer follow a public root's subtree.
    fn start_with_transaction_root(
        &mut self,
        executor: &mut Executor<'_, Self>,
    ) -> Result<(), ExecutionError> {
        self.start_without_transaction_root(executor)
    }

    fn deliver_to_public<E: ExecutionEnvironment>(
        &mut self,
        executor: &mut Executor<'_, Self>,
        delivery: Delivery<Sender>,
        environment: &mut E,
    ) -> Result<(), E::Error> {
        executor.process_actor_message(delivery, environment)
    }

    fn deliver_to_private<E: ExecutionEnvironment>(
        &mut self,
        executor: &mut Executor<'_, Self>,
        delivery: Delivery<Sender>,
        _environment: &mut E,
    ) -> Result<(), E::Error> {
        let to = delivery.envelope.to;
        if executor.accounts.contains_key(&to.account_id) {
            return Err(ExecutionError::UndeclaredActor { actor: to }.into());
        }
        let index = self.cursor;
        let Some(BoundaryStep::PublicToPrivate(predicted)) = self.boundary.get(index) else {
            return Err(ExecutionError::BoundaryMismatch { index }.into());
        };
        // The live grants are what the proven transition received.
        let live = delivery
            .envelope
            .from
            .actor()
            .map(|sender| delivery.with_from(sender));
        if live.as_ref() != Some(predicted) {
            return Err(ExecutionError::CrossMessageMismatch { index }.into());
        }
        step_past(&mut self.cursor);
        executor
            .work_stack
            .push(WorkItem::Resume(PublicContinuation::EndPrivateSubtree));
        executor
            .work_stack
            .push(WorkItem::Resume(PublicContinuation::ReplayProvenCalls {
                at_root: false,
            }));
        Ok(())
    }

    fn resume(
        &mut self,
        executor: &mut Executor<'_, Self>,
        continuation: PublicContinuation,
    ) -> Result<(), ExecutionError> {
        match continuation {
            PublicContinuation::EndPublicSubtree => {
                self.end_subtree(&BoundaryStep::EndPublicSubtree)
            }
            PublicContinuation::EndPrivateSubtree => {
                self.end_subtree(&BoundaryStep::EndPrivateSubtree)
            }
            PublicContinuation::ReplayProvenCalls { at_root } => {
                self.replay_proven_calls(executor, at_root)
            }
        }
    }

    fn finish(self, executor: Executor<'_, Self>) -> Result<PublicOutcome, ExecutionError> {
        if self.cursor != self.boundary.len() {
            return Err(ExecutionError::IncompleteBoundary);
        }
        if let Some(&binding) = executor
            .pda_bindings
            .difference(&executor.used_pda_bindings)
            .next()
        {
            return Err(ExecutionError::UnusedPdaBinding { binding });
        }
        Ok(executor.public())
    }
}

impl<'witnesses, M: Mode> Executor<'witnesses, M> {
    fn start(
        public_context: PublicExecutionContext,
        witnesses: &'witnesses [PrivateWitness],
        root: Option<TransactionEntry<MessageBody>>,
        claims: Vec<MessageBody>,
        fee: Option<FeeTransfer>,
        pda_bindings: BTreeSet<PdaBinding>,
        mode: &mut M,
    ) -> Result<Self, ExecutionError> {
        let mut witness_index = HashMap::with_capacity(witnesses.len());
        let mut pda_family_binding = HashMap::new();
        let mut openings = Vec::new();
        for (index, witness) in witnesses.iter().enumerate() {
            let account_id = witness.account_id();
            if witness_index.insert(account_id, index).is_some() {
                return Err(ExecutionError::DuplicateWitness { account_id });
            }
            openings.extend(
                witness
                    .address_openings
                    .iter()
                    .map(|factor| (account_id.blinded(factor), account_id)),
            );
            if let Some((program, seed)) = witness.pda_binding() {
                bind_family(&mut pda_family_binding, program, seed, account_id)?;
            }
        }

        let mut accounts: HashMap<AccountId, AccountEntry> = witness_index
            .iter()
            .map(|(&account_id, &index)| {
                (
                    account_id,
                    AccountEntry::Private {
                        witness_index: index,
                        data: witnesses[index].predecessor().data.clone(),
                    },
                )
            })
            .collect();
        for actor in public_context.actors.keys() {
            let account_id = actor.account_id;
            if witness_index.contains_key(&account_id) {
                return Err(ExecutionError::PublicAndPrivate { account_id });
            }
            accounts
                .entry(account_id)
                .or_insert_with(|| AccountEntry::Public {
                    loaded: BTreeMap::new(),
                });
        }
        // Public seed grants land only at declared, proof-bound addresses, so none can conflict.
        if let Some(account_id) = pda_family_binding
            .keys()
            .map(|(program, seed)| AccountId::for_public_pda(program, seed))
            .find(|account_id| {
                public_context
                    .actors
                    .keys()
                    .any(|actor| actor.account_id == *account_id)
            })
        {
            return Err(ExecutionError::PublicFamilyMemberDeclared { account_id });
        }

        let root = root.filter(|root| {
            M::executes_transaction_root(public_context.runs_publicly(root.destination()))
        });

        let mut executor = Self {
            witnesses,
            public_context,
            accounts,
            aliases: HashMap::new(),
            pda_family_binding,
            work_stack: Vec::new(),
            validity: ValidityWindows::new_unbounded(),
            events: Vec::new(),
            async_messages: Vec::new(),
            candidates: PromotionCounters::default(),
            admitted_public_accounts: HashSet::new(),
            pda_bindings,
            used_pda_bindings: BTreeSet::new(),
        };
        for (alias, account_id) in openings {
            executor.register_alias(alias, account_id)?;
        }
        // Settlement takes the proof's word for them.
        if M::executes_transaction_root(false)
            && let Some(&actor) = executor
                .public_context
                .private_signers
                .iter()
                .find(|&&actor| !executor.is_private_signer(executor.resolve(actor)))
        {
            return Err(ExecutionError::UnmarkedPrivateSigner { actor });
        }
        // Entry order in the modes executing private roots: claims -> root -> fee transfer.
        // The fee transfer waits for the root's subtree and, for a public root, its cross messages.
        let fee = fee.filter(|_| M::executes_transaction_root(false));
        if let Some(fee) = fee {
            if !executor.is_private(&fee.payer) {
                return Err(ExecutionError::UnwitnessedFeePayer {
                    account_id: fee.payer,
                });
            }
            if !executor.holds_authorization_key(&fee.payer) {
                return Err(ExecutionError::FeePayerWithoutAuthorization {
                    account_id: fee.payer,
                });
            }
        }
        let claims = claims
            .into_iter()
            .filter(|_| M::executes_transaction_root(false));
        if let Some(root) = root {
            mode.start_with_transaction_root(&mut executor)?;
            // push fee work (before root)
            executor.queue_fee(fee);
            let (from, to, message, grants) = match root {
                TransactionEntry::Sync(RootCall { to, message }) => {
                    let grants = executor.root_grants(to);
                    (None, to, message, grants)
                }
                TransactionEntry::Async(MessageBody { from, to, message }) => {
                    (Some(from), to, message, BTreeSet::new())
                }
            };
            executor.queue_entry(from, to, message, grants);
        } else {
            // push fee transfer & start without root
            executor.queue_fee(fee);
            mode.start_without_transaction_root(&mut executor)?;
        }

        // push all claims (in reverse), they will be popped first
        // so that the balance becomes `current + claimed`
        for MessageBody { from, to, message } in claims.rev() {
            executor.queue_entry(Some(from), to, message, BTreeSet::new());
        }
        Ok(executor)
    }

    // A signature, or an authorized witness's marks, authorize only the transaction's own root
    // call: claims, async roots and promoted messages were written by someone else. A public root
    // holds a private account's grants only as its declared presentations.
    fn root_grants(&self, to: Actor) -> BTreeSet<Actor> {
        let public_signers = self
            .public_context
            .actors
            .iter()
            .filter(|(actor, authority)| {
                **authority == Authority::Signer
                    && self
                        .public_context
                        .authorized_accounts
                        .contains(&actor.account_id)
            })
            .map(|(actor, _)| *actor);
        if self.public_context.runs_publicly(to) {
            return public_signers
                .chain(self.public_context.private_signers.iter().copied())
                .collect();
        }
        public_signers
            .chain(
                self.witnesses
                    .iter()
                    .filter(|witness| witness.kind.is_authorized())
                    .flat_map(|witness| {
                        let account_id = witness.account_id();
                        witness
                            .signer_programs
                            .iter()
                            .map(move |program| Actor::new(account_id, *program))
                    }),
            )
            .collect()
    }

    fn queue_entry(
        &mut self,
        from: Option<Actor>,
        to: Actor,
        message: MessageData,
        grants: BTreeSet<Actor>,
    ) {
        let mut delivery = Delivery::entry(MessageEnvelope {
            from: Sender::Root { from },
            to,
            message,
        });
        delivery.grants = grants;
        self.work_stack.push(WorkItem::Deliver(Box::new(delivery)));
    }

    fn queue_fee(&mut self, fee: Option<FeeTransfer>) {
        let Some(FeeTransfer {
            payer,
            recipient,
            amount,
            refund_to: _,
            tip: _,
        }) = fee
        else {
            return;
        };
        let message = borsh::to_vec(&native_token::Message::Transfer {
            to: recipient,
            amount,
        })
        .expect("a native message serializes");
        // The fee entry carries the payer's authorization itself, so a payer the transaction does
        // not otherwise authorize is debited by it alone.
        let mut delivery = Delivery::entry(MessageEnvelope {
            from: Sender::Root { from: None },
            to: Actor::native_balance(payer),
            message,
        });
        delivery.grants.insert(Actor::native_balance(payer));
        self.work_stack.push(WorkItem::Deliver(Box::new(delivery)));
    }

    fn run<E: ExecutionEnvironment>(
        mut self,
        mut mode: M,
        environment: &mut E,
    ) -> Result<M::Outcome, E::Error> {
        while let Some(item) = self.work_stack.pop() {
            match item {
                WorkItem::Deliver(delivery) => {
                    self.deliver(&mut mode, *delivery, environment)?;
                }
                WorkItem::Resume(continuation) => mode.resume(&mut self, continuation)?,
            }
        }
        Ok(mode.finish(self)?)
    }

    // Placement is positive: a declared public actor runs publicly, a private witness's account
    // runs privately, and in a public part any other destination must be the next predicted
    // cross message.
    fn deliver<E: ExecutionEnvironment>(
        &mut self,
        mode: &mut M,
        delivery: Delivery<Sender>,
        environment: &mut E,
    ) -> Result<(), E::Error> {
        let to = delivery.envelope.to;
        // No code upgrade may land between a proof's image claims and the transitions it covers.
        if to.program_account_id == PROGRAM_LOADER_ACCOUNT_ID && !M::admits_loader(self) {
            return Err(ExecutionError::LoaderOutsidePublicExecution { actor: to }.into());
        }
        if self.public_context.runs_publicly(to) {
            if M::CHECKS_ADMISSION {
                self.admit(&delivery, environment)?;
            }
            mode.deliver_to_public(self, delivery, environment)
        } else {
            mode.deliver_to_private(self, delivery, environment)
        }
    }

    fn admit<E: ExecutionEnvironment>(
        &mut self,
        delivery: &Delivery<Sender>,
        environment: &mut E,
    ) -> Result<(), E::Error> {
        let to = delivery.envelope.to;
        let seeded = delivery.envelope.from.issuer().is_some_and(|issuer| {
            delivery
                .pda_seeds
                .iter()
                .any(|seed| AccountId::for_public_pda(&issuer, seed) == to.account_id)
        });
        if self.admitted_public_accounts.contains(&to.account_id)
            || seeded
            || environment.admits(to.account_id)?
        {
            self.admitted_public_accounts.insert(to.account_id);
            return Ok(());
        }
        Err(ExecutionError::UnadmittedPublicActor { actor: to }.into())
    }

    fn opens_public_subtree(&self, delivery: &Delivery<Sender>) -> bool {
        delivery
            .envelope
            .from
            .actor()
            .is_none_or(|sender| !self.public_context.runs_publicly(sender))
    }

    fn is_private(&self, account_id: &AccountId) -> bool {
        self.accounts
            .get(account_id)
            .is_some_and(AccountEntry::is_private)
    }

    fn holds_authorization_key(&self, account_id: &AccountId) -> bool {
        match self.accounts.get(account_id) {
            Some(AccountEntry::Private { witness_index, .. }) => self.witnesses[*witness_index]
                .kind
                .holds_authorization_key(),
            Some(AccountEntry::Public { .. }) | None => false,
        }
    }

    fn resolve(&self, actor: Actor) -> Actor {
        self.aliases
            .get(&actor.account_id)
            .map_or(actor, |&account_id| {
                Actor::new(account_id, actor.program_account_id)
            })
    }

    fn register_alias(
        &mut self,
        alias: AccountId,
        account_id: AccountId,
    ) -> Result<(), ExecutionError> {
        if self.accounts.contains_key(&alias)
            || *self.aliases.entry(alias).or_insert(account_id) != account_id
        {
            return Err(ExecutionError::AliasCollision { alias });
        }
        Ok(())
    }

    fn require_private(&self, actor: Actor) -> Result<(), ExecutionError> {
        if self.is_private(&self.resolve(actor).account_id) {
            Ok(())
        } else {
            Err(ExecutionError::UndeclaredActor { actor })
        }
    }

    // A sync message carries exactly the grants its sender attaches. It holds each, or issues it
    // under a seed of the message, which then delivers no seed. A private sender may name a grant
    // it holds under any address of its account.
    fn attach(
        &mut self,
        sender: Actor,
        held: &BTreeSet<Actor>,
        attached: BTreeSet<Actor>,
        pda_seeds: &mut BTreeSet<PdaSeed>,
    ) -> Result<BTreeSet<Actor>, ExecutionError> {
        let private_sender = self.is_private(&sender.account_id);
        let mut issues = false;
        let mut carried = BTreeSet::new();
        for actor in attached {
            let target = self.resolve(actor);
            let grant = held
                .iter()
                .copied()
                .find(|&grant| grant == actor || (private_sender && self.resolve(grant) == target));
            if grant.is_none() {
                self.issue(sender, actor, pda_seeds)?;
                issues = true;
            }
            carried.insert(grant.unwrap_or(actor));
        }
        if issues {
            pda_seeds.clear();
        }
        Ok(carried)
    }

    // A program issues a grant only over an actor of its own PDA: a declared public actor, or a
    // private one at an address a witness backs. A public transition takes the proof's word for
    // such an address, which a whole execution records for the proof.
    fn issue(
        &mut self,
        issuer: Actor,
        target: Actor,
        pda_seeds: &BTreeSet<PdaSeed>,
    ) -> Result<(), ExecutionError> {
        let program = issuer.program_account_id;
        let unheld = ExecutionError::UnheldGrant { actor: target };
        if self.public_context.runs_publicly(target) {
            return pda_seeds
                .iter()
                .any(|seed| AccountId::for_public_pda(&program, seed) == target.account_id)
                .then_some(())
                .ok_or(unheld);
        }
        let binding = pda_seeds
            .iter()
            .map(|&seed| PdaBinding {
                program_account_id: program,
                seed,
                account_id: target.account_id,
            })
            .find(|binding| self.pda_bindings.contains(binding) || self.witnesses_pda(binding))
            .ok_or(unheld)?;
        if !self.is_private(&issuer.account_id) {
            self.used_pda_bindings.insert(binding);
        }
        Ok(())
    }

    fn witnesses_pda(&self, binding: &PdaBinding) -> bool {
        let PdaBinding {
            program_account_id,
            seed,
            account_id,
        } = *binding;
        let account_id = self
            .resolve(Actor::new(account_id, program_account_id))
            .account_id;
        matches!(
            self.accounts.get(&account_id),
            Some(AccountEntry::Private { witness_index, .. })
                if self.witnesses[*witness_index].pda_binding() == Some((program_account_id, seed))
        )
    }

    // A private sender's grant over its own account carries the address it sends from; one over
    // another private account crossing to the public side is presented anew.
    fn present_grants<E: ExecutionEnvironment>(
        &mut self,
        from: Actor,
        grants: BTreeSet<Actor>,
        crosses_out: bool,
        environment: &mut E,
    ) -> Result<BTreeSet<Actor>, E::Error> {
        let sender_account = self.resolve(from).account_id;
        let mut presented = BTreeSet::new();
        for grant in grants {
            presented.insert(if self.resolve(grant).account_id == sender_account {
                Actor::new(from.account_id, grant.program_account_id)
            } else if crosses_out && self.is_private(&grant.account_id) {
                let presentation = environment.present_grant(grant)?;
                self.presented(grant, presentation)?
            } else {
                grant
            });
        }
        Ok(presented)
    }

    fn present<E: ExecutionEnvironment>(
        &mut self,
        actor: Actor,
        environment: &mut E,
    ) -> Result<Actor, E::Error> {
        let presentation = environment.present(actor)?;
        Ok(self.presented(actor, presentation)?)
    }

    fn presented(
        &mut self,
        actor: Actor,
        presentation: SenderPresentation,
    ) -> Result<Actor, ExecutionError> {
        match presentation {
            SenderPresentation::Canonical => Ok(actor),
            SenderPresentation::Blinded(factor) => {
                let alias = actor.account_id.blinded(&factor);
                self.register_alias(alias, actor.account_id)?;
                Ok(Actor::new(alias, actor.program_account_id))
            }
        }
    }

    fn is_private_signer(&self, actor: Actor) -> bool {
        matches!(
            self.accounts.get(&actor.account_id),
            Some(AccountEntry::Private { witness_index, .. })
                if self.witnesses[*witness_index].kind.is_authorized()
                    && self.witnesses[*witness_index]
                        .signer_programs
                        .contains(&actor.program_account_id)
        )
    }

    // A private delivery from a declared public actor is where the execution crosses into a proven
    // transition: a whole transaction collects it into the innermost open public segment's
    // predicted cross messages, a private part records it.
    fn cross_message(&self, delivery: &Delivery<Sender>) -> Option<Delivery<Actor>> {
        delivery
            .envelope
            .from
            .actor()
            .filter(|&sender| self.public_context.runs_publicly(sender))
            .map(|sender| delivery.with_from(sender))
    }

    fn process_actor_message<E: ExecutionEnvironment>(
        &mut self,
        delivery: Delivery<Sender>,
        environment: &mut E,
    ) -> Result<(), E::Error> {
        let actor = self.resolve(delivery.envelope.to);
        let grants = self.authorize(actor, &delivery)?;
        let entry = self
            .accounts
            .get_mut(&actor.account_id)
            .expect("an authorized actor has an entry");
        if let AccountEntry::Public { loaded, .. } = entry
            && !loaded.contains_key(&actor.program_account_id)
        {
            loaded.insert(
                actor.program_account_id,
                environment.public_actor_state(actor)?,
            );
        }
        let input = ReceiveInput {
            receiver: actor,
            from: delivery.envelope.from.source(),
            grants: grants.clone(),
            pre_state: entry
                .staged(actor.program_account_id)
                .expect("a delivered actor's state is loaded")
                .clone(),
            message: delivery.envelope.message,
        };

        let view = TransitionView {
            accounts: &self.accounts,
            at_root: matches!(delivery.envelope.from, Sender::Root { .. }),
        };
        let transition = environment.handle_message(&input, &view)?;
        if transition.input != input {
            return Err(ExecutionError::TransitionInputMismatch {
                program_account_id: actor.program_account_id,
                expected: Box::new(input),
                actual: Box::new(transition.input),
            }
            .into());
        }
        self.validity = self
            .validity
            .intersect(transition.response.validity)
            .map_err(|InvalidWindow| ExecutionError::EmptyValidityWindowIntersection)?;

        if let Some(data) = transition.response.post_state {
            self.accounts
                .get_mut(&actor.account_id)
                .expect("an authorized actor has an entry")
                .stage(actor.program_account_id, data);
        }
        if M::EMITS_EVENTS {
            self.events.extend(
                transition
                    .response
                    .events
                    .into_iter()
                    .map(|event| (actor, event)),
            );
        }
        let reached = delivery.envelope.to;
        let call_reply = |to: Actor| (input.from == Some(to)).then_some(reached);
        let private_sender = self.is_private(&actor.account_id);
        let mut sent = Vec::new();
        for SyncMessage {
            to,
            message,
            mut pda_seeds,
            grants: attached,
        } in transition.response.sync_messages
        {
            let attached = self.attach(actor, &grants, attached, &mut pda_seeds)?;
            // A private call to another actor of its own account names the account as is: the call
            // stays in the proof, and the receiver holds the caller's grant under the account.
            let within_account = private_sender
                && call_reply(to).is_none()
                && self.resolve(to).account_id == actor.account_id;
            let from = if within_account {
                actor
            } else {
                self.sender(actor, call_reply(to), environment)?
            };
            let attached = if private_sender {
                let crosses_out = self.public_context.runs_publicly(to);
                self.present_grants(from, attached, crosses_out, environment)?
            } else {
                attached
            };
            sent.push(Delivery::sent(from, to, message, attached, pda_seeds));
        }
        for AsyncMessage { to, message } in transition.response.async_messages {
            let body = MessageBody {
                from: self.sender(actor, None, environment)?,
                to,
                message,
            };
            let promoted = self.public_context.runs_publicly(to) || {
                let placement = if self.is_private(&actor.account_id) {
                    Placement::Private
                } else {
                    Placement::Public
                };
                environment.promote(placement, self.candidates.next(placement), &body)?
            };
            if promoted {
                // A promoted async message carries no grant.
                sent.push(Delivery::sent(
                    body.from,
                    body.to,
                    body.message,
                    BTreeSet::new(),
                    BTreeSet::new(),
                ));
            } else {
                self.async_messages.push(body);
            }
        }
        self.work_stack
            .extend(sent.into_iter().rev().map(Box::new).map(WorkItem::Deliver));
        Ok(())
    }

    // A private call back to its sender preserves the reached address for authentication.
    // Every private async message uses the prover's presentation: the reached address may have been
    // confined to a private call and must not be published implicitly by an async reply.
    fn sender<E: ExecutionEnvironment>(
        &mut self,
        actor: Actor,
        call_reply: Option<Actor>,
        environment: &mut E,
    ) -> Result<Actor, E::Error> {
        if !self.is_private(&actor.account_id) {
            return Ok(actor);
        }
        if let Some(reached) = call_reply {
            return Ok(reached);
        }
        self.present(actor, environment)
    }

    fn authorize(
        &mut self,
        actor: Actor,
        delivery: &Delivery<Sender>,
    ) -> Result<BTreeSet<Actor>, ExecutionError> {
        let account_id = actor.account_id;
        let issuer = delivery.envelope.from.issuer();
        let entry = self
            .accounts
            .get(&account_id)
            .ok_or(ExecutionError::UndeclaredActor { actor })?;
        let granted = match entry {
            AccountEntry::Public { .. } => issuer.and_then(|issuer| {
                delivery
                    .pda_seeds
                    .iter()
                    .find(|seed| AccountId::for_public_pda(&issuer, seed) == account_id)
                    .map(|seed| (issuer, *seed))
            }),
            AccountEntry::Private { witness_index, .. } => {
                private_seed_grant(issuer, &delivery.pda_seeds, &self.witnesses[*witness_index])
            }
        };
        // A private receiver holds a grant over its own account under the account, any other under
        // the address its sender named, as a public receiver does.
        let mut grants: BTreeSet<Actor> = if self.is_private(&account_id) {
            delivery
                .grants
                .iter()
                .map(|&grant| {
                    let resolved = self.resolve(grant);
                    if resolved.account_id == account_id {
                        resolved
                    } else {
                        grant
                    }
                })
                .collect()
        } else {
            delivery.grants.clone()
        };
        if let Some((program, seed)) = granted {
            bind_family(&mut self.pda_family_binding, program, seed, account_id)?;
            grants.insert(actor);
        }
        Ok(grants)
    }

    fn public(self) -> PublicOutcome {
        PublicOutcome {
            validity: self.validity,
            accounts: self
                .accounts
                .into_iter()
                .filter_map(|(account_id, entry)| match entry {
                    AccountEntry::Public { loaded, .. } => Some((
                        account_id,
                        AccountData {
                            actor_states: loaded,
                        },
                    )),
                    AccountEntry::Private { .. } => None,
                })
                .collect(),
            events: self.events,
            async_messages: self.async_messages,
        }
    }

    fn private_part(self, boundary: Boundary) -> PrivatePartOutcome {
        PrivatePartOutcome {
            validity: self.validity,
            private_accounts: self
                .accounts
                .into_iter()
                .filter_map(|(account_id, entry)| match entry {
                    AccountEntry::Private { data, .. } => Some((account_id, data)),
                    AccountEntry::Public { .. } => None,
                })
                .collect(),
            boundary,
            async_messages: self.async_messages,
            pda_bindings: self.pda_bindings,
        }
    }
}

const fn step_past(position: &mut usize) {
    *position = position
        .checked_add(1)
        .expect("bounded by the length of what it indexes");
}

fn private_seed_grant(
    issuer: Option<AccountId>,
    pda_seeds: &BTreeSet<PdaSeed>,
    witness: &PrivateWitness,
) -> Option<(AccountId, PdaSeed)> {
    witness
        .pda_binding()
        .filter(|&(program, seed)| Some(program) == issuer && pda_seeds.contains(&seed))
}

fn bind_family(
    bindings: &mut HashMap<(AccountId, PdaSeed), AccountId>,
    program_account_id: AccountId,
    seed: PdaSeed,
    account_id: AccountId,
) -> Result<(), ExecutionError> {
    match bindings.entry((program_account_id, seed)) {
        Entry::Vacant(vacant) => {
            vacant.insert(account_id);
            Ok(())
        }
        Entry::Occupied(occupied) if *occupied.get() == account_id => Ok(()),
        Entry::Occupied(occupied) => Err(ExecutionError::FamilyBindingConflict {
            existing: *occupied.get(),
            account_id,
        }),
    }
}

#[cfg(test)]
mod tests;
