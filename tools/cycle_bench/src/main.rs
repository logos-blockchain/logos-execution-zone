//! Measures Risc0 user cycles per built-in program instruction.
//!
//! Runs each guest ELF through the Risc0 executor (no proving) with realistic inputs
//! drawn from the existing per-program unit tests, then prints a table and writes a
//! JSON dump for regression comparison.
//!
//! An operation is not one guest invocation: its root delivery and every send it triggers are
//! transitions, each a guest run that sees only its receiver's actor state. Every transition is
//! measured, one row each, because a caller pays for all of them.
//!
//! Run with `cargo run --release -p cycle_bench`. `RISC0_DEV_MODE` has no effect on
//! executor cycle counts.

#![expect(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_precision_loss,
    clippy::float_arithmetic,
    clippy::missing_const_for_fn,
    clippy::non_ascii_literal,
    clippy::print_stderr,
    clippy::print_stdout,
    clippy::suboptimal_flops,
    reason = "Bench tool: matches test-style fixture code"
)]

use std::{
    collections::{BTreeSet, HashMap, HashSet},
    path::PathBuf,
    time::Instant,
};

use anyhow::{Result, anyhow};
use clap::Parser;
use clock_core::{CLOCK_PROGRAM_ACCOUNT_ID, ClockAccountData};
use cycle_bench::{ppe, stats::Stats, system_upgrader};
use fee_core::{BlockFeeSummary, state::FeeState};
use lee::program::Program;
use lee_core::{
    BlockId, RootCall, Timestamp,
    account::{AccountId, Actor, ActorState},
    execution_state::{
        ExecutionEnvironment, PublicExecutionContext, TransactionEntry, TransitionView,
        WholeExecution,
    },
    from_frame,
    native_token::{self, NATIVE_TOKEN_PROGRAM_ID, encode_balance},
    program::{MessageData, PROGRAM_LOADER_ACCOUNT_ID, ReceiveInput, Transition},
    signing_key::signature_program_id,
};
use risc0_zkvm::{ExecutorEnv, default_executor, default_prover};
use serde::Serialize;
use test_guest_core::Script;

/// Two points fit a line exactly, making R² 1.0 by construction and the slope pure noise.
const MIN_CALIBRATION_POINTS: usize = 3;

const FEE_REFUND_AMOUNT: u128 = 5_000;

#[derive(Parser, Debug)]
#[command(about = "Per-program executor and (optionally) prover cycle measurements")]
struct Cli {
    /// Also run prover.prove for each case and report wall time + cycles. Slow.
    #[arg(long)]
    prove: bool,

    /// Also run privacy-preserving execution circuit (PPE) composition cases:
    /// (a) native Transfer through `execute_and_prove` at several dummy-input counts, (b) a
    /// scripted actor sending N=1,3,5,9 native transfers. Requires --features ppe at build time.
    /// Very slow.
    #[arg(long)]
    ppe: bool,

    /// With --ppe, run only this fee case (0 = no fee, 1 = recovery under its own key, 2 =
    /// recovery under the note key, 3 = public refund target) and nothing else.
    #[arg(long, requires = "ppe")]
    ppe_fee_case: Option<usize>,

    /// Iterations for executor wall-time sampling per case. First iter is
    /// discarded as warmup, remaining N feed the stats.
    #[arg(long, default_value_t = 5)]
    exec_iters: usize,
}

#[derive(Debug, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Phase {
    HandleMessage,
}

impl Phase {
    const fn label(self) -> &'static str {
        match self {
            Self::HandleMessage => "handle_message",
        }
    }
}

#[derive(Debug, Serialize)]
struct BenchResult {
    program_name: &'static str,
    instruction: String,
    phase: Phase,
    user_cycles: u64,
    segments: usize,
    exec_stats: Stats,
    /// Compute-only execution time (ms): best-of-N executor wall-time minus the calibrated
    /// host-side fixed per-call overhead. Filled after the calibration fit over all cases.
    net_compute_ms: Option<f64>,
    /// Deterministic model prediction of compute time (ms): `user_cycles * slope` from the
    /// calibration fit. Pure function of the deterministic cycle count and the pinned-hardware
    /// throughput, so it reproduces across re-runs where raw wall-time does not.
    calibrated_ms: Option<f64>,
    /// Stats over prover.prove(env, elf) wall-clock samples. Only populated when --prove is set.
    /// Single-sample (n=1) when --prove is on without explicit repetition, since proving is slow.
    prove_stats: Option<Stats>,
    /// Total cycles (with continuation overhead, paging, po2 padding) from ProveInfo.stats.
    prove_total_cycles: Option<u64>,
    /// User cycles from ProveInfo.stats (should match executor cycles).
    prove_user_cycles: Option<u64>,
    /// Paging cycles from ProveInfo.stats.
    prove_paging_cycles: Option<u64>,
    /// Segments from ProveInfo.stats.
    prove_segments: Option<usize>,
}

/// Linear calibration of executor wall-time against deterministic user cycles,
/// fitted across all standalone cases as `best_ms = intercept_ms + slope_ms_per_cycle *
/// user_cycles`.
///
/// The intercept is the host-side fixed per-call cost (ELF parse, `ExecutorEnv` build) that is
/// outside the cycle count and does not scale with the instruction's work. The slope is the
/// per-cycle execution rate on the pinned box; its reciprocal is the throughput the tokenomics
/// fee model denominates public execution in, and is the public-side counterpart to the flat
/// `G_verify` verify cost. The intercept is an ELF-size-averaged constant, so `net_compute_ms`
/// is a first-order decomposition, not a mechanistic per-program overhead.
#[derive(Debug, Serialize, Clone, Copy)]
struct Calibration {
    /// Cases the fit was computed over.
    n: usize,
    /// Slope: milliseconds of executor wall-time per user cycle.
    slope_ms_per_cycle: f64,
    /// Intercept: host-side fixed per-call overhead in milliseconds.
    intercept_ms: f64,
    /// Reciprocal of the slope: cycles executed per millisecond on the pinned box.
    throughput_cycles_per_ms: f64,
    /// Coefficient of determination of the fit (1.0 = perfect linear fit).
    r2: f64,
}

impl Calibration {
    /// Ordinary least squares of `best_ms` (y) on `user_cycles` (x) across `results`.
    /// The fit uses best-of-N rather than the mean so a single OS scheduling spike in one
    /// case cannot tilt the slope; best-of-N is the per-case noise floor and reproduces
    /// run-to-run, which is what a pinned-hardware throughput constant needs.
    /// Returns `None` unless the rows clear [`MIN_CALIBRATION_POINTS`] over two or more programs.
    fn fit(results: &[BenchResult]) -> Option<Self> {
        let n = results.len();
        if n < MIN_CALIBRATION_POINTS || Self::programs(results).len() < 2 {
            return None;
        }
        let xs: Vec<f64> = results.iter().map(|r| r.user_cycles as f64).collect();
        let ys: Vec<f64> = results.iter().map(|r| r.exec_stats.best_ms).collect();
        let nf = n as f64;
        let sum_x: f64 = xs.iter().sum();
        let sum_y: f64 = ys.iter().sum();
        let sum_xy: f64 = xs.iter().zip(&ys).map(|(x, y)| x * y).sum();
        let sum_xx: f64 = xs.iter().map(|x| x * x).sum();
        let denom = nf * sum_xx - sum_x.powi(2);
        if denom.abs() < f64::EPSILON {
            return None;
        }
        let slope = (nf * sum_xy - sum_x * sum_y) / denom;
        let intercept = (sum_y - slope * sum_x) / nf;
        let mean_y = sum_y / nf;
        let ss_tot: f64 = ys.iter().map(|y| (y - mean_y).powi(2)).sum();
        let ss_res: f64 = xs
            .iter()
            .zip(&ys)
            .map(|(x, y)| (y - (intercept + slope * x)).powi(2))
            .sum();
        // ss_tot ≈ 0 means every best_ms is identical; the ratio is 0/0. We report 1.0 (a flat
        // line fits a flat cloud exactly). This is a degenerate guard, not a real-data path: the
        // bench cases span a wide cycle range, so ss_tot is large in practice.
        let r2 = if ss_tot.abs() < f64::EPSILON {
            1.0
        } else {
            1.0 - ss_res / ss_tot
        };
        let throughput_cycles_per_ms = if slope.abs() < f64::EPSILON {
            0.0
        } else {
            1.0 / slope
        };
        Some(Self {
            n,
            slope_ms_per_cycle: slope,
            intercept_ms: intercept,
            throughput_cycles_per_ms,
            r2,
        })
    }

    /// Compute-time prediction for a cycle count: `slope * user_cycles` (overhead excluded).
    fn calibrated_ms(&self, user_cycles: u64) -> f64 {
        self.slope_ms_per_cycle * user_cycles as f64
    }

    fn programs(results: &[BenchResult]) -> HashSet<&'static str> {
        results.iter().map(|r| r.program_name).collect()
    }
}

struct Fixture {
    actor: Actor,
    is_authorized: bool,
    data: ActorState,
}

impl Fixture {
    const fn new(
        account_id: AccountId,
        is_authorized: bool,
        program_account_id: AccountId,
        data: ActorState,
    ) -> Self {
        Self {
            actor: Actor::new(account_id, program_account_id),
            is_authorized,
            data,
        }
    }

    fn balance(account_id: AccountId, balance: u128) -> Self {
        Self {
            actor: Actor::native_balance(account_id),
            is_authorized: false,
            data: encode_balance(balance),
        }
    }
}

// A root delivery to `root` over the declared `fixtures`; a fixture flagged authorized is a
// signer.
struct Case {
    label: &'static str,
    root: Actor,
    fixtures: Vec<Fixture>,
    message: MessageData,
}

impl Case {
    fn new<M: borsh::BorshSerialize>(
        label: &'static str,
        root: Actor,
        fixtures: Vec<Fixture>,
        message: &M,
    ) -> Result<Self> {
        Ok(Self {
            label,
            root,
            fixtures,
            message: borsh::to_vec(message)?,
        })
    }

    fn run(self, prove: bool, exec_iters: usize) -> Result<Vec<BenchResult>> {
        let Self {
            label,
            root,
            fixtures,
            message,
        } = self;
        let signers: BTreeSet<AccountId> = fixtures
            .iter()
            .filter(|f| f.is_authorized)
            .map(|f| f.actor.account_id)
            .collect();
        let public_context = PublicExecutionContext::new(
            fixtures.iter().map(|f| {
                let authority = if signers.contains(&f.actor.account_id) {
                    lee::Authority::Signer
                } else {
                    lee::Authority::None
                };
                (f.actor, authority)
            }),
            signers.clone(),
        );
        let mut meter = Meter {
            label,
            actor_states: fixtures.into_iter().map(|f| (f.actor, f.data)).collect(),
            prove,
            exec_iters,
            rows: Vec::new(),
        };
        WholeExecution::new(
            public_context,
            TransactionEntry::Sync(RootCall { to: root, message }),
            Vec::new(),
            None,
            Vec::new(),
            &[],
        )?
        .execute(&mut meter)?;
        Ok(meter.rows)
    }
}

struct Meter {
    label: &'static str,
    actor_states: HashMap<Actor, ActorState>,
    prove: bool,
    exec_iters: usize,
    rows: Vec<BenchResult>,
}

impl ExecutionEnvironment for Meter {
    type Error = anyhow::Error;

    fn handle_message(
        &mut self,
        input: &ReceiveInput,
        view: &TransitionView<'_>,
    ) -> Result<Transition> {
        let program_account_id = input.receiver.program_account_id;
        if program_account_id == NATIVE_TOKEN_PROGRAM_ID {
            return Ok(native_token::handle_message(input)?);
        }
        // Native, like the token program: no guest cycles to record.
        if program_account_id == signature_program_id() && input.from_own_program() {
            return Ok(lee::signature::program::handle_message(
                input,
                view.at_root(),
            )?);
        }
        if program_account_id == PROGRAM_LOADER_ACCOUNT_ID {
            const ABSENT: &ActorState = &ActorState::empty();
            let (transition, _) = program_loader_core::handle_message(input, |account_id| {
                self.actor_states
                    .get(&Actor::new(account_id, PROGRAM_LOADER_ACCOUNT_ID))
                    .unwrap_or(ABSENT)
            });
            return Ok(transition);
        }
        let (program_name, program) = guest(program_account_id)
            .ok_or_else(|| anyhow!("no guest is registered at {program_account_id}"))?;
        let (journal, row) = sample(
            program_name,
            self.label,
            &program,
            self.prove,
            self.exec_iters,
            |env| Ok(Program::write_receive_input(input, env)?),
        )?;
        self.rows.push(row);
        let payload = from_frame(&journal).ok_or_else(|| anyhow!("malformed journal frame"))?;
        Ok(borsh::from_slice(payload)?)
    }

    fn public_actor_state(&mut self, actor: Actor) -> Result<ActorState> {
        Ok(self.actor_states.get(&actor).cloned().unwrap_or_default())
    }

    fn admits(&mut self, _account_id: AccountId) -> Result<bool> {
        Ok(true)
    }
}

fn guest(program_account_id: AccountId) -> Option<(&'static str, Program)> {
    [
        ("clock", programs::clock_account_id(), programs::clock()),
        ("fee", programs::fee_account_id(), programs::fee()),
        ("scripted", scripted_account_id(), test_programs::scripted()),
        (
            "system_upgrader",
            programs::system_upgrader_account_id(),
            programs::system_upgrader(),
        ),
        (
            "sequencer_stake",
            programs::sequencer_stake_account_id(),
            programs::sequencer_stake(),
        ),
        (
            "signature",
            signature_program_id(),
            programs::signature_program(),
        ),
    ]
    .into_iter()
    .find(|(_, account_id, _)| *account_id == program_account_id)
    .map(|(name, _, program)| (name, program))
}

/// One warmup pass discarded. The executor has
/// large per-call setup overhead (ELF parsing, env init); reporting both
/// best-of-N and mean ± stdev shows whether jitter is significant.
fn sample(
    program_name: &'static str,
    instruction_label: &'static str,
    program: &Program,
    prove: bool,
    exec_iters: usize,
    write: impl Fn(&mut risc0_zkvm::ExecutorEnvBuilder) -> Result<()>,
) -> Result<(Vec<u8>, BenchResult)> {
    let mut samples: Vec<f64> = Vec::with_capacity(exec_iters);
    let mut last_info = None;
    let total = exec_iters.saturating_add(1).max(2);
    for iter in 0..total {
        let mut env_builder = ExecutorEnv::builder();
        write(&mut env_builder)?;
        let env = env_builder.build()?;

        let started = Instant::now();
        let info = default_executor().execute(env, program.elf())?;
        let elapsed_ms = started.elapsed().as_secs_f64() * 1_000.0;

        if iter > 0 {
            samples.push(elapsed_ms);
        }
        last_info = Some(info);
    }
    let info = last_info.expect("at least one iteration");
    let exec_stats = Stats::from_samples(&samples);

    let mut prove_stats = None;
    let mut prove_total_cycles = None;
    let mut prove_user_cycles = None;
    let mut prove_paging_cycles = None;
    let mut prove_segments = None;
    if prove {
        let mut env_builder = ExecutorEnv::builder();
        write(&mut env_builder)?;
        let env = env_builder.build()?;

        let started = Instant::now();
        let prove_info = default_prover()
            .prove(env, program.elf())
            .map_err(|e| anyhow::anyhow!("prove failed: {e}"))?;
        let prove_ms = started.elapsed().as_secs_f64() * 1_000.0;
        prove_stats = Some(Stats::from_samples(&[prove_ms]));
        prove_total_cycles = Some(prove_info.stats.total_cycles);
        prove_user_cycles = Some(prove_info.stats.user_cycles);
        prove_paging_cycles = Some(prove_info.stats.paging_cycles);
        prove_segments = Some(prove_info.stats.segments);
        eprintln!(
            "  prove({program_name}/{instruction_label}/{}): {prove_ms:.1} ms ({:.1}s), total_cycles={}, segments={}",
            Phase::HandleMessage.label(),
            prove_ms / 1_000.0,
            prove_info.stats.total_cycles,
            prove_info.stats.segments,
        );
    }

    let result = BenchResult {
        program_name,
        instruction: instruction_label.to_owned(),
        phase: Phase::HandleMessage,
        user_cycles: info.cycles(),
        segments: info.segments.len(),
        exec_stats,
        net_compute_ms: None,
        calibrated_ms: None,
        prove_stats,
        prove_total_cycles,
        prove_user_cycles,
        prove_paging_cycles,
        prove_segments,
    };
    Ok((info.journal.bytes, result))
}

fn scripted_account_id() -> AccountId {
    AccountId::for_test_program(test_programs::scripted().id())
}

fn fee_state_actor() -> Actor {
    let fee_id = programs::fee_account_id();
    Actor::new(fee_core::compute_fee_state_account_id(fee_id), fee_id)
}

fn fee_state_account() -> Fixture {
    let actor = fee_state_actor();
    Fixture::new(
        actor.account_id,
        false,
        actor.program_account_id,
        FeeState::genesis().to_bytes().into(),
    )
}

fn fee_distribute_summary() -> BlockFeeSummary {
    BlockFeeSummary {
        gas_used_exec: 1_000_000,
        gas_used_stor: 100_000,
        revenue_base: 8_000_000,
        revenue_tip: 64,
    }
}

fn fee_distribute_payout() -> u128 {
    FeeState::genesis().apply_block(&fee_distribute_summary())
}

fn fee_distribute_accounts() -> Vec<Fixture> {
    let fee_id = programs::fee_account_id();
    let summary = fee_distribute_summary();
    // The payout refuses an inbox holding anything but the block's revenue.
    let collected = summary.revenue_base.saturating_add(summary.revenue_tip);
    vec![
        fee_state_account(),
        Fixture::balance(fee_core::compute_fee_escrow_account_id(fee_id), 0),
        Fixture::balance(fee_core::compute_fee_inbox_account_id(fee_id), collected),
        Fixture::balance(AccountId::new([71; 32]), 0),
    ]
}

fn fee_refund_accounts() -> Vec<Fixture> {
    vec![
        fee_state_account(),
        Fixture::balance(
            fee_core::compute_fee_inbox_account_id(programs::fee_account_id()),
            FEE_REFUND_AMOUNT,
        ),
        Fixture::balance(AccountId::new([72; 32]), 0),
    ]
}

/// A state write of `bytes` bytes. The payload is the cycle dial: the built-in programs left in
/// the repo all sit under 30k cycles, too narrow a range to condition the calibration fit.
fn state_write_case(label: &'static str, bytes: usize) -> Result<Case> {
    let writer = Actor::new(AccountId::new([83; 32]), scripted_account_id());
    Case::new(
        label,
        writer,
        vec![Fixture::new(
            writer.account_id,
            false,
            writer.program_account_id,
            ActorState::empty(),
        )],
        &Script::write(vec![7; bytes]),
    )
}

fn clock_account(block_id: BlockId) -> Fixture {
    Fixture::new(
        CLOCK_PROGRAM_ACCOUNT_ID,
        false,
        programs::clock_account_id(),
        ClockAccountData {
            block_id,
            timestamp: Timestamp::from(0_u64),
        }
        .to_bytes()
        .into(),
    )
}

// A tick requires the clock's pre-state one block below the message's.
fn tick_case(label: &'static str, block_id: BlockId) -> Result<Case> {
    Case::new(
        label,
        clock_core::clock_actor(),
        vec![clock_account(block_id - 1)],
        &clock_core::Message::Tick {
            timestamp: Timestamp::from(1_700_000_000_u64),
            block_id,
        },
    )
}

/// `Schedule`'s guest work: `system_upgrader`'s and `sequencer_stake`'s approval checks.
/// `Apply`'s chain walk runs natively in `program_loader`; the `system_upgrader` criterion bench
/// times it.
fn schedule_case(label: &'static str, committee_size: usize) -> Result<Case> {
    let (actor_states, message) =
        system_upgrader::schedule_guest_input(committee_size, &programs::bridge());
    Case::new(
        label,
        system_upgrader_core::registry_actor(),
        actor_states
            .into_iter()
            .map(|(actor, data)| {
                Fixture::new(actor.account_id, false, actor.program_account_id, data)
            })
            .collect(),
        &message,
    )
}

fn cases() -> Result<[Case; 12]> {
    Ok([
        tick_case("Tick", 1)?,
        Case::new(
            "Distribute",
            fee_state_actor(),
            fee_distribute_accounts(),
            &fee_core::Message::Distribute {
                summary: fee_distribute_summary(),
                payout: fee_distribute_payout(),
                producer: AccountId::new([71; 32]),
            },
        )?,
        Case::new(
            "Refund",
            fee_state_actor(),
            fee_refund_accounts(),
            &fee_core::Message::Refund {
                amount: FEE_REFUND_AMOUNT,
                payer: AccountId::new([72; 32]),
            },
        )?,
        state_write_case("Write 4 KiB", 4 * 1024)?,
        state_write_case("Write 64 KiB", 64 * 1024)?,
        schedule_case("Schedule (committee 2)", 2)?,
        schedule_case("Schedule (committee 4)", 4)?,
        schedule_case("Schedule (committee 7)", 7)?,
        schedule_case("Schedule (committee 10)", 10)?,
        schedule_case("Schedule (committee 20)", 20)?,
        manual_rotation_case()?,
        private_manual_rotation_case()?,
    ])
}

/// One account's manual rotation: the guest derives the account's initial key (its cost) and
/// sends `SetKey`, which the sequencer handles natively.
fn manual_rotation_case() -> Result<Case> {
    let secret = lee::signature::PublicAccountSecret::new([7; 32]);
    let account = lee::signature::public_account_id(&secret);
    let rotation_count = lee_core::signing_key::RotationCount(1);
    let next = lee::signature::key_state(&secret, lee::signature::KeyType::Schnorr, rotation_count);
    let root = Actor::new(AccountId::new([80; 32]), signature_program_id());
    Case::new(
        "ManualRotation (1 account)",
        root,
        vec![
            Fixture::new(
                root.account_id,
                true,
                signature_program_id(),
                ActorState::empty(),
            ),
            Fixture::new(account, false, signature_program_id(), ActorState::empty()),
        ],
        &signature_core::Message::ManualRotation {
            rotations: vec![signature_core::AccountRotation {
                secret: *secret.value(),
                account,
                rotation_count,
                next,
            }],
        },
    )
}

/// One private account's manual rotation: the guest derives the account's initial key and its
/// nullifier key, rebuilds its id and sends `SetKey`, which the sequencer handles natively.
fn private_manual_rotation_case() -> Result<Case> {
    use lee_core::{
        AuthorizationSecretKey, NullifierPublicKey, NullifierSecretKey,
        encryption::ViewingPublicKey,
    };

    let ask = AuthorizationSecretKey([7; 32]);
    let vpk = ViewingPublicKey::from_seed(&[6; 32], &[7; 32]);
    let account = AccountId::for_regular_private_account(
        &NullifierPublicKey::from(&NullifierSecretKey::from(&ask)),
        &vpk,
        &lee::signature::private_initial_key(&ask),
    );
    let rotation_count = lee_core::signing_key::RotationCount(1);
    let next =
        lee::signature::private_key_state(&ask, lee::signature::INITIAL_KEY_TYPE, rotation_count);
    let root = Actor::new(AccountId::new([81; 32]), signature_program_id());
    Case::new(
        "PrivateManualRotation (1 account)",
        root,
        vec![
            Fixture::new(
                root.account_id,
                true,
                signature_program_id(),
                ActorState::empty(),
            ),
            Fixture::new(account, false, signature_program_id(), ActorState::empty()),
        ],
        &signature_core::Message::PrivateManualRotation {
            rotations: vec![signature_core::PrivateAccountRotation {
                ask: ask.0,
                vpk,
                account,
                rotation_count,
                next,
            }],
        },
    )
}

/// A private signer's `Authorize` under a key of `key_type` stored at rotation count 1: the
/// executor's self-sent entry, run straight through the signature guest.
fn authorize_row(
    label: &'static str,
    key_type: lee::signature::KeyType,
    prove: bool,
    exec_iters: usize,
) -> Result<BenchResult> {
    use lee_core::{
        AuthorizationSecretKey,
        signing_key::{RotationCount, SignatureMessage, SignatureState},
    };

    let ask = AuthorizationSecretKey([7; 32]);
    let signer = lee::signature::PrivateSigner::new(&ask, RotationCount(1), key_type, key_type);
    let digest = [9; 32];
    let receiver = Actor::new(AccountId::new([82; 32]), signature_program_id());
    let input = ReceiveInput {
        receiver,
        from: Some(receiver),
        grants: BTreeSet::from([receiver]),
        pre_state: SignatureState {
            key: signer.current(),
            rotation_count: RotationCount(1),
        }
        .encode(),
        message: borsh::to_vec(&SignatureMessage::Authorize {
            digest,
            auth_data: signer.auth_data(&digest),
            initial_key: lee::signature::private_initial_key(&ask),
            next: signer.next(),
        })?,
    };
    let (_, row) = sample(
        "signature",
        label,
        &programs::signature_program(),
        prove,
        exec_iters,
        |env| Ok(Program::write_receive_input(&input, env)?),
    )?;
    Ok(row)
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let prove = cli.prove;
    let exec_iters = cli.exec_iters.max(1);
    #[cfg(feature = "ppe")]
    if let Some(case) = cli.ppe_fee_case {
        let results = ppe::run_all(Some(case));
        anyhow::ensure!(!results.is_empty(), "no fee case {case}");
        ppe::print_table(&results);
        return Ok(());
    }
    if prove {
        eprintln!("cycle_bench: prove mode ON, this will be slow (~minutes per program)");
    }

    let mut results: Vec<BenchResult> = cases()?
        .into_iter()
        .map(|c| c.run(prove, exec_iters))
        .collect::<Result<Vec<_>>>()?
        .into_iter()
        .flatten()
        .collect();
    for (label, key_type) in [
        ("Authorize (Schnorr)", lee::signature::KeyType::Schnorr),
        ("Authorize (WOTS+)", lee::signature::KeyType::Wots),
    ] {
        results.push(authorize_row(label, key_type, prove, exec_iters)?);
    }

    let calibration = Calibration::fit(&results);
    if let Some(cal) = calibration {
        for r in &mut results {
            r.calibrated_ms = Some(cal.calibrated_ms(r.user_cycles));
            r.net_compute_ms = Some(r.exec_stats.best_ms - cal.intercept_ms);
        }
    } else {
        eprintln!(
            "cycle_bench: NO CALIBRATION. {} row(s) over {} program(s); needs {MIN_CALIBRATION_POINTS}+ rows over 2+ programs. calib_ms and net_ms are omitted.",
            results.len(),
            Calibration::programs(&results).len(),
        );
    }

    print_table(&results, prove);
    if let Some(cal) = calibration {
        print_calibration(&cal);
    }

    #[cfg(feature = "ppe")]
    let ppe_results = if cli.ppe {
        ppe::run_all(None)
    } else {
        Vec::new()
    };
    #[cfg(not(feature = "ppe"))]
    let ppe_results: Vec<ppe::PpeBenchResult> = {
        if cli.ppe {
            eprintln!("cycle_bench: --ppe requires --features ppe at build time. Ignoring.");
        }
        Vec::new()
    };
    if !ppe_results.is_empty() {
        ppe::print_table(&ppe_results);
    }

    let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .canonicalize()?;
    let out_path = workspace_root.join("target").join("cycle_bench.json");
    if let Some(parent) = out_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let combined = serde_json::json!({
        "standalone": results,
        "calibration": calibration,
        "ppe": ppe_results,
    });
    std::fs::write(&out_path, serde_json::to_string_pretty(&combined)?)?;
    println!("\nJSON written to {}", out_path.display());

    Ok(())
}

fn print_calibration(cal: &Calibration) {
    println!("\npublic-execution ms calibration (pinned hardware):");
    println!(
        "  fit: best_ms = {:.4} + {:.3e} * user_cycles  (n={}, R²={:.4})",
        cal.intercept_ms, cal.slope_ms_per_cycle, cal.n, cal.r2,
    );
    println!(
        "  throughput:    {:.0} cycles/ms",
        cal.throughput_cycles_per_ms,
    );
    println!(
        "  fixed overhead: {:.3} ms host-side per call (ELF parse + env build, off-cycle)",
        cal.intercept_ms,
    );
    println!("  calib_ms = user_cycles / throughput  (compute only, overhead excluded)");
    println!("  net_ms   = best exec_ms - fixed overhead  (measured compute, overhead stripped)");
}

fn print_table(results: &[BenchResult], prove: bool) {
    let pw = results
        .iter()
        .map(|r| r.program_name.len())
        .max()
        .unwrap_or(0)
        .max("program".len());
    let iw = results
        .iter()
        .map(|r| r.instruction.len())
        .max()
        .unwrap_or(0)
        .max("instruction".len());
    let fw = "phase".len();
    let cw = 12_usize;
    let sw = 8_usize;
    let exec_w = results
        .iter()
        .map(|r| r.exec_stats.to_string().len())
        .max()
        .unwrap_or(0)
        .max("exec_ms (best / mean ± stdev)".len());

    let dw = 10_usize;
    println!(
        "{:<pw$}  {:<iw$}  {:<fw$}  {:>cw$}  {:>sw$}  {:<exec_w$}  {:>dw$}  {:>dw$}",
        "program",
        "instruction",
        "phase",
        "user_cycles",
        "segments",
        "exec_ms (best / mean ± stdev)",
        "calib_ms",
        "net_ms",
    );
    println!(
        "{}",
        "-".repeat(pw + iw + fw + cw + sw + exec_w + 2 * dw + 14)
    );
    for r in results {
        let calib = r
            .calibrated_ms
            .map_or_else(|| "-".to_owned(), |v| format!("{v:.2}"));
        let net = r
            .net_compute_ms
            .map_or_else(|| "-".to_owned(), |v| format!("{v:.2}"));
        println!(
            "{:<pw$}  {:<iw$}  {:<fw$}  {:>cw$}  {:>sw$}  {:<exec_w$}  {:>dw$}  {:>dw$}",
            r.program_name,
            r.instruction,
            r.phase.label(),
            r.user_cycles,
            r.segments,
            r.exec_stats,
            calib,
            net,
        );
    }

    if prove {
        println!("\nprove():");
        let pcw = 14_usize;
        let pwallw = 24_usize;
        let psw = 10_usize;
        println!(
            "{:<pw$}  {:<iw$}  {:<fw$}  {:>pcw$}  {:>pwallw$}  {:>psw$}",
            "program", "instruction", "phase", "prove_total_c", "prove_ms (s)", "prove_segs",
        );
        println!("{}", "-".repeat(pw + iw + fw + pcw + pwallw + psw + 10));
        for r in results {
            let total = r
                .prove_total_cycles
                .map_or_else(|| "-".to_owned(), |c| c.to_string());
            let pms = r.prove_stats.map_or_else(
                || "-".to_owned(),
                |s| format!("{:.1} ({:.1}s)", s.best_ms, s.best_ms / 1_000.0),
            );
            let psegs = r
                .prove_segments
                .map_or_else(|| "-".to_owned(), |s| s.to_string());
            println!(
                "{:<pw$}  {:<iw$}  {:<fw$}  {:>pcw$}  {:>pwallw$}  {:>psw$}",
                r.program_name,
                r.instruction,
                r.phase.label(),
                total,
                pms,
                psegs,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use cycle_bench::stats::Stats;

    use super::{BenchResult, Calibration, Phase};

    /// Minimal `BenchResult` carrying only the fields the calibration fit reads:
    /// `user_cycles` (x) and `exec_stats.best_ms` (y).
    fn point(user_cycles: u64, best_ms: f64) -> BenchResult {
        point_in("test", user_cycles, best_ms)
    }

    fn point_in(program_name: &'static str, user_cycles: u64, best_ms: f64) -> BenchResult {
        BenchResult {
            program_name,
            instruction: "test".to_owned(),
            phase: Phase::HandleMessage,
            user_cycles,
            segments: 1,
            exec_stats: Stats::from_samples(&[best_ms]),
            net_compute_ms: None,
            calibrated_ms: None,
            prove_stats: None,
            prove_total_cycles: None,
            prove_user_cycles: None,
            prove_paging_cycles: None,
            prove_segments: None,
        }
    }

    fn close(a: f64, b: f64) -> bool {
        (a - b).abs() < 1e-9
    }

    #[test]
    fn fit_recovers_a_known_line() {
        // best_ms = 10 + 0.001 * user_cycles  ->  slope 1e-3, intercept 10, throughput 1000.
        let results = [
            point(1000, 11.0),
            point(2000, 12.0),
            point_in("other", 3000, 13.0),
        ];
        let cal = Calibration::fit(&results).expect("fit over three points");

        assert!(
            close(cal.slope_ms_per_cycle, 0.001),
            "slope {}",
            cal.slope_ms_per_cycle
        );
        assert!(
            close(cal.intercept_ms, 10.0),
            "intercept {}",
            cal.intercept_ms
        );
        assert!(
            close(cal.throughput_cycles_per_ms, 1000.0),
            "throughput {}",
            cal.throughput_cycles_per_ms,
        );
        assert!(close(cal.r2, 1.0), "r2 {}", cal.r2);
        assert_eq!(cal.n, 3);
        // calibrated_ms is the overhead-excluded compute prediction: slope * cycles.
        assert!(
            close(cal.calibrated_ms(2000), 2.0),
            "calib {}",
            cal.calibrated_ms(2000)
        );
    }

    #[test]
    fn fit_needs_at_least_three_points() {
        assert!(Calibration::fit(&[]).is_none());
        assert!(Calibration::fit(&[point(1000, 11.0)]).is_none());
        assert!(Calibration::fit(&[point(1000, 11.0), point_in("other", 2000, 12.0)]).is_none());
    }

    #[test]
    fn fit_refuses_rows_from_a_single_program() {
        let results = [point(1000, 11.0), point(2000, 12.0), point(3000, 13.0)];
        assert!(Calibration::fit(&results).is_none());
    }

    #[test]
    fn fit_with_identical_cycle_counts_returns_none() {
        // Zero spread in x leaves the slope undetermined; the fit must decline rather than divide
        // by zero.
        let results = [
            point(1000, 11.0),
            point(1000, 12.0),
            point_in("other", 1000, 13.0),
        ];
        assert!(Calibration::fit(&results).is_none());
    }
}
