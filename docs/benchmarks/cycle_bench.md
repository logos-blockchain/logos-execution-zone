# cycle_bench

Per-program Risc0 cycle counts, prover wall time, PPE composition cost, and verifier wall time for the built-in LEZ programs. Inputs for the fee model's `G_executor`, `G_prove`, `G_verify`, and `S_agg` parameters.

## Machine

| Field | Value |
|---|---|
| Chip | Apple M5 Pro (15 cores, 5+10) |
| RAM | 24 GB |
| OS | macOS 26.6.2 |
| Rust | 1.98.1 |
| Risc0 zkVM | 3.1.0 |
| Profile | release (fat LTO, 1 codegen unit) |
| GPU acceleration | none |

## Executor cycles and public-execution ms

`SessionInfo::cycles()` per guest transition an operation takes, so an instruction with two transitions has two rows. Deterministic across runs. Wall time is `best / mean ± stdev` over the timed iterations (1 warmup discarded; `--exec-iters` sets the count, 50 below). `calib_ms` and `net_ms` are the public-execution time in milliseconds, on the same axis as the private `G_verify` so the fee model has one common unit for both paths. See the calibration block below for how they are derived.

| Program | Instruction | user_cycles | segments | exec_ms (best / mean ± stdev) | calib_ms | net_ms |
|---|---|---:|---:|---|---:|---:|
| clock | Tick | 6,818 | 1 | 10.52 / 10.79 ± 0.25 | 0.07 | -5.63 |
| fee | Distribute | 25,176 | 1 | 12.60 / 12.96 ± 0.23 | 0.25 | -3.55 |
| fee | Distribute | 31,222 | 1 | 12.75 / 12.93 ± 0.17 | 0.31 | -3.39 |
| fee | Refund | 14,101 | 1 | 12.30 / 12.68 ± 0.24 | 0.14 | -3.84 |
| scripted | Write 4 KiB | 41,341 | 1 | 12.39 / 12.81 ± 0.22 | 0.41 | -3.76 |
| scripted | Write 64 KiB | 549,516 | 1 | 29.28 / 29.77 ± 0.18 | 5.40 | 13.13 |
| system_upgrader | Schedule (committee 2) | 131,785 | 1 | 17.62 / 17.99 ± 0.25 | 1.29 | 1.48 |
| sequencer_stake | Schedule (committee 2) | 2,022,014 | 3 | 41.86 / 42.71 ± 0.32 | 19.86 | 25.71 |
| system_upgrader | Schedule (committee 4) | 173,318 | 1 | 18.13 / 18.54 ± 0.19 | 1.70 | 1.98 |
| sequencer_stake | Schedule (committee 4) | 3,064,964 | 4 | 51.17 / 52.27 ± 0.44 | 30.10 | 35.02 |
| system_upgrader | Schedule (committee 7) | 256,616 | 1 | 19.01 / 19.45 ± 0.19 | 2.52 | 2.86 |
| sequencer_stake | Schedule (committee 7) | 5,133,406 | 6 | 69.74 / 71.20 ± 0.58 | 50.41 | 53.59 |
| system_upgrader | Schedule (committee 10) | 339,877 | 1 | 19.86 / 20.35 ± 0.23 | 3.34 | 3.71 |
| sequencer_stake | Schedule (committee 10) | 7,190,927 | 8 | 88.65 / 90.04 ± 1.84 | 70.61 | 72.51 |
| system_upgrader | Schedule (committee 20) | 632,327 | 1 | 23.21 / 23.39 ± 0.15 | 6.21 | 7.07 |
| sequencer_stake | Schedule (committee 20) | 14,326,395 | 15 | 152.54 / 154.26 ± 1.22 | 140.68 | 136.39 |

`scripted` is a test program whose instruction payload is written straight into a shard, so its byte count is a cycle dial. The `Schedule` rows are an upgrade's approval checks at growing committee sizes; `sequencer_stake`'s reach 14M cycles and are what the high end of the fit rests on. The bench refuses to report a calibration from fewer than three rows or from a single program.

### Public-execution ms calibration

The binary fits `best_ms = intercept + slope · user_cycles` by ordinary least squares across all rows (best-of-N, not mean, so one OS scheduling spike cannot tilt the slope). On the machine above:

| Field | Value |
|---|---|
| throughput (1 / slope) | 101,835 cycles/ms |
| fixed overhead (intercept) | 16.15 ms per call |
| R² | 0.9889 |
| rows fitted | 16 |

- `calib_ms = user_cycles / throughput` is the compute-only time, a pure function of the deterministic cycle count and the one pinned-hardware constant, so it reproduces run to run where raw wall-time does not. This is the number to put on the common public/private ms axis.
- `net_ms = best exec_ms − fixed overhead` is the measured compute with the host-side overhead stripped.
- The `fixed overhead` is host-side per-call setup (ELF parse into a `MemoryImage`, `ExecutorEnv` build) that is outside the cycle count and does not scale with the instruction's work.

The fit is not a good one at the low end. Its intercept is above the whole wall time of every row under 50k cycles (10 to 13 ms), so their `net_ms` is negative: the multi-segment `sequencer_stake` rows set the line, and the single-segment rows sit below it. Read `calib_ms` for the small rows, and treat the throughput as the rate of long compute-bound sessions. It depends on the instruction mix it is fitted over: an earlier fit, on another machine and with the memory-bound 64 KiB shard write as its high end, gave 15,994 cycles/ms.

The bench calls `default_executor().execute(env, elf)` with the raw ELF bytes per call. The table is from a `prove` build, where that executor runs in-process. Without the feature it spawns an `r0vm` process per call, which raised the fixed overhead to 22.21 ms on the same machine; `Program::execute_session` in `lee/state_machine/src/program/mod.rs` takes that path when built without `prove`, so it pays the overhead per transaction there. Public execution is cycle-capped at `DEFAULT_PUBLIC_CYCLE_BUDGET`.

## Real proving (`--prove`)

`prover.prove(env, elf)` wall time per transition on CPU. `total_cycles` is what proving pays for: each segment's user and paging cycles, rounded up to a power of two.

| Program | Instruction | total_cycles | segments | prove_ms | prove_s |
|---|---|---:|---:|---:|---:|
| clock | Tick | 65,536 | 1 | 2,648 | 2.6 |
| fee | Distribute | 131,072 | 1 | 5,110 | 5.1 |
| fee | Distribute | 131,072 | 1 | 5,074 | 5.1 |
| fee | Refund | 65,536 | 1 | 2,632 | 2.6 |
| scripted | Write 4 KiB | 131,072 | 1 | 5,112 | 5.1 |
| scripted | Write 64 KiB | 1,048,576 | 1 | 45,234 | 45.2 |
| system_upgrader | Schedule (committee 2) | 262,144 | 1 | 10,679 | 10.7 |
| sequencer_stake | Schedule (committee 2) | 2,359,296 | 3 | 100,974 | 101.0 |
| system_upgrader | Schedule (committee 4) | 262,144 | 1 | 10,923 | 10.9 |
| sequencer_stake | Schedule (committee 4) | 3,407,872 | 4 | 149,121 | 149.1 |
| system_upgrader | Schedule (committee 7) | 524,288 | 1 | 23,734 | 23.7 |
| sequencer_stake | Schedule (committee 7) | 5,767,168 | 6 | 256,809 | 256.8 |
| system_upgrader | Schedule (committee 10) | 524,288 | 1 | 22,921 | 22.9 |
| sequencer_stake | Schedule (committee 10) | 7,864,320 | 8 | 357,021 | 357.0 |
| system_upgrader | Schedule (committee 20) | 1,048,576 | 1 | 48,390 | 48.4 |
| sequencer_stake | Schedule (committee 20) | 15,728,640 | 15 | 719,349 | 719.3 |

Proving time tracks the po2 bucket, not the raw cycle count: a 65,536 bucket costs about 2.6 s whether it holds 7k or 14k user cycles. Across buckets and segments the rate is roughly 40 to 46 µs per total cycle.

## PPE composition + send-depth sweep (`--ppe`)

A native Transfer wrapped in the privacy circuit, swept over the dummy-input count the wallet pads with, then the `scripted` test actor sending N native Transfers out of a private account. `user_cycles`, `total_cycles` and `segments` are the privacy circuit's own run; `prove_ms` is the whole `execute_and_prove`, down to the succinct receipt. `proof_bytes` is the borsh-serialized `InnerReceipt` with its claim pruned to a digest, as the wallet sends it (`PROOF_BYTES` in the fee model).

| Case | user_cycles | total_cycles | segments | prove_ms | prove_s | proof_bytes |
|---|---:|---:|---:|---:|---:|---:|
| native Transfer in PPE, 0 dummy inputs | 583,941 | 1,048,576 | 1 | 77,762 | 77.8 | 223,047 |
| native Transfer in PPE, 2 dummy inputs | 607,776 | 1,048,576 | 1 | 77,904 | 77.9 | 223,047 |
| native Transfer in PPE, 3 dummy inputs | 620,135 | 1,048,576 | 1 | 77,640 | 77.6 | 223,047 |
| native Transfer in PPE, 6 dummy inputs | 656,564 | 1,048,576 | 1 | 77,531 | 77.5 | 223,047 |
| scripted to native Transfer depth=1 | 623,735 | 1,048,576 | 1 | 89,841 | 89.8 | 223,047 |
| scripted to native Transfer depth=3 | 692,303 | 1,048,576 | 1 | 89,945 | 89.9 | 223,047 |
| scripted to native Transfer depth=5 | 764,310 | 1,048,576 | 1 | 93,692 | 93.7 | 223,047 |
| scripted to native Transfer depth=9 | 905,531 | 1,310,720 | 2 | 114,809 | 114.8 | 223,047 |

`AccountManager::PADDED_PRIVATE_ACTIONS` pads every privacy-preserving transaction to 7 private actions, so a real wallet transfer carries 6 dummies and pays that row, not the unpadded one. A dummy costs about 12k user cycles. With the zkVM-optimised ML-KEM arithmetic, the circuit stays in one 2^20-cycle segment at six dummies, so all four rows cost the same. Each action also adds about 1,705 bytes to the message (a 1,088-byte ML-KEM epk plus the 512-byte padded ciphertext), which storage gas meters.

The sweep's callee is the native token program, which has no guest to prove, so each additional send adds only the circuit's own bookkeeping, about 35k user cycles. Cost again steps with the segment count: depths 1 to 5 fit in one segment and prove in 90 to 94 s, and depth 9 takes a second one.

`proof_bytes` is constant across every case: a succinct receipt proves RISC Zero's fixed recursion circuit, and the pruned claim drops the copy of the journal the message already carries.

### Fee cases (`--ppe-fee-case N`)

A deshielding transfer from one private account, which also pays the fee inside the proof. These rows close a plain `--ppe` run; `--ppe-fee-case N` runs one alone, and under `RISC0_DEV_MODE=1` it prints the cycle counts in under a second. The cases run with no dummy inputs. A wallet transaction pads with six, about 73k user cycles more by the sweep above.

| N | Case | user_cycles | total_cycles | segments | prove_ms | prove_s | proof_bytes |
|---:|---|---:|---:|---:|---:|---:|---:|
| 0 | deshield, no fee | 607,713 | 1,048,576 | 1 | 78,775 | 78.8 | 223,047 |
| 1 | deshield, fee, recovery under its own key | 1,164,791 | 1,572,864 | 2 | 111,424 | 111.4 | 223,047 |
| 2 | deshield, fee, recovery under the note key | 904,118 | 1,179,648 | 2 | 93,658 | 93.7 | 223,047 |
| 3 | deshield, fee, public refund target | 697,879 | 1,048,576 | 1 | 78,706 | 78.7 | 223,047 |

One ML-KEM encapsulation costs about 260k user cycles (case 1 against case 2), and a private payer's fee needs none beyond its note's: the fee fallback shares the note's encapsulation, and so does the refund's recovery binding when it is bound under the note's ephemeral key, as the wallet does (case 2). A binding under a key of its own pays for a second encapsulation (case 1). A refund to a public target needs no binding (case 3). Case 2 still costs about 206k user cycles more than case 3, enough for a second segment; most of that is likely the recovery's viewing key, which the circuit parses and validates on input even when the encapsulation is shared.

### Host-encapsulated notes

The same cases with the private account's note encapsulated by the wallet, which a witness holding a regular account's authorization key may do; the guest then derives the ephemeral key and encrypts, but runs no ML-KEM. Measured under `RISC0_DEV_MODE=1`, so there are no proving times; the in-guest rows are re-measured on the same commit.

| Case | in guest: user_cycles | total_cycles | segments | host-encapsulated: user_cycles | total_cycles | segments |
|---|---:|---:|---:|---:|---:|---:|
| native Transfer in PPE, 0 dummy inputs | 545,782 | 1,048,576 | 1 | 109,790 | 262,144 | 1 |
| deshield, no fee | 558,668 | 1,048,576 | 1 | 126,360 | 262,144 | 1 |
| deshield, fee, recovery under the note key | 845,501 | 1,081,344 | 2 | 415,059 | 1,048,576 | 1 |

Bringing the encapsulation saves about 432k user cycles per witness: the encapsulation itself and the parse of the viewing key, which the guest otherwise decodes from the witness. A one-account transaction drops from a 2^20-cycle segment to 2^18. The fee case still parses the recovery's viewing key, which keeps it near 2^20.

## Verifier (criterion bench)

One PPE receipt generated once (native Transfer in PPE), then `Receipt::verify(PRIVACY_PRESERVING_CIRCUIT_ID)` measured under criterion's statistical sampler. Bench file: `tools/cycle_bench/benches/verify.rs`. Setup (one full PPE prove) is outside the timed `iter` loop.

Criterion sample_size = 100, measurement_time = 15 s, warm_up_time = 2 s. Slope-regression point estimate in the middle column; 95% CI bounds on either side.

| Bench | low | point | high | outliers (mild + severe) |
|---|---:|---:|---:|---:|
| ppe/verify_native_transfer | 8.766 ms | 8.798 ms | 8.843 ms | 0 + 3 |

At the calibrated throughput, `G_verify` is 8.798 ms × 101,835 cycles/ms ≈ 895,944 cycles.

## Findings

- Proving cost is set by the po2-bucketed `total_cycles`, not raw `user_cycles`. Trimming cycles only pays when it crosses a 2^N boundary or drops a segment.
- A transfer padded with six dummies fits in one 2^20-cycle segment, as do five sends. Nine sends, or a fee with a recovery binding, cost a second segment.
- Public execution of the small built-in programs is host-overhead-bound: 10 to 13 ms per call, against well under 1 ms of compute.
- `G_verify` is about 8.8 ms and roughly constant per outer receipt. The succinct outer proof is about 223 KB (`S_agg`); verify is not on the latency critical path.

## Reproduce

```sh
# Executor cycles + public-execution ms calibration (no proving). --exec-iters sets the sample count.
# The prove feature keeps the executor in-process.
cargo run --release -p cycle_bench --features prove -- --exec-iters 50
cargo run --release -p cycle_bench --features prove -- --prove
cargo run --release -p cycle_bench --features ppe -- --prove --ppe
# One fee case alone, cycle counts only:
RISC0_DEV_MODE=1 cargo run --release -p cycle_bench --features ppe -- --ppe --ppe-fee-case 2

# Verifier microbench via criterion:
cargo bench -p cycle_bench --features ppe --bench verify
```

JSON output: `target/cycle_bench.json` (bin), `target/criterion/ppe/verify_native_transfer/` (verify bench).

## Caveats

- CPU-only proving on a dev laptop. Production prover hardware (GPU, specialised CPU pipelines) will produce much smaller numbers; relative ordering should be preserved.
- Prove wall time is one sample per row.
