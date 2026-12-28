set shell := ["bash", "-eu", "-o", "pipefail", "-c"]

default:
    @just --list

# ---- Configuration ----
ARTIFACTS := "artifacts"
# Upstream Rust whose std source checked guests are built from; follows the risc0 toolchain.
CHECKED_STD_TOOLCHAIN := "1.97.1"
# Funded key of the local Bedrock node, `funding_pk` in bedrock/node-config.yaml.
BEDROCK_FUNDING_PUBLIC_KEY := "2e03b2eff5a45478e7e79668d2a146cf2c5c7925bce927f2b1c67f2ab4fc0d26"

# Build risc0 program artifacts and test fixture.
build-artifacts:
    @echo "🔨 Building artifacts"
    @rm -rf {{ARTIFACTS}}
    @just build-kernel-artifact
    @just build-artifact lee/privacy_preserving_circuit
    @just build-artifact lez/programs programs

    @if [ "${GITHUB_ACTIONS:-}" = "true" ]; then \
        echo "Skipping test fixture regeneration because CI doesn't need it"; \
    else \
        just regenerate-test-fixture; \
    fi

RISC0_DOCKER_CONTAINER_TAG := "r0.1.91.1"

build-artifact methods_path features="":
    @echo "Building artifacts for {{methods_path}}"
    @rm -rf target/{{methods_path}}/riscv32im-risc0-zkvm-elf/docker/*.bin
    @if [ "{{features}}" = "" ]; then \
        RISC0_DOCKER_CONTAINER_TAG={{RISC0_DOCKER_CONTAINER_TAG}} CARGO_TARGET_DIR=target/{{methods_path}} cargo risczero build --manifest-path {{methods_path}}/Cargo.toml; \
    else \
        RISC0_DOCKER_CONTAINER_TAG={{RISC0_DOCKER_CONTAINER_TAG}} CARGO_TARGET_DIR=target/{{methods_path}} cargo risczero build --no-default-features --features {{features}} --manifest-path {{methods_path}}/Cargo.toml; \
    fi
    @mkdir -p "{{ARTIFACTS}}/{{methods_path}}"
    @cp target/{{methods_path}}/riscv32im-risc0-zkvm-elf/docker/*.bin "{{ARTIFACTS}}/{{methods_path}}"

# Build our kernel, which checked programs run under, in the Docker image the programs are built in.
build-kernel-artifact:
    @echo "Building artifacts for lez/kernel"
    @rm -rf target/lez/kernel/riscv32im-risc0-zkvm-elf/docker
    RISC0_DOCKER_CONTAINER_TAG={{RISC0_DOCKER_CONTAINER_TAG}} CARGO_TARGET_DIR=target/lez/kernel cargo risczero build --manifest-path lez/kernel/Cargo.toml
    @mkdir -p "{{ARTIFACTS}}/lez/kernel"
    @cp target/lez/kernel/riscv32im-risc0-zkvm-elf/docker/lez_kernel "{{ARTIFACTS}}/lez/kernel"

# Build a guest binary for the checked-programs target and rewrite it into `out`, under `kernel`,
# by default the committed one, so its id is the one LEZ computes;
# pass `--pad` to put a nop before every instruction. Needs the std source of the risc0 toolchain's Rust version:
# `rustup component add rust-src --toolchain <CHECKED_STD_TOOLCHAIN>`, or point RISC0_RUST_SRC at a
# `library` directory.
build-checked-guest package bin out pad="" features="" kernel=(ARTIFACTS / "lez/kernel/lez_kernel"):
    #!/usr/bin/env bash
    set -euo pipefail
    features="{{features}}"
    target=target/checked/riscv32im-lez-checked-elf.json
    mkdir -p target/checked
    # risc0's own target with s7, s8 and s10 reserved.
    rustc +risc0 -Z unstable-options --print target-spec-json --target riscv32im-risc0-zkvm-elf \
        | sed 's/"features": "+m"/"features": "+m,+reserve-x23,+reserve-x24,+reserve-x26"/' > "$target"
    grep -q reserve-x26 "$target"
    # risc0-build's guest flags, plus the two link arguments the build tool needs.
    flags=(-C passes=lower-atomic -C link-arg=-Ttext=0x00200800 -C link-arg=--fatal-warnings
        -C panic=abort --cfg 'getrandom_backend="custom"'
        -C link-arg=--emit-relocs -C link-arg=--no-relax)
    __CARGO_TESTS_ONLY_SRC_ROOT="${RISC0_RUST_SRC:-$(rustc +{{CHECKED_STD_TOOLCHAIN}} --print sysroot)/lib/rustlib/src/rust/library}" \
    CARGO_ENCODED_RUSTFLAGS="$(IFS=$'\x1f'; echo "${flags[*]}")" \
    CARGO_TARGET_DIR=target/checked \
        cargo +risc0 build --release -p {{package}} --bin {{bin}} --target "$target" -Z json-target-spec \
        -Z build-std=alloc,core,proc_macro,panic_abort,std -Z build-std-features=compiler-builtins-mem \
        ${features:+--no-default-features --features "$features"}
    cargo run -q -p checked_build -- target/checked/riscv32im-lez-checked-elf/release/{{bin}} \
        {{kernel}} {{out}} {{pad}}

# Build our kernel locally, the way risc0-build builds a kernel, for its own tests.
build-checked-kernel:
    #!/usr/bin/env bash
    set -euo pipefail
    flags=(-C passes=lower-atomic -C link-arg=-Ttext=0xc0000000 -C link-arg=--fatal-warnings -C panic=abort)
    CARGO_ENCODED_RUSTFLAGS="$(IFS=$'\x1f'; echo "${flags[*]}")" CARGO_TARGET_DIR=target/checked \
        cargo +risc0 build --release -p lez_kernel --target riscv32im-risc0-zkvm-elf

# Run our kernel's tests, with the ones that run programs under it, a rewritten Rust guest among
# them, and the one that proves for real.
test-checked-kernel:
    just build-checked-kernel
    just build-checked-guest test_program_guests clock_reader target/checked/clock_reader.bin "" "" \
        target/checked/riscv32im-risc0-zkvm-elf/release/lez_kernel
    RISC0_DEV_MODE=0 cargo nextest run -p lez_kernel --run-ignored all

# Replace the system program artifacts with rewritten checked-target builds under our kernel, to
# run the existing tests against them. Local builds: do not commit the result.
build-checked-artifacts pad="":
    @for bin in bridge clock fee sequencer_stake system_upgrader; do \
        just build-checked-guest programs $bin {{ARTIFACTS}}/lez/programs/$bin.bin "{{pad}}" programs; \
    done

# Format codebase.
fmt:
    @echo "🎨 Formatting codebase"
    cargo +nightly-2026-10-08 fmt
    taplo fmt

# Run tests.
test:
    @echo "🧪 Running tests"
    RISC0_DEV_MODE=1 cargo nextest run --no-fail-fast

# Regenerate the prebuilt sequencer db dump for fast TestContext::new() (needs Docker; commit the dump).
regenerate-test-fixture:
    @echo "🧪 Regenerating test fixture"
    @just resolve-bedrock-node
    RISC0_DEV_MODE=1 RUST_LOG=info cargo run -p test_fixtures --bin regenerate_test_fixture

# Regenerate the four-node docker devnet's shared sequencer config and per-node keys. The genesis
# stakes the whole committee, so its stake signatures are re-signed; existing keys are kept.
regenerate-devnet-configs:
    @echo "🕸️  Regenerating devnet sequencer config and keys"
    @cargo run -q -p devnet_configs

# Regenerate the committed Grafana dashboards from the Rust generator
# (tools/dashboard_gen) and commit the result. CI checks these are up to date.
regenerate-dashboards:
    @echo "📊 Regenerating Grafana dashboards"
    @cargo build -q -p dashboard_gen
    @cargo run -q -p dashboard_gen -- sequencer > monitoring/grafana/dashboards/sequencer.json
    @cargo run -q -p dashboard_gen -- network > monitoring/grafana/dashboards/network.json
    @cargo run -q -p dashboard_gen -- actors > monitoring/grafana/dashboards/actors.json
    @cargo run -q -p dashboard_gen -- messages > monitoring/grafana/dashboards/messages.json

# Run criterion benches: fast crypto primitives, then the slow PPE verify (real proving setup).
bench:
    @echo "📊 Running criterion benches"
    cargo bench -p crypto_primitives_bench --bench primitives
    cargo bench -p cycle_bench --features ppe --bench verify

# Run Bedrock node in docker. `--log-file <path>` also appends the output there; `docker logs` keeps its own copy either way.
[working-directory: 'bedrock']
run-bedrock *args:
    #!/usr/bin/env bash
    set -euo pipefail
    echo "⛓️ Running bedrock"
    log=""
    set -- {{args}}
    while [ $# -gt 0 ]; do
        case "$1" in
            --log-file) log="${2:?--log-file needs a path}"; shift 2 ;;
            *) echo "unknown argument: $1" >&2; exit 2 ;;
        esac
    done
    (cd .. && just resolve-bedrock-node)
    if [ -z "$log" ]; then
        docker compose up --build
    else
        mkdir -p "$(dirname "$log")"
        printf '\n=== %s  bedrock ===\n' "$(date +%Y-%m-%dT%H:%M:%S%z)" >>"$log"
        docker compose up --build 2>&1 | tee -a "$log"
    fi

resolve-bedrock-node:
    @bash bedrock/tools/resolve_bedrock_node_in_docker.sh

resolve-host-bedrock-node:
    @python3 bedrock/tools/resolve_bedrock_node.py \
        --target-platform host \
        --output-directory bedrock/.resolved-host \
        --target-directory target/bedrock-node-host

# Run Prometheus, Loki and Tempo (fed by Alloy) and Grafana in docker. Grafana: http://localhost:3000
# (anonymous admin), Prometheus: http://localhost:9090, Loki: http://localhost:3100, Tempo: http://localhost:3200.
# Scrapes the sequencers' /metrics, collects the stack's container logs, and takes traces over OTLP on :4318.
run-monitoring:
    @echo "📊 Running Prometheus (http://localhost:9090), Loki (http://localhost:3100), Tempo (http://localhost:3200) + Grafana (http://localhost:3000)"
    docker compose --profile monitoring up prometheus loki tempo alloy grafana

# ---- Decentralized sequencing tools ----

# Run a Sequencer out of the given home (default lez/sequencer/service/sequencer_home, the one `just clean` wipes), setting it up from the debug config first if needed. Extra args go to `sequencer_service start`. Run with RISC0_DEV_MODE=1 to disable proof verification for faster iteration.
[group('decentralized sequencing')]
run-sequencer home="lez/sequencer/service/sequencer_home" *args:
    @test -f {{home}}/sequencer_config.json || cargo run --release -q -p sequencer_service -- setup {{home}} --config lez/sequencer/service/networks/local.json --funding-public-key {{BEDROCK_FUNDING_PUBLIC_KEY}} --create-channel
    RUST_LOG="${RUST_LOG:-info,risc0_zkvm=warn,kameo=warn}" cargo run --release -p sequencer_service -- start {{home}} {{args}}

# Inscribe a non-block payload signed by the key in the given home, to provoke a slash. That node must be stopped first, and the stake behind its key is burned once the offence finalizes, leaving the key unusable.
[group('decentralized sequencing')]
inscribe-garbage home *args:
    @test -d {{home}} || { echo "no such home: {{home}}" >&2; exit 2; }
    @echo "💣 Inscribing garbage as {{home}}"
    cargo run --release -q -p sequencer_service --features inscribe_garbage --bin inscribe_garbage -- {{home}} {{args}}

# Show the LEZ stake config and the live Bedrock committee side by side, with whose turn it is and the last block each key built. Pass --watch SECONDS to redraw.
[group('decentralized sequencing')]
committee-watch *args:
    tools/committee_watch.py {{args}}

# Check the channel carries every LEZ block, once, in order: a gapless run of heights from genesis. Reads finalized L1 blocks, so it sees what the channel holds rather than what a sequencer reports. Exits non-zero if the run is broken.
[group('decentralized sequencing')]
channel-health *args:
    tools/channel_health.py {{args}}

# Run Sequencer with mocked Bedrock clients. Takes the same args as `run-sequencer`.
run-sequencer-standalone home="lez/sequencer/service/sequencer_home" *args:
    @echo "🧪 Running sequencer in standalone mode"
    @test -f {{home}}/sequencer_config.json || cargo run --release -q -p sequencer_service -- setup {{home}} --config lez/sequencer/service/networks/local.json --funding-public-key {{BEDROCK_FUNDING_PUBLIC_KEY}} --create-channel
    RUST_LOG=info,risc0_zkvm=warn,kameo=warn cargo run --features standalone --release -p sequencer_service -- start {{home}} {{args}}

# Run Explorer.
[working-directory: 'lez/explorer_service']
run-explorer:
    @echo "🌐 Running explorer"
    RUST_LOG=info cargo leptos serve

# Run Wallet.
[working-directory: 'lez/wallet']
run-wallet +args:
    @echo "🔑 Running wallet"
    LEE_WALLET_HOME_DIR=$(pwd)/configs/debug cargo run --release -p wallet -- {{args}}

# Query sequencer metrics in raw format. Useful for quick debugging. For a more detailed view, use `just run-monitoring`.
get-sequencer-metrics:
    @echo "📊 Querying sequencer's metrics"
    curl http://localhost:9000/metrics

# Import test accounts supplied in sequencer configuration.
wallet-import-test-accounts:
    @echo "⚙️ Initializing accounts"
    just run-wallet account import public --secret 10a26a9aec7d34b82364eeae45c5294dbb0a764b000b94eeb9b58511dc487c4d
    just run-wallet account import public --secret 717940b1cc55e5d6b2066dbf1d9a3f26f212f4db08d02388177fcfedd8a9be1b

    just run-wallet account list

# Clean runtime data
clean:
    @echo "🧹 Cleaning run artifacts"
    rm -rf lez/sequencer/service/sequencer_home
    # Pre-`sequencer_home` layout: still present in existing checkouts, and
    # wiping the store is what the divergence error tells you to do.
    rm -rf lez/sequencer/service/rocksdb*
    rm -rf lez/wallet/configs/debug/storage.json
    rm -rf rocksdb*
    docker compose --profile monitoring down -v
    cd bedrock && docker compose down -v && cd ..
