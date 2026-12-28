# Shared build base: Rust toolchain + risc0 r0vm.
#
# This is the single source of truth for the r0vm install that the sequencer
# service image depends on. It is consumed as a named build context
# called `risc0_base` (the service Dockerfiles start with `FROM risc0_base`).
#
# Wiring:
#   - docker-compose: `build.additional_contexts: { risc0_base: "service:risc0_base" }`
#   - CI: built first and passed via `build-contexts: risc0_base=docker-image://...`
FROM rust:1.98.1-slim-trixie@sha256:4cd829461bd5c4d511c32e269da9cb8929223b666519d8004e35fc8d1d771ab7

# Install build dependencies
RUN apt-get update && apt-get install -y \
    build-essential \
    pkg-config \
    libssl-dev \
    libclang-dev \
    clang \
    cmake \
    ninja-build \
    curl \
    unzip \
    git \
    && rm -rf /var/lib/apt/lists/*

# Install r0vm
# Use quick install for x86-64 (risczero provides binaries only for this linux platform)
# Manual build for other platforms (including arm64 Linux)
RUN ARCH=$(uname -m); \
    if [ "$ARCH" = "x86_64" ]; then \
        echo "Using quick install for $ARCH"; \
        curl -L https://risczero.com/install | bash; \
        export PATH="/root/.cargo/bin:/root/.risc0/bin:${PATH}"; \
        rzup install rust 1.94.1 && \
        rzup install cpp 2024.1.5 && \
        rzup install r0vm 3.1.0 && \
        rzup install cargo-risczero 3.1.0; \
    else \
        echo "Using manual build for $ARCH"; \
        git clone --depth 1 --branch risc0-1.94.1 https://github.com/risc0/rust.git; \
        cargo install --locked rzup --version 0.6.0; \
        rzup build --path /rust rust --verbose; \
        cargo install --locked cargo-risczero --version 3.1.0; \
    fi
ENV PATH="/root/.cargo/bin:/root/.risc0/bin:${PATH}"
RUN cp "$(which r0vm)" /usr/local/bin/r0vm
RUN test -x /usr/local/bin/r0vm
RUN r0vm --version
