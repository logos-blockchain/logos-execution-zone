FROM rust:1.98.1-trixie@sha256:a8a5f0a1e5fe7dfe1d352591e4a1c7dd2c08fd70475cae872cf3458ba0df0546

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    clang \
    libclang-dev \
    libssl-dev \
    pkg-config \
    git \
    ca-certificates \
    python3 \
    && rm -rf /var/lib/apt/lists/*

RUN git config --system --add safe.directory '*'

ENV CARGO_HOME=/cargo
RUN mkdir -p /cargo/registry /cargo/git && chmod -R 0777 /cargo
