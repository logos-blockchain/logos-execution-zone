# The explorer runs a read-only sequencer, so it builds on the sequencer's base (toolchain + r0vm).
FROM risc0_base AS builder

# The sequencer pulls in the wallet's keycard support, which links libpcsclite.
RUN apt-get update -y \
  && apt-get install -y --no-install-recommends libpcsclite-dev \
  && rm -rf /var/lib/apt/lists/*

# Install cargo-binstall, which makes it easier to install other
# cargo extensions like cargo-leptos
RUN curl -fsSL https://github.com/cargo-bins/cargo-binstall/releases/latest/download/cargo-binstall-x86_64-unknown-linux-musl.tgz \
  | tar -xz -C /usr/local/cargo/bin

# Install cargo-leptos
RUN cargo binstall cargo-leptos -y

# Add the WASM target
RUN rustup target add wasm32-unknown-unknown

# Make an /explorer_service dir, which everything will eventually live in
RUN mkdir -p /explorer_service
WORKDIR /explorer_service
COPY . .

# Build the app. `prove` executes guests in-process instead of spawning r0vm per execution.
RUN --mount=type=cache,id=explorer-cargo-registry-index,target=/usr/local/cargo/registry/index \
  --mount=type=cache,id=explorer-cargo-registry-cache,target=/usr/local/cargo/registry/cache \
  --mount=type=cache,id=explorer-cargo-git,target=/usr/local/cargo/git \
  --mount=type=cache,target=/explorer_service/target \
  cargo leptos build --release --bin-features ssr,prove -vv \
  && cp /explorer_service/target/release/explorer_service /usr/local/bin/explorer_service \
  && cp -r /explorer_service/target/site /explorer_service/site_output

FROM debian:trixie-slim AS runtime
WORKDIR /explorer_service
RUN apt-get update -y \
  && apt-get install -y --no-install-recommends openssl ca-certificates curl libpcsclite1 \
  && apt-get autoremove -y \
  && apt-get clean -y \
  && rm -rf /var/lib/apt/lists/*

RUN useradd -m -u 1000 -s /bin/bash explorer_service_user \
  && mkdir -p /var/lib/explorer_service \
  && chown explorer_service_user:explorer_service_user /var/lib/explorer_service

# Copy the server binary to the /explorer_service directory
COPY --from=builder /usr/local/bin/explorer_service /explorer_service/
COPY --from=builder /usr/local/bin/r0vm /usr/local/bin/r0vm

# /target/site contains our JS/WASM/CSS, etc.
COPY --from=builder /explorer_service/site_output /explorer_service/site

# Copy Cargo.toml as it’s needed at runtime
COPY --from=builder /explorer_service/Cargo.toml /explorer_service/

# The read-only sequencer's home, set up on first start from SEQUENCER_CONFIG.
VOLUME /var/lib/explorer_service

# Set any required env variables
ENV RUST_LOG="info,risc0_zkvm=warn,kameo=warn"
# One JSON object per log line, for log collectors. `LOG_FORMAT=text` for plain lines.
ENV LOG_FORMAT=json
ENV LEPTOS_SITE_ADDR="0.0.0.0:8080"
ENV LEPTOS_SITE_ROOT="site"
ENV SEQUENCER_HOME=/var/lib/explorer_service
ENV RISC0_SERVER_PATH=/usr/local/bin/r0vm
EXPOSE 8080

# Serving starts once the sequencer has, which can wait on the channel.
HEALTHCHECK --interval=30s --timeout=3s --start-period=60s --retries=3 \
  CMD curl -fsS -o /dev/null "http://$LEPTOS_SITE_ADDR/" || exit 1

USER explorer_service_user

# Run the server
CMD ["/explorer_service/explorer_service"]
