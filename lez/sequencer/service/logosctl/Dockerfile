# syntax=docker/dockerfile:1
#
# The sequencer run through Logos Core: logosctl with the lez_core module from the
# blockchain-modules-release catalog, rather than the `sequencer_service` binary built from source.
# SEQUENCER_START_OPTIONS holds `start_sequencer`'s options as JSON (the `sequencer_service start`
# options, `gossip_bootstrap_peers` an array); override it to configure the node. The command,
# entrypoint.sh, starts it.

ARG LOGOSCTL_VERSION=0.3.2
# The release archives' SHA-256, checked before install. Bump together with LOGOSCTL_VERSION.
ARG LOGOSCTL_SHA256_X86_64=294fbcc6409a8851b7471582bdad2dbfaf681b5d1c67dfffec38ada925dc6762
ARG LOGOSCTL_SHA256_AARCH64=e77ccd9c1a7e673c1a5533f2bcda03f84fd04e80f415ac414c378a897e5135fe
ARG LEZ_CORE_VERSION=0.7.1

# Empty unless overridden: `--build-context lez_core_lgx=<dir>` installs the .lgx in <dir> (e.g. a
# release run's build artifact) instead of downloading LEZ_CORE_VERSION from the catalog.
FROM scratch AS lez_core_lgx

# ===========================
# BUILD IMAGE
# ===========================

FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS builder

ARG LOGOSCTL_VERSION
ARG LOGOSCTL_SHA256_X86_64
ARG LOGOSCTL_SHA256_AARCH64
ARG LEZ_CORE_VERSION
ARG LOGOS_CATALOG=https://raw.githubusercontent.com/logos-blockchain/blockchain-modules-release/refs/heads/main/logos-repo.json

ENV LOGOSCTL_CONFIG_DIR=/build/session

WORKDIR /build

RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates \
  && rm -rf /var/lib/apt/lists/*

RUN arch=$(uname -m) \
  && case "$arch" in \
       x86_64) sha256=$LOGOSCTL_SHA256_X86_64 ;; \
       aarch64) sha256=$LOGOSCTL_SHA256_AARCH64 ;; \
       *) echo "No logosctl for $arch" >&2; exit 1 ;; \
     esac \
  && curl -fsSL -o logosctl.tar.gz \
    "https://github.com/logos-co/logos-logoscore-cli/releases/download/${LOGOSCTL_VERSION}/logosctl-${arch}-linux.tar.gz" \
  && echo "$sha256  logosctl.tar.gz" | sha256sum -c - \
  && tar -xzf logosctl.tar.gz && rm logosctl.tar.gz && mv logosctl-*.AppImage logosctl \
  # Patch the AppImage magic bytes, so QEMU (cross-arch builds) matches it as a plain ELF.
  && dd if=/dev/zero of=logosctl bs=1 count=3 seek=8 conv=notrunc \
  && chmod +x logosctl && ./logosctl --appimage-extract >/dev/null && mv squashfs-root logosctl-app

RUN --mount=type=bind,from=lez_core_lgx,target=/local-lgx \
  set -e; ctl=./logosctl-app/AppRun; $ctl daemon start --detach; \
  lgx=$(find /local-lgx -maxdepth 1 -name '*.lgx' | head -1); \
  if [ -z "$lgx" ]; then \
    $ctl catalog add "$LOGOS_CATALOG"; $ctl catalog refresh; \
    $ctl package download lez_core --version "$LEZ_CORE_VERSION" --output ./; \
    lgx="./lez_core-${LEZ_CORE_VERSION}.lgx"; \
  fi; \
  $ctl install "$lgx" -y; $ctl daemon stop

# ===========================
# SEQUENCER IMAGE
# ===========================

FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979

LABEL source="https://github.com/logos-blockchain/logos-execution-zone" \
  description="LEZ sequencer, run by logosctl with the lez_core module"

RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
  && rm -rf /var/lib/apt/lists/*

RUN useradd -m -u 1000 -s /bin/bash sequencer_service_user \
  && mkdir -p /var/lib/sequencer_service /opt/logos-session \
  && chown sequencer_service_user:sequencer_service_user /var/lib/sequencer_service /opt/logos-session

COPY --from=builder /build/logosctl-app /opt/logosctl
COPY --from=builder /build/session/modules /opt/modules
COPY lez/sequencer/service/logosctl/entrypoint.sh /usr/local/bin/lez-sequencer
RUN ln -s /opt/logosctl/AppRun /usr/local/bin/logosctl && chmod +x /usr/local/bin/lez-sequencer

USER sequencer_service_user

# The daemon's session; `modules_dirs` points it at the read-only modules installed above.
ENV LOGOSCTL_CONFIG_DIR=/opt/logos-session
RUN printf 'version: 2\nmodules_dirs:\n  - /opt/modules\n' > /tmp/daemon.yaml \
  && logosctl daemon config set /tmp/daemon.yaml && rm /tmp/daemon.yaml

VOLUME /var/lib/sequencer_service

EXPOSE 3040
EXPOSE 9000

ENV SEQUENCER_HOME=/var/lib/sequencer_service
ENV SEQUENCER_START_OPTIONS='{"rpc_listen_address":"0.0.0.0:3040","metrics_listen_address":"0.0.0.0:9000"}'
ENV RUST_LOG=info,risc0_zkvm=warn,kameo=warn
# One JSON object per log line, for log collectors. `LOG_FORMAT=text` for plain lines.
ENV LOG_FORMAT=json

# Healthy while every task of the sequencer runs; not yet while it starts.
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
  CMD logosctl call lez_core sequencer_is_healthy | grep -q '"result":true'

CMD ["lez-sequencer"]
