#!/bin/bash
# Creates the blockchain node config once. An existing config is never touched,
# and the keystore is mounted read-only so init-config cannot replace it.
set -euo pipefail

NODE=/usr/bin/logos-blockchain-node
CONFIG=/config/config.yaml
TMP_CONFIG=/config/config.yaml.tmp
KEYSTORE=/secrets/blockchain/keystore.yaml

if [ -e "$CONFIG" ]; then
  echo "[blockchain-init] ${CONFIG} exists, nothing to do"
  exit 0
fi

if [ ! -f "$KEYSTORE" ]; then
  echo "[blockchain-init] ${KEYSTORE} is missing, it must be placed in ./secrets/blockchain before the first start" >&2
  exit 1
fi

# The config is built in a temporary file and renamed at the end,
# so a failed run never leaves a partial config.yaml behind.
rm -f "$TMP_CONFIG"

echo "[blockchain-init] Creating ${CONFIG}"
"$NODE" init-config \
  --output="$TMP_CONFIG" \
  --log-level=debug \
  --http-allowed-host=blockchain \
  --state-path=/data/state \
  --keystore="$KEYSTORE" \
  --net-port=3000 \
  --http-host=0.0.0.0:8080 \
  --net-initial-peers="${LEZ_BLOCKCHAIN_INITIAL_PEERS}"

# Mine also after a crash or a host reboot. The node stops mining when the balance of
# the funding key reaches the threshold, so the threshold is set high.
cat >> "$TMP_CONFIG" <<EOF
pow:
  mining:
    start_on_boot: true
  auto_claim:
    targets:
      - public_key: "${LEZ_FUNDING_PUBLIC_KEY:?LEZ_FUNDING_PUBLIC_KEY is not set}"
        threshold: ${LEZ_FUNDING_TARGET_BALANCE:?LEZ_FUNDING_TARGET_BALANCE is not set}
EOF

mv "$TMP_CONFIG" "$CONFIG"
echo "[blockchain-init] Done"
