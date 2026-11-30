#!/bin/sh
# Starts the logosctl daemon, loads lez_core and starts the sequencer out of $SEQUENCER_HOME with
# $SEQUENCER_START_OPTIONS. Exits with the daemon; SIGTERM stops it cleanly.
set -eu

# A daemon that was killed leaves its state behind, and the next one would take it for itself.
rm -f "$LOGOSCTL_CONFIG_DIR/daemon/state.json"

logosctl daemon start &
daemon=$!
trap 'logosctl daemon stop >/dev/null || true; wait $daemon; exit' TERM INT

until logosctl daemon status >/dev/null 2>&1; do
    kill -0 $daemon 2>/dev/null || { echo "The logosctl daemon exited" >&2; exit 1; }
    sleep 1
done

logosctl module load lez_core >/dev/null
logosctl call lez_core init_logger info >/dev/null
# A failed start comes back as a non-zero result, not as a failed call.
started=$(logosctl call lez_core start_sequencer "$SEQUENCER_HOME" "$SEQUENCER_START_OPTIONS")
case "$started" in
    *'"result":0,'*) ;;
    *)
        echo "start_sequencer failed: $started" >&2
        logosctl daemon stop >/dev/null
        exit 1
        ;;
esac

wait $daemon
