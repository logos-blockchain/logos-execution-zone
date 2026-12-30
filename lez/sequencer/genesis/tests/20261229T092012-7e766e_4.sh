#!/bin/sh
# Proof for finding 20261229T092012-7e766e/4.
#
# Spec (Genesis / Joining an existing channel): "If the channel exists, the sequencer builds a
# placeholder genesis locally, without a self-stake, and replaces it with the channel's real
# blocks during reconstruction."
#
# The code builds no placeholder genesis when joining. The only non-test caller of
# SequencerConfig::genesis_spec / sequencer_genesis::genesis_block_and_state is the
# channel-creating path (executor online.rs, create_channel_with_genesis, with Some(own key));
# the joining path starts from sequencer_genesis::build_initial_state (the pre-genesis state)
# and folds the channel's blocks over it. The placeholder branch of genesis_spec
# (bootstrap_sequencer_key = None, or no `genesis` config) has no production caller.
#
# Run from the repository root. Exits 0 when the divergence is demonstrated: every production
# call site that builds a genesis passes Some(creator key), and the join path uses the
# pre-genesis state. Exits 1 when a production caller builds a placeholder genesis.
set -u
cd "$(dirname "$0")/../../../.." || exit 2

# Production (non-test) call sites that build a genesis block or spec, outside their definitions.
callers=$(grep -rn --include='*.rs' -E 'genesis_spec\(|genesis_block_and_state\(|build_genesis_state\(' lez lee \
    | grep -v -E '/tests/|/tests\.rs:|/test_utils|fn genesis_spec|fn genesis_block_and_state|fn build_genesis_state' \
    | grep -v -E '^lez/sequencer/genesis/src/lib\.rs:')
echo "production call sites that build a genesis:"
echo "$callers"

# A placeholder build is a genesis_spec call that does not hand over the creator's key.
placeholder=$(grep -rn --include='*.rs' -A1 -E '\.genesis_spec\(|^\s*\.genesis_spec' lez lee \
    | grep -v -E '/tests/|/tests\.rs[:-]|/test_utils' \
    | grep -E 'genesis_spec\(' | grep -v 'Some(' | grep -v 'fn genesis_spec')
echo "production genesis_spec calls without a creator key (placeholder builds):"
echo "${placeholder:-<none>}"

echo "what the join / restore path starts from:"
grep -n 'build_initial_state' lez/sequencer/actors/executor/src/actor/state.rs

if [ -z "$placeholder" ] && [ "$(echo "$callers" | grep -c 'genesis_block_and_state')" -eq 1 ] \
    && echo "$callers" | grep -q 'state/online.rs'; then
    echo "DEMONSTRATED: a joining sequencer builds no placeholder genesis; only the channel creator builds one"
    exit 0
fi
echo "NOT DEMONSTRATED: a production path builds a placeholder genesis"
exit 1
