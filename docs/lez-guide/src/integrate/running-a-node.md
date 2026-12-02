# Running a node

A local stack is three processes: a Logos blockchain node, the LEZ indexer, and the LEZ sequencer. The sequencer needs a channel on the L1 node, which it creates once during setup.

The commands below are the full set. If they ever drift, the repository `README.md` under "Run the sequencer and node" is where the canonical version lives.

## With `just`

```bash
just run-bedrock        # the L1 node, from Docker
```

Then the indexer and sequencer in their own terminals, with `run-indexer`, `run-sequencer` and `run-sequencer-standalone`. The `Justfile` also carries `run-wallet` and `wallet-import-test-accounts`, which is how you get a funded account, plus `resolve-bedrock-node`, `run-monitoring`, `run-explorer`, `build-artifacts`, `test`, `clean`, and the decentralized-sequencing tools `committee-watch`, `channel-health` and `inscribe-garbage`. `just --list` is authoritative.

## Standalone

```bash
just run-sequencer-standalone
```

The sequencer alone, built with the `standalone` feature, which swaps its L1 client for a mock. It is the simplest node for writing and testing programs: no Docker, no L1 node and no indexer. The first run sets up a home at `lez/sequencer/service/sequencer_home`, and later runs reuse it.

It produces blocks and serves every wallet and RPC call, but publishes nothing. No block reaches an L1, so none is ever final in the sense [Finality](finality.md) describes, the indexer has nothing to read, and nothing that starts on the L1, such as a bridge deposit, ever arrives.

## Manually

The L1 node first:

```bash
just run-bedrock
```

The node binary is resolved from LEZ's locked Cargo dependency rather than built here. The resolver accepts a release only when its tag, asset checksum and commit match the Cargo-resolved revision, otherwise it builds that exact checkout. See `bedrock/README.md`.

Then the indexer:

```bash
RUST_LOG=info cargo run -p indexer_service lez/indexer/service/configs/debug/indexer_config.json
```

Then the sequencer, set up once and started thereafter:

```bash
cargo run -p sequencer_service -- setup lez/sequencer/service/sequencer_home \
  --config lez/sequencer/service/networks/local.json \
  --funding-public-key 2e03b2eff5a45478e7e79668d2a146cf2c5c7925bce927f2b1c67f2ab4fc0d26 \
  --create-channel

RUST_LOG=info cargo run -p sequencer_service -- start lez/sequencer/service/sequencer_home
```

`--create-channel` is the step that makes the zone exist: a zone is a channel on the L1, and everything the sequencer later writes is an inscription into it ([Finality](finality.md)).

Optionally the explorer:

```bash
cargo install cargo-leptos
cd lez/explorer_service && cargo leptos serve --release
```

The directory matters: the leptos configuration lives in that crate's manifest, not the workspace root. `just run-explorer` does the same thing. The explorer is also a service in the root compose file, which is the easier route if you are already running the stack that way.

## Or all of it in one container stack

A single `docker-compose.yml` at the repository root runs the whole thing: a development Bedrock node, a four-sequencer committee, the indexer and the explorer, with `--profile monitoring` adding Prometheus and Grafana. Copy `.env.local` to `.env` first; every port, image, key and cross-service URL in the compose file is a variable with a default, so that file is where you change any of them.

State lives in named volumes, so the stack resumes across restarts. `docker compose down -v` is what gives you a fresh chain, and note that it discards the L1 chain too.

## Watching it

The sequencer serves `/ping`, `/health` and `/metrics` from one ops server, on a port separate from the RPC so it can be firewalled on its own. It defaults to `0.0.0.0:9000`.

That server binds before the sequencer starts, which is deliberate: `/ping` and `/metrics` answer during startup, while `/health` returns 503 with `"starting"` until the sequencer is up, then 503 with `"failing"` if any of its tasks dies. Gossip is excluded from health on purpose, because a node that has lost gossip still runs on L1 alone.

The indexer has no HTTP health route. Its equivalent is the `checkHealth` JSON-RPC method, and a caller has to check that the response carries a `result`, because a JSON-RPC error still arrives as HTTP 200.

## Stopping it

Both services shut down on Ctrl-C or SIGTERM, the latter being what a container runtime sends first. The sequencer then stops the ops server, the watchers, the publisher, the block loop and the RPC server and waits for each one, rather than dropping the handles and exiting. That matters because the store stays open for an unbounded stretch after a drop, so a quick restart can find its own home locked, and a watcher killed mid-delivery can lose one. `Sequencer shutdown complete` is the line that says it finished properly.

## Every flag is also an environment variable

Each `start` option reads `SEQUENCER_<OPTION>` as well. A flag wins over its environment variable, and both win over the config file. There is a test that checks the mapping for every argument, so the list cannot drift: `SEQUENCER_HOME`, `_CONFIG`, `_CREATE_CHANNEL`, `_WAIT_FOR_CHANNEL`, `_CHANNEL_SIGNING_KEY_FILE`, `_FUNDING_PUBLIC_KEY`, `_BEDROCK_NODE_URL`, `_CHANNEL_ID`, `_RPC_LISTEN_ADDRESS`, `_METRICS_LISTEN_ADDRESS`, `_GOSSIP_LISTEN_ADDR` and `_GOSSIP_BOOTSTRAP_PEER`.

Two of those are worth knowing by name. `--wait-for-channel` makes a node with no genesis poll until the channel's creator opens it instead of failing, which is why startup order no longer has to be exact; a node that finds the channel already there drops its own genesis and replays the channel's, so a restarting creator cannot diverge from it. And the RPC has no caller authentication, so `--rpc-listen-address` should only be widened past `127.0.0.1` behind a firewall.

## Which network

`lez/sequencer/service/networks/` holds `local.json`, `devnet.json` and `testnet.json`, and a network is chosen by pointing `setup --config` or `start --config` at one of them. There is no `--network` flag; one existed briefly and was removed in favour of taking the network from the config.

Only `local.json` carries funded genesis accounts and a small minimum stake, which is what makes it the one to develop against.

## Starting clean

Three directories hold state, and leaving any of them behind gives a confusing half-restart:

- the L1 node's state: a `state` directory in the `logos-blockchain` checkout, or a named Docker volume if you ran it from compose
- `lez/sequencer/service/sequencer_home`, including `genesis_salt` inside it: that file is what gives the chain its zone id, so keeping it while recreating the chain reuses the zone and lets the previous chain's signatures replay
- `rocksdb-<channel id>`, under whatever directory you started the indexer from, because `--data-dir` defaults to the working directory. The RPC port is the `--port` flag, 8779 by default; neither is a key in the config file, and the config rejects unknown fields outright, so a stray key makes the indexer refuse to start

`just clean` removes the LEZ side and now also takes the Docker stack down with its volumes, so it resets the Dockerised L1 chain too.

One upgrade trap: the genesis fingerprint now hashes commitments and nullifiers as well as the account set, so a sequencer home or indexer store created before that change fingerprints differently. The indexer does not stop, it logs that the stored fingerprint does not match and keeps running on its own genesis, which is exactly the confusing half-restart this section is about. Wipe both stores when you cross that change.

## What this chapter is not

Joining a live channel, staking into the committee, unstaking and slashing are operator concerns rather than integrator ones. The `sequencer_stake` program is summarized for program authors in [System programs](../build/system-programs.md), which covers the stake lifecycle, the two-step unstake and the two-thirds slashing rule. Channel parameters are no longer fixed at genesis. Two thirds of the accredited keys holding a standing vote for the same values replace them in that transaction, and every vote is cleared once one carries. Only `finality_depth` is genesis-fixed, and a vote for the values already in force is refused.

```
$ sequencer_service vote-params --sequencer-key 0a4cad59... --max-block-size 524288
Voting for ChannelParams { minimum_sequencer_stake: 149, posting_timeframe: 300, posting_timeout: 25, max_block_size: 524288, finality_depth: 35 }: a1c31e0c...
Included in block 273
The channel params are now ChannelParams { ... max_block_size: 524288 ... }, by this vote or others that landed first
```

On a one-sequencer devnet that carries at once, because one key is two thirds of a committee of one.

Two things to know before you try it. Parameters you leave out keep their current values, so a vote is a whole parameter set rather than a delta. And the vote is signed by the stake's **ownership account**, not by the signing key you pass to `--sequencer-key`: for a channel you created, that account comes from the home's `sequencer_stake_signing_key`, and the wallet must hold it or you get `The wallet holds no key for the stake's ownership account <id>; import it with wallet account import public`. `withdraw-params-vote` takes a standing vote back.
