# Running a node

A local stack is three processes: a Logos blockchain node, the LEZ indexer, and the LEZ sequencer. The sequencer needs a channel on the L1 node, which it creates once during setup.

The repository `README.md` under "Run the sequencer and node" holds the canonical version of these commands.

## With `just`

```bash
just run-bedrock        # the L1 node, from Docker
```

Then the indexer and sequencer in their own terminals, with `just run-indexer` and `just run-sequencer`; both build with `--release`, and `run-sequencer` sets up its home from `local.json` on the first run. The `Justfile` also carries `run-wallet` and `wallet-import-test-accounts`, which is how you get a funded account, plus `resolve-bedrock-node`, `run-monitoring`, `run-explorer`, `build-artifacts`, `test`, `clean`, and the decentralized-sequencing tools `committee-watch`, `channel-health` and `inscribe-garbage`. `just --list` is authoritative.

## Standalone

```bash
just run-sequencer-standalone
```

The sequencer alone, built with the `standalone` feature, which swaps its L1 client for a mock. It is the simplest node for writing and testing programs: no Docker, no L1 node and no indexer. The first run sets up a home at `lez/sequencer/service/sequencer_home`, and later runs reuse it.

It produces blocks every 15 seconds and serves every wallet and RPC call, but publishes nothing. No block reaches an L1, so none is ever final in the sense [Finality](finality.md) describes, the indexer has nothing to read, and nothing that starts on the L1, such as a bridge deposit, ever arrives.

## Manually

Use the full stack when you need the indexer's queries or blocks written to an L1. Each process runs in its own terminal, started in this order. The L1 node first:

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

That public key is the local Bedrock node's funded key, fixed for the debug configuration. `--create-channel` makes the zone exist, and is used once: a zone is a channel on the L1, and everything the sequencer later writes is an inscription into it ([Finality](finality.md)).

Optionally the explorer:

```bash
cargo install cargo-leptos
cd lez/explorer_service && cargo leptos serve --release
```

The directory matters: the leptos configuration lives in that crate's manifest, not the workspace root. `just run-explorer` runs `cargo leptos serve` from that directory, without `--release`. The explorer is also a service in the root compose file, the easier route if you run the stack that way.

## Or all of it in one container stack

A single `docker-compose.yml` at the repository root runs the whole thing: a development Bedrock node, a four-sequencer committee, the indexer and the explorer, with `--profile monitoring` adding Prometheus, Grafana, Loki, Tempo and Alloy. Resolve the Bedrock node first with `just resolve-bedrock-node`, since its image is built from the resolved binary, then run `docker compose up`. Every host port, image, key path and cross-service URL in the compose file is a variable with a default, and `.env.local` lists them all: copy it to `.env` to change any of them.

State lives in named volumes, so the stack resumes across restarts. `docker compose down -v` is what gives you a fresh chain, and it discards the L1 chain too.

## Watching it

The sequencer serves `/ping`, `/health` and `/metrics` from one ops server, on a port separate from the RPC so it can be firewalled on its own. It defaults to `0.0.0.0:9000`.

That server binds before the sequencer starts, which is deliberate: `/ping` and `/metrics` answer during startup, while `/health` returns 503 with status `"starting"` until the sequencer is up, then 200 with `"ok"`, 503 with `"failing"` if any of its tasks dies, and 503 with `"stopping"` once it is shutting down. Gossip is excluded from health on purpose, because a node that has lost gossip still runs on L1 alone.

The indexer has no HTTP health route. Its equivalent is the `checkHealth` JSON-RPC method, and a caller has to check that the response carries a `result`, because a JSON-RPC error still arrives as HTTP 200.

## Stopping it

Both services shut down on Ctrl-C or SIGTERM, the latter being what a container runtime sends first. The sequencer then stops the ops server and its actors in order (scheduler, RPC server, gossip, supervisor, slasher, L1 client, storage) and waits for each, rather than dropping the handles and exiting. That matters because a dropped store stays open for an unbounded stretch, so a quick restart can find its own home locked. `Sequencer shutdown complete` is the line that says it finished properly.

## Every flag is also an environment variable

Each `start` option reads `SEQUENCER_<OPTION>` as well. A flag wins over its environment variable, and both win over the config file. There is a test that checks the mapping for every argument, so the list cannot drift: `SEQUENCER_HOME`, `_CONFIG`, `_CREATE_CHANNEL`, `_WAIT_FOR_CHANNEL`, `_CHANNEL_SIGNING_KEY_FILE`, `_FUNDING_PUBLIC_KEY`, `_BEDROCK_NODE_URL`, `_CHANNEL_ID`, `_RPC_LISTEN_ADDRESS`, `_METRICS_LISTEN_ADDRESS`, `_GOSSIP_LISTEN_ADDR` and `_GOSSIP_BOOTSTRAP_PEER`.

`--wait-for-channel` makes a node with no genesis poll until the channel's creator opens it instead of failing, so startup order does not have to be exact; a node that finds the channel already there drops its own genesis and replays the channel's, so a restarting creator cannot diverge from it. The RPC has no caller authentication, so `--rpc-listen-address` should only be widened past `127.0.0.1` behind a firewall.

## Which network

`lez/sequencer/service/networks/` holds `local.json`, `devnet.json` and `testnet.json`, and a network is chosen by pointing `setup --config` or `start --config` at one of them. There is no `--network` flag.

Only `local.json` carries funded genesis accounts and a small minimum stake, so develop against it.

## Starting clean

Three directories hold state, and leaving any of them behind gives a confusing half-restart:

- the L1 node's state: a `state` directory in the `logos-blockchain` checkout if you ran the node natively, or the `bedrock_state` volume if you ran it in Docker, which compose prefixes with the project name (by default the directory it runs from), so `just run-bedrock`, run from `bedrock/`, and the root compose file keep separate ones
- `lez/sequencer/service/sequencer_home`, including `genesis_salt` inside it: keeping that file while recreating the chain can reuse the zone id and let the previous chain's signatures replay. `setup --create-channel` refuses a leftover `genesis_salt` once the store beside it is gone, unless the config sets its own salt, but `start` does not check, and `just run-sequencer` skips `setup` when the home already has a `sequencer_config.json` ([The zone a signature is for](wallet-sdk.md#the-zone-a-signature-is-for))
- `rocksdb-<channel id>`, under whatever directory you started the indexer from, because `--data-dir` defaults to the working directory. The RPC port is the `--port` flag, 8779 by default; neither is a key in the config file, and the config rejects unknown fields outright, so a stray key makes the indexer refuse to start

`just clean` removes the LEZ side and also takes the Docker stack down with its volumes, so it resets the Dockerised L1 chain too.

One upgrade trap: the genesis fingerprint hashes the zone, commitments, nullifiers, publications and recovery bindings as well as the account set, so a sequencer home or indexer store written by a build that hashed only the account set fingerprints differently. The indexer does not stop, it logs that the stored fingerprint does not match and keeps running on its own genesis, the confusing half-restart above. Wipe both stores when you upgrade across that.

## Voting channel parameters

Channel parameters can change after genesis by a committee vote, under the rule in [Sequencer stake](../build/system-programs.md#sequencer-stake); `vote-params` casts one:

```
$ sequencer_service vote-params --sequencer-key 0a4cad59... --max-block-size 524288
Voting for ChannelParams { minimum_sequencer_stake: 149, posting_timeframe: 300, posting_timeout: 25, max_block_size: 524288, finality_depth: 35 }: a1c31e0c...
Included in block 273
The channel params are now ChannelParams { ... max_block_size: 524288 ... }, by this vote or others that landed first
```

On a one-sequencer devnet that carries at once, because one key is two thirds of a committee of one.

Parameters you leave out keep their current values, so a vote is a whole parameter set rather than a delta. The vote is signed by the stake's ownership account, not by the signing key you pass to `--sequencer-key`: for a channel you created, that account comes from the home's `sequencer_stake_signing_key`, and the wallet must hold it or you get `The wallet holds no key for the stake's ownership account <id>; import it with wallet account import public`. `withdraw-params-vote` takes a standing vote back; a vote that already carried, as on a one-sequencer devnet, is no longer standing, and withdrawing it fails with `This channel signing key has no vote to withdraw`.
