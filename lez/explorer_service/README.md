# LEE Blockchain Explorer

A web-based UI for exploring the blockchain state, built with Rust and Leptos framework.

## Features

- **Main Page**: Search for blocks, transactions, or accounts by hash/ID. View recent blocks.
- **Block Page**: View detailed block information and all transactions within a block.
- **Transaction Page**: View transaction details including type, accounts involved, and proofs.
- **Account Page**: View account state and transaction history.

## Architecture

- **Framework**: Leptos 0.8 with SSR (Server-Side Rendering) and hydration
- **Data Source**: a read-only sequencer the explorer runs in-process: it follows the channel and is never scheduled to produce blocks. Server functions ask its actors directly; there is no RPC.
- **Components**: Reusable BlockPreview, TransactionPreview, and AccountPreview components
- **Styling**: Custom CSS with responsive design

## Development

### Prerequisites

- Rust (stable or nightly)
- `cargo-leptos` tool: `cargo install cargo-leptos`
- A Bedrock node carrying the channel to follow, e.g. `just run-bedrock` and `just run-sequencer`

### Build and Run

```bash
# Development mode (with hot-reload)
cargo leptos watch

# Production build
cargo leptos build --release

# Run production build
cargo leptos serve --release
```

The explorer will be available at `http://localhost:3000` by default.

### Configuration

The explorer takes `sequencer_service start`'s options, through their `SEQUENCER_*` env vars as `cargo leptos` passes no arguments. A home that is not set up yet is set up from `SEQUENCER_CONFIG`:

```bash
SEQUENCER_HOME=$PWD/sequencer_home \
SEQUENCER_CONFIG=$PWD/../sequencer/service/networks/local.json \
SEQUENCER_WAIT_FOR_CHANNEL=true \
cargo leptos watch
```

`--create-channel` is refused, and `--rpc-listen-address` and `--metrics-listen-address` do nothing: the explorer serves neither the RPC nor the ops endpoints.

The paths are absolute because `cargo leptos` runs the server from the workspace root. `just run-explorer` does this for the local network.

## Features

### Search

The search bar supports:
- Block IDs (numeric)
- Block hashes (64-character hex)
- Transaction hashes (64-character hex)
- Account IDs (64-character hex)

### Real-time Updates

The main page loads recent blocks and can be extended to subscribe to new blocks via WebSocket.

### Responsive Design

The UI is mobile-friendly and adapts to different screen sizes.

## License

See LICENSE file in the repository root.
