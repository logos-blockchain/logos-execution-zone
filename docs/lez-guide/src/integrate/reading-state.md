# Reading state from a client

The sequencer accepts transactions and answers questions about what happened. A client talks to it, and almost everything an application displays comes from the sequencer's JSON-RPC surface.

Source: `lez/sequencer/service/rpc/src/lib.rs` for the interface, `lez/sequencer/service/protocol/src/lib.rs` for the types.

## The sequencer's own RPC

The sequencer can answer clients about both the latest and finalized state, and supports the following methods:

| Method | Returns |
|---|---|
| `sendTransaction(tx)` | submits it, as base64 of its borsh bytes, and returns its hash |
| `getFeeState()` | the fee market's current base fees and the band the next block's can move within, for sizing `max_fee` |
| `checkHealth()` | liveness**; an** OK response indicates that the sequencer is healthy |
| `getBlock(block_id)` | block |
| `getBlockByHash(block_hash)` | block |
| `getBlockRange(start_block_id, end_block_id)` | list of blocks |
| `getLastBlockId()` | last block index |
| `getLastFinalizedBlockId()` | last finalized block index |
| `getAccountBalance(account_id, finality)` | account balance at `finality`. If `finality` is not provided, returns latest state |
| `getTransaction(tx_hash)`| transaction |
| `getTransactionReceipt(tx_hash)`| transaction receipt |
| `getTransactionsByAccount(account_id, cursor, limit, newest_first)`| transaction list |
| `getAccountsNonces(account_ids, finality)`| account nonces at `finality`. If `finality` is not provided, returns latest state |
| `getAccountView(actor_state_selector, finality)`| account view at `finality`. If `finality` is not provided, returns latest state |
| `getAccountSummary(account_id, finality)`| account summary at `finality`. If `finality` is not provided, returns latest state |
| `getPublications(from_position, limit, finality)` | a page of published messages from a position, which a scanning client reads to find its own. If `finality` is not provided, returns latest state |
| `getMessagePath(position, finality)` | the path for one published message. If `finality` is not provided, returns latest state |
| `getRecoveryBinding(address, finality)` | the binding that lets an owner recognise a stored message. If `finality` is not provided, returns latest state |
| `getProofsAndRoot(commitments, message_positions, finality)` | two lists of membership paths, one per commitment and one per message leaf (null for one not in the tree), plus the root they are all under. If `finality` is not provided, returns latest state |
| `getAccount(account_id, finality)`| account at `finality`. If `finality` is not provided, returns latest state |
| `getProgramIds()` | one hardcoded entry for the privacy circuit, the single id `wallet check-health` compares. Its implementation carries a TODO to read programs from state, so it is not a program inventory |
| `getChannelId()` | the L1 channel this zone is written to |
| `getZoneId()` | the zone a signature must be for |
| `getSequencerStatus()` | whether the sequencer is still bootstrapping from the channel or online |
| `getSystemProposals()`, `submitSystemApproval(..)` | the system upgrade queue and a committee approval |
| `getEvents(filter)` | program events filtered by `filter` |

Also supports the following subscriptions:

| `subscribeToBlocksFinality(filter)` | subscribe to finalized block id's filtered by `filter` |
| `subscribeToTransactions(filter)` | subscribe to transactions filtered by `filter` |
| `subscribeToEvents(filter)` | subscribe to events filtered by `filter` |

A submission can be refused before it reaches the mempool:

| Condition | Answer |
|---|---|
| the decoded size its base64 implies exceeds 1,835,008 (the largest block size any chain can set) | `-32602`, message `Invalid params`, with `payload of up to N bytes exceeds 1835008` in the error's `data`, since it fails while the parameters are being decoded |
| it is malformed or calls a sequencer-only program | `InvalidParams` (`-32602`), the cause in the message |
| it is a system injection only the sequencer builds: a bridge deposit, a system upgrade, a slash or a stake release | the same |
| it would not fit in a block under this chain's `max_block_size` | the same |
| its fee fails the fee screen | the same |
| a signer's nonce is below its account's, or a signer fails authentication at the head or against a pending transaction | the same |
| a nonce or nullifier it claims is already pending, or a signer is at its pending limit | the same |
| a private transaction's commitment or nullifier is already in the head | the same |
| a private transaction with no nonce and no private action carries recovery bindings, all for addresses already bound in the head | the same |
| the mempool is full and nothing in it can be evicted | `-31900` |
| a private fee reserve the head base fee has outgrown | `-31901`: price it again and resubmit |
| the sequencer is not online yet | `-31902` |
| the mempool is full and it does not raise the tip per gas enough over the pending transaction it would evict | `-31903`: raise the tip and resubmit |
| its nonces order it both before and after a pending transaction | `-31904` |

The sequencer also answers reads at its head, so a client needing only current state can talk to one service: `getAccount`, `getAccountView`, `getAccountBalance`, `getAccountsNonces`, `getBlock(block_id)`, `getBlockRange(start, end)`, `getLastBlockId`, `getTransaction(hash)` (the transaction and its block id), and `getTransactionReceipt(hash)`, plus `checkHealth`. Blocks and transactions come back as base64 of their borsh bytes, not JSON, so reading them takes the Rust types.

## The shape an account comes back in

An account is a nonce and a map from program account id to that program's actor state. The native balance is one of those entries, under the native token program, not a field of its own:

```json
{
  "nonce": 0,
  "data": { "actor_states": { "<program account id>": "<base64 bytes>" } }
}
```

`actor_states` is keyed by program, so a client reads only the entries it cares about. The bytes are whatever that program writes, and decoding them is the client's job. `wallet account get --raw --scope all --account-id <account id>` prints the same entries, flattened to `actor_states` and `nonce` with hex bytes.

Prefer `getAccountSummary` or `getAccountView` for list views: a full read of an account with large actor states can exceed the response limit.

## The two things the sequencer cannot do

It cannot read private accounts. The chain holds only a commitment and an encrypted note, and the server does not have the keys, so no RPC method returns a private account's state. The only path is a client holding them: the wallet library ([Building on the wallet library](wallet-sdk.md)) and its `sync-private` scan.

It cannot tell you about a refused transaction, because there is nothing to query. A private transaction whose public part fails at settlement is refused when the failure is not chargeable or nothing pays for it; with a fee fallback in its proof, or a fee a public signer declares, it is included as a paid revert ([Reading the chain](../use/reading-the-chain.md#when-something-is-missing)). A client polling for one it submitted must treat "not found" as a possible terminal state, not "not yet": nothing records the refusal, and a transaction still waiting in the mempool looks the same, so the client decides how long to wait before treating it as refused. The wallet's poller gives up after a fixed number of timed polls, not blocks.

## The explorer

`lez/explorer_service` is a Leptos front end over the same RPC surface, run as [Running a node](running-a-node.md#manually) shows, and a worked example of the read path (it calls `get_last_finalized_block_id`, among others). It is not a stable integration surface and may change or go away.
