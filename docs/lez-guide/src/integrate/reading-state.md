# Reading state from a client

The sequencer accepts transactions. The indexer answers questions about what happened. A client talks to both, and almost everything an application needs to display comes from the indexer's JSON-RPC surface.

Source: `lez/indexer/service/rpc/src/lib.rs` for the interface, `lez/indexer/service/protocol/src/lib.rs` for the types.

## The surface

Sixteen methods and two subscriptions.

| Method | Returns |
|---|---|
| `getAccount(account_id)` | the account's full state, or null |
| `getAccountAtBlock(account_id, block_id)` | the same, as of a height |
| `getAccountSummary(account_id)` | a cheaper read for list views |
| `getAccountView(actor)` | one program's actor state, projected out of the account. Takes an `Actor`, which is an account id and a program account id, because it needs to know which program's state to return |
| `getAccountViewAtBlock(actor, block_id)` | the same, as of a height |
| `getBlockById(block_id)` | a block |
| `getBlockByHash(hash)` | a block |
| `getBlocks(before, limit)` | blocks paging backwards from a cursor, newest first. Not a range |
| `getTransaction(hash)` | a transaction |
| `getTransactionReceipt(hash)` | how it went: `success`, plus a fee breakdown of execution gas, storage gas, base fee, tip and refund. `None` for an unknown hash, and for a block's trailing fee and clock transactions |
| `getTransactionsByAccount(account_id, offset, limit)` | an account's transaction history, paged |
| `getEvents(filter)` | program events; see [Events](events.md) |
| `getLastFinalizedBlockId()` | the finality watermark; see [Finality](finality.md) |
| `getStatus()` | node status |
| `getSchema()` | the indexer's own schema, which is the authoritative shape reference |
| `checkHealth()` | liveness |

| Subscription | Streams |
|---|---|
| `subscribeToFinalizedBlocks` | block ids as they become irreversible, not the blocks. Fetch the body with `getBlockById` if you need it |
| `subscribeToEvents(filter)` | `EventRecord` as events are indexed |

The indexer reads finalized L1 blocks, so a transaction that has already landed on the zone returns `null` here until its block finalizes, and the indexer can report `CaughtUp` with nothing indexed at all. Ask the sequencer when you need the answer now; it returns the same receipt immediately.

Read the receipt rather than inferring an outcome. `success` is false for a transaction that reverted, and a reverted transaction is still in its block and still paid, so "absent" and "failed" are different answers. Receipts are covered by the block hash, so they are part of the block rather than something the indexer annotates afterwards.

Call `getSchema` once during development rather than transcribing shapes from this page: it is generated from the same types the server uses, so it cannot drift.

## The sequencer's own RPC

The indexer is for history. The sequencer answers about now, and a client writing directly against it rather than through the wallet library needs these, none of which the indexer has:

| Method | Returns |
|---|---|
| `sendTransaction(tx)` | submits it; this is the only way in |
| `getFeeState()` | the fee market's current base fees, which is what prices a transaction |
| `getZoneId()` | the zone a signature must be for |
| `getChannelId()` | the L1 channel this zone is written to |
| `getProofsAndRoot(commitments, message_positions)` | two lists of membership paths, one per commitment and one per message leaf, plus the root they are all under |
| `getMessagePath(position)` | the path for one published message |
| `getRecoveryBinding(address)` | the binding that lets an owner recognise a stored message |
| `getProgramIds()` | one hardcoded entry for the privacy circuit, which is the single id `wallet check-health` compares. Its implementation carries a TODO to read programs from state, so do not treat it as a program inventory |
| `getSystemProposals()`, `submitSystemApproval(..)` | the system upgrade queue and a committee approval |

It also mirrors several reads the indexer offers, for accounts, blocks and transactions, so a client that only needs current state can talk to one service.

## The shape an account comes back in

An account is a nonce and a map from program account id to that program's actor state. The native balance is one of those entries, under the native token program, rather than a field of its own:

```json
{
  "nonce": 0,
  "data": { "actor_states": { "<program account id>": "<bytes>" } }
}
```

`actor_states` is keyed by program, so a client that cares about one program reads one entry and ignores the rest. The bytes are whatever that program writes, and decoding them is the client's job: the indexer does not know a program's state layout. This is the same structure the wallet prints with `wallet account get --raw`.

Prefer `getAccountSummary` or `getAccountView` for list views. A full read of an account that has accumulated large actor states can exceed the response limit.

## The two things the indexer cannot do

It cannot read private accounts. Their contents are not on chain; the chain holds a commitment and an encrypted note. No RPC method will ever return the state of a private account, because the server does not have the keys. The only path is a client that holds them, which means the wallet library ([Building on the wallet library](wallet-sdk.md)) and its `sync-private` scan.

It cannot tell you about a transaction that was refused. A private transaction whose public part fails at settlement is refused when nothing pays for the failure, so there is nothing to query; with a fee fallback in its proof, or a fee a public signer declares, it is included, its public part reverts, and it pays ([Reading the chain](../use/reading-the-chain.md#when-something-is-missing)). A client that submits one and then polls for it must treat "not found" as a possible terminal state rather than as "not yet", and distinguish them by block height.

## It lags the sequencer

The indexer ingests blocks the sequencer has produced. A transaction can be accepted and not yet queryable. For submission and immediate confirmation the wallet library's poller is the better tool: `poll_tx(tx_hash)` returns the transaction and the block it landed in, and `poll_block_range` walks a range (`lez/wallet/src/poller.rs`).

The division that works: submit and confirm through the wallet library, display and search through the indexer.

## The explorer

`lez/explorer_service` is a Leptos front end over the same RPC surface, run as [Running a node](running-a-node.md#manually) shows. It is useful as a worked example of the read path, and it calls `get_last_finalized_block_id` among others. Whether it is a supported integration surface or an internal tool has not been decided.
