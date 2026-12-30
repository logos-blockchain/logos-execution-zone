# LEZ specifications (v0.4)

**Logos Execution Zone (LEZ)** is an L2 blockchain that uses LEE as its state machine. LEE defines accounts, programs, transactions, and how they execute. LEZ adds block production, L1 settlement, fees, and query infrastructure, using the interfaces LEE exposes to a host chain.

## System components

```text
Wallet ──► Sequencer (RPC: submit transactions, read state)
              │  ▲
              │  └── p2p gossip with other committee sequencers (optional)
              │
              ▼  publish blocks
           Bedrock (L1) ──► Sequencers follow the channel: peer blocks, finality, deposits, turns
              │
              ▼  finalized blocks
           Indexer (read-only) ◄── Explorer, other clients (RPC, subscriptions)
```

### Sequencer

The sequencers are the only writers of the zone's channel. A channel on Bedrock can have several accredited sequencers, each backed by a stake; together these sequencers form the *committee*. Bedrock hands out posting turns among them in round robin. Only the sequencer holding the turn produces a block. Each sequencer collects transactions (from users over RPC, from peers over optional gossip, and from its own records of bridge deposits), produces blocks on its turns, and publishes them to Bedrock. Every sequencer also follows the channel: it applies the blocks its peers publish and tracks which blocks Bedrock has finalized. This keeps a live copy of LEE state, which the sequencer uses to validate transactions before including them in a block and serves over RPC.

### Indexer

The indexer is read-only. It consumes finalized blocks from Bedrock, validates and applies them to reconstruct LEE state, and serves RPC queries and subscriptions.

### Bedrock

Bedrock is the L1 chain. It acts as the canonical ordering layer and settlement mechanism. Both sequencer and indexer communicate with Bedrock through the zone-sdk library.

### Clients

- **Wallet.** Talks to the sequencer RPC: it submits transactions and reads account state. Before submitting a public transaction it simulates it within its configured `gas_limit` (default `MAX_GAS_EXEC`) to measure its cycles, declares those cycles plus `public_gas_margin_percent` (default 25%), and sets `max_fee` to that gas priced at the base fees `fee_headroom_blocks` (default 5) full blocks past the `getFeeState` quote; it refuses a transaction whose simulation reverts unless reverts are allowed. It builds and proves privacy-preserving transactions locally, so the sequencer only verifies proofs, and prices an in-proof reserve the same way, pricing it again if admission finds it below the head's fee (`-31901`). It discovers its private notes by scanning blocks (`getBlockRange`; see [Encrypted private account discovery](lee-specs.md#encrypted-private-account-discovery)) and the messages sent to it through `getPublications`. It signs for the zone the sequencer reports (`getZoneId`) unless its config pins one. Key derivation and note encryption follow LEE's key protocol (see [`key-specs.md`](key-specs.md)).
- **Explorer.** A web interface over the indexer RPC; it holds no state of its own.

## LEZ basic types and constants

LEZ uses the types and constants LEE defines (see [`lee-specs.md`](lee-specs.md#lee-basic-types-and-constants)). The ones this document uses most are restated below; others are linked where they appear.

```rust
// ---- Identifiers ----
/// A block hash or transaction hash.
type HashType = [u8; 32];
type BlockHash = HashType;
/// A Bedrock channel id.
type ChannelId = [u8; 32];
/// The zone's id, fixed when the genesis block applies (see Genesis).
type ZoneId = [u8; 32];
/// A sequencer's Bedrock identity. Holds only a valid Ed25519 public key of large order.
struct SequencerKey([u8; 32]);
/// An event selector: by convention the first 8 bytes of SHA256("<program>::<EventName>").
type Selector = [u8; 8];

// ---- Restated from LEE ----
type AccountId = [u8; 32];
type Nonce = u128;
/// Native token amount, stored in the account's native balance actor state.
type Balance = u128;
/// Sequencer-supplied block height.
type BlockId = u64;
/// Unix timestamp in milliseconds.
type Timestamp = u64;
const GENESIS_BLOCK_ID: BlockId = 1;
/// Gas amount (execution or storage work).
type Gas = u64;
/// Base-fee price or tip, in atomic units.
type Fee = u64;
/// Raw zkVM cycle count or budget.
type Cycles = u64;

// ---- Blocks ----
/// Bytes of `max_block_size` reserved for the header and the forced fee and clock transactions.
const BLOCK_OVERHEAD: u64 = 2_048;

// ---- Fees (see Fees) ----
const TARGET_GAS_EXEC: Gas = 5_000_000;
const MAX_GAS_EXEC: Gas = 2 * TARGET_GAS_EXEC;
const TARGET_GAS_STOR: Gas = 500_000;
const MAX_GAS_STOR: Gas = 2 * TARGET_GAS_STOR;
const D_EXEC: u64 = 8;
const D_STOR: u64 = 8;
const BASE_FEE_EXEC_MIN: Fee = 8;
const BASE_FEE_STOR_MIN: Fee = 8;
const BASE_FEE_EXEC_MAX: Fee = u64::MAX / MAX_GAS_EXEC;
const BASE_FEE_STOR_MAX: Fee = u64::MAX / MAX_GAS_STOR;
const SMOOTHING_WINDOW: usize = 50;
const PRIVATE_VERIFY_GAS: Gas = 409_764;
const PROOF_BYTES: u64 = 223_047;
const MAX_PRIVATE_ACTIONS: usize = 8;
const MIN_PRIVATE_REFUND: Balance = 1_000_000;

// ---- Indexer (see Indexer flow) ----
const APPLY_RETRY_LIMIT: u32 = 3;   // apply attempts before a possibly transient failure parks

// ---- RPC ----
const REQUEST_BODY_MAX_SIZE: ByteSize = ByteSize::mib(10);   // 10 MiB; set by the sequencer, the indexer uses the jsonrpsee default
const MAX_EVENT_QUERY_BLOCK_SPAN: u64 = 1_000;           // indexer getEvents
const MAX_BLOCK_RANGE_LEN: usize = 1_024;                // sequencer getBlockRange
```

> **Version labels:** the labels inside domain strings (`/LEZ/v0.3/`, `/LEZ/v0.4/`, and LEE's `/LEE/v0.3/` in the block hash) are fixed parts of each constant and do not track this document's version. Type names such as `V03State` are the code's.

## Data types

LEE defines `AccountId`, `ProgramId`, `Nonce`, `Balance`, `Account` and `Actor`. They are restated here with the encodings LEZ gives them on its wire formats and RPC; LEE remains their source of truth.

### `AccountId`

- **Representation**: `[u8; 32]`
- Public accounts, PDAs, private accounts and programs each have one; their derivations are in [Account ID](lee-specs.md#account-id). LEZ's system programs live at `from_system_program_name(name)`.
- **JSON encoding**: Base58
- **Borsh encoding**: Raw 32 bytes

### `HashType` / `BlockHash`

- **Representation**: `[u8; 32]`
- **JSON encoding**: Hex string (lowercase)
- **Borsh encoding**: Raw 32 bytes

### `BlockId`

- **Representation**: `u64`
- **Genesis value**: `1`
- **JSON encoding**: Decimal integer

### `ProgramId`

- **Representation**: `[u32; 8]` (8 little-endian u32 values)
- A program's RISC Zero image ID. It does not address a program: transactions name the program's `AccountId`.
- **Borsh encoding**: 32 bytes LE
- **JSON encoding**: JSON array of 8 decimal `u32` values

### `Nonce`

- **Representation**: `u128`
- **JSON encoding**: Decimal integer
- **Borsh encoding**: 16 bytes little-endian

### `Balance`

- **Representation**: `u128`
- **JSON encoding**: Decimal integer
- Stored in the account's native balance actor state (16 bytes little-endian; a zero balance is an absent entry), not as an account field.

### `Account`

```rust
struct Account {
    nonce: Nonce,
    data: AccountData,
}

struct AccountData {
    /// Keyed by the AccountId of the program that owns the actor state; each at most 100 KiB.
    actor_states: BTreeMap<AccountId, ActorState>,
}
```

The native balance is the actor state keyed by the native token program's address (`[0u8; 32]`). See [Accounts](lee-specs.md#accounts).

### `Actor`

```rust
/// One program's actor state in one account.
struct Actor {
    account_id: AccountId,           // the account
    program_account_id: AccountId,   // the program whose actor state it is
}
```

## Serialization

### Binary format (Borsh)

All data structures use **Borsh** serialization for:
- Block publication to Bedrock
- Block reception from Bedrock
- Storage on disk, except the zone-sdk checkpoint, which is stored in Bedrock's own binary codec
- The opaque `Block` and `LeeTransaction` payloads of the sequencer RPC
- Gossip between sequencers: transactions, slash approvals and system-change approvals. Channel-config drafts and signatures, and deposit-pin signatures, use Bedrock's own codec.
- Message data, the built-in programs' actor states, event data, and L1 deposit metadata

Borsh uses little-endian integers, and lists and maps carry a `u32` little-endian length prefix.

### JSON-RPC encoding

Both services accept JSON-RPC over HTTP and WebSocket connections on the same port; only the indexer offers subscriptions. The two services (sequencer and indexer) have different JSON representations because they use different type definitions.

In both, tuples are JSON arrays (the sequencer's `getTransaction` returns `[<Base64 transaction>, <block id>]`), an absent `Option` is `null`, `()` is `null`, and integers not listed below are decimal.

All Base64 uses the standard alphabet with padding (`+`, `/`, `=`).

### Sequencer JSON

`Block` and `LeeTransaction` are **opaque** `Base64(Borsh(...))` strings. The entire object is Borsh-encoded then standard Base64-encoded into a single JSON string. There is no field-level JSON structure for these types.

For the remaining sequencer endpoints, the sequencer uses its native Rust types, with their serde encodings:

| Type | JSON encoding |
| --- | --- |
| `AccountId` | Base58 string |
| `HashType` | Lowercase hex string |
| `ChannelId` | Lowercase hex string |
| `Nonce` (u128) | Decimal integer |
| `Balance` (u128) | Decimal integer |
| `ProgramId` (`[u32; 8]`) | JSON array of 8 decimal u32 values, e.g. `[0,0,0,0,0,0,0,1]` |
| `Account` | `{"nonce": <int>, "data": {"actor_states": {<base58 program AccountId>: <byte array>}}}` |
| Actor state (`ActorState`) | JSON array of byte integers, e.g. `[72,101,108,108,111]` |
| `Actor` | `{"account_id": <base58>, "program_account_id": <base58>}` |
| `Commitment`, `CommitmentSetDigest` (`[u8; 32]`) | JSON array of 32 byte integers |
| `MembershipProof` (`(CommitmentPosition, List<[u8; 32]>)`) | `[<position>, [<32-byte array>, ...]]` |
| `ZoneId`, `HexBytes`, `SequencerKey` | Lowercase hex string |
| `TransactionReceipt` | `{"success": <bool>, "fee": {"gas_exec": <int>, "gas_stor": <int>, "fee_base": <int>, "tip": <int>, "refund": <int>}}` |
| `EncryptedNote` | `{"ciphertext": <byte array>, "epk": <byte array>}` |
| `Publication` | Externally tagged: `{"Clear": {...}}` or `{"Sealed": {...}}` |

### Indexer JSON

The indexer defines its own protocol types with explicit per-field encodings:

| Type | JSON encoding |
| --- | --- |
| `HashType` (`[u8; 32]`) | Lowercase hex string |
| `AccountId` (`[u8; 32]`) | Base58 string |
| `Proof`, witness entry `auth_data` (`List<u8>`) | Base64 string |
| `Commitment`, `Nullifier`, `CommitmentSetDigest`, `PdaSeed` (`[u8; 32]`) | Base64 string |
| `EphemeralPublicKey`, `Ciphertext` (`List<u8>`) | Base64 string |
| `SigningKeyState` | `{"key_type": "Schnorr", "key_commitment": <Base64>}` |
| `Account` | `{"nonce": <int>, "data": {"actor_states": {<base58 program AccountId>: <Base64 actor state bytes>}}}` |
| Actor state (`ActorState`) | Base64 string |
| `Actor` | `{"account_id": <base58>, "program_account_id": <base58>}` |
| Message data (`MessageData`, `List<u8>`) | JSON array of byte integers |
| Event `Selector` (`[u8; 8]`) | Lowercase hex string |
| Event `data` (`List<u8>`) | Base64 string |
| `BlockId`, `Timestamp` (u64) | Decimal integer |
| `Nonce`, `Balance` (u128) | Decimal integer |
| `BedrockStatus` | String enum: `"Pending"`, `"Safe"`, `"Finalized"` |
| `Block`, `Transaction`, `TransactionReceipt` | Expanded JSON object (fields individually encoded; see below) |

Enums are externally tagged: a transaction is `{"Public": {...}}` or `{"PrivacyPreserving": {...}}`, and a unit variant such as a `BedrockStatus` is its name as a string.

The indexer's `Transaction` does not mirror the LEE layout exactly. Each transaction carries its `hash`. A public message holds its `root` directly rather than under `execution`, and a privacy-preserving message holds its execution's fields directly. Maps become lists: `nonces` as `[account, nonce]` pairs and the declared actors as `{actor, authority}` entries. The witness set's `proof` is optional (`null` for public transactions). A privacy-preserving message omits `program_image_claims` and carries `block_validity_window` and `timestamp_validity_window` in place of `validity`, each a `[from, to]` pair of optional bounds (`null` for unbounded).

### Configuration files

Sequencer and indexer configuration files are JSON. Durations are written as human-readable strings (e.g. `"10s"`), and sizes as byte-size strings (e.g. `"1 MiB"`). Unknown fields are refused.

Every node on a channel must agree on its `channel_id`: the sequencer's `bedrock_config.channel_id` and the indexer's `channel_id`. Everything else the chain shares is fixed at genesis and read from the chain.

**Genesis.** Only the sequencer that creates the channel uses its `genesis` config, and only when started with `--create-channel`; every other node replays the genesis block from Bedrock.

```rust
struct GenesisConfig {
    channel_params: ChannelParams,   // required; see docs/builtin_programs.md, Sequencer stake program
    salt: [u8; 32],                  // hex; a chain created again on a channel needs a new one
    actions: List<GenesisAction>,    // see Genesis; defaults to empty
}
```

`block_create_timeout` must be shorter than `channel_params.posting_timeout`, and `max_block_size` must lie within the sequencer stake program's bounds. If the channel does not exist and the sequencer has no `genesis` config, it refuses to start, unless started with `--wait-for-channel`, in which case it waits for the creator.

Everything else is node-local:

- **Sequencer:** `home` (set by the `setup` and `start` commands), `max_num_tx_in_block`, `mempool_max_size`, `mempool_max_per_account` (default 16), `block_create_timeout`, `retry_pending_blocks_timeout`, `metrics_listen_address` (default `0.0.0.0:9000`), `gossip` (`listen_addr`, `bootstrap_peers`; absent disables gossip), and the Bedrock connection settings in `bedrock_config`: `node_url`, `auth`, `priority_fee_percent` (default 12), `stale_refund_slots` (default 300; zero disables, otherwise at least 50) and `backfill_batch_slots` (default 10,000). The sequencer's Bedrock key is read from, or created at, `<home>/channel_signing_key`, and its Bedrock funding public key is read from `<home>/bedrock_funding_public_key`. Neither is in the config file; `--channel-signing-key-file` and `--funding-public-key` override them.
- **Indexer:** `consensus_info_polling_interval`, `bedrock_config` (`addr`, `auth`), `backfill_batch_slots` (default 10,000), `event_filter` (see [Events](#events); the default keeps none), and `allow_chain_reset` (default `false`).

## Transaction types

LEZ carries LEE's two transaction kinds, `PublicTransaction` and `PrivacyPreservingTransaction`. Their layouts, message hashes and signing rules are defined in lee-specs (see [Structure of a public transaction](lee-specs.md#structure-of-a-public-transaction) and [Structure of a privacy-preserving transaction](lee-specs.md#structure-of-a-privacy-preserving-transaction)). The part LEZ relies on most is the fee declaration, restated here:

```rust
struct FeeDeclaration {
    /// The account debited for the fee; must sign the transaction.
    payer: AccountId,
    gas_limit: Gas,
    tip: Fee,
    max_fee: Balance,
}
```

A transaction's message carries it as `fee`, which is `None` for a fee-exempt transaction. A privacy-preserving transaction may instead pay inside its proof, by crediting the fee inbox (see [Private payers](#private-payers)).

### Program deployment

Programs are deployed with ordinary public transactions to the LEE program loader (see [Program deployment](lee-specs.md#program-deployment)), so deployment is signed, nonced and charged like any other user action.

### `LeeTransaction` (envelope)

```rust
enum LeeTransaction {
    Public(PublicTransaction),
    PrivacyPreserving(PrivacyPreservingTransaction),
}
```

A transaction's hash, as returned by `sendTransaction` and used by `getTransaction`, gossip, and the indexer, is `SHA256(borsh(tx))` of the inner `PublicTransaction` or `PrivacyPreservingTransaction`, witness set included. It differs from LEE's message hash, which covers only the message.

A transaction's *charged bytes*, the size storage gas is charged on, are its Borsh-encoded size, except that a privacy-preserving transaction's proof is counted as exactly `PROOF_BYTES` (223,047) bytes. A longer proof is refused.

## Cryptography

### Block hash

```rust
/// ASCII "/LEE/v0.3/Message/Block/" zero-padded to 32 bytes
const BLOCK_PREFIX: [u8; 32] = *b"/LEE/v0.3/Message/Block/\x00\x00\x00\x00\x00\x00\x00\x00";

struct HashableBlockData {
    block_id: BlockId,
    prev_block_hash: BlockHash,
    timestamp: Timestamp,         // milliseconds since Unix epoch
    transactions: List<LeeTransaction>,
    receipts: List<TransactionReceipt>,   // see Block structure
}

fn block_hash(data: &HashableBlockData) -> BlockHash {
    sha256(BLOCK_PREFIX || borsh(data))
}
```

Blocks are not signed. A block is valid only if `header.hash` equals the hash recomputed from its contents. The hash covers the receipts, so a block commits to each user transaction's outcome and fee. Who may publish a block is enforced by Bedrock: a channel takes inscriptions only from its scheduled accredited key.

### Sequencer keys

A sequencer holds three keys:

| Key | Scheme | Used for |
| --- | --- | --- |
| Bedrock key (`SequencerKey`) | Ed25519 | Accreditation on the channel, inscriptions, channel-config approvals, slash approvals, committee approvals of system changes, and deposit-pin signatures. |
| Stake ownership key | BIP-340 (a LEE account key) | Owns the ownership account, which is also the reward account; signs `Stake`, `UnstakeRequest` and the channel-params votes. |
| Bedrock funding key | Bedrock zk key (`ZkPublicKey`) | Pays the fees of the sequencer's Bedrock transactions. |

The ownership account is an ordinary public account, so its signing key rotates with every transaction it signs (see [Authorization and key rotation](key-specs.md#authorization-and-key-rotation) in the key protocol); its secret, from which each key derives, is what the node stores. The Bedrock key does not change: an ownership account backs one Bedrock key for good, so moving to a new Bedrock key means a full exit and a new stake from another ownership account.

### Slash approvals

A `Slash` is authorized by Ed25519 signatures from the committee's Bedrock keys. Each approver signs:

```rust
fn slash_approval_message(channel_id: ChannelId, salt: [u8; 32], offender: SequencerKey, inscription: [u8; 32]) -> List<u8> {
    SLASH_APPROVAL_DOMAIN || channel_id || salt || offender || inscription   // 160 bytes
}
```

The channel id and the genesis salt keep an approval to one zone, so a chain created again on the same channel refuses the old chain's approvals, and the inscription keeps it single-use. A `Slash` needs approvals from `max(2, ⌈2n/3⌉)` distinct keys in the staked set, where `n` is the number of keys in the staked set; each signature is verified strictly.

### Committee approvals

Other committee decisions, such as system upgrades, are authorized by committee approvals, which the sequencer stake program's `VerifyApprovals` checks under the same threshold and rules as a `Slash`. Each approver signs:

```rust
struct CommitteeApproval {
    signer: SequencerKey,
    valid_until: BlockId,
    signature: List<u8>,   // Ed25519, over committee_approval_message
}

fn committee_approval_message(domain: [u8; 32], channel_id: ChannelId, salt: [u8; 32], payload: List<u8>, valid_until: BlockId) -> List<u8> {
    domain || channel_id || salt || payload || valid_until_le
}
```

`domain` names the kind of change and may not be `SLASH_APPROVAL_DOMAIN`. A transaction carrying approvals is valid only through the earliest `valid_until` among them.

### Genesis stake signatures

A `StakeSequencer` genesis action's `stake_entry` is the ownership account's witness entry for its founding sequencer's genesis `Stake` transaction, produced offline by `sign_genesis_stake`: it signs with the account's initial (nonce-0) key and rotates to its next key (see [Authorization and key rotation](key-specs.md#authorization-and-key-rotation) in the key protocol). The genesis `Stake` message is fixed by the stake's position among the founding stakes, the sequencer key, the ownership account and `minimum_sequencer_stake`, so every node rebuilds it, and it is signed under the pre-genesis zone, the channel id (see [Genesis zone](#genesis-zone)). The genesis funding account adds the transaction's other entry; its nonce counts the founding stakes before this one, since each signs once.

## Block structure

```rust
struct Block {
    header: BlockHeader,
    body: BlockBody,
    bedrock_status: BedrockStatus,
}

struct BlockHeader {
    block_id: BlockId,            // sequential from 1
    prev_block_hash: BlockHash,
    hash: BlockHash,              // see Block hash
    timestamp: Timestamp,         // milliseconds since Unix epoch
}

struct BlockBody {
    transactions: List<LeeTransaction>,
    receipts: List<TransactionReceipt>,   // one per user transaction; none for the fee and clock invocations
}

/// The outcome of one user transaction, as its settlement produced it.
struct TransactionReceipt {
    success: bool,      // false: the action reverted, and its fee was still charged
    fee: FeeReceipt,
}

struct FeeReceipt {
    gas_exec: Gas,      // charged execution gas, including a private proof's verification
    gas_stor: Gas,      // charged storage gas
    fee_base: Balance,
    tip: Balance,       // for an in-proof fee, includes a surplus kept rather than refunded
    refund: Balance,
}

enum BedrockStatus { Pending, Safe, Finalized }
```

An exempt transaction, and every user transaction of the genesis block, has the receipt `TransactionReceipt::EXEMPT`: `success` is true and every fee field is zero.

`bedrock_status` is not covered by the block hash. It is published as `Pending` and set locally by each reader: the sequencer promotes a block to `Finalized` when its inscription is finalized, and the indexer marks every block it reads as `Finalized`. `Safe` is defined but neither node sets it.

A block is published as its Borsh encoding. The sequencer sizes each block against the channel parameter `max_block_size`, measured as the Borsh encoding of its `HashableBlockData`, so the published encoding can be up to 33 bytes larger. The sequencer stake program accepts a `max_block_size` from `MIN_MAX_BLOCK_SIZE` (4 KiB) to `MAX_MAX_BLOCK_SIZE` (1,835,008 bytes, Bedrock's inscription limit), and the sequencer refuses to start on channel params outside that range. Block acceptance does not check a block's size. The body always ends with the fee invocation followed by the clock invocation (see [Block acceptance criteria](#block-acceptance-criteria)).

The stored `BlockMeta` record is `{ id: BlockId, hash: BlockHash }`.

### Block acceptance criteria

A block is valid on top of the current tip if all of the following hold. The sequencer and the indexer apply the same rules (`chain_state::apply_block`), except the full stake release rule below, which only the sequencer checks.

- **Integrity:** `header.hash` equals the recomputed block hash.
- **Chaining:** `block_id` is the tip's `block_id + 1`, and `prev_block_hash` is the tip's hash. The first block must have `block_id` 1; its `prev_block_hash` is not checked.
- **Shape:** The block has at least two transactions, and the last two are public.
- **Clock tail:** The **last** transaction is exactly `clock_invocation(block_id, timestamp)`.
- **Fee tail:** The **second-to-last** transaction is exactly the fee invocation for this block: the fee summary derived from settling the block's user transactions, the resulting payout, and the producer's reward account, paid present or bound, which may not be a clock, fee or bridge account (see [Block-tail distribution](#block-tail-distribution)).
- **System upgrade slot:** At most one system upgrader transaction, and only directly before the fee invocation. A block at the activation height of a scheduled upgrade must apply it (see [System upgrades](#system-upgrades)).
- **User transactions:** Every other transaction applies, meaning it meets LEE's acceptance criteria (see the [public](lee-specs.md#public-transaction-acceptance-criteria) and [privacy-preserving](lee-specs.md#privacy-preserving-transaction-acceptance-criteria) acceptance criteria). In the genesis block these must be public transactions, applied directly; in every other block each one settles through the fee rules (see [Fees](#fees)).
- **Receipts:** `body.receipts` equals, entry for entry, the receipts that settling the user transactions produces.
- **Restricted accounts:** Outside the genesis block, no user transaction modifies a system account in a way only system transactions may (see [System accounts](#system-accounts)).
- **Gas caps:** The block's total charged execution and storage gas stay within `MAX_GAS_EXEC` and `MAX_GAS_STOR`.

**Full stake releases (sequencer only).** The sequencer also refuses a block in which a transaction releases a key's whole stake, unless Bedrock shows the key absent from the channel config in effect `finality_depth` L1 blocks below the block's position, and from every config since. The indexer does not check this rule.

**Charging.** LEE separates the failures it rejects from those it charges (see [Metering](lee-specs.md#metering)). A charged transaction that fails in a charged way still counts as applied: it pays its fee, its signers' nonces and keys advance, and its receipt has `success: false`. A user transaction makes the block invalid if LEE rejects it, if it fails the fee rules (see [Fees](#fees)), including a private payer's charged failure without a fee fallback, or if it is exempt and fails.

In pseudocode:

```rust
/// The block a new block must extend.
struct Tip {
    block_id: BlockId,
    hash: BlockHash,
}

fn apply_block(tip: Option<Tip>, block: Block, state: &mut V03State) {
    // Integrity and chaining
    assert_eq!(block.recompute_hash(), block.header.hash);
    match tip {
        None => assert_eq!(block.header.block_id, GENESIS_BLOCK_ID),
        Some(tip) => {
            assert_eq!(block.header.block_id, tip.block_id + 1);
            assert_eq!(block.header.prev_block_hash, tip.hash);
        }
    }

    // Forced tail
    let [user_txs @ .., fee_tx, clock_tx] = block.body.transactions;
    assert_eq!(clock_tx, clock_invocation(block.header.block_id, block.header.timestamp));

    // At most one system upgrader transaction, directly before the fee tail
    assert!(user_txs.iter().rev().skip(1).all(|tx| !is_system_upgrader_tx(tx)));

    // User transactions settle against the fee state the block opened on
    let opening = fee_state(state);
    let mut summary = BlockFeeSummary::default();
    let mut receipts = vec![];
    for tx in user_txs {
        if block.header.block_id == GENESIS_BLOCK_ID {
            state.transition_from_public_transaction(tx);   // exempt, public only
            receipts.push(TransactionReceipt::EXEMPT);
        } else {
            receipts.push(settle_transaction(tx, state, opening, &mut summary));   // see Fees
        }
    }
    assert_eq!(block.body.receipts, receipts);

    // An upgrade due at this height must have been applied
    assert!(due_system_upgrade(state, block.header.block_id).is_none());

    // The fee tail must carry exactly this block's summary and payout
    let payee = fee_invocation_payee(fee_tx);   // the producer, present or bound
    assert_eq!(fee_tx, fee_invocation(summary, block_payout(opening, summary), payee));
    assert!(is_valid_reward_target(payee.producer()));   // not a clock, fee or bridge account
    state.transition_from_public_transaction(fee_tx);
    state.transition_from_public_transaction(clock_tx);

    if block.header.block_id == GENESIS_BLOCK_ID {
        state.zone = genesis_zone(state.zone, block.header.hash);   // see Genesis
    }
}
```

These rules do not check a system injection against its source: a bridge `Deposit` forged in the injection shape still applies. Deposits are not verified against their L1 event.

The block timestamp is not validated: it need not increase, and it is not bounded by the current time. The clock program checks only that `block_id` advances by one, so the timestamp in the clock account, and the one LEE checks timestamp validity windows against, is whatever the producer chose.

### Note on replay attacks

Signed transactions, charged or exempt, are protected by LEE's nonces, and privacy-preserving transactions by their nullifiers and recovery bindings, which cannot be spent or bound twice (see [`lee-specs.md`](lee-specs.md#privacy-preserving-transaction-acceptance-criteria)). Unsigned public transactions carry no nonce, so LEE leaves their admission to LEZ (see [`lee-specs.md`](lee-specs.md#note-on-replay-attacks)). Each is protected by its own mechanism:

| Transaction | Replay protection |
| --- | --- |
| Clock invocation | Positional: only the last transaction of a block, built from the header; the clock program also requires `block_id` to advance by exactly one from the one it stores. |
| Fee invocation | Positional: only the second-to-last transaction of a block, byte-compared against the block's own summary. Anywhere else it would modify the fee state, a restricted account (see [System accounts](#system-accounts)). |
| Bridge `Deposit` | The deposit-receipt PDA: a nonempty receipt refuses a repeat of the same op id. The sequencer also drops user- and gossip-submitted deposits. |
| System upgrader `Schedule` | Refused while the program already has a pending upgrade or another upgrade is scheduled at the same height, and valid only before its activation height. |
| System upgrader `Apply` | Valid only in its activation block, and consumes the pending upgrade. |
| System upgrader `Cancel` | Clears exactly the pending upgrade it names, and only before its activation height. |
| System upgrader `Install` | Refused once the name is registered. |
| Sequencer stake `FinalizeUnstake` | Takes the key's pending unstake, so a repeat finds none. |
| Sequencer stake `Slash` | Removes the key's entry, so a repeat finds no stake. |
| Sequencer stake `InitChannelParams` | Refused once the channel params are set, which genesis does. |

Committee approvals, which authorize `Schedule`, `Cancel` and `Install`, are signed over the channel id, the genesis salt and a domain for the kind of change, and a transaction carrying them is valid only through the earliest `valid_until` among them. A slash approval is bound to the channel id, the genesis salt and the offending inscription (see [Slash approvals](#slash-approvals)).

A replayed exempt transaction fails, and a failed exempt transaction makes the block invalid.

## Fees

LEZ charges fees on user transactions, public and privacy-preserving. The fee market has two dimensions, execution gas (zkVM cycles) and storage gas (charged bytes, see [`LeeTransaction`](#leetransaction-envelope)), each with its own base fee that adjusts per block toward a target.

### Which transactions pay

| Transaction | Fee treatment |
| --- | --- |
| User public transaction | **Charged** through its `FeeDeclaration`; omitting it makes the block invalid. |
| Privacy-preserving transaction | **Charged**, in exactly one of two ways: a `FeeDeclaration` from one of its public signers, or a reserve paid inside the proof (see [Private payers](#private-payers)). Neither, or both, makes the block invalid. |
| System injections (empty witness set): bridge `Deposit`, system upgrader transactions | Exempt. |
| Public transactions whose root call is to the sequencer stake program | Exempt. |
| Genesis transactions, the fee invocation, the clock invocation | Exempt. |

A privacy-preserving transaction is also limited, whichever way it pays: it may carry at most `MAX_PRIVATE_ACTIONS` (8) private actions, and its proof at most `PROOF_BYTES` (223,047) bytes. Breaking either makes the block invalid.

### Settling a declared fee

A transaction that carries a `FeeDeclaration` settles against the fee state the block *opened* on:

1. **Static checks.** `data_bytes` (the transaction's charged bytes) is in `1..=MAX_GAS_STOR`, `gas_limit ≤ MAX_GAS_EXEC`, and the reserve does not exceed `max_fee`. The payer must have signed the transaction. A privacy-preserving transaction's `gas_limit` must also be at least `PRIVATE_VERIFY_GAS` (409,764), the fixed cost of verifying its proof. A transaction that fails these checks makes the block invalid.
2. **Reserve.** `gas_limit·base_fee_exec + data_bytes·base_fee_stor + tip` is moved from the payer to the fee inbox. A payer who cannot fund it makes the block invalid.
3. **Action.** The transaction executes with a cycle budget of `gas_limit`, less `PRIVATE_VERIFY_GAS` for a privacy-preserving transaction. A failure LEE rejects (see [Metering](lee-specs.md#metering)) makes the block invalid. A charged failure reverts the transaction: its effects are dropped, but the fee stays and the signers' nonces and keys advance.
4. **Refund.** The unspent part of the reserve (priced at the charged cycles, plus `PRIVATE_VERIFY_GAS` for a privacy-preserving transaction, clamped to `gas_limit`) is returned from the inbox to the payer.

The reserve and refund are LEE fee-settlement invocations (see [`lee-specs.md`](lee-specs.md#fees)): they advance no nonces. The reserve authorizes only the payer; the refund authorizes no account and is skipped when nothing is left to return. Neither is metered: `gas_used_exec` and the `MAX_GAS_EXEC` cap count only the action's cycles and a privacy-preserving transaction's verification, and the fee and clock tail are unmetered too.

```rust
fn fee_reserve(tx: &FeeDeclaration, data_bytes: Gas, fees: &FeeState) -> Balance {
    tx.gas_limit * fees.base_fee_exec + data_bytes * fees.base_fee_stor + tx.tip
}

/// `charged_gas` is the action's charged cycles, plus `PRIVATE_VERIFY_GAS` for a privacy-preserving transaction.
fn fee_base(charged_gas: Gas, tx: &FeeDeclaration, data_bytes: Gas, fees: &FeeState) -> Balance {
    min(charged_gas, tx.gas_limit) * fees.base_fee_exec + data_bytes * fees.base_fee_stor
}

// refund = fee_reserve - (fee_base + tip)
```

### Private payers

A privacy-preserving transaction that declares no fee pays it inside its proof: its boundary must carry exactly one crossing into the fee inbox, a native `Credit` from the payer (see [Fee fallback](lee-specs.md#fee-fallback)). The credited amount is the *reserve*; the payer is the address the crossing comes from, and the proof's `proven_fee` gives the `tip` and an optional `refund_to`. The transaction settles against the fee state the block opened on:

1. **Static checks.** `data_bytes` is in `1..=MAX_GAS_STOR`, and the reserve covers at least `PRIVATE_VERIFY_GAS·base_fee_exec + data_bytes·base_fee_stor + tip`. `refund_to`, if set, may not be a restricted system account. A fee fallback, if present, must replay exactly the reserve's crossing and nothing else. A transaction that fails these checks makes the block invalid.
2. **Verification.** `PRIVATE_VERIFY_GAS` is added to the block's `gas_used_exec` before execution.
3. **Action.** The public part executes with a cycle budget of whatever the reserve pays for beyond verification, storage and tip, capped by the execution gas left in the block. The transaction's diff, which carries the reserve's crossing, must raise the fee inbox by exactly the reserve. A failure LEE rejects makes the block invalid. A charged failure applies the fee fallback, which pays the reserve without the transaction's other effects; without a fallback, it makes the block invalid.
4. **Fee.** The base fee is `(PRIVATE_VERIFY_GAS + charged cycles)·base_fee_exec + data_bytes·base_fee_stor`. If the reserve does not cover it plus `tip`, the block is invalid.
5. **Surplus.** What the reserve holds beyond the fee and tip is refunded only if it exceeds `MIN_PRIVATE_REFUND` (1,000,000) and has somewhere to go: to `refund_to` if set, otherwise to the payer's address if it has a recovery binding, where the refund's `Credit` is published for the payer to receive (see [Recovery bindings](lee-specs.md#recovery-bindings)). Otherwise the surplus is added to the tip.

```rust
fn private_fee_base(charged_cycles: Cycles, data_bytes: Gas, fees: &FeeState) -> Balance {
    (PRIVATE_VERIFY_GAS + charged_cycles) * fees.base_fee_exec + data_bytes * fees.base_fee_stor
}
```

| Constant | Value |
| --- | --- |
| `PRIVATE_VERIFY_GAS` | 409,764 cycles |
| `PROOF_BYTES` | 223,047 bytes |
| `MAX_PRIVATE_ACTIONS` | 8 |
| `MIN_PRIVATE_REFUND` | 1,000,000 |

### Block fee summary

The block accumulates `gas_used_exec` (each transaction's charged execution gas), `gas_used_stor` (`data_bytes`), and base and tip revenue into a `BlockFeeSummary`:

```rust
struct BlockFeeSummary {
    gas_used_exec: Gas,
    gas_used_stor: Gas,
    revenue_base: Balance,   // Σ fee_base
    revenue_tip: Balance,    // Σ tip
}
```

A block whose `gas_used_exec` or `gas_used_stor` exceeds `MAX_GAS_EXEC` or `MAX_GAS_STOR` is invalid.

### Block-tail distribution

The fee invocation, the forced second-to-last transaction, sends the fee program's `Distribute { summary, payout, producer }` to the fee state actor. It applies the block's summary to the fee state, moves base revenue from the inbox into escrow, pays tips to the producer, and pays the producer a payout smoothed over the last `SMOOTHING_WINDOW` (50) blocks from escrow (see [Fee program](docs/builtin_programs.md#fee-program)).

`producer` is the producer's reward account, which it chooses freely (a sequencer uses its stake ownership account); it may not be a clock, fee or bridge account. The fee invocation pays it in one of two ways, marked by whether it declares the producer's native balance:

- **Present:** the account is in public state. The fee invocation declares its native balance, and the tip and payout are credited at once.
- **Bound:** the account is not in public state but has a recovery binding. The fee invocation does not declare it, and the tip and payout `Credit`s are published for the producer to receive (see [Recovery bindings](lee-specs.md#recovery-bindings)).

A fee invocation that credits a producer who is neither makes the block invalid.

The fee state is stored in the fee state account (Borsh):

```rust
struct FeeState {
    base_fee_exec: Fee,                   // execution base fee for the current block
    base_fee_stor: Fee,                   // storage base fee for the current block
    window: [u128; SMOOTHING_WINDOW],     // base revenue of the last SMOOTHING_WINDOW blocks
    payout_carry: u128,                   // payout division remainder, always < SMOOTHING_WINDOW
    height: u64,
    pending: Option<PendingDistribution>,   // set and cleared within the fee invocation
}

struct PendingDistribution {
    revenue_base: Balance,
    revenue_tip: Balance,
    payout: Balance,
    producer: AccountId,
}
```

At genesis both base fees are at their minimum and every other field is zero or `None`. The escrow is the escrow account's native balance, not a field.

Applying a block's summary:

1. `height` increments, and `window[height % SMOOTHING_WINDOW]` is set to the block's `revenue_base`.
2. The payout is `(payout_carry + Σ window) / SMOOTHING_WINDOW`, and the remainder becomes the new `payout_carry`.
3. Each base fee moves toward its target:

```rust
/// `lo` / `hi` are BASE_FEE_*_MIN / BASE_FEE_*_MAX, and `d` is D_EXEC / D_STOR.
fn next_base_fee(base_fee: Fee, gas_used: Gas, target: Gas, d: u64, lo: Fee, hi: Fee) -> Fee {
    if gas_used > target {
        let delta = max(1, base_fee * min(gas_used - target, target) / (target * d));
        min(base_fee + delta, hi)
    } else if gas_used < target {
        let delta = base_fee * min(target - gas_used, target) / (target * d);
        max(base_fee - delta, lo)
    } else {
        base_fee
    }
}
```

With `MAX_GAS = 2·TARGET` and `D = 8`, a base fee moves by at most 12.5% per block, and by at least 1 upward whenever usage is above target.

| Constant | Value |
| --- | --- |
| `TARGET_GAS_EXEC` / `MAX_GAS_EXEC` | 5,000,000 / 10,000,000 cycles |
| `TARGET_GAS_STOR` / `MAX_GAS_STOR` | 500,000 / 1,000,000 bytes |
| `D_EXEC`, `D_STOR` | 8 |
| `BASE_FEE_EXEC_MIN`, `BASE_FEE_STOR_MIN` | 8 |
| `BASE_FEE_EXEC_MAX` / `BASE_FEE_STOR_MAX` | `u64::MAX / MAX_GAS_EXEC` (1,844,674,407,370) / `u64::MAX / MAX_GAS_STOR` (18,446,744,073,709) |
| `SMOOTHING_WINDOW` | 50 blocks |

Changing any of these constants is a protocol-version change.

## Built-in programs

See [docs/builtin_programs.md](docs/builtin_programs.md). LEZ comes with five built-in programs, pre-compiled into the node binary and registered in the initial state. The system upgrader lives at the reserved address `SYSTEM_UPGRADER_ACCOUNT_ID` and is immutable. The other four are system programs, each at a name-derived address, `from_system_program_name(name)` (see [Built-in programs](lee-specs.md#built-in-programs)); the system upgrader can replace their code, which keeps the address, and can install further system programs.

The LEE native token program (native balances) and the LEE program loader (deployment) are not listed: they are part of LEE and implemented in protocol code rather than as guest programs.

| Program | Name | Role |
| --- | --- | --- |
| **System upgrader** | — (at `SYSTEM_UPGRADER_ACCOUNT_ID`) | Upgrades and installs system programs, each change approved by the sequencer committee: `Schedule`, `Apply`, `Cancel`, `Install`. Sequencer-only: user transactions invoking it are rejected at admission, and its transactions take the slot before the fee invocation (see [System upgrades](#system-upgrades)). |
| **Clock** | `clock` | Holds the current block ID and timestamp in one system account, advanced by `Tick`, the mandatory last transaction of every block. Programs read it with `ReadBlockId` or `ReadTimestamp`, rounded down to a granularity they choose. |
| **Fee** | `fee` | Runs the per-block fee distribution (`Distribute`) and per-transaction refunds (`Refund`). Sequencer-only: user transactions invoking it are rejected at admission. |
| **Bridge** | `bridge` | `Deposit` transfers native tokens from the system bridge account to a recipient, exactly once per L1 deposit op id. `Withdraw` is defined but disabled: the program refuses it (see [Bridge withdrawals](#bridge-withdrawals)). |
| **Sequencer stake** | `sequencer_stake` | Tracks sequencer stakes and the channel parameters: `Stake`, `UnstakeRequest`, `FinalizeUnstake`, `Slash`, `InitChannelParams`, the channel-params votes (`VoteChannelParams`, `WithdrawChannelParamsVote`), and `VerifyApprovals`, which other programs send to check committee approvals. |

### System accounts

Several categories of accounts exist outside normal user control. The table lists the accounts protected by the restricted-account guard: outside the genesis block, the sequencer and every follower reject a block in which a user transaction, system injections included, modifies them in ways only their own system transactions may. The fee and clock invocations are not checked against it. Other program-owned accounts, such as the sequencer stake config, stake funds PDAs and the slashed stake sink, are protected by their owning program's own rules instead.

| Account | Derivation | Purpose | User transactions may |
| --- | --- | --- | --- |
| **Bridge** | PDA of the bridge program | Holds the whole unissued supply (`u128::MAX` at genesis). Genesis allocations and L1 deposits are both `Deposit`s that draw on it. | Only increase its native balance, leaving its nonce and other actor states unchanged, and only in a public transaction. A bridge `Deposit` is exempt. |
| **Fee state / escrow / inbox** | PDAs of the fee program | Fee market state, payout escrow, and per-block collection point. | Never modify, except that a private payer's in-proof fee increases the inbox's native balance (see [Private payers](#private-payers)). |
| **Clock** | Fixed ID: `CLOCK_PROGRAM_ACCOUNT_ID` (`/LEZ/ClockProgramAccount/0000000`) | Stores `(block_id, timestamp)`, updated every block. Programs read it through the clock program. | Never modify. |
| **System upgrader registry** | PDA of the system upgrader | The registered system programs and their pending upgrades. | Never modify its system upgrader actor state; only system upgrader transactions may. |

### System upgrades

The system upgrader changes the code of a system program, or adds a new one, when a threshold of the sequencer committee approves. Each change is a `Proposal` the committee signs:

- **Schedule** a program `name` to switch to new code at block `activation_height`.
- **Cancel** `name`'s pending upgrade, if it is exactly the one named.
- **Install** a new system program `name`.

A change goes through these steps:

1. Anyone uploads the new ELF as a segment chain with the program loader, without a header (see [Program deployment](lee-specs.md#program-deployment)). The first segment's account ID is the proposal's `first_segment`.
2. Committee members agree off-chain on the exact proposal, each checking its `image_id` against their own reproducible build. Each signs it as a committee approval (see [Committee approvals](#committee-approvals)) under the domain `/LEZ/v0.3/SystemApproval/0000000`, with a `valid_until`, using the `approve_system_change` tool, and submits it to any sequencer (`submitSystemApproval`), which gossips it to its peers.
3. Each sequencer pools the approvals it verifies, at most 16 proposals per signer, and drops those that have expired or whose change can no longer land. `getSystemProposals` lists the pooled proposals.
4. Once a proposal carries the approval threshold, the next producer includes its `Schedule`, `Cancel` or `Install` in the block's system upgrade slot, directly before the fee invocation (see [Block acceptance criteria](#block-acceptance-criteria)), with the threshold's worth of approvals that expire last.
5. A `Schedule` only records the upgrade as pending. The block at its activation height must carry the upgrade's `Apply`, which the producer builds from the registry and puts in the slot ahead of any approved change; peers refuse a block that omits it.

A `Cancel` or `Install` takes effect in the block that carries it. Because the slot comes last among the user transactions, an `Apply` or `Install` changes code only for what follows it: the fee and clock invocations of the same block, then every later block.

System upgrader transactions are unsigned and fee-exempt (see [Note on replay attacks](#note-on-replay-attacks) for their replay protection). The system upgrader keeps its state in a registry PDA, which the restricted-account guard protects (see [System accounts](#system-accounts)). Its own code cannot change on chain: it is seeded immutable, so only a hard fork can change it. The program itself is specified in [docs/builtin_programs.md](docs/builtin_programs.md#system-upgrader-program).

### Native supply

Native tokens enter LEZ from L1 through bridge deposits, but a deposit does not create them: the bridge account is pre-allocated `u128::MAX` at genesis, and each `Deposit` moves `amount` out of it to the recipient (genesis allocations are `Deposit`s too). The total native balance on LEZ therefore never changes; the bridge's remaining balance is the unissued supply, and everything outside it (apart from the balances the testnet base state pre-funds directly) was issued by a deposit. Withdrawals, which would return tokens to the bridge, are disabled.

Fees move from payers into the fee inbox, then to escrow (base revenue) and the producer (tips and payouts). Slashed stakes are moved into the slashed stake sink PDA, which nothing moves balance out of, so they are burned in effect while still counted in the total.

## Genesis

Genesis runs when a sequencer starts with an empty store. It first asks Bedrock whether the zone's channel exists.

- **Creating the channel.** If the channel does not exist, the sequencer builds the genesis block below from its `genesis` config and publishes it. When the config stakes founding sequencers, the genesis block is published together with the channel creation, which lists the founding committee's Bedrock keys (the creator's first, then the others sorted), sets both channel thresholds for that committee, and hands the first turn to the creator. When it stakes none, the creator stakes itself, with an ownership account whose secret is kept in `<home>/sequencer_stake_signing_key`, and genesis is published as an ordinary inscription on a channel that accredits only the creator.
- **Joining an existing channel.** If the channel exists, the sequencer builds a placeholder genesis locally, without a self-stake, and replaces it with the channel's real blocks during reconstruction. It never publishes its own genesis. If the channel exists but holds no blocks yet, a sequencer with an empty store refuses to start (`ChannelWithoutBlocks`); one with a stored chain resumes from it.

### State initialisation

`V03State` is built in two phases:

1. **Base state** — the five built-in programs are registered (the system upgrader immutable, the others as mutable system programs), and the system upgrader registry lists the four system programs with no upgrade pending. The clock account is seeded with `(block_id: 0, timestamp: 0)`. The bridge account (balance `u128::MAX`), the fee state account (genesis market state), the empty fee escrow and inbox accounts, and an empty sequencer stake config account are created. The testnet base state also funds a few fixed public test accounts and pins recovery bindings for a few test private addresses.
2. **Genesis transactions** — everything else is applied as transactions, so any follower can reproduce the state by replaying the genesis block:
    - `InitChannelParams` sets the channel params, the channel id and the genesis salt in the sequencer stake config.
    - The sequencer config's `genesis.actions` (`List<GenesisAction>`):
        - `SupplyAccount { recipient, balance }` — a bridge `Deposit` crediting `balance` to the public account `recipient` names, a `DepositRecipient` as for L1 deposits (see [Bridge deposits](#bridge-deposits)).
        - `SupplyPrivateAccount { address, balance }` — a bridge `Deposit` to the private address `address`; its `Credit` is published under the recovery binding the base state pins for the address, for its owner to receive (see [Receiving messages](lee-specs.md#receiving-messages)).
        - `StakeSequencer { sequencer_key, ownership_id, stake_entry }` — a founding committee member, staked with exactly `minimum_sequencer_stake`. Each is funded by a genesis `Deposit` into a fixed genesis funding account (the public account whose initial key comes from the fixed, public secret `[9u8; 32]`; it holds nothing once genesis has run) and then staked with a `Stake` transaction signed by both that account and the owner (see [Genesis stake signatures](#genesis-stake-signatures)). A `Deposit`'s amount is a `u64`, so a genesis that stakes founders needs `minimum_sequencer_stake` to fit in a `u64`. If the config stakes no sequencer, the channel-creating sequencer stakes itself.

    The supply `Deposit`s come first, in config order, then one funding `Deposit` per founding stake, then the `Stake` transactions.

    Each genesis `Deposit` carries a synthetic op id, `SHA256(b"/LEZ/v0.4/GenesisDeposit" || salt || index_u64_le)`, where `index` is the action's position in the genesis list (counting an appended self-stake; a funding `Deposit` uses its stake action's index). The domain keeps it apart from L1 op ids, and its receipt PDA stops a later block from replaying it.

```rust
enum GenesisAction {
    SupplyAccount { recipient: DepositRecipient, balance: u64 },
    SupplyPrivateAccount { address: AccountId, balance: u64 },
    StakeSequencer {
        sequencer_key: SequencerKey,
        ownership_id: AccountId,
        stake_entry: WitnessEntry,   // JSON: { "auth_data": hex, "next": hex }
    },
}
```

### Genesis block assembly

After the genesis transactions, the mandatory fee invocation (with an empty summary, paying the first founding sequencer's ownership account as a present payee) and clock transaction (`clock_invocation(1, 0)`) are appended. The genesis block is then assembled:

```rust
HashableBlockData {
    block_id: GENESIS_BLOCK_ID,   // 1
    prev_block_hash: [0u8; 32],
    timestamp: 0,
    transactions: [
        init_channel_params,
        /* genesis actions... */
        fee_invocation,
        clock_invocation(1, 0),
    ],
    receipts: [TransactionReceipt::EXEMPT; /* one per transaction before the fee invocation */],
}
```

The channel creator publishes it as described above, so the indexer can locate the channel start.

On a restart the sequencer loads its stored chain instead of rebuilding genesis. It then checks that the store still belongs to the chain the channel serves, and replays any finalized blocks it is missing. If the channel proves a different chain, it refuses to start.

### Genesis zone

Until the genesis block applies, the state's zone is the channel id, so the founding stakes are signed under it. Once it applies, the zone becomes

```rust
fn genesis_zone(channel_id: ChannelId, genesis_hash: BlockHash) -> ZoneId {
    SHA256(b"/LEZ/v0.4/GenesisZone" || channel_id || genesis_hash)
}
```

Every signature covers the zone (see [LEE state](lee-specs.md#lee-state)), so a chain created again on the same channel with a new salt refuses the old chain's signatures. `getZoneId` returns it.

## Clock transaction

Every block contains a mandatory clock transaction appended as the **last transaction**, immediately after the fee invocation. It sends the clock program's `Tick` to the clock actor, the clock program's actor state in the clock account (see [Clock program](docs/builtin_programs.md#clock-program)):

```rust
const CLOCK_PROGRAM_ACCOUNT_ID: AccountId = AccountId::new(*b"/LEZ/ClockProgramAccount/0000000");

fn clock_invocation(block_id: BlockId, timestamp: Timestamp) -> PublicTransaction {
    let clock = Actor {
        account_id: CLOCK_PROGRAM_ACCOUNT_ID,
        program_account_id: AccountId::from_system_program_name("clock"),
    };
    PublicTransaction {
        message: Message {
            public_context: PublicExecutionContext {
                actors: { clock: Authority::None },
                authorized_accounts: {},
                promotions: {},
                private_signers: {},
            },
            execution: PublicExecution {
                root: RootCall { to: clock, message: borsh(clock::Message::Tick { timestamp, block_id }) },
            },
            nonces: {},
            fee: None,
            admission_evidence: [],
        },
        witness_set: WitnessSet { entries: [] },
    }
}
```

The clock transaction has no signature and no nonce. It is built from the block header's `block_id` and `timestamp`, so followers reconstruct exactly the same transaction, and the clock program checks that `block_id` advances its stored ID by exactly one. Because it runs last, every other transaction in a block reads the previous block's ID and timestamp.

## Sequencer flow

### Transaction submission

Users submit transactions via `sendTransaction`. The sequencer first runs **stateless checks**:

1. The transaction passes LEE's stateless checks (see [`lee-specs.md`](lee-specs.md#public-transaction-acceptance-criteria)).
2. It does not invoke a sequencer-only program (the fee program or the system upgrader) at the top level.

It then runs **admission** against its head state and its mempool's pending transactions:

3. **Size.** The Borsh-encoded size must not exceed `max_block_size - BLOCK_OVERHEAD` (2,048 bytes reserved for the header and the forced fee and clock transactions), with `max_block_size` read from the head's channel params.
4. **Fee screen.** A declared fee must pass the static fee checks, its payer must sign, and the payer must hold the reserve at the head. A private payer's transaction passes if its public part cannot fail, because it does nothing publicly but pay the fee, or if it carries a fee fallback (see [Private payers](#private-payers)).
5. **Authentication.** A signer whose nonce equals its account's nonce at the head is authenticated against the account's key there. A signer whose nonce is ahead is authenticated against the key the pending transaction at the previous nonce commits it to. A nonce below the account's, or ahead with no pending transaction before it, is refused. A client can therefore queue several transactions from one account before the first lands.
6. **Pending slots.** Each signer's `(account, nonce)` is a slot. A transaction is refused if another pending transaction holds one of its slots, the first seen winning, or if a signer's account already has `mempool_max_per_account` pending transactions. An identical re-send of a pending transaction is accepted without being queued again.
7. **Proof.** A new privacy-preserving transaction's proof is verified, since its signatures do not cover it.

A refusal returns JSON-RPC error `-32602` (InvalidParams) with its cause, except a private reserve below what the head's base fees require (`-31901`: priced again, it may pass), a full mempool (`-31900`), and a sequencer not yet online (`-31902`). Refusals at steps 4–6 reflect this node's head and mempool only: another sequencer, or this one later, may accept the transaction. Admitted transactions are added to the mempool; if gossip is enabled, they are then published to peer sequencers. A gossiped transaction passes the same checks.

### Mempool

- In-memory bounded queue with configurable max size (`mempool_max_size`); its contents do not survive a restart
- When the queue is full, submission fails immediately with error `-31900` ("Mempool is full")
- Entries are tagged `User` (submitted over RPC, or returned from an orphaned block) or `Gossip` (received from a peer sequencer)
- The queue is FIFO, except that deferred transactions, and the transactions of a block discarded because the channel moved, are re-queued at the front in their original order
- Each pending transaction holds its signers' `(account, nonce)` slots until it is included, dropped, or overtaken by the head; an identical re-send is not queued twice
- The sequencer's own bridge deposits, slashes, unstake finalizations and system upgrader transactions do not go through the mempool: they are drained from the store or built fresh each turn and tagged `Sequencer`. Deposits, slashes and finalizations go ahead of mempool transactions, and the system upgrader's transaction after them (see [Block production](#block-production)). An orphaned block's slashes, finalizations and approved system changes are returned to the mempool with its user transactions (see [Finality](#finality))

### Block production

A sequencer produces a block only when Bedrock reports that it holds the channel's posting turn, and only if its Bedrock key has a stake entry (the entry's ownership account is its reward account). On every `block_create_timeout` interval while it holds the turn:

1. Build on the current head: its tip is the parent, its state the validation base
2. Drain pending bridge deposits: those recorded in the store (skipping any already minted), then those seen on the current L1 branch but not yet final, which mint only in a block pinned on their notes (see [Bridge deposits](#bridge-deposits)). Then any `Slash` transactions the slasher proposes, and a `FinalizeUnstake` for every pending partial release and every full release the full stake release rule allows. All of these are the store-drained transactions below
3. Pop transactions from the mempool (FIFO order, except previously deferred transactions are re-inserted at the front)
4. Apply each transaction to the working state, stopping at `max_num_tx_in_block` transactions (store-drained ones included):
    - A store-drained transaction is exempt and applied directly. If it fails it is skipped and drained again next turn.
    - A mempool transaction is dropped if it is a bridge `Deposit`, then screened for its fee, then settled on a scratch copy of the state exactly as a follower would (see [Block acceptance criteria](#block-acceptance-criteria) and [Fees](#fees)). One that fails is **silently dropped** (error logged; no error sent to submitter).
    - A transaction that would release a key's whole stake is left out unless it is that key's `FinalizeUnstake` and the full stake release rule allows it (see [Block acceptance criteria](#block-acceptance-criteria)).

    A transaction that would push the block over `max_block_size`, or its declared gas over the block caps, is deferred to the next block, and the block takes no further transactions. A mempool transaction whose declared gas exceeds the caps outright is dropped instead. A transaction too large for even an empty block is left out: a mempool transaction is dropped, and a store-drained one is skipped.
5. Fill the system upgrade slot, directly before the fee invocation, with at most one system upgrader transaction: the due `Apply` if a scheduled upgrade activates at this height, otherwise the first change whose collected approvals reach the threshold, then approved changes an orphaned block returned to the mempool. The first that fits and applies is included. Its room is reserved from the start, with the fee's and the clock's. An approved change that no longer applies is dropped, and returned changes left untried go back to the mempool. A sequencer never publishes a block that leaves a due upgrade unapplied: it abandons the block instead (see [System upgrades](#system-upgrades) and [Block acceptance criteria](#block-acceptance-criteria))
6. Append the fee invocation (with the derived summary and payout, crediting this sequencer's stake ownership account, present if it is in public state and otherwise bound) and the mandatory clock transaction. A sequencer whose ownership account is neither in public state nor bound does not produce.
7. Compute the block hash
8. Publish block to Bedrock (Borsh-serialized bytes via zone-sdk) on its parent. A block that mints deposits before they finalize is published pinned on their notes (see [Bridge deposits](#bridge-deposits)). A block containing bridge withdrawals would instead be published bundled with them, leaving zone-sdk to pick the parent (none while `Withdraw` is disabled). If publishing fails, including because the channel moved while the block was being built, nothing was inscribed: the block is discarded and its mempool transactions are re-queued at the front
9. Record the block and advance the head

Blocks are produced on every turn tick even if the mempool is empty (fee-and-clock-only block).

The block timestamp is the sequencer's wall clock (milliseconds) at the time it builds the block.

After publishing, the turn holder also submits any pending channel-config update (see [Sequencer committee](#sequencer-committee)) as a separate Bedrock transaction; a draft still unsigned from an earlier turn is discarded first.

A failed turn costs only that block: the sequencer tries again on its next tick. If the channel moved while it was building, it skips the turn to catch up. It also skips the turn while its view of the channel has a gap, meaning an unfinalized entry whose parent it does not hold.

`block_create_timeout` must be shorter than the channel's `posting_timeout`, or a healthy sequencer loses its turn between its own blocks.

### Finality

Each sequencer keeps a two-tier chain state: an irreversible **final** tier, advanced by blocks whose inscriptions Bedrock has finalized, and a **head** derived by folding the final state over the channel's unfinalized entries in order, its *view* of the channel. An entry whose block extends the tip so far is applied; any other entry is skipped. Every node holding the same entries therefore derives the same head. Production always builds on the head.

Each Bedrock channel update is applied in order: finalized entries first, then the view change.

- *for Finalized Inscription Operations*, the sequencer advances the final tier, marks the corresponding stored L2 blocks as `Finalized`, and removes the records of deposits those blocks settled. A finalized block that does not apply leaves the final tier where it was,
- *for every finalized update*, the sequencer's slasher checks the newly finalized entries for slashable offences (see Slashing under [Sequencer committee](#sequencer-committee)),
- *for Finalized Deposit Operations*, the sequencer records the deposit for inclusion (see [Bridge deposits](#bridge-deposits)),
- *for deposits seen before they finalize*, the sequencer holds them to mint pinned (see [Bridge deposits](#bridge-deposits)),
- *for Finalized Withdraw Operations*, the sequencer reconciles them against the withdrawals it published,
- *for the view change*, the sequencer either extends the head with peer blocks it adopts, stored as `Pending`, or, on a conflict, replaces the head with the canonical lineage,
- *for orphaned blocks* (blocks that left the head without finalizing), the sequencer returns their transactions, other than the clock and fee invocations, bridge deposits and the system upgrader's `Apply`, to the back of the mempool (dropping them if it is full) so a later turn re-includes them.

Each update is persisted atomically with the zone-sdk checkpoint and a snapshot of the final tier, so a restart resumes where it left off; offences are reported before that write. Re-delivered deposits and finalizations are idempotent. When the head moves, the sequencer refreshes its view of the accredited and staked keys.

See [Block structure](#block-structure) for how `bedrock_status` follows finality.

### Bridge deposits

A deposit is a Bedrock deposit operation into the zone's channel, carrying an amount and metadata. The metadata must be the Borsh encoding of:

```rust
struct DepositMetadata {
    recipient: DepositRecipient,
}

enum DepositRecipient {
    Identified(PublicAccountEvidence) = 1,   // Borsh tag 1
}
```

The recipient is the public account the evidence names: the account of an initial key, or a public PDA (see [Structure of a public transaction](lee-specs.md#structure-of-a-public-transaction)). The evidence also admits the account if it is not yet in state. A deposit whose metadata does not decode, or whose evidence names no account, is skipped with a warning and never minted.

The sequencer mints a deposit in one of two ways:

- **After finality.** When Bedrock finalizes a deposit (`FinalizedOp::Deposit`), the sequencer persists a pending record (op id, source tx hash, amount, metadata), so it survives a crash before inclusion, and mints it on its next production turn.
- **Before finality, pinned.** A deposit seen on the current L1 branch but not yet final may be minted in a block *pinned* on its notes: the block is published together with a channel transfer that re-creates the deposit's notes unchanged, so the bundle lands only on an L1 branch where those notes exist. The transfer needs the channel's transfer threshold of committee signatures, collected over gossip. A peer signs only if it has itself seen each deposit the block mints, with exactly those notes, and none is already minted in a final block. A block that pins deposits carries no withdrawals, and a pin not signed within half a block interval is published unpinned, leaving its deposits to finality. A deposit whose notes would take the pin past Bedrock's limit on transaction inputs waits for the next block.

Either way, the sequencer builds this transaction, and skips a deposit whose receipt already marks it minted:

```rust
fn deposit_tx(l1_deposit_op_id: [u8; 32], recipient: PublicAccountEvidence, amount: u64) -> PublicTransaction {
    let bridge = AccountId::from_system_program_name("bridge");
    let receipt = Actor {
        account_id: deposit_receipt_account_id(bridge, l1_deposit_op_id),
        program_account_id: bridge,
    };
    let custody = Actor::native_balance(compute_bridge_account_id(bridge));
    let recipient_id = recipient.account_id();
    PublicTransaction {
        message: Message {
            public_context: PublicExecutionContext {
                actors: {
                    receipt: Authority::None,
                    custody: Authority::None,
                    Actor::native_balance(recipient_id): Authority::None,
                },
                authorized_accounts: {},
                promotions: {},
                private_signers: {},
            },
            execution: PublicExecution {
                root: RootCall {
                    to: receipt,
                    message: borsh(bridge::Message::Deposit { l1_deposit_op_id, recipient_id, amount }),
                },
            },
            nonces: {},
            fee: None,
            admission_evidence: [
                PublicAccountEvidence::Pda { program: bridge, seed: deposit_receipt_seed(l1_deposit_op_id) },
                recipient,
            ],
        },
        witness_set: WitnessSet { entries: [] },
    }
}
```

The sequencer drops a bridge `Deposit` submitted by a user or received by gossip. The deposit-receipt PDA makes a deposit apply exactly once, even if it is delivered twice or its block is orphaned and rebuilt: the `Deposit` is addressed to the receipt, which refuses it once written. The deposit credits the recipient and emits a `bridge::Deposit` event (see [Events](#events)). Its pending record is removed once the block containing it finalizes (see [Finality](#finality)).

### Bridge withdrawals

Withdrawals are disabled: the bridge program refuses `Withdraw { amount, bedrock_account_pk }`, so no block contains one. The sequencer's publishing path is kept: for each withdrawal in a block it bundles a matching channel withdraw (a note of `amount` to `bedrock_account_pk`) with the block's publication, and reconciles finalized withdraw events by note id.

### Sequencer committee

- **Staking.** A key belongs to the *staked set* while its net stake (`total_staked` less any pending unstake) is at least `minimum_sequencer_stake`. [docs/builtin_programs.md](docs/builtin_programs.md) and the code call this condition being an accredited committee member; here *accredited* is kept for the keys Bedrock lists on the channel, which trail the staked set until a config update lands. At genesis the founding committee is staked by the genesis block (see [Genesis](#genesis)). Afterwards an operator stakes with `Stake` transactions signed by a funding account and the ownership account; the node does not stake itself. `UnstakeRequest` starts an exit that `FinalizeUnstake` completes. The sequencer submits the finalizations automatically: a partial release in its next block, and a full release once the channel config without the key is `finality_depth` L1 blocks deep (see [Block acceptance criteria](#block-acceptance-criteria)).
- **Accreditation.** Whenever the staked set differs from the keys Bedrock accredits on the channel, or the live thresholds or posting parameters differ from those the committee and the channel params call for, the turn holder proposes a channel-config update as a funded draft transaction, and peers sign that exact transaction over gossip. The update must carry as many signatures as the live channel's threshold, and sets both its configuration and transfer thresholds to `max(1, min(⌈2n/3⌉, n - 1))` for its new committee of `n` keys. The `n - 1` cap lets the rest of the committee eject a key without its signature, and a single-signer channel's update lands on the proposer's own signature. A newly staked sequencer can produce once an update has accredited its key. The target committee is read from the final state, and no update is proposed while another is in flight. A submitted update that has not landed within 30 channel slots is discarded and funded again. A draft that peers' signatures complete is submitted without waiting for a turn. Each update also carries the channel params' posting timeframe and timeout.
- **Turns.** Bedrock runs round robin over the accredited keys: a turn lasts `posting_timeframe` slots and passes on after `posting_timeout` idle slots.
- **Channel params.** Genesis sets them; afterwards only a committee vote in the sequencer stake program changes them (`VoteChannelParams`), and `finality_depth` never changes. A change takes effect in LEZ state in the transaction that completes the vote; new posting parameters reach Bedrock through the next channel-config update.
- **Slashing.** Each sequencer runs a *slasher* that checks every finalized update for slashable offences: a finalized inscription that is not a block (`NotABlock`), or a finalized block that should have extended the final tip but does not validate (`InvalidBlock`) or does not chain onto it (`MisplacedBlock`). A failure that is the node's own rather than the block's (`UndecodableSystemRegistry`) is not an offence. For each offence it signs an approval with its Bedrock key and gossips it (see [Slash approvals](#slash-approvals)); once enough approvals are collected, it proposes a `Slash` transaction for its next block. The `Slash` burns the offender's whole stake and removes its entry, after which a config update removes it from the channel.
- **Gossip.** Optional libp2p gossip carries four topics: submitted transactions, slash approvals, system-change approvals, and channel-config drafts and signatures. Transaction spreading is a latency optimization that falls back to L1. Without gossip, however, a committee whose config threshold is above one cannot reconfigure, and no sequencer can be slashed. Peers are found through Kademlia, Identify and the configured bootstrap peers. A gossiped transaction passes the same admission as one submitted over RPC, and a message may be at most `max_block_size` plus 4,096 bytes.

## Indexer flow

### Block consumption

The indexer reads finalized channel messages from Bedrock through zone-sdk, starting at its stored cursor, `backfill_batch_slots` (default 10,000) slots of finalized history per read, and waiting `consensus_info_polling_interval` between passes and after errors. For each block inscription:

1. Deserialize the Borsh payload into a `Block`
2. Validate the block against the indexed tip and apply its transactions to reconstruct LEE state, using the same rules as the sequencer except the full stake release rule (see [Block acceptance criteria](#block-acceptance-criteria)); a re-delivered block already applied is skipped
3. Store the block and resulting state, overwriting `bedrock_status` to `Finalized` (every block read from Bedrock is by definition finalized)
4. Advance the cursor once every message of the L1 slot has been handled (one slot can carry several L2 blocks)
5. Notify subscribers

`ZoneMessage::Deposit` and `ZoneMessage::Withdraw` messages are ignored by the indexer.

If the Borsh payload fails to deserialize, or a block does not validate or apply, the indexer **parks**: it records the stall durably, reports it through `getStatus` (`Stalled`), and keeps its indexed tip frozen, while the L1 cursor still advances. A failure that may be transient is retried up to `APPLY_RETRY_LIMIT` (3) times before parking, and a store error is retried from the same cursor. A later block that chains onto the tip resumes ingestion.

On startup the indexer checks that its store still belongs to the chain the channel serves. On a mismatch it refuses to start, unless `allow_chain_reset` is set, in which case it wipes its store and re-indexes from the start.

### Events

Programs emit events in their responses as LEE `ProgramEvent`s (see [Actors and messages](lee-specs.md#actors-and-messages)): an 8-byte `selector` and opaque `data`. By convention the selector is the first 8 bytes of `SHA256("<program>::<EventName>")`, and `data` is the Borsh-encoded event. Events emitted during private execution are dropped.

A transaction that reverts emits nothing: its events are dropped with its effects. The indexer records each event of an applied block as an `EventRecord`, including any from the fee and clock invocations but not those of the fee settlement's reserve and refund:

```rust
struct EventRecord {
    block_id: BlockId,
    tx_index: u32,
    tx_hash: HashType,
    program_account_id: AccountId,   // the emitting program
    selector: Selector,
    data: List<u8>,
}
```

Which events it persists is set by its `event_filter` config: `archival` keeps every event, and `sources` keeps only those of the listed programs, optionally narrowed to given selectors. The default is an empty `sources` list, which keeps none.

Among the built-in programs only the bridge program emits events:

| Event | Selector | Data |
| --- | --- | --- |
| `bridge::Deposit` | `cd499ae548cdf23d` | `{ l1_deposit_op_id: [u8; 32], recipient_id: AccountId, amount: u64 }` |
| `bridge::Withdraw` | `874b4979947b40e2` | `{ sender_id: AccountId, amount: u64, bedrock_account_pk: [u8; 32] }`; never emitted while `Withdraw` is disabled |

### Subscriptions

The indexer maintains internal pub-sub channels. Each indexed block pushes its `BlockId` to all active block subscribers, and each persisted program event (see [Events](#events)) is pushed to event subscribers whose filter it matches. A subscriber that cannot accept an event is disconnected; it should re-subscribe and backfill with `getEvents`.

## Domain separator summary

LEE's separators are listed in [`lee-specs.md`](lee-specs.md#domain-separator-summary). System programs live at `from_system_program_name(name)` (see [Account ID](lee-specs.md#account-id)). PDAs are derived with `AccountId::for_public_pda` under the owning program (see [docs/builtin_programs.md](docs/builtin_programs.md)): an unkeyed PDA uses the separator itself as its seed, and a keyed PDA uses `SHA256(separator || keys)`, with the keys listed.

| Purpose | Domain separator |
|---------|-----------------|
| Block hash | `b"/LEE/v0.3/Message/Block/\x00\x00\x00\x00\x00\x00\x00\x00"` |
| Genesis deposit op id (`SHA256(separator \|\| salt \|\| index_u64_le)`) | `b"/LEZ/v0.4/GenesisDeposit"` (24 bytes, unpadded) |
| Genesis zone (`SHA256(separator \|\| channel_id \|\| genesis_hash)`) | `b"/LEZ/v0.4/GenesisZone"` (21 bytes, unpadded) |
| Clock account | `b"/LEZ/ClockProgramAccount/0000000"` (the account ID itself) |
| Fee state PDA | `b"/LEZ/v0.3/FeeSeed/State/0000000/"` |
| Fee escrow PDA | `b"/LEZ/v0.3/FeeSeed/Escrow/000000/"` |
| Fee inbox PDA | `b"/LEZ/v0.3/FeeSeed/Inbox/0000000/"` |
| Bridge account PDA | `b"/LEZ/v0.3/BridgeSeed/0000000000/"` |
| Bridge deposit receipt PDA (keyed by `l1_deposit_op_id`) | `b"/LEZ/v0.3/BridgeDepositReceipt/0"` |
| Sequencer stake config PDA | `b"/LEZ/v0.3/MinSequencerStake/0000"` |
| Sequencer stake funds PDA | none: the seed is the ownership account's 32-byte ID |
| Slashed stake sink PDA | `b"/LEZ/v0.3/SlashedStakeSink/00000"` |
| Slash approval message | `b"/LEZ/v0.3/SlashApproval/NonBlock"` |
| System upgrader registry PDA | `b"/LEZ/v0.3/SystemRegistry/0000000"` |
| System upgrader staging PDA (keyed by `name`, `first_segment`, `borsh(image_id)`, `activation_height_le`) | `b"/LEZ/v0.3/SystemStaging/00000000"` |
| System change approval (see [Committee approvals](#committee-approvals)) | `b"/LEZ/v0.3/SystemApproval/0000000"` |

## Sequencer RPC

**Transport**: JSON-RPC (jsonrpsee) over HTTP and WebSocket on the same port, with request and response bodies of at most 10 MiB each. The sequencer offers no subscriptions.

| Method | Parameters | Returns | Description |
| --- | --- | --- | --- |
| `sendTransaction` | `tx: LeeTransaction` (Base64-Borsh) | `HashType` | Submit a transaction (see [Transaction submission](#transaction-submission)); returns its hash |
| `getFeeState` | — | `FeeStateQuote` | Current base fees and the band the next block's can move within, for sizing `max_fee` |
| `getBlock` | `block_id: BlockId` | `Block?` | Fetch block by ID |
| `getBlockRange` | `start_block_id: BlockId, end_block_id: BlockId` | `List<Block>` | Fetch an inclusive range of at most `MAX_BLOCK_RANGE_LEN` (1,024) blocks; stops at the first missing block; a range whose response exceeds 10 MiB fails (`-32008`) |
| `getLastBlockId` | — | `BlockId` | Head height (may be unfinalized) |
| `getTransaction` | `tx_hash: HashType` | `(LeeTransaction, BlockId)?` | Fetch transaction and its block by hash |
| `getTransactionReceipt` | `tx_hash: HashType` | `TransactionReceipt?` | A transaction's receipt (see [Block structure](#block-structure)); `null` for an unknown transaction and for the fee and clock invocations |
| `getAccount` | `account_id: AccountId` | `Account?` | Current account state (all actor states) |
| `getAccountView` | `actor_state_selector: Actor` | `Account?` | Account nonce and the one selected actor state |
| `getAccountBalance` | `account_id: AccountId` | `Balance` | Account native balance |
| `getAccountsNonces` | `account_ids: List<AccountId>` | `List<Nonce>` | Nonces for multiple accounts |
| `getPublications` | `from_position: CommitmentPosition, limit: u32` | `PublicationsPage` | Published async messages from a commitment-tree position on, at most 256 per call, with the recovery bindings of their clear recipients |
| `getMessagePath` | `position: CommitmentPosition` | `MembershipProof?` | Membership path of the message leaf at `position` |
| `getRecoveryBinding` | `address: AccountId` | `EncryptedNote?` | An address's recovery binding |
| `getProofsAndRoot` | `commitments: List<Commitment>, message_positions: List<CommitmentPosition>` | `(List<MembershipProof?>, List<MembershipProof?>, CommitmentSetDigest)` | Membership paths of the commitments and of the message leaves at the positions, under the returned root |
| `getProgramIds` | — | `Map<String, ProgramId>` | Image ID of the privacy-preserving circuit |
| `getChannelId` | — | `ChannelId` | The Bedrock channel this sequencer writes to |
| `getZoneId` | — | `ZoneId` | The head state's zone, which every signature binds to (see [Genesis zone](#genesis-zone)) |
| `getSequencerStatus` | — | `SequencerStatus` | Bootstrapping progress, or online with the height and whether this node holds the turn |
| `submitSystemApproval` | `approval: HexBytes` | `()` | Hand the node a committee member's approval of a system upgrader change: a Borsh `SignedApproval`, as `approve_system_change` prints it (see [System upgrades](#system-upgrades)) |
| `getSystemProposals` | — | `SystemProposalReport` | The system upgrader proposals the node holds approvals of, and the threshold they need |
| `checkHealth` | — | `()` | Fails (`-32603`) once block production has halted; reads may still answer |

**Error codes:**

| Code | Meaning |
| --- | --- |
| `-32602` | InvalidParams — a transaction refused by the stateless checks or admission (see [Transaction submission](#transaction-submission)), a refused system approval, or a backwards or too-long block range |
| `-32603` | InternalError — database or internal failure |
| `-32008` | Response over the 10 MiB limit (jsonrpsee), e.g. a long `getBlockRange` |
| `-31900` | Mempool is full |
| `-31901` | A private fee reserve below the head's base fees; priced again, it may pass |
| `-31902` | The sequencer is not online yet (still bootstrapping) |

`getBlock`, `getTransaction`, `getTransactionReceipt`, `getAccount`, `getAccountView`, `getMessagePath` and `getRecoveryBinding` return JSON `null` (an `Option`) for a missing item rather than raising an error.

All queries read the sequencer's head, which includes unfinalized blocks: `getLastBlockId` is the head height, and a returned block may still be `Pending` and later orphaned. `getTransaction` searches only blocks, not the mempool. For finalized data, use the indexer.

**Result types:**

```rust
struct FeeStateQuote {
    height: u64,                       // block height the quoted state settled at
    base_fee_exec: u64,
    base_fee_stor: u64,
    next_base_fee_exec_floor: u64,     // next block's base fee after an empty block
    next_base_fee_exec_ceiling: u64,   // next block's base fee after a block filled to the caps
    next_base_fee_stor_floor: u64,
    next_base_fee_stor_ceiling: u64,
    max_gas_exec: u64,
    max_gas_stor: u64,
}
```

Every possible next-block base fee lies within the quote's floor and ceiling. Fee-exempt transactions are not quoted.

```rust
struct PublicationsPage {
    publications: List<(CommitmentPosition, Publication)>,
    recovery_bindings: Map<AccountId, EncryptedNote>,   // for each clear publication's recipient
}

/// Tagged by "state": {"state": "bootstrapping", ...} or {"state": "online", ...}.
enum SequencerStatus {
    Bootstrapping { target_slot: Option<u64>, replayed_up_to_slot: Option<u64>, height: Option<BlockId> },
    Online { height: BlockId, is_our_turn: bool },
}

struct SystemProposalReport {
    threshold: u32,                     // approvals a change needs
    proposals: List<SystemProposal>,
}

struct SystemProposal {
    proposal_hash: HashType,            // SHA-256 of the proposal's Borsh bytes
    proposal: HexBytes,                 // the Borsh-encoded Proposal
    approvals: List<SystemProposalApproval>,
}

struct SystemProposalApproval {
    signer: SequencerKey,               // hex
    valid_until: u64,
}
```

The block, transaction, and account queries are slated for removal once the wallet reads from the indexer.

## Indexer RPC

**Transport**: JSON-RPC (jsonrpsee) over HTTP and WebSocket on the same port, with request and response bodies of at most 10 MiB each. Regular methods work over either; subscriptions require a WebSocket connection (JSON-RPC subscriptions cannot run over plain HTTP).

| Method | Parameters | Returns | Description |
| --- | --- | --- | --- |
| `subscribeToFinalizedBlocks` | — | `Subscription<BlockId>` | Real-time stream of finalized block IDs |
| `subscribeToEvents` | `filter: EventSubscriptionFilter` | `Subscription<EventRecord>` | Real-time stream of program events matching the filter (tx hash, program, selector) |
| `getLastFinalizedBlockId` | — | `BlockId?` | Latest finalized block |
| `getBlockById` | `block_id: BlockId` | `Block?` | Fetch block by ID |
| `getBlockByHash` | `block_hash: HashType` | `Block?` | Fetch block by hash |
| `getBlocks` | `before: BlockId?, limit: u64` | `List<Block>` | Paginated block list. `limit` is not capped; a page whose response exceeds 10 MiB fails (`-32008`) |
| `getTransaction` | `tx_hash: HashType` | `Transaction?` | Fetch a transaction by hash |
| `getTransactionReceipt` | `tx_hash: HashType` | `TransactionReceipt?` | A transaction's receipt; `null` for an unknown transaction and for the fee and clock invocations |
| `getTransactionsByAccount` | `account_id: AccountId, offset: u64, limit: u64` | `List<Transaction>` | Account transaction history, paged by `offset` and `limit`. `limit` is not capped; a page whose response exceeds 10 MiB fails (`-32008`) |
| `getEvents` | `filter: GetEventsFilter` | `List<EventRecord>` | Program events in a block range, filtered by tx hash, program, and selector |
| `getAccount` | `account_id: AccountId` | `Account?` | Current account state (all actor states) |
| `getAccountAtBlock` | `account_id: AccountId, block_id: BlockId` | `Account?` | Historical account state |
| `getAccountSummary` | `account_id: AccountId` | `AccountSummary` | Nonce, balance, and each actor state's size only; safe on any account, since its size does not grow with actor state contents |
| `getAccountView` | `actor: Actor` | `Account?` | Account nonce and the one selected actor state |
| `getAccountViewAtBlock` | `actor: Actor, block_id: BlockId` | `Account?` | Historical account nonce and selected actor state |
| `getStatus` | — | `IndexerStatus` | Ingestion state (`Starting`, `Syncing`, `CaughtUp`, `Error`, `Stalled`, with the reason where relevant) and indexed tip |
| `checkHealth` | — | `()` | Rebuilds the final state from the store; fails (`-32603`) if it cannot |
| `getSchema` | — | `Value` | JSON Schema of `Block`, `EventRecord`, `GetEventsFilter` and `EventSubscriptionFilter` (via `schemars`). Note: this is a JSON Schema, not an OpenRPC document. |

**Error codes:**

| Code | Meaning |
| --- | --- |
| `-32602` | InvalidParams — a bad block range, an event query the indexer's filter does not cover, an unknown transaction hash in `getEvents`, or a `getEvents` response over 8 MiB |
| `-32603` | InternalError — store failure |
| `-32008` | Response over the 10 MiB limit (jsonrpsee), e.g. a large `getBlocks` or `getTransactionsByAccount` page |

**Result types:**

```rust
struct AccountSummary {
    nonce: Nonce,
    balance: Option<u128>,          // None if the native balance actor state is non-canonical
    actor_states: List<ActorStateSummary>,
}

struct ActorStateSummary {
    program_account_id: AccountId,
    len: u64,                       // actor state size in bytes
}

/// `getEvents`: with `tx_hash` set the lookup is a point query and the block range is ignored;
/// otherwise `from_block` is required, `to_block` defaults to the indexed tip, and the range
/// may span at most MAX_EVENT_QUERY_BLOCK_SPAN blocks.
/// A query is refused if the indexer's event filter did not store every event in the
/// requested program and selector over the requested blocks, and if the response would
/// exceed 8 MiB. A `tx_hash` the indexer does not know is an error.
struct GetEventsFilter {
    from_block: Option<BlockId>,
    to_block: Option<BlockId>,
    tx_hash: Option<HashType>,
    program_account_id: Option<AccountId>,
    selector: Option<Selector>,
}

/// `subscribeToEvents`: a live stream carries no block range. A subscription is refused
/// if the current event filter does not store the requested program and selector.
struct EventSubscriptionFilter {
    tx_hash: Option<HashType>,
    program_account_id: Option<AccountId>,
    selector: Option<Selector>,
}

struct IndexerStatus {
    state: IndexerSyncState,
    last_error: Option<String>,
    indexed_block_id: Option<BlockId>,
    stall_reason: Option<StallReason>,        // set while Stalled
}

/// A client decodes a state it does not know, from a newer server, as `Unknown`.
enum IndexerSyncState { Starting, Syncing, CaughtUp, Error, Stalled }

/// The first block that broke the L2 chain.
struct StallReason {
    block_id: Option<u64>,            // None for a deserialize failure
    block_hash: Option<HashType>,
    prev_block_hash: Option<HashType>,
    l1_slot: u64,
    error: BlockIngestError,
    first_seen: Option<Timestamp>,    // the breaking block's L2 timestamp; None for a deserialize failure
    orphans_since: u64,               // later non-chaining blocks seen while parked
}
```

`BlockIngestError` names the failed criterion: `Deserialize`, `UnexpectedBlockId`, `BrokenChainLink`, `HashMismatch`, `EmptyBlock`, `InvalidClockTransaction`, `InvalidFeeTransaction`, `InvalidRewardTarget`, `MisplacedSystemUpgraderTransaction`, `MissedSystemUpgrade`, `InvalidFeeClass`, `MissingFeeDeclaration`, `GasCapExceeded`, `RestrictedAccountModification`, `NonPublicGenesisTransaction`, `ReceiptMismatch`, `UnfinalizedRelease`, `StateTransition`, or `UndecodableSystemRegistry` (see [Block acceptance criteria](#block-acceptance-criteria)). `UndecodableSystemRegistry` is the node's own fault, not the block's: its state's system upgrader registry does not decode. `UnfinalizedRelease` comes only from the sequencer's own check; the indexer never reports it.
