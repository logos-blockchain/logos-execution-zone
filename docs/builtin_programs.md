# Built-in programs

LEZ registers the following built-in programs at genesis. The system upgrader lives at the reserved address `SYSTEM_UPGRADER_ACCOUNT_ID` (see [`lee-specs.md`](../lee-specs.md#lee-basic-types-and-constants)) and is immutable. The others are system programs: each lives at a name-derived address, `from_system_program_name(name)` (see [`lee-specs.md`](../lee-specs.md#account-id)), so its address does not change when the system upgrader replaces its code.

- System upgrader (at `SYSTEM_UPGRADER_ACCOUNT_ID`)
- Clock (`clock`)
- Fee (`fee`)
- Bridge (`bridge`)
- Sequencer stake (`sequencer_stake`)

Native balance transfers and program deployment are not LEZ programs: they are LEE's native built-ins, the native token program and the program loader (see [`lee-specs.md`](../lee-specs.md#built-in-programs)).

## System upgrader program

Upgrades and installs LEZ's system programs, each change approved by a threshold of the sequencer committee (see [`lez-specs.md`](../lez-specs.md#system-upgrades)). It lives at the reserved address `SYSTEM_UPGRADER_ACCOUNT_ID` and is seeded immutable. Every message is sent at the top level to the registry actor, and the program refuses any other receiver or sender. Its transactions are unsigned and fee-exempt; only the block producer includes them, at most one per block, directly before the fee invocation.

```rust
const APPROVAL_DOMAIN: [u8; 32] = *b"/LEZ/v0.3/SystemApproval/0000000";
const REGISTRY_SEED: [u8; 32] = *b"/LEZ/v0.3/SystemRegistry/0000000";
const STAGING_PREFIX: [u8; 32] = *b"/LEZ/v0.3/SystemStaging/00000000";

/// A public PDA of the system upgrader holding the `Registry` in its actor state.
fn registry_account_id() -> AccountId {
    AccountId::for_public_pda(&SYSTEM_UPGRADER_ACCOUNT_ID, &PdaSeed::new(REGISTRY_SEED))
}

/// A public PDA of the system upgrader, one per scheduled upgrade, where `Schedule` has the
/// program loader validate the upgrade's code into a staging header.
fn staging_seed(name: &SystemProgramName, upgrade: &ScheduledUpgrade) -> PdaSeed {
    PdaSeed::new(SHA256(
        STAGING_PREFIX || name || upgrade.first_segment || borsh(upgrade.image_id) || upgrade.activation_height_le
    ))
}

/// Every upgradable system program, by name, with its pending upgrade, if any.
struct Registry {
    programs: BTreeMap<SystemProgramName, Option<ScheduledUpgrade>>,
}

struct ScheduledUpgrade {
    first_segment: AccountId,
    image_id: ProgramId,          // what the chain at first_segment computes to
    immutable: bool,              // whether Apply leaves the header immutable
    activation_height: BlockId,
}

/// What the committee approves.
enum Proposal {
    Schedule { name: SystemProgramName, first_segment: AccountId, image_id: ProgramId, immutable: bool, activation_height: BlockId },
    Cancel { name: SystemProgramName, first_segment: AccountId, activation_height: BlockId },
    Install { name: SystemProgramName, first_segment: AccountId, image_id: ProgramId, immutable: bool },
}

enum Message {
    Schedule { name: SystemProgramName, first_segment: AccountId, image_id: ProgramId, immutable: bool, activation_height: BlockId, approvals: List<CommitteeApproval> },
    Apply { name: SystemProgramName, activation_height: BlockId },
    Cancel { name: SystemProgramName, first_segment: AccountId, activation_height: BlockId, approvals: List<CommitteeApproval> },
    Install { name: SystemProgramName, first_segment: AccountId, image_id: ProgramId, immutable: bool, approvals: List<CommitteeApproval> },
}
```

Genesis seeds the registry with `clock`, `fee`, `bridge` and `sequencer_stake`, none with an upgrade pending. A message carrying approvals has them checked by sending `VerifyApprovals { domain: APPROVAL_DOMAIN, payload: borsh(proposal), approvals }` to the sequencer stake config (see [Sequencer stake program](#sequencer-stake-program)), which also bounds the transaction to the approvals' earliest `valid_until`. Program loader messages to `name`'s header are authorized by its PDA seed under the system upgrader (see [`lee-specs.md`](../lee-specs.md#account-id)).

**Messages:**

- `Schedule` — `name` must be registered with no upgrade pending, and no other upgrade may be scheduled at `activation_height`. Records the upgrade as pending; valid only before `activation_height`. It also has the program loader check that `name`'s header is mutable (`AssertMutable`) and validate the chain at `first_segment` into the staging header (`CreateHeaderOf`), which fails unless the chain computes to `image_id`, so the later `Apply` cannot fail.
- `Apply` — valid only in block `activation_height`, and only for `name`'s pending upgrade at that height, which it clears. Repoints `name`'s header to `first_segment` (`UpdateHeader`), leaving it immutable if the upgrade says so. It carries no approvals: the `Schedule` was approved.
- `Cancel` — clears `name`'s pending upgrade if it has exactly this `first_segment` and `activation_height`; valid only before `activation_height`.
- `Install` — `name` must not be registered. Registers it with no upgrade pending and creates its header at `from_system_program_name(name)` from the chain at `first_segment` (`CreateHeaderOf`), which fails unless the chain computes to `image_id`.

## Clock program

Keeps the current block ID and timestamp in a single system account, the clock account, and answers reads of them.

```rust
const CLOCK_PROGRAM_ACCOUNT_ID: AccountId = AccountId::new(*b"/LEZ/ClockProgramAccount/0000000");

struct ClockAccountData {
    block_id: u64,
    timestamp: Timestamp,
}

enum Message {
    Tick { timestamp: Timestamp, block_id: u64 },
    ReadBlockId { granularity: u64 },
    ReadTimestamp { granularity: Timestamp },
}

enum Reply {
    BlockId(u64),
    Timestamp(Timestamp),
}
```

The clock account is created at genesis with `(block_id: 0, timestamp: 0)` in its clock program actor state. Messages are addressed to the clock actor, and the program refuses any other receiver.

**Messages:**

- `Tick { timestamp, block_id }` — the clock invocation, the last transaction of every block (see [`lez-specs.md`](../lez-specs.md#clock-transaction)). Requires `block_id` to be exactly one more than the stored one, then stores both values. The program does not check who sends it: a user transaction that ticks the clock modifies the clock account, which the restricted-account guard refuses (see [`lez-specs.md`](../lez-specs.md#system-accounts)).
- `ReadBlockId { granularity }`, `ReadTimestamp { granularity }` — sends the sender `Reply::BlockId` or `Reply::Timestamp` as a sync message: the stored value rounded down to a multiple of `granularity`, which must be at least 1. If the sender lent a grant over itself with the read, the reply returns it. The clock is unchanged. Only an actor can read: a read sent as a transaction's root has no sender and fails.

Because the clock is ticked last, every other transaction in a block reads the previous block's values. A privacy-preserving transaction that reads the clock stays valid only while the rounded value is the one it read, so a fine granularity makes it expire quickly.

## Fee program

Runs LEZ's fee market (see [`lez-specs.md`](../lez-specs.md#fees)). It owns three system accounts, all public PDAs of the fee program: the **fee state** (base fees, payout window, carry, height, and the pending distribution), the **escrow** (whose native balance is the payout escrow), and the **inbox** (the per-block collection point: it accumulates each charged transaction's fee and is emptied by the block's fee invocation). The fee state holds the program's actor state; the escrow and inbox hold only native balances, which the program moves under their PDA seeds. Messages are addressed to the fee state actor, and the program refuses any other receiver. It accepts only top-level messages, apart from the native token program's reply to its inbox read. User transactions invoking it are rejected at admission (see [`lez-specs.md`](../lez-specs.md#transaction-submission)).

```rust
const FEE_STATE_SEED:  [u8; 32] = *b"/LEZ/v0.3/FeeSeed/State/0000000/";
const FEE_ESCROW_SEED: [u8; 32] = *b"/LEZ/v0.3/FeeSeed/Escrow/000000/";
const FEE_INBOX_SEED:  [u8; 32] = *b"/LEZ/v0.3/FeeSeed/Inbox/0000000/";

fn compute_fee_state_account_id(fee_account_id: AccountId) -> AccountId {
    AccountId::for_public_pda(&fee_account_id, &PdaSeed::new(FEE_STATE_SEED))
}
// Escrow and inbox are derived the same way from their seeds.

struct BlockFeeSummary {
    gas_used_exec: Gas,
    gas_used_stor: Gas,
    revenue_base: Balance,
    revenue_tip: Balance,
}

enum Message {
    Distribute { summary: BlockFeeSummary, payout: Balance, producer: AccountId },
    Refund { amount: Balance, payer: AccountId },
}
```

**Messages:**

- `Distribute { summary, payout, producer }` — the fee invocation, the forced second-to-last transaction of every block. Refuses a summary whose gas totals exceed `MAX_GAS_EXEC` or `MAX_GAS_STOR`, applies the summary to the fee state (updating both base fees), and requires `payout` to equal the payout that update returns. It records the distribution as `pending` and reads the inbox's native balance with a sync `ReadState`. On the reply it checks that the inbox holds exactly the summary's base revenue plus tips, clears `pending`, and transfers base revenue from the inbox to escrow, tips from the inbox to `producer`, and `payout` from escrow to `producer`, in that order, skipping any zero amount. Whether `producer` is credited at once or through its recovery binding is set by the fee invocation (see [`lez-specs.md`](../lez-specs.md#block-tail-distribution)).
- `Refund { amount, payer }` — transfers `amount` from the inbox to `payer`: the unspent part of a declared fee's reserve, or a private payer's surplus (see [`lez-specs.md`](../lez-specs.md#fees)). Issued by the fee settlement, never by a user. A public payer's balance is declared and credited at once; a private payer's `Credit` is published to its bound address.

## Bridge program

Moves native tokens from Bedrock (L1) into LEZ. The **bridge account** is a public PDA of the bridge program that holds the whole unissued supply (`u128::MAX` at genesis). Genesis allocations and L1 deposits are both `Deposit`s that draw on it. Each deposit also has a **deposit-receipt** PDA, derived from its L1 op id, whose bridge program actor state marks the deposit as minted. The program accepts only top-level messages.

```rust
const BRIDGE_SEED_DOMAIN_SEPARATOR: [u8; 32] = *b"/LEZ/v0.3/BridgeSeed/0000000000/";
const DEPOSIT_RECEIPT_SEED_DOMAIN: [u8; 32] = *b"/LEZ/v0.3/BridgeDepositReceipt/0";

fn compute_bridge_account_id(bridge_program_account_id: AccountId) -> AccountId {
    AccountId::for_public_pda(&bridge_program_account_id, &PdaSeed::new(BRIDGE_SEED_DOMAIN_SEPARATOR))
}

fn deposit_receipt_account_id(bridge_program_account_id: AccountId, l1_deposit_op_id: [u8; 32]) -> AccountId {
    let mut bytes = [0_u8; 64];
    bytes[..32].copy_from_slice(&DEPOSIT_RECEIPT_SEED_DOMAIN);
    bytes[32..].copy_from_slice(&l1_deposit_op_id);
    AccountId::for_public_pda(&bridge_program_account_id, &PdaSeed::new(sha256(bytes)))
}

enum Message {
    Deposit { l1_deposit_op_id: [u8; 32], recipient_id: AccountId, amount: u64 },
    Withdraw { amount: u64, bedrock_account_pk: [u8; 32] },
}
```

**Messages:**

- `Deposit { l1_deposit_op_id, recipient_id, amount }` — sent to the deposit-receipt actor for `l1_deposit_op_id`; the program refuses any other receiver. Refused if the receipt is already written; otherwise writes it (one marker byte) and transfers `amount` from the bridge account to `recipient_id`, so each op id mints once. The recipient's `Credit` executes at once when the transaction declares the recipient's balance, and is published to it otherwise (a private genesis allocation). Emits a `bridge::Deposit` event. Injected by the sequencer for L1 deposits (see [`lez-specs.md`](../lez-specs.md#bridge-deposits)), and at genesis with synthetic op ids.
- `Withdraw { amount, bedrock_account_pk }` — **currently disabled**: the message is defined, but the program refuses it.

## Sequencer stake program

Tracks the stakes behind the channel's sequencer committee, the channel parameters, and the committee's approvals. A sequencer's **ownership account** (an ordinary account it controls) backs one Bedrock sequencer key and holds a `StakeRecord` in its actor state for this program; the staked balance sits in a **stake funds** PDA derived from the ownership account. The **config** PDA holds the channel parameters, the channel id and genesis salt, every key's standing, and the standing params votes. A public transaction whose root call is to this program is fee-exempt; a privacy-preserving one is charged.

```rust
const SEQUENCER_STAKE_CONFIG_SEED_DOMAIN: [u8; 32] = *b"/LEZ/v0.3/MinSequencerStake/0000";
const SLASH_SINK_SEED_DOMAIN: [u8; 32] = *b"/LEZ/v0.3/SlashedStakeSink/00000";
const SLASH_APPROVAL_DOMAIN: [u8; 32] = *b"/LEZ/v0.3/SlashApproval/NonBlock";
const MIN_POSTING_TIMEOUT: u32 = 10;
const MIN_MAX_BLOCK_SIZE: u64 = 4 * 1024;
const MAX_MAX_BLOCK_SIZE: u64 = 1_835_008;

fn sequencer_stake_config_account_id(program_id: AccountId) -> AccountId {
    AccountId::for_public_pda(&program_id, &PdaSeed::new(SEQUENCER_STAKE_CONFIG_SEED_DOMAIN))
}

fn stake_funds_account_id(program_id: AccountId, ownership_id: &AccountId) -> AccountId {
    AccountId::for_public_pda(&program_id, &PdaSeed::new(ownership_id.to_bytes()))
}

fn slash_sink_account_id(program_id: AccountId) -> AccountId {
    AccountId::for_public_pda(&program_id, &PdaSeed::new(SLASH_SINK_SEED_DOMAIN))
}

/// A valid Ed25519 public key of large order: the Bedrock sequencer identity a stake backs.
struct SequencerKey([u8; 32]);

struct SlashApproval {
    signer: SequencerKey,
    signature: List<u8>,   // Ed25519, over slash_approval_message
}

struct CommitteeApproval {
    signer: SequencerKey,
    valid_until: BlockId,
    signature: List<u8>,   // Ed25519, over committee_approval_message
}

struct ChannelParams {
    minimum_sequencer_stake: Balance,
    posting_timeframe: u32,   // slots per turn
    posting_timeout: u32,     // idle slots before a turn passes on
    max_block_size: u64,      // largest block a sequencer builds, in Borsh bytes
    finality_depth: u64,      // L1 blocks on top of the config removing a key before its whole stake can be released
}

struct SequencerStakeConfig {
    channel_params: Option<ChannelParams>,
    channel_id: Option<[u8; 32]>,
    salt: [u8; 32],
    entries: BTreeMap<SequencerKey, SequencerEntry>,
    params_votes: BTreeMap<SequencerKey, ChannelParams>,
}

struct SequencerEntry {
    account_id: AccountId,          // the ownership account
    total_staked: Balance,
    pending_unstake: Option<PendingUnstake>,
}

struct PendingUnstake {
    amount: Balance,
    destination: AccountId,
}

/// Stored in the ownership account's actor state for this program.
struct StakeRecord {
    sequencer_key: SequencerKey,
}
```

A key's *net stake* is its `total_staked` less its pending unstake. A key is an accredited committee member while its net stake is at least `minimum_sequencer_stake`. With `n` accredited members, approvals need `max(2, ⌈2n/3⌉)` signers and a params change `max(1, ⌈2n/3⌉)` votes.

`Stake`, `UnstakeRequest`, `VoteChannelParams` and `WithdrawChannelParamsVote` go to the ownership actor, top-level only, and the ownership account must sign. The program then sends a bookkeeping message (`RecordStake`, `TrackUnstakeRequest`, `RecordChannelParamsVote`, `DropChannelParamsVote`) from the ownership actor to the config, which accepts it only from this program. `InitChannelParams`, `FinalizeUnstake` and `Slash` go to the config, top-level only. `VerifyApprovals` goes to the config from any sender.

**Messages:**

- `InitChannelParams { params, channel_id, salt }` — sets the channel parameters, channel id and genesis salt once, at genesis; refused once they are set. `params` must satisfy `MIN_POSTING_TIMEOUT ≤ posting_timeout ≤ posting_timeframe`, `minimum_sequencer_stake > 0`, `finality_depth > 0` and `MIN_MAX_BLOCK_SIZE ≤ max_block_size ≤ MAX_MAX_BLOCK_SIZE`.
- `Stake { sequencer_key, amount, has_record, funding }` — `has_record` must say whether the ownership account already holds a stake record, which remains after a full exit; if it does, the record must name the same key. The program writes the record, records the stake in the config, and moves `amount` from `funding`'s native balance into the stake funds PDA, which needs `funding` to sign too. `amount` must be at least `minimum_sequencer_stake`, for a first stake and for every top-up. A top-up requires the config entry to name the same ownership account and to have no unstake pending; one key has one ownership account.
- `UnstakeRequest { sequencer_key, amount, destination }` — the ownership account's record must name the key. Records a request in the key's config entry to release `amount` to `destination`; no balance moves yet. Only one request may be pending per key, and it must be covered by the net stake and leave it at zero or at least `minimum_sequencer_stake`.
- `FinalizeUnstake { sequencer_key }` — unsigned and permissionless. Takes the key's pending request, lowers `total_staked` by its amount, removes the key's entry and vote if nothing is left, and transfers the amount from the stake funds PDA to the request's destination. Nodes hold back a full release until the config removing the key is `finality_depth` L1 blocks deep (see [`lez-specs.md`](../lez-specs.md#block-acceptance-criteria)). The sequencer submits these automatically.
- `Slash { sequencer_key, inscription, approvals }` — authorized only by `approvals`: signatures over the slash approval message (see [`lez-specs.md`](../lez-specs.md#slash-approvals)) from distinct keys the config accredits, at least the approval threshold, each verified strictly. Burns the key's whole stake, pending unstake included, into the sink PDA, and removes its entry and vote. With fewer than three accredited members the threshold cannot be met without the offender, so no slash is possible. The offence itself is not checked.
- `VerifyApprovals { domain, payload, approvals }` — changes nothing. Asserts that `approvals` of `payload` meet the same rules and threshold as a slash, each signed over the committee approval message (see [`lez-specs.md`](../lez-specs.md#committee-approvals)), and bounds the transaction to blocks up to the earliest `valid_until`. `domain` may not be `SLASH_APPROVAL_DOMAIN`. The system upgrader sends it to authorize its changes.
- `VoteChannelParams { sequencer_key, params }` — only an accredited key may vote. Sets the key's standing vote to `params`, which must be valid, differ from the params in force, and keep `finality_depth`. Once the vote threshold of accredited keys vote for the same params, they replace the params in force in that transaction and every vote is cleared; a change that would leave no key accredited is refused.
- `WithdrawChannelParamsVote { sequencer_key }` — drops the key's standing vote, if it has one.
