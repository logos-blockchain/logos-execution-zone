# Which interface you are writing for

LEZ has had three program interfaces, and the one you need depends on which version you are building against. Get this wrong and nothing in Part III will compile.

| You are building against | Interface | This guide |
|---|---|---|
| `v0.4.1`, the latest release, and `testnet.lez.logos.co`, which runs it | actors | the whole guide applies |
| `v0.3.0` through `v0.3.2` | plan/apply | Parts I, II and VI apply in outline only: messages, the mailbox and `wallet pending` do not exist there. Parts III to V and VII describe actors, so use the plan/apply book instead |
| `v0.2.5-rc3` and earlier | whole accounts | Parts I, II and VI apply in outline only. Neither Part III nor the plan/apply book matches |
| the legacy testnet and classic devnet, off the `v0.2.4` line | whole accounts | same |

The actor interface is what `v0.4.1` and the live testnet run, so this guide describes the released product rather than what is coming. plan/apply was the `v0.3.x` line, and the book for it is kept because those releases are still out there, not because anything current runs them.

Everything released before that ran a third and older interface: one entrypoint, a `ProgramInput` carrying each account in full as `pre_states`, and an output carrying whole account post-states back. There were no shards, no effects and no separate `apply`. A program received the accounts it was given, balance and data included, and returned them changed.

Two deployments still serve that oldest interface, alongside the current testnet. Which tag each network runs is pinned in the infrastructure repository, not here, so check there before trusting any of this.

One thing the actor line removed outright: cross-zone messaging. Earlier versions shipped inbox and outbox programs for messages between zones, and `v0.4.1` does not.

The deployed programs follow the oldest line, not the releases. The token, AMM, stablecoin, TWAP-oracle and mint-authority programs in `logos-blockchain/lez-programs` pin `lee_core` at tag `v0.2.5-rc2` and use `ChainedCall` and `lee_core::account::Data`. `Data` does not exist after `v0.2.5`, and neither exists in the actor interface. Its deployment record lists token, AMM, TWAP oracle and mint authority on the legacy testnet. They are neither actor programs nor plan/apply programs.

## What actually differs

A plan/apply program was two entrypoints. `plan` saw the account selectors, whether each was authorized, and the instruction, and emitted effects, which were small proposals each aimed at one shard, plus chained calls to other programs. `apply` then ran once per effect with that one shard's current bytes, and either rewrote it or only checked it.

An actor program is one handler. It receives one message, sees one actor's state, and returns a new state plus the messages it wants sent. There are no effects and no separate apply, because the handler writes its own state directly.

| plan/apply | actors |
|---|---|
| `plan` and `apply` entrypoints | one handler |
| `run_program(plan, apply)` | `actor_entrypoint!(handle_message)` |
| `Effect` aimed at a shard | the handler writes its own state |
| shard | actor state |
| `ProgramShardSelector` | `Actor` |
| `PlanInput` / `ApplyInput` | `ReceiveInput` |
| chained call | `SyncMessage` |
| no counterpart | `AsyncMessage`, and the mailbox |
| `MAX_NUMBER_CHAINED_CALLS` of 10 | no depth cap |
| per-shard `DATA_MAX_LENGTH` of 100 KiB | no cap on actor state size |
| one call lists several accounts and emits an effect on each | one actor per run; other accounts are reached by message |
| the caller passes values that depend on state, and `apply` checks them (the book's channel `Redeem` takes the amount due) | the handler reads its state and computes them |
| the calling program's id, and an authorized flag per account | the sending `Actor`, account and program, at a blinded address if private |
| pseudonyms, membership and single use built per program: hashed secrets in public state, Merkle paths, receipt accounts | blinded addresses, seats, and the actor's own state |
| paying a private account creates a new account under its key, one per payment, in a proven transaction | a credit stored for the recipient's one long-lived account |
| received funds need no second step | the recipient collects a stored message in its own private transaction |
| `plan` reads another program's state directly | a handler asks and waits for the reply |
| a private transaction reads no public state, so it stays valid while that state changes | still true for a message to public; a reply from public is fixed at proving time |
| three clock accounts, `/LEZ/ClockProgramAccount/0000001`, `0000010` and `0000050` | one, `0000000`, read at a granularity the reader chooses |
| 32-byte `identifier` in private account ids | removed: one key pair, one regular private account |
| deterministic init nullifier `H(account_id)` | keyed by `nsk` |
| view tag published per note | removed |

## Why it changed

The short version is that plan/apply could not express a program paying someone who was offline.

Under plan/apply a program affected another account by proposing an effect, and every effect in a transaction had to be applied within it. A private account can only be advanced by its owner's proof, so a program could not pay a private recipient at all unless that recipient was party to the transaction. The actor model adds the async message and the mailbox: a payment to a stranger's private account is stored on chain and collected later, by its owner, in their own transaction.

The last three rows of the table are worth noticing on their own. The actor model also closed three correlation channels that plan/apply had: the view tag that was key-derived on an init note, the deterministic initialization nullifier, and the identifier that let one key pair hold many distinct private accounts. None of those were the motivation, and all three are real privacy improvements.

## If you are on plan/apply

The full manual for it is preserved at `docs/program-development-book/`, written against pull request 912 (merged as `e80e9fb96`). It documents the interface `v0.3.0` through `v0.3.2` run, which no live network does any more, so read it as history unless you are pinned to one of those. Neither book documents the whole-account interface that the legacy deployments still serve.

Use the table above when reading older material. Designs, issues and review discussions from before the change are still mostly correct in their reasoning even where the mechanism has a different name.
