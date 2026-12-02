# Introduction

The Logos Execution Zone (LEZ) is a programmable chain with two kinds of accounts, public and private, that programs treat identically. A program is a RISC Zero guest binary. It never learns whether the accounts it is given are public or private. The same bytecode runs on the sequencer for a public transaction and inside the user's prover for a private one. Privacy is a property of the transaction, not of the program.

This book is the developer manual for that programming model: the two-entrypoint `plan` / `apply` model ([Plan and apply](foundations/plan-apply.md)) as tag `v0.3.1` ships it. Every source citation refers to that tag, except for the token, ATA and AMM programs and the pre-912 validation code that [The input echo](foundations/echo.md) cites ([Sources](reference/sources.md)).

> Transactional actors replaced plan/apply in `v0.4.x`, and the live testnet runs `v0.4.1`; their manual is `docs/lez-guide/`. This book covers `v0.3.0` through `v0.3.2`. A box marked With actors says what changes for a design under the new model.

## What this book is

Part I covers the primitives a program author uses: accounts and shards, the plan/apply contract, authorization and program-derived accounts, public and private transactions, keys and notes, program identity, the system programs, and the toolchain. Part II lists what a private transaction publishes and what cannot be done privately; several of those limits are structural, so read it before designing anything. Parts III and IV turn the primitives into a pattern language and then into catalog designs, including ideas that do not work and why.

## How to read it

If you have never written an LEZ program, read Part I in order, then Part II, then skim Part III and jump to whichever catalog entry is closest to what you want to build.

If you already know the model and want ideas, start at [How to read the catalog](catalog/index.md), which describes the shape of an entry.

If you are checking a fact, the reference chapters at the end list the guest API, the account-id derivations, and the protocol constants with their source locations.

## Conventions

- "LEE" is the Logos Execution Environment: the state machine, the program interface and the privacy circuit. "LEZ" is the zone built on it: the sequencer, the wallet, the builtin programs. Program authors mostly deal with LEE types from the `lee_core` crate.
- Code in Part I and Part V is taken from, or matches, the repository. Code in Part IV is an untested design sketch ([How to read the catalog](catalog/index.md)).
- "Shard" means the slice of an account's data owned by one program. A program can write only its own shards ([The ownership rule](foundations/accounts.md#the-ownership-rule)).
- Amounts are `u128` unless a program says otherwise. Timestamps are Unix milliseconds. Block ids start at 1.
- File paths are relative to the repository root.

## The one-paragraph model

An account is a nonce plus a map from program account ids to byte strings (shards) ([The account](foundations/accounts.md#the-account)). A transaction names a program, a list of `(account, shard)` selectors and instruction bytes. The program's `plan` entrypoint sees only the selectors, whether each account is authorized, and the instruction; it emits effects (small proposals aimed at one shard each) and chained calls to other programs. Its `apply` entrypoint is then run once per effect with that one shard's current bytes and either rewrites the shard, if the shard belongs to the program, or only checks it. A public transaction runs all of this on the sequencer. A private transaction runs all of it on the user's machine inside a proof, except that effects aimed at public accounts are carried in the clear and applied by the sequencer at settlement. That deferral is the source of the limits in Part II.
