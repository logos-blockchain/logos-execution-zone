# What LEZ is

The Logos Execution Zone is a programmable chain where an account can be public or private, and a program is not told which.

## The unusual part

On most chains, privacy is a feature of a particular application: a mixer, a shielded pool, a dedicated private token. The application is built for it, and other applications reach it only through that application.

On LEZ, privacy is normally a property of the account and the transaction, not of the program. A program is a RISC Zero guest binary that receives a message, sees its own state on one account, and returns a new state and the messages it sends. The same compiled binary runs on the sequencer when the account is public, and inside the owner's own prover when the account is private.

You write one program and it can serve both. A token that works for public balances may work for private ones. A multisig whose members are public may work with members who are hidden. The [catalog](../catalog/index.md) explores that property, including where it runs out.

## What it costs

Private execution happens on your machine. Proving a transaction takes minutes rather than seconds, depending on the machine and how many handlers run. You pay for privacy in latency, and a private transaction also pays a fee: from a reserve proven inside it, or through a declaration by one of its public signers ([Private fees](../build/transactions.md#private-fees)).

Private state is also yours to find. The chain stores a commitment and an encrypted note rather than your plaintext data, so a private account reads as uninitialized until the wallet has scanned the chain for notes it can decrypt ([Reading the chain](../use/reading-the-chain.md#a-private-account)).

Privacy restricts how anyone may interact with private accounts they do not own. A program cannot read a private account whose owner is not building the transaction. A public program cannot react to private state unless the private side chooses to tell it. [What you cannot do privately](../privacy/limits.md) is the full list.

## Where it sits

LEZ is a zone on the Logos blockchain, which describes itself as "a privacy-preserving, censorship-resistant blockchain for decentralized network states".

A zone is a channel on that chain. The LEZ sequencer produces zone blocks and inscribes them into its channel. Deposits cross through the same channel. Withdrawals are disabled in this version: the bridge program rejects them. [Finality](../integrate/finality.md) says when a zone block becomes final.

Two names appear throughout. LEE, the Logos Execution Environment, is the state machine, the program interface and the privacy circuit: the part that decides what a program is and what a proof must show. LEZ is the zone built on it: the sequencer, the wallet, the indexer, and most of the builtin programs. Three builtins sit in LEE instead, because the engine itself needs them: the native token (`lee/state_machine/core/src/native_token.rs`), the program loader (`lee/program_loader`), and the signature program, which has no handler and holds a commitment to each account's signing key (`lee/state_machine/core/src/signing_key.rs`). Program authors work almost entirely with LEE types, from the `lee_core` crate.

Proofs are generated with RISC Zero. A deployed program is a RISC-V binary for the zkVM: its image id is a hash of its bytecode, and it is addressed by the account it is deployed at. Builtin programs sit at addresses the protocol fixes, and some have no image id at all, such as the native token and the program loader, which run as engine code ([Account ids](../build/actors.md#account-ids)).

## What this guide will not tell you

Where this guide and the code disagree, the code is right; Part VII names the source files so you can check.

It does not cover running validators, staking or the economics of the L1.

## Where to go

[The model in one page](the-model-in-one-page.md) is next. [The introduction](../introduction.md) routes you by what you came for: the wallet, a program, or a client.
