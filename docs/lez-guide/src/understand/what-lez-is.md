# What LEZ is

The Logos Execution Zone is a privacy-agnostic programmable chain where a program is by default oblivious to the privacy setting of an account it deals with.

## The unusual part

On most chains, privacy belongs to a particular application built for it (a mixer, a shielded pool, a dedicated private token), and other applications reach it only through that one.

On LEZ, privacy is normally a property of the account and the transaction, not of the program. A program is a RISC Zero guest binary that receives a message, sees its own state on one account, and returns a new state and the messages it sends. The same compiled binary runs on the sequencer when the account is public, and inside the owner's own prover when the account is private.

One program can serve both: a token that works for public balances may work for private ones, and a multisig with public members may work with hidden ones. The [catalog](../catalog/index.md) explores that property, including where it runs out.

## What it costs

Private execution happens on your machine, and proving a transaction takes minutes rather than seconds, depending on the machine and how many handlers run. A private transaction also pays a fee: from a reserve proven inside it, or through a declaration by one of its public signers ([Private fees](../build/transactions.md#private-fees)).

Private state is also yours to find. The chain stores a commitment and an encrypted note, not your plaintext, so the wallet shows a private account from its own record, which it updates when a transaction the wallet CLI sent is included or when it scans the chain for notes it can decrypt, and which may be stale until then ([Reading the chain](../use/reading-the-chain.md#a-private-account)).

Privacy also limits what anyone can do with private accounts they do not own. A program cannot read a private account whose owner is not building the transaction. A public program cannot react to private state unless the private side chooses to tell it. [What you cannot do privately](../privacy/limits.md) is the full list.

## Where it sits

LEZ is a zone on the Logos blockchain, which describes itself as "a privacy-preserving, censorship-resistant blockchain for decentralized network states".

A zone is a channel on that chain. The LEZ sequencer produces zone blocks and inscribes them into its channel. Deposits cross through the same channel. Withdrawals are disabled in this version: the bridge program rejects them. A zone block is final once the L1 channel message carrying it is immutable; until then the L1 can settle on another lineage, and an included transaction can leave the chain and come back in a later block, or not ([Finality](../integrate/finality.md#what-final-means-today)).

The sequencer is a committee of staked keys, which on a local devnet is a single key. A key whose stake in the stake program reaches the channel's minimum is a member, and members take turns inscribing blocks ([Sequencer stake](../build/system-programs.md#sequencer-stake)). Every node re-executes final blocks, and a sequencer reports the signer of one that fails through the producer's fault ([Finality](../integrate/finality.md#what-final-means-today)). A `Slash` approved by two thirds of the committee, never fewer than two, burns a key's whole stake; the stake program checks only the approvals, not the offence (`slash_approval_threshold`, `lez/programs/sequencer_stake/core/src/lib.rs`). Members gossip transactions to each other to save time, and pass slash and upgrade approvals the same way. A node that loses gossip keeps following and producing blocks from the L1 alone, but cannot gather other members' slash approvals ([Running a node](../integrate/running-a-node.md#watching-it)).

LEE, the Logos Execution Environment, is the state machine, the program interface and the privacy circuit: the part that decides what a program is and what a proof must show. LEZ is the zone built on it: the sequencer, the wallet, the indexer, and most of the builtin programs. Three builtins sit in LEE instead, because the engine itself needs them: the native token (`lee/state_machine/core/src/native_token.rs`), the program loader (`lee/program_loader`), and the signature program, which has no handler and holds a commitment to each account's signing key (`lee/state_machine/core/src/signing_key.rs`). Program authors work almost entirely with LEE types, from the `lee_core` crate.

Proofs are generated with RISC Zero. A deployed program is a RISC-V binary for the zkVM: its image id is a hash of its bytecode, and it is addressed by the account it is deployed at. Builtin programs sit at addresses the protocol fixes, and some, such as the native token and the program loader, run as engine code with no image id ([Account ids](../build/actors.md#account-ids)).

## What this guide will not tell you

Where this guide and the code disagree, the code is right; Part VII names the source files so you can check.

It does not cover the L1's validators, staking or economics.

## Where to go

[The model in one page](the-model-in-one-page.md) is next. [The introduction](../introduction.md) routes you by what you came for: the wallet, a program, or a client.
