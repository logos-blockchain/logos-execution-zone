# The LEZ guide

The Logos Execution Zone is a programmable chain with two kinds of account, public and private, that programs treat identically: privacy is a property of the transaction, not of the program ([What LEZ is](understand/what-lez-is.md#the-unusual-part)).

> Which version this describes. This guide documents the actor program interface, which `v0.4.1` and the live testnet run. The `v0.3.x` releases ran the earlier plan/apply interface, and two legacy deployments run an older one still. Parts III to V and VII describe actors, and so does everything elsewhere about messages, the mailbox and `wallet pending`, none of which plan/apply has. Read [Which interface you are writing for](understand/which-interface.md) first: it tells you whether the rest of this guide is about the chain you are building on.

| Part | For | What it gives you |
|---|---|---|
| [I. Understand LEZ](understand/what-lez-is.md) | everyone | what this is and whether it fits your problem |
| [II. Use LEZ](use/wallet-setup.md) | end users | the wallet: accounts, transfers, reading state, collecting messages |
| [III. Build on LEZ](build/quickstart.md) | program authors | from an empty shell to a deployed program, then the full programming model |
| [IV. Privacy and patterns](privacy/what-leaks.md) | program authors | what a private transaction reveals, what cannot be done privately, and the patterns designs are built from |
| [V. The catalog](catalog/index.md) | program authors | worked designs, and which public and private combinations each one supports |
| [VI. Integrate with LEZ](integrate/reading-state.md) | client and service developers | the RPC surface, the wallet library, events, finality, running a node |
| [VII. Reference and internals](reference/api.md) | anyone checking a fact | the guest API, every derivation and constant, and how the engine and circuit work |

If you have never seen LEZ, read Part I in order. If you are here to write a program, [the quickstart](build/quickstart.md) gets something running in about half an hour and Part III explains it afterwards. If you are checking a fact, Part VII has the tables.

## Read this before designing anything

The [privacy chapters](privacy/what-leaks.md) say what a private transaction publishes and what cannot be done privately at all. Several of those limits are structural and shape every design in the catalog. Designs that ignore them fail in ways testing does not reveal, because the failure is a leak rather than a crash.

## Conventions

LEE and LEZ are defined in [What LEZ is](understand/what-lez-is.md#where-it-sits), and an actor (an account and a program) in [The model in one page](understand/the-model-in-one-page.md).

Code in Parts I to III and VII is taken from the repository or matches it. Code in the catalog is illustrative: it follows the real API but has not been built or tested. Treat it as a design sketch.

Repository paths are relative to the root of `logos-blockchain/logos-execution-zone`. Code in another repository is written as `<org>/<repo>: <path>`.

Amounts are `u128` unless a program says otherwise. Timestamps are Unix milliseconds. Block ids start at 1.

## Where this guide came from

It unifies two earlier books; [Sources](reference/sources.md#where-this-guide-came-from) says which.
