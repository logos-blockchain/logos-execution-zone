# The LEZ guide

The Logos Execution Zone is a programmable chain with two kinds of account, public and private. A program is not told which kind it was given, so privacy is normally a property of the account and the transaction rather than of the program ([What LEZ is](understand/what-lez-is.md#the-unusual-part)).

This guide describes the `v0.4.x` releases, which the live testnet runs.

| Part | For | What it gives you |
|---|---|---|
| [I. Understand LEZ](understand/what-lez-is.md) | everyone | what this is and whether it fits your problem |
| [II. Use LEZ](use/wallet-setup.md) | end users | the wallet: accounts, transfers, reading state, collecting messages |
| [III. Build on LEZ](build/quickstart.md) | program authors | from an empty shell to a deployed program, then the full programming model |
| [IV. Privacy and patterns](privacy/what-leaks.md) | program authors | what a private transaction reveals, what cannot be done privately, and the patterns designs are built from |
| [V. The catalog](catalog/index.md) | program authors | worked designs, and which public and private combinations each one supports |
| [VI. Integrate with LEZ](integrate/reading-state.md) | client and service developers | the RPC surface, finality, the wallet library, the C ABI, events, running a node |
| [VII. Reference and internals](reference/api.md) | anyone checking a fact | the guest API, the derivations and constants, and how the engine and circuit work |

If you have never seen LEZ, read Part I in order. If you are here to write a program, [the quickstart](build/quickstart.md) gets something running, and Part III explains it afterwards. If you are checking a fact, Part VII has the tables.

## Read this before designing anything

The [privacy chapters](privacy/what-leaks.md) say what a private transaction publishes and what cannot be done privately at all. Several of those limits are structural and shape the designs in the catalog. A design that ignores them can pass its tests and still leak or stall in use.

## Conventions

LEE and LEZ are defined in [What LEZ is](understand/what-lez-is.md#where-it-sits), and an actor (an account and a program) in [The model in one page](understand/the-model-in-one-page.md).

Code in Parts I to III and VII is taken from the repository or matches it. Code in the catalog is illustrative: it follows the real API but has not been built or tested. Treat it as a design sketch.

Repository paths are relative to the root of `logos-blockchain/logos-execution-zone`. Code in another repository is written as `<org>/<repo>: <path>`.

Amounts are `u128` unless a program says otherwise. Timestamps are Unix milliseconds. Block ids start at 1.
