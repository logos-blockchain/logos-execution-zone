# The program development book

The manual for the plan/apply program interface, which the `v0.3.x` releases run. Actors replaced it in the `v0.4.x` line, and `v0.4.1` is what the live testnet runs, so read this if you are pinned to a `v0.3.x` release and [the LEZ guide](../lez-guide/) otherwise.

Start at [src/introduction.md](src/introduction.md), or:

```bash
mdbook serve docs/program-development-book
```

Two system programs changed shape under actors and are described here as `v0.3.x` shipped them: the clock, which became one actor read at a granularity, and the cross-zone inbox and outbox, which were removed.

As on GitHub generally, the diagram directives render as text rather than pictures; build the book to see them.
