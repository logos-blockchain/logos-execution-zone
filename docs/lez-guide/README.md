# The LEZ guide

Start at [src/introduction.md](src/introduction.md), or build the book and read it there, which is what it is written for:

```bash
mdbook serve docs/lez-guide
```

[src/SUMMARY.md](src/SUMMARY.md) is the table of contents: seven parts, ordered by depth. Understand LEZ, use it with a wallet, build programs for it, privacy and patterns, the catalog, integrate a client or node, then reference and internals.

Reading it on GitHub works, with two caveats. Diagrams are static pictures there: in the built book each one is interactive, stepping through its messages and showing what an observer of the chain sees at each. And search, the sidebar and cross-chapter navigation only exist in the built book.

The diagrams are generated, not drawn. Each one comes from `diagrams/sequences.py`; rebuild them with `python3 docs/ci/render_sequences.py docs/lez-guide` and CI fails if the committed output no longer matches. `diagrams/sequence.js` and `diagrams/sequence.css` make them interactive in the built book.
