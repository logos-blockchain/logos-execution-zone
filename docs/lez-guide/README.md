# The LEZ guide

Start at [src/introduction.md](src/introduction.md), or build the book and read it there, which is what it is written for:

```bash
mdbook serve docs/lez-guide
```

[src/SUMMARY.md](src/SUMMARY.md) is the table of contents: five parts, ordered by depth. Understand LEZ, use it with a wallet, build programs for it, integrate a client or node, then reference and internals.

Reading it on GitHub works, with two caveats. Diagrams appear as `{{#include ../diagrams/....svg}}` rather than as pictures, because they are inlined by mdbook so they can follow the book's light and dark themes. And search, the sidebar and cross-chapter navigation only exist in the built book.

The diagrams are generated, not drawn. Each one comes from `diagrams/specs.py`; rebuild them with `python3 docs/ci/render_diagrams.py docs/lez-guide` and CI fails if the committed SVGs no longer match their spec.
