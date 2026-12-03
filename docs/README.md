# LEZ documentation

| Directory | What it holds |
|---|---|
| [`lez-guide/`](lez-guide/src/introduction.md) | The LEZ guide, ordered by depth: understand, use, build, privacy and patterns, the catalog, integrate, reference and internals. Describes the `v0.4.x` releases. |
| [`LEZ testnet v0.1 tutorials/`](LEZ%20testnet%20v0.1%20tutorials/) | Wallet setup, token transfer and Keycard, against the public testnet. |
| [`benchmarks/`](benchmarks/) | Proving and execution cycle counts, client-side crypto timings, and per-block message sizes. |
| [`metrics/`](metrics/metrics.md) | How metrics are defined, named and turned into dashboards. |
| `ci/` | `check_book_paths.py`, which fails CI when the guide cites a repository path that no longer exists, has a dead intra-book link, or includes a file that is not there. `check_snippets.py`, which fails when a snippet marked `<!-- verbatim: <path> -->` no longer appears in that file. `render_sequences.py`, the diagram generator, whose output CI diffs against what is committed: rerun `python3 docs/ci/render_sequences.py docs/lez-guide` after editing `lez-guide/diagrams/sequences.py`. |

The guide is an mdbook. From the repository root, build it with `mdbook build docs/lez-guide` and open `docs/lez-guide/book/index.html`, or serve it with `mdbook serve docs/lez-guide`.
