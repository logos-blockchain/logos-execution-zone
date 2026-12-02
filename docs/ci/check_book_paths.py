#!/usr/bin/env python3
"""Fails on a repository path cited in either book that does not exist, and on a
dead relative link or `{{#include}}` target inside a book.

The plan/apply book is pinned to v0.3.1, so its citations outside docs/ are checked
against that tag, which must be fetched. KNOWN lists the citations allowed to miss.
"""

import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BOOKS = ("docs/lez-guide", "docs/program-development-book")
PINNED = {"docs/program-development-book": "v0.3.1"}

# Prefixes that make a backticked span a repository path.
TOP = (
    "lee/", "lez/", "bedrock/", "integration_tests/", "test_programs/", "examples/",
    "docs/", "tools/", "test_fixtures/", "test_guest_core/", "build_utils/", "artifacts/",
)

# Citations known not to resolve, each with its reason. Shrink this, never grow
# it: an entry that resolves or that no chapter cites fails. Another repository's
# code is cited as `<org>/<repo>: <path>` and skipped.
KNOWN = {
    "lez/sequencer/service/sequencer_home": "runtime directory, created by setup",
    "lee/state_machine/core/src/validation.rs": "deleted by PR 912, cited as history",
    "lez/programs/token": "plan/apply token, cited at 2a0957050, removed by c16cf3000 before v0.3.1",
    "lez/programs/amm": "plan/apply AMM, cited at 2a0957050, removed by c16cf3000 before v0.3.1",
    "lez/programs/amm/src/tests.rs": "plan/apply AMM tests, cited at 2a0957050, removed by c16cf3000 before v0.3.1",
    "lez/programs/associated_token_account": "plan/apply ATA, cited at 2a0957050, removed by c16cf3000 before v0.3.1",
    "lez/programs/associated_token_account/core": "plan/apply ATA core, cited at 2a0957050, removed by c16cf3000 before v0.3.1",
    "lez/programs/associated_token_account/src/create.rs": "plan/apply ATA create, cited at 2a0957050, removed by c16cf3000 before v0.3.1",
}

# Accepted limits: a second path after a gloss (`a.rs: see also b.rs`) is dropped,
# link anchors are not checked, and a citation without a TOP prefix (`Justfile`)
# is not checked.
BRACE = re.compile(r"\{([^{}]*)\}")


def expand(path):
    """Expands `a/{b.rs,c.rs}` into one path per alternative."""
    match = BRACE.search(path)
    if not match:
        return [path]
    out = []
    for alternative in match.group(1).split(","):
        out += expand(path[: match.start()] + alternative.strip() + path[match.end() :])
    return out


# Another repository's citation: `<org>/<repo>: <path>`.
CROSS_REPO = re.compile(r"^[\w.-]+/[\w.-]+:\s")

# Splits a span that names several paths at once, as `a.rs and b.rs`.
SEPARATORS = re.compile(r"\s+and\s+|,\s+|;\s+")


def candidates(span):
    """Yields each repository path a backticked span names, or nothing."""
    # `lez/indexer: the indexer` has the same shape, so a TOP prefix wins.
    if CROSS_REPO.match(span) and not span.startswith(TOP):
        return
    # Drop a trailing gloss: `a/data.rs: the account payload`.
    if ": " in span:
        span = span.split(": ", 1)[0]
    # Braces expand before the split, or `, ` cuts `{nullifier, commitment}.rs` in two.
    for part in (p for whole in expand(span) for p in SEPARATORS.split(whole)):
        part = part.strip()
        if not part or not part.startswith(TOP):
            continue
        # A glob or `<placeholder>` names no single path.
        if "*" in part or "<" in part or ">" in part:
            continue
        # `a/mod.rs::Symbol` names a symbol in a file; check the file.
        path = part.split("::", 1)[0].strip().rstrip(".,;:").rstrip("/")
        if path:
            yield path


def cited_paths(src):
    """Yields (path, "chapter:line") for every repository path cited under src."""
    for root, _, files in os.walk(src):
        for name in sorted(files):
            if not name.endswith(".md"):
                continue
            full = os.path.join(root, name)
            chapter = os.path.relpath(full, src)
            with open(full, encoding="utf-8") as handle:
                fenced = False
                for number, line in enumerate(handle, 1):
                    if line.lstrip().startswith("```"):
                        fenced = not fenced
                        continue
                    # Inside a fence, each token is checked as a backticked span would be.
                    spans = line.split() if fenced else re.findall(r"`([^`]+)`", line)
                    for span in spans:
                        for path in candidates(span.strip()):
                            yield path, "%s:%d" % (chapter, number)


LINK = re.compile(r"\]\((\.{0,2}[^)\s:]*\.(?:md|svg|png))(?:#[^)]*)?\)")
# `{{#include path:1:5}}`: the path stops at the first colon.
INCLUDE = re.compile(r"\{\{#include\s+([^}\s:]+)")


def broken_links(book):
    """Yields (target, "chapter:line") for each dead relative link or `{{#include}}`
    target, which mdbook builds without complaint."""
    src = os.path.join(book, "src")
    for root, _, files in os.walk(src):
        for name in sorted(files):
            if not name.endswith(".md"):
                continue
            full = os.path.join(root, name)
            with open(full, encoding="utf-8") as handle:
                for number, line in enumerate(handle, 1):
                    for pattern in (LINK, INCLUDE):
                        for match in pattern.finditer(line):
                            target = match.group(1)
                            if not os.path.exists(os.path.join(root, target)):
                                yield target, "%s:%d" % (os.path.relpath(full, src), number)


def tree(tag):
    """The paths and directories at `tag`."""
    listed = subprocess.run(
        ["git", "ls-tree", "-r", "--name-only", tag], capture_output=True, text=True
    )
    if listed.returncode:
        sys.exit("cannot read %s (fetch the tag): %s" % (tag, listed.stderr.strip()))
    files = set(listed.stdout.splitlines())
    return files | {"/".join(f.split("/")[:depth]) for f in files for depth in range(1, f.count("/") + 1)}


def report(title, found, label):
    print("\n%d %s:" % (len(found), title))
    for key in sorted(found):
        print("  %s" % key)
        for where in found[key]:
            print("      %s %s" % (label, where))


def main():
    os.chdir(ROOT)
    failures, dead, hits, checked = {}, {}, {}, 0
    for book in BOOKS:
        pinned = tree(PINNED[book]) if book in PINNED else None
        for target, where in broken_links(book):
            dead.setdefault(target, []).append("%s %s" % (book, where))
        for path, where in cited_paths(os.path.join(book, "src")):
            checked += 1
            if os.path.exists(path) if pinned is None or path.startswith("docs/") else path in pinned:
                continue
            if path in KNOWN:
                hits[path] = hits.get(path, 0) + 1
            else:
                failures.setdefault(path, []).append("%s %s" % (book, where))

    stale = [path for path in KNOWN if path not in hits]
    print("checked %d citations, %d tolerated by KNOWN" % (checked, sum(hits.values())))
    if checked == 0:
        print("found no citations: the books are not where this script expects them")
        return 1
    if dead:
        report("dead intra-book link(s) or include(s)", dead, "at")
    if failures:
        report("cited path(s) do not exist", failures, "cited at")
        print("\nFix the citation, or add the path to KNOWN with a reason.")
    for path in stale:
        print("\nKNOWN entry %s resolves or is no longer cited: remove it." % path)
    if dead or failures or stale:
        return 1
    print("no unexpected missing paths, no dead links")
    return 0


if __name__ == "__main__":
    sys.exit(main())
