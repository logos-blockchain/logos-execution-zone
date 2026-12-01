#!/usr/bin/env python3
"""Checks that a chapter's verbatim code snippet still matches its source file.

A snippet opts in with `<!-- verbatim: <path> -->` above its fence. Every
non-blank line must then appear in that file, in order, ignoring indentation,
which tolerates a dropped `use` block and still fails when the code a reader
would copy is gone. Unmarked snippets are condensed on purpose and not checked.

Not `{{#include}}`, which cannot drift at all: it needs anchors in the source,
and these sources compile into guests, where a comment moves the image id.
"""

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BOOKS = ("docs/lez-guide", "docs/program-development-book")
MARKER = re.compile(r"<!--\s*verbatim:\s*(\S+?)\s*-->")


def snippets(path):
    """Yields (line number, cited file, fence body) for every marked fence."""
    with open(path, encoding="utf-8") as handle:
        lines = handle.readlines()
    index = 0
    while index < len(lines):
        found = MARKER.match(lines[index].strip())
        if not found:
            index += 1
            continue
        # The fence must open on the next non-blank line. Searching further would let a
        # marker with no fence of its own swallow the next marker's, skipping that one.
        start = index + 1
        while start < len(lines) and not lines[start].strip():
            start += 1
        if start >= len(lines) or not lines[start].lstrip().startswith("```"):
            yield index + 1, found.group(1), None
            index += 1
            continue
        end = start + 1
        while end < len(lines) and not lines[end].lstrip().startswith("```"):
            end += 1
        yield index + 1, found.group(1), lines[start + 1 : end]
        index = end + 1


def main():
    failures = []
    checked = 0
    for book in BOOKS:
        src = os.path.join(ROOT, book, "src")
        for directory, _, names in os.walk(src):
            for name in sorted(names):
                if not name.endswith(".md"):
                    continue
                chapter = os.path.relpath(os.path.join(directory, name), src)
                for number, cited, body in snippets(os.path.join(directory, name)):
                    checked += 1
                    if body is None:
                        failures.append(f"{book} {chapter}:{number} marks a snippet with no fence under it")
                        continue
                    target = os.path.join(ROOT, cited)
                    if not os.path.isfile(target):
                        failures.append(f"{book} {chapter}:{number} cites {cited}, which does not exist")
                        continue
                    with open(target, encoding="utf-8") as handle:
                        source = [line.strip() for line in handle]
                    wanted = [line.strip() for line in body if line.strip()]
                    # One contiguous run, so a snippet cannot be assembled from lines of
                    # unrelated items that merely appear in the right order.
                    stripped = [line for line in source if line]
                    if not any(
                        stripped[at : at + len(wanted)] == wanted
                        for at in range(len(stripped) - len(wanted) + 1)
                    ):
                        failures.append(
                            f"{book} {chapter}:{number} no longer appears as one run in {cited}"
                        )

    print(f"checked {checked} verbatim snippet(s)")
    if failures:
        print(f"\n{len(failures)} snippet(s) no longer match their source:")
        for failure in failures:
            print(f"  {failure}")
        print("\nUpdate the snippet, or drop its `verbatim:` marker if it is now a sketch.")
        return 1
    print("every verbatim snippet still matches its source")
    return 0


if __name__ == "__main__":
    sys.exit(main())
