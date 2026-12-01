#!/usr/bin/env python3
"""Checks that a chapter's verbatim code snippet still matches its source file.

A snippet opts in with a marker line directly above its fence:

    <!-- verbatim: test_programs/guest/src/bin/cooldown.rs -->
    ```rust
    ...
    ```

Every non-blank line of the fence must then appear in that file, in order, with
leading whitespace ignored. That is weaker than an exact extract, which lets a
chapter drop a `use` block or an inner comment, and strong enough to fail when
the code a reader would copy no longer exists.

Snippets without the marker are not checked: most are condensed or invented on
purpose, and asserting otherwise would mean rewriting them to be quotable.

Why not `{{#include}}`, which mdbook offers and which cannot drift at all: it
needs anchor comments in the source, and the sources here compile into RISC Zero
guests, where adding a comment changes the ELF and so moves the image id. The
documentation is not worth regenerating artifacts for.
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
        start = index + 1
        while start < len(lines) and not lines[start].lstrip().startswith("```"):
            start += 1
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
                    target = os.path.join(ROOT, cited)
                    if not os.path.isfile(target):
                        failures.append(f"{book} {chapter}:{number} cites {cited}, which does not exist")
                        continue
                    with open(target, encoding="utf-8") as handle:
                        source = [line.strip() for line in handle]
                    position = 0
                    for line in body:
                        wanted = line.strip()
                        if not wanted:
                            continue
                        try:
                            position = source.index(wanted, position) + 1
                        except ValueError:
                            failures.append(
                                f"{book} {chapter}:{number} quotes {cited} but it no longer has:\n"
                                f"      {wanted}"
                            )
                            break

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
