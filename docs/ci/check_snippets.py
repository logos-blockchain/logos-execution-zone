#!/usr/bin/env python3
"""Fails when a fence marked `<!-- verbatim: <path> -->` no longer appears in that file.

The fence's non-blank lines must appear as one contiguous run of the file's non-blank
lines, ignoring indentation. Unmarked snippets are condensed on purpose and not checked.
Not `{{#include}}`: that needs anchor comments in the source, and in a guest a comment
moves the image id.
"""

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BOOKS = ("docs/lez-guide", "docs/program-development-book")
MARKER = re.compile(r"<!--\s*verbatim:\s*(\S+?)\s*-->")
# Anything that looks like a marker but does not parse is an error, not an unchecked snippet.
LOOSE = re.compile(r"<!--\s*verbatim|^\s*verbatim\s*:", re.IGNORECASE)


def snippets(path):
    """Yields (line number, cited file, fence body) for every marked fence."""
    with open(path, encoding="utf-8") as handle:
        lines = handle.readlines()
    index = 0
    while index < len(lines):
        found = MARKER.search(lines[index])
        if not found:
            if LOOSE.search(lines[index]):
                yield index + 1, lines[index].strip(), "that does not parse"
            index += 1
            continue
        if lines[index].strip() != found.group(0):
            yield index + 1, found.group(1), "not on its own line"
            index += 1
            continue
        # The fence must open on the next non-blank line, or a marker without one would
        # take the next marker's fence.
        start = index + 1
        while start < len(lines) and not lines[start].strip():
            start += 1
        if start >= len(lines) or not lines[start].lstrip().startswith("```"):
            yield index + 1, found.group(1), "with no fence under it"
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
                    if isinstance(body, str):
                        failures.append(f"{book} {chapter}:{number} has a marker {body}")
                        continue
                    target = os.path.join(ROOT, cited)
                    if not os.path.isfile(target):
                        failures.append(f"{book} {chapter}:{number} cites {cited}, which does not exist")
                        continue
                    wanted = [line.strip() for line in body if line.strip()]
                    if not wanted:
                        failures.append(f"{book} {chapter}:{number} marks an empty fence")
                        continue
                    with open(target, encoding="utf-8") as handle:
                        stripped = [line.strip() for line in handle if line.strip()]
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
