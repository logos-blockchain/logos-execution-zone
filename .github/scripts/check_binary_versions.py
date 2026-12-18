#!/usr/bin/env python3
"""Fail when a branch adds more than one version of a generated binary.

A merge keeps every version that any commit of the branch added, so each
rebuild along the way grows the history for good. Only the versions in the
branch's last commit may be new.
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys

GENERATED_PATHS = ("artifacts",)


def git(*args: str, cwd: str | None = None, env: dict[str, str] | None = None) -> str:
    return subprocess.run(
        ["git", *args],
        cwd=cwd,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    ).stdout


def generated_blobs(commit: str, cwd: str | None = None) -> dict[str, str]:
    """Blob id to path for every generated file in `commit`."""
    out = git("ls-tree", "-r", "-z", "--full-tree", commit, "--", *GENERATED_PATHS, cwd=cwd)
    blobs = {}
    for entry in filter(None, out.split("\0")):
        meta, path = entry.split("\t", 1)
        blobs[meta.split()[2]] = path
    return blobs


def extra_versions(bases: list[str], head: str, cwd: str | None = None) -> dict[str, list[str]]:
    """Commit to the generated paths it adds a version of that neither `head`
    nor any of `bases` has. Each version is blamed on the first commit adding it."""
    known = set(generated_blobs(head, cwd))
    for base in bases:
        known |= set(generated_blobs(base, cwd))
    for commit in git("rev-list", "--boundary", head, "--not", *bases, cwd=cwd).split():
        if commit.startswith("-"):
            known |= set(generated_blobs(commit[1:], cwd))

    extra: dict[str, list[str]] = {}
    commits = git("rev-list", "--reverse", "--topo-order", head, "--not", *bases, cwd=cwd).split()
    for commit in commits:
        for blob, path in generated_blobs(commit, cwd).items():
            if blob not in known:
                known.add(blob)
                extra.setdefault(commit, []).append(path)
    return extra


def fork_point(bases: list[str], cwd: str | None = None) -> str:
    """The newest commit `HEAD` shares with any of `bases`."""
    shared = [git("merge-base", base, "HEAD", cwd=cwd).strip() for base in bases]
    newest = git("merge-base", "--independent", *shared, cwd=cwd).split()
    if len(newest) != 1:
        raise SystemExit(f"HEAD forks from several of {bases}; pass only the one it targets")
    return newest[0]


def fix(bases: list[str], cwd: str | None = None) -> bool:
    """Rewrite the commits of `HEAD` that none of `bases` has so they keep the
    generated files of the fork point, then commit the final ones on top.
    Returns whether anything needed rewriting."""
    if not extra_versions(bases, "HEAD", cwd):
        return False
    start = fork_point(bases, cwd)
    tip = git("rev-parse", "HEAD", cwd=cwd).strip()
    paths = " ".join(GENERATED_PATHS)
    index_filter = (
        f"git rm -r -q --cached --ignore-unmatch -- {paths} && "
        f"git ls-tree -r --full-tree {start} -- {paths} | git update-index --index-info"
    )
    env = {**os.environ, "FILTER_BRANCH_SQUELCH_WARNING": "1"}
    git(
        "filter-branch", "-f", "--index-filter", index_filter,
        "--", "HEAD", *(f"^{base}" for base in bases),
        cwd=cwd, env=env,
    )
    present = [
        path
        for path in GENERATED_PATHS
        if git("ls-tree", tip, "--", path, cwd=cwd) or git("ls-tree", "HEAD", "--", path, cwd=cwd)
    ]
    if present:
        git("restore", f"--source={tip}", "--staged", "--worktree", "--", *present, cwd=cwd)
    if subprocess.run(["git", "diff", "--cached", "--quiet"], cwd=cwd).returncode == 1:
        git("commit", "-q", "-m", "chore: rebuild artifacts", cwd=cwd)
    return True


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--base",
        action="append",
        help="branch whose commits are already stored, repeatable (default: origin/main and origin/dev)",
    )
    parser.add_argument("--head", default="HEAD")
    parser.add_argument(
        "--fix",
        action="store_true",
        help="rewrite the current branch to keep only its last version of each file",
    )
    args = parser.parse_args()
    bases = args.base or ["origin/main", "origin/dev"]

    if args.fix:
        if fix(bases):
            print("Rewritten. Check `git log`, then push with --force-with-lease.")
        else:
            print("Nothing to fix.")
        return 0

    extra = extra_versions(bases, args.head)
    if not extra:
        print("Every generated file has at most one new version.")
        return 0

    print(
        "::error::Generated binaries changed in more than one commit: every version "
        "stays in the history after merge."
    )
    for commit, paths in extra.items():
        subject = git("log", "-1", "--format=%h %s", commit).strip()
        print(f"\n{subject}")
        for path in sorted(paths):
            print(f"  {path}")
    base_args = " ".join(f"--base {base}" for base in bases)
    print(
        "\nKeep only the last version: run"
        f"\n  python3 .github/scripts/check_binary_versions.py --fix {base_args}"
        "\nand push with --force-with-lease."
    )
    return 1


if __name__ == "__main__":
    try:
        os.chdir(git("rev-parse", "--show-toplevel").strip())
        sys.exit(main())
    except subprocess.CalledProcessError as error:
        sys.exit(f"{' '.join(error.cmd)} failed:\n{error.stderr}")
