#!/usr/bin/env python3
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from check_binary_versions import extra_versions, fix, git


def setUpModule() -> None:
    os.environ.update(
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_CONFIG_NOSYSTEM="1",
        GIT_AUTHOR_NAME="test",
        GIT_AUTHOR_EMAIL="test@example.com",
        GIT_COMMITTER_NAME="test",
        GIT_COMMITTER_EMAIL="test@example.com",
    )


class Repo:
    def __init__(self, root: str) -> None:
        self.root = root
        self.git("init", "-q", "-b", "main")

    def git(self, *args: str) -> str:
        return git(*args, cwd=self.root).strip()

    def commit(self, message: str, files: dict[str, str | None]) -> str:
        for path, content in files.items():
            full = Path(self.root, path)
            if content is None:
                full.unlink()
            else:
                full.parent.mkdir(parents=True, exist_ok=True)
                full.write_text(content)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", message)
        return self.git("rev-parse", "HEAD")


class ExtraVersionsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = Repo(self.tmp.name)
        self.repo.commit("base", {"artifacts/a.bin": "v0", "src.rs": "0"})
        self.repo.git("checkout", "-q", "-b", "feature")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def extra(self) -> dict[str, list[str]]:
        return extra_versions(["main"], "feature", cwd=self.repo.root)

    def test_one_version_per_file_passes(self) -> None:
        self.repo.commit("code", {"src.rs": "1"})
        self.repo.commit("rebuild", {"artifacts/a.bin": "v1", "artifacts/b.bin": "b1"})
        self.assertEqual(self.extra(), {})

    def test_two_rebuilds_fail_and_blame_the_first(self) -> None:
        first = self.repo.commit("rebuild", {"artifacts/a.bin": "v1"})
        self.repo.commit("rebuild again", {"artifacts/a.bin": "v2"})
        self.assertEqual(self.extra(), {first: ["artifacts/a.bin"]})

    def test_a_removed_file_still_counts(self) -> None:
        first = self.repo.commit("add", {"artifacts/b.bin": "b1"})
        self.repo.commit("remove", {"artifacts/b.bin": None})
        self.assertEqual(self.extra(), {first: ["artifacts/b.bin"]})

    def test_a_version_reverted_back_to_base_still_counts(self) -> None:
        first = self.repo.commit("rebuild", {"artifacts/a.bin": "v1"})
        self.repo.commit("revert", {"artifacts/a.bin": "v0"})
        self.assertEqual(self.extra(), {first: ["artifacts/a.bin"]})

    def test_files_outside_generated_paths_are_ignored(self) -> None:
        self.repo.commit("one", {"src.rs": "1", "test_fixtures/fixtures/db.dump": "d1"})
        self.repo.commit("two", {"src.rs": "2", "test_fixtures/fixtures/db.dump": "d2"})
        self.assertEqual(self.extra(), {})

    def test_versions_merged_in_from_base_pass(self) -> None:
        self.repo.commit("code", {"src.rs": "1"})
        self.repo.git("checkout", "-q", "main")
        self.repo.commit("main rebuild", {"artifacts/a.bin": "vM"})
        self.repo.git("checkout", "-q", "feature")
        self.repo.git("merge", "-q", "--no-edit", "main")
        self.repo.commit("rebuild", {"artifacts/a.bin": "v1"})
        self.repo.git("checkout", "-q", "main")
        self.repo.commit("main rebuild again", {"artifacts/a.bin": "vN"})
        self.assertEqual(self.extra(), {})

    def test_a_version_made_in_a_merge_counts(self) -> None:
        self.repo.commit("rebuild", {"artifacts/a.bin": "v1"})
        self.repo.git("checkout", "-q", "main")
        self.repo.commit("main rebuild", {"artifacts/a.bin": "vM"})
        self.repo.git("checkout", "-q", "feature")
        self.repo.git("merge", "-q", "--no-commit", "-s", "ours", "main")
        merge = self.repo.commit("merge main", {"artifacts/a.bin": "v2"})
        self.repo.commit("rebuild", {"artifacts/a.bin": "v3"})
        extra = self.extra()
        self.assertIn(merge, extra)
        self.assertEqual(len(extra), 2)


class LongLivedBranchesTests(unittest.TestCase):
    """Features merge into dev, and dev merges into main."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = Repo(self.tmp.name)
        self.repo.commit("base", {"artifacts/a.bin": "v0", "src.rs": "0"})
        self.repo.git("checkout", "-q", "-b", "dev")
        self.repo.commit("rebuild", {"artifacts/a.bin": "v1"})
        self.repo.commit("rebuild again", {"artifacts/a.bin": "v2"})
        self.repo.git("checkout", "-q", "-b", "feature")
        self.first = self.repo.commit("feature rebuild", {"artifacts/a.bin": "v3"})
        self.repo.commit("feature rebuild again", {"artifacts/a.bin": "v4"})

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_merging_dev_into_main_adds_nothing_new(self) -> None:
        self.assertEqual(extra_versions(["main", "dev"], "dev", cwd=self.repo.root), {})

    def test_a_feature_is_checked_only_for_its_own_commits(self) -> None:
        self.assertEqual(
            extra_versions(["main", "dev"], "feature", cwd=self.repo.root),
            {self.first: ["artifacts/a.bin"]},
        )

    def test_fix_rewrites_only_the_feature_commits(self) -> None:
        dev = self.repo.git("rev-parse", "dev")
        self.assertTrue(fix(["main", "dev"], cwd=self.repo.root))
        self.assertEqual(extra_versions(["main", "dev"], "HEAD", cwd=self.repo.root), {})
        self.assertEqual(self.repo.git("merge-base", "dev", "HEAD"), dev)
        self.assertEqual(self.repo.git("show", "HEAD:artifacts/a.bin"), "v4")


class FixTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = Repo(self.tmp.name)
        self.repo.commit("base", {"artifacts/a.bin": "v0", "artifacts/c.bin": "c0", "src.rs": "0"})
        self.repo.git("checkout", "-q", "-b", "feature")
        self.repo.commit("one", {"src.rs": "1", "artifacts/a.bin": "v1", "artifacts/b.bin": "b1"})
        self.repo.commit("two", {"src.rs": "2", "artifacts/a.bin": "v2", "artifacts/c.bin": None})
        self.tip_tree = self.repo.git("rev-parse", "HEAD^{tree}")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_fix_keeps_the_last_versions_and_the_code_history(self) -> None:
        self.assertTrue(fix(["main"], cwd=self.repo.root))

        self.assertEqual(extra_versions(["main"], "HEAD", cwd=self.repo.root), {})
        self.assertEqual(self.repo.git("rev-parse", "HEAD^{tree}"), self.tip_tree)
        self.assertEqual(
            self.repo.git("log", "--format=%s", "main..HEAD").splitlines(),
            ["chore: rebuild artifacts", "two", "one"],
        )
        self.assertEqual(self.repo.git("show", "HEAD~1:src.rs"), "2")
        self.assertEqual(self.repo.git("show", "HEAD~1:artifacts/c.bin"), "c0")

    def test_fix_leaves_a_passing_branch_alone(self) -> None:
        self.repo.git("reset", "-q", "--hard", "main")
        self.repo.commit("code only", {"src.rs": "9"})
        self.repo.commit("rebuild", {"artifacts/a.bin": "v1"})
        head = self.repo.git("rev-parse", "HEAD")
        self.assertFalse(fix(["main"], cwd=self.repo.root))
        self.assertEqual(self.repo.git("rev-parse", "HEAD"), head)


if __name__ == "__main__":
    unittest.main()
