"""Synthetic local Git and fault-injection checks; no native build is run."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import splitctl


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@unittest.skipUnless(shutil.which("git"), "Git is required for local source-workflow checks")
class SplitControlTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.base = self.root / ".work/bitcoin"
        (self.base / "src").mkdir(parents=True)
        (self.base / "src/state.txt").write_text("upstream\n")
        (self.base / "untouched.txt").write_text("preserve\n")
        (self.base / ".gitignore").write_text("build/\n")
        self.git(self.base, "init", "-q")
        self.git(self.base, "remote", "add", "origin", splitctl.OFFICIAL_REPOSITORY)
        self.git(self.base, "add", ".")
        self.git(self.base, "commit", "-qm", "synthetic upstream")
        self.git(self.base, "tag", "-a", "v32.1", "-m", "synthetic tag")
        self.commit = self.git(self.base, "rev-parse", "HEAD")
        self.tag = self.git(self.base, "rev-parse", "refs/tags/v32.1")
        (self.base / "src/state.txt").write_text("baseline\n")
        patch1 = self.git(self.base, "diff", "--binary") + "\n"
        patch2 = (
            "diff --git a/src/state.txt b/src/state.txt\n"
            "--- a/src/state.txt\n+++ b/src/state.txt\n@@ -1 +1 @@\n-baseline\n+split\n"
            "diff --git a/test/functional/feature_labsplit.py b/test/functional/feature_labsplit.py\n"
            "new file mode 100644\n--- /dev/null\n+++ b/test/functional/feature_labsplit.py\n"
            "@@ -0,0 +1 @@\n+# synthetic feature fixture\n"
        )
        (self.root / "patches").mkdir()
        names = ["patches/0001-private-regtest-transport.patch", "patches/0002-history-split-lab.patch"]
        for name, content in zip(names, (patch1, patch2)):
            (self.root / name).write_text(content)
        patches = [{"path": name, "sha256": digest((self.root / name).read_bytes())} for name in names]
        identity = {"repository": splitctl.OFFICIAL_REPOSITORY, "release": "32.1", "tag": "v32.1", "tag_object": self.tag, "commit": self.commit}
        self.upstream = {"schema_version": 1, **identity, "patch": patches[0], "files": {
            "src/state.txt": {"upstream_sha256": digest(b"upstream\n"), "patched_sha256": digest(b"baseline\n")}
        }}
        self.lock = {"schema_version": 1, **identity, "patches": patches, "files": [
            {"path": "src/state.txt", "upstream_sha256": digest(b"upstream\n"), "baseline_sha256": digest(b"baseline\n"), "split_sha256": digest(b"split\n")},
            {"path": splitctl.FEATURE, "upstream_sha256": None, "baseline_sha256": None, "split_sha256": digest(b"# synthetic feature fixture\n")}
        ]}
        (self.root / "upstream.lock.json").write_text(json.dumps(self.upstream))
        self.save_lock()

    def save_lock(self):
        (self.root / "split.lock.json").write_text(json.dumps(self.lock))

    def git(self, source, *args):
        result = subprocess.run(
            ["git", "--no-replace-objects", "-C", str(source), "-c", "user.name=Local fixture",
             "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false",
             "-c", "tag.gpgsign=false", *args],
            capture_output=True, text=True, check=True,
        )
        return result.stdout.strip()

    def prepared(self):
        self.assertEqual(splitctl.prepare(self.root)["state"], "split")
        return splitctl.source_path(self.root)

    def dummy_build_files(self, source):
        for tree in (self.base, source):
            (tree / "build/bin").mkdir(parents=True, exist_ok=True)
            for name in ("bitcoind", "bitcoin-cli"):
                p = tree / "build/bin" / name
                p.write_text("#!/bin/sh\nexit 0\n")
                p.chmod(0o700)
        (source / "build/test").mkdir()
        (source / "build/test/config.ini").write_text("# synthetic config\n")

    def test_prepare_is_idempotent_and_preserves_original(self):
        baseline_before = (self.base / "src/state.txt").read_bytes()
        baseline_diff = self.git(self.base, "diff", "--binary")
        source = self.prepared()
        self.assertEqual((source / "src/state.txt").read_text(), "split\n")
        self.assertEqual(splitctl.prepare(self.root)["state"], "split")
        self.assertEqual((self.base / "src/state.txt").read_bytes(), baseline_before)
        self.assertEqual(self.git(self.base, "diff", "--binary"), baseline_diff)

    def test_recognizes_existing_upstream_and_baseline_states(self):
        source = splitctl.source_path(self.root)
        self.git(self.root, "clone", "--no-hardlinks", "--", str(self.base), str(source))
        self.git(source, "remote", "set-url", "origin", splitctl.OFFICIAL_REPOSITORY)
        self.assertEqual(splitctl.verify(self.root)["state"], "upstream")
        self.git(source, "apply", str(self.root / self.lock["patches"][0]["path"]))
        self.assertEqual(splitctl.verify(self.root)["state"], "baseline")
        self.assertEqual(splitctl.prepare(self.root)["state"], "split")

    def test_accepts_only_registered_original_worktree(self):
        source = splitctl.source_path(self.root)
        before = self.git(self.base, "diff", "--binary")
        self.git(self.base, "worktree", "add", "--detach", str(source), self.commit)
        self.assertTrue((source / ".git").is_file())
        self.assertEqual(splitctl.prepare(self.root)["state"], "split")
        self.assertEqual(self.git(self.base, "diff", "--binary"), before)

    def test_refuses_unrelated_tracked_edit_without_overwriting(self):
        source = self.prepared()
        target = source / "untouched.txt"
        target.write_text("keep my edit\n")
        with self.assertRaisesRegex(splitctl.SplitError, "outside"):
            splitctl.prepare(self.root)
        self.assertEqual(target.read_text(), "keep my edit\n")

    def test_refuses_staged_source_changes(self):
        source = self.prepared()
        self.git(source, "add", "src/state.txt")
        with self.assertRaisesRegex(splitctl.SplitError, "Staged"):
            splitctl.prepare(self.root)

    def test_refuses_unknown_untracked_source_file(self):
        source = self.prepared()
        target = source / "valuable.txt"
        target.write_text("keep\n")
        with self.assertRaisesRegex(splitctl.SplitError, "untracked"):
            splitctl.prepare(self.root)
        self.assertEqual(target.read_text(), "keep\n")

    def test_altered_patch_fails_before_clone(self):
        patchfile = self.root / self.lock["patches"][1]["path"]
        patchfile.write_text(patchfile.read_text() + "changed\n")
        with self.assertRaisesRegex(splitctl.SplitError, "digest"):
            splitctl.prepare(self.root)
        self.assertFalse(splitctl.source_path(self.root).exists())

    def test_partial_patch_state_is_preserved_and_refused(self):
        source = self.prepared()
        (source / splitctl.FEATURE).unlink()
        with self.assertRaisesRegex(splitctl.SplitError, "partially"):
            splitctl.prepare(self.root)
        self.assertEqual((source / "src/state.txt").read_text(), "split\n")

    def test_symlinked_workspace_and_patch_are_refused(self):
        destination = self.root / "elsewhere"
        destination.mkdir()
        source = self.root / ".work/bitcoin-split"
        source.symlink_to(destination, target_is_directory=True)
        with self.assertRaisesRegex(splitctl.SplitError, "symlink"):
            splitctl.prepare(self.root)
        source.unlink()
        patchfile = self.root / self.lock["patches"][1]["path"]
        target = self.root / "copy.patch"
        target.write_bytes(patchfile.read_bytes())
        patchfile.unlink()
        patchfile.symlink_to(target)
        with self.assertRaisesRegex(splitctl.SplitError, "symlink"):
            splitctl.read_lock(self.root)

    def test_escaping_lock_path_is_refused(self):
        self.lock["files"][1]["path"] = "../escape.txt"
        self.save_lock()
        with self.assertRaisesRegex(splitctl.SplitError, "relative path"):
            splitctl.read_lock(self.root)

    def test_wrong_head_and_origin_are_refused(self):
        source = self.prepared()
        self.git(source, "remote", "set-url", "origin", "https://example.invalid/unexpected.git")
        with self.assertRaisesRegex(splitctl.SplitError, "origin"):
            splitctl.verify(self.root)
        self.git(source, "remote", "set-url", "origin", splitctl.OFFICIAL_REPOSITORY)
        self.git(source, "add", ".")
        self.git(source, "commit", "-qm", "unrelated revision")
        with self.assertRaisesRegex(splitctl.SplitError, "HEAD"):
            splitctl.prepare(self.root)

    def test_git_hidden_index_flags_are_refused(self):
        source = self.prepared()
        self.git(source, "update-index", "--assume-unchanged", "untouched.txt")
        (source / "untouched.txt").write_text("hidden edit\n")
        with self.assertRaisesRegex(splitctl.SplitError, "index flags"):
            splitctl.verify(self.root)

    def test_baseline_hidden_changes_stop_before_clone(self):
        self.git(self.base, "update-index", "--assume-unchanged", "untouched.txt")
        (self.base / "untouched.txt").write_text("preserve hidden baseline edit\n")
        with self.assertRaisesRegex(splitctl.SplitError, "baseline Git index flags"):
            splitctl.prepare(self.root)
        self.assertFalse(splitctl.source_path(self.root).exists())
        self.assertEqual((self.base / "untouched.txt").read_text(), "preserve hidden baseline edit\n")

    def test_source_mode_and_symlinked_parent_are_refused(self):
        source = self.prepared()
        target = source / "src/state.txt"
        target.chmod(0o755)
        with self.assertRaisesRegex(splitctl.SplitError, "mode/type"):
            splitctl.verify(self.root)
        target.chmod(0o644)
        moved = source / "moved-src"
        (source / "src").rename(moved)
        (source / "src").symlink_to(moved, target_is_directory=True)
        with self.assertRaises(splitctl.SplitError):
            splitctl.verify(self.root)

    def test_build_bounds_paths_and_argument_lists(self):
        source = self.prepared()
        with self.assertRaisesRegex(splitctl.SplitError, "jobs"):
            splitctl.build(9, root=self.root)
        outside = self.root / "other-build"
        outside.mkdir()
        (source / "build").symlink_to(outside, target_is_directory=True)
        with patch.object(splitctl, "_run_stream") as run:
            with self.assertRaisesRegex(splitctl.SplitError, "symlink"):
                splitctl.build(root=self.root)
            run.assert_not_called()
        (source / "build").unlink()
        cmake = self.root / "cmake-fixture"
        cmake.write_text("#!/bin/sh\nexit 0\n")
        cmake.chmod(0o700)
        prefix = self.root / "dependencies"
        prefix.mkdir()
        self.dummy_build_files(source)
        with patch.object(splitctl, "_run_stream") as run:
            result = splitctl.build(2, str(cmake), prefix, self.root)
            self.assertTrue(result["built"])
            self.assertEqual(run.call_count, 2)
            configure = run.call_args_list[0].args[0]
            self.assertIn("-DBUILD_GUI=OFF", configure)
            self.assertIn("-DENABLE_IPC=OFF", configure)
            self.assertIn("-DBUILD_TESTS=ON", configure)
            self.assertIn(f"-DCMAKE_PREFIX_PATH={prefix}", configure)
            self.assertEqual(run.call_args_list[1].args[0][-2:], ["--parallel", "2"])

    def test_build_rejects_cache_from_another_source(self):
        source = self.prepared()
        (source / "build").mkdir()
        (source / "build/CMakeCache.txt").write_text("CMAKE_HOME_DIRECTORY:INTERNAL=/different/source\n")
        with self.assertRaisesRegex(splitctl.SplitError, "different source"):
            splitctl.build(root=self.root)

    def test_test_report_never_overwrites_or_escapes(self):
        self.prepared()
        saved = self.root / "report.json"
        saved.write_text("keep\n")
        with patch.object(splitctl, "_run_stream") as run:
            with self.assertRaisesRegex(splitctl.SplitError, "new report"):
                splitctl.native_test(saved, root=self.root)
            with self.assertRaisesRegex(splitctl.SplitError, "inside"):
                splitctl.native_test(Path("../escape.json"), root=self.root)
            run.assert_not_called()
        self.assertEqual(saved.read_text(), "keep\n")

    def test_native_runner_requires_success_and_cleanup_and_original_binary(self):
        source = self.prepared()
        self.dummy_build_files(source)
        calls = []
        def simulate(command, cwd):
            calls.append(command)
            report = Path(next(arg.split("=", 1)[1] for arg in command if arg.startswith("--report=")))
            report.write_text(json.dumps({"success": True, "cleanup": {"all_owned_nodes_stopped": True},
                                         "baseline_binary": str(self.base / "build/bin/bitcoind"), "checks": {"synthetic_runner_contract": True}}))
        with patch.object(splitctl, "_run_stream", side_effect=simulate):
            result = splitctl.native_test(root=self.root)
        self.assertTrue(result["tested"])
        self.assertIn(f"--baseline-bitcoind={self.base / 'build/bin/bitcoind'}", calls[0])
        self.assertIn(f"--project-root={self.root}", calls[0])
        def failed_cleanup(command, cwd):
            report = Path(next(arg.split("=", 1)[1] for arg in command if arg.startswith("--report=")))
            report.write_text(json.dumps({"success": True, "cleanup": {"all_owned_nodes_stopped": False}}))
        with patch.object(splitctl, "_run_stream", side_effect=failed_cleanup):
            with self.assertRaisesRegex(splitctl.SplitError, "cleanup"):
                splitctl.native_test(root=self.root)

    def test_existing_nonrepository_is_preserved(self):
        source = self.root / ".work/bitcoin-split"
        source.mkdir()
        note = source / "valuable.txt"
        note.write_text("keep\n")
        with self.assertRaisesRegex(splitctl.SplitError, "Git checkout"):
            splitctl.prepare(self.root)
        self.assertEqual(note.read_text(), "keep\n")


if __name__ == "__main__":
    unittest.main()
