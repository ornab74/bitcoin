"""Local Git workflow and failure-state checks; these are not native-node tests."""
from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import unittest
from unittest.mock import patch

import psbtctl
import splitctl
import test_splitctl as fixtures


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@unittest.skipUnless(shutil.which("git"), "Git is required for local workflow checks")
class PSBTControlTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.SplitControlTests("runTest")
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.root = self.fixture.root
        self.base = self.fixture.base
        self.git = self.fixture.git
        splitctl.prepare(self.root)
        self.original = splitctl.source_path(self.root)
        content = (
            "diff --git a/src/state.txt b/src/state.txt\n"
            "--- a/src/state.txt\n+++ b/src/state.txt\n@@ -1 +1 @@\n-split\n+psbt\n"
            "diff --git a/test/functional/feature_labsplit_psbt.py b/test/functional/feature_labsplit_psbt.py\n"
            "new file mode 100644\n--- /dev/null\n+++ b/test/functional/feature_labsplit_psbt.py\n"
            "@@ -0,0 +1 @@\n+# synthetic private PSBT fixture\n"
        )
        (self.root / psbtctl.PATCH).write_text(content)
        self.lock = copy.deepcopy(self.fixture.lock)
        self.lock["previous_lock_sha256"] = digest((self.root / "split.lock.json").read_bytes())
        self.lock["patches"].append({"path": psbtctl.PATCH, "sha256": digest(content.encode())})
        for entry in self.lock["files"]:
            entry["psbt_sha256"] = entry["split_sha256"]
            if entry["path"] == "src/state.txt":
                entry["psbt_sha256"] = digest(b"psbt\n")
        self.lock["files"].append({"path": psbtctl.FEATURE, "upstream_sha256": None,
                                   "baseline_sha256": None, "split_sha256": None,
                                   "psbt_sha256": digest(b"# synthetic private PSBT fixture\n")})
        self.save_lock()

    def save_lock(self):
        (self.root / "psbt.lock.json").write_text(json.dumps(self.lock))

    def prepared(self):
        self.assertEqual(psbtctl.prepare(self.root)["state"], "psbt")
        return psbtctl.source_path(self.root)

    def build_fixtures(self, source):
        self.fixture.dummy_build_files(source)

    def test_three_patches_preserve_both_original_trees_and_are_idempotent(self):
        before = [(tree / "src/state.txt").read_bytes() for tree in (self.base, self.original)]
        source = self.prepared()
        self.assertEqual((source / "src/state.txt").read_bytes(), b"psbt\n")
        self.assertEqual(psbtctl.prepare(self.root)["state"], "psbt")
        self.assertEqual(splitctl.verify(self.root)["state"], "split")
        self.assertEqual(before, [(tree / "src/state.txt").read_bytes() for tree in (self.base, self.original)])

    def test_recognizes_registered_worktree_and_resumes_exact_split(self):
        source = psbtctl.source_path(self.root)
        self.git(self.base, "worktree", "add", "--detach", str(source), self.fixture.commit)
        self.assertEqual(psbtctl.verify(self.root)["state"], "upstream")
        for index in range(2):
            self.git(source, "apply", str(self.root / self.lock["patches"][index]["path"]))
        self.assertEqual(psbtctl.verify(self.root)["state"], "split")
        self.assertEqual(psbtctl.prepare(self.root)["state"], "psbt")

    def test_changed_previous_lock_refused_before_new_clone(self):
        prior = self.root / "split.lock.json"
        prior.write_text(prior.read_text() + "\n")
        with self.assertRaisesRegex(psbtctl.ControlError, "Previous split lock"):
            psbtctl.prepare(self.root)
        self.assertFalse(psbtctl.source_path(self.root).exists())

    def test_changed_third_patch_refused_before_clone(self):
        p = self.root / psbtctl.PATCH
        p.write_text(p.read_text() + "changed\n")
        with self.assertRaisesRegex(psbtctl.ControlError, "pinned digest"):
            psbtctl.prepare(self.root)
        self.assertFalse(psbtctl.source_path(self.root).exists())

    def test_historical_file_identity_cannot_be_rewritten(self):
        self.lock["files"][0]["split_sha256"] = "1" * 64
        self.save_lock()
        with self.assertRaisesRegex(psbtctl.ControlError, "historical source identity"):
            psbtctl.read_lock(self.root)

    def test_lock_cannot_omit_prior_file_or_escape_root(self):
        removed = self.lock["files"].pop(0)
        self.save_lock()
        with self.assertRaisesRegex(psbtctl.ControlError, "omits"):
            psbtctl.read_lock(self.root)
        self.lock["files"].insert(0, removed)
        self.lock["files"][-1]["path"] = "../escape.txt"
        self.save_lock()
        with self.assertRaisesRegex(psbtctl.ControlError, "relative path"):
            psbtctl.read_lock(self.root)

    def test_original_split_edit_prevents_prepare_without_overwrite(self):
        target = self.original / "src/state.txt"
        target.write_text("keep original edit\n")
        with self.assertRaises(psbtctl.ControlError):
            psbtctl.prepare(self.root)
        self.assertEqual(target.read_text(), "keep original edit\n")
        self.assertFalse(psbtctl.source_path(self.root).exists())

    def test_unrelated_or_staged_edits_are_preserved(self):
        source = self.prepared()
        target = source / "untouched.txt"
        target.write_text("keep new edit\n")
        with self.assertRaisesRegex(psbtctl.ControlError, "outside"):
            psbtctl.prepare(self.root)
        self.assertEqual(target.read_text(), "keep new edit\n")
        target.write_text("preserve\n")
        self.git(source, "add", "src/state.txt")
        with self.assertRaisesRegex(psbtctl.ControlError, "Staged"):
            psbtctl.prepare(self.root)

    def test_untracked_and_hidden_index_changes_are_refused(self):
        source = self.prepared()
        extra = source / "keep.txt"
        extra.write_text("valuable\n")
        with self.assertRaisesRegex(psbtctl.ControlError, "untracked"):
            psbtctl.verify(self.root)
        self.assertEqual(extra.read_text(), "valuable\n")
        extra.unlink()
        self.git(source, "update-index", "--assume-unchanged", "untouched.txt")
        with self.assertRaisesRegex(psbtctl.ControlError, "index flags"):
            psbtctl.verify(self.root)

    def test_symlinked_source_or_patch_refused(self):
        target = self.root / "elsewhere"
        target.mkdir()
        source = psbtctl.source_path(self.root)
        source.symlink_to(target, target_is_directory=True)
        with self.assertRaisesRegex(psbtctl.ControlError, "symlink"):
            psbtctl.prepare(self.root)
        source.unlink()
        original = self.root / psbtctl.PATCH
        copied = self.root / "copy.patch"
        copied.write_bytes(original.read_bytes())
        original.unlink()
        original.symlink_to(copied)
        with self.assertRaisesRegex(psbtctl.ControlError, "symlink"):
            psbtctl.read_lock(self.root)

    def test_build_checks_job_bound_and_existing_cache_identity(self):
        source = self.prepared()
        with self.assertRaisesRegex(psbtctl.ControlError, "jobs"):
            psbtctl.build(9, root=self.root)
        (source / "build").mkdir()
        (source / "build/CMakeCache.txt").write_text("CMAKE_HOME_DIRECTORY:INTERNAL=/different/source\n")
        with patch.object(splitctl, "_run_stream") as run:
            with self.assertRaisesRegex(psbtctl.ControlError, "different source"):
                psbtctl.build(root=self.root)
            run.assert_not_called()

    def test_native_report_cannot_overwrite_or_escape(self):
        self.prepared()
        destination = self.root / "saved.json"
        destination.write_text("keep\n")
        with self.assertRaisesRegex(psbtctl.ControlError, "never overwritten"):
            psbtctl.native_test(destination, root=self.root)
        with self.assertRaisesRegex(psbtctl.ControlError, "inside this project"):
            psbtctl.native_test(self.root.parent / "outside-report.json", root=self.root)
        self.assertEqual(destination.read_text(), "keep\n")

    def test_native_report_requires_true_checks_cleanup_and_original_baseline(self):
        source = self.prepared()
        self.build_fixtures(source)
        expected = str(self.base / "build/bin/bitcoind")
        cases = [
            {"success": True, "checks": {**dict.fromkeys(psbtctl.REQUIRED_CHECKS, True), "all_assertions_passed": False}, "cleanup": {"all_owned_nodes_stopped": True}, "baseline_binary": expected},
            {"success": True, "checks": dict.fromkeys(psbtctl.REQUIRED_CHECKS, True), "cleanup": "wrong shape", "baseline_binary": expected},
            {"success": True, "checks": dict.fromkeys(psbtctl.REQUIRED_CHECKS, True), "cleanup": {"all_owned_nodes_stopped": True}, "baseline_binary": "wrong binary"},
            {"success": True, "checks": dict.fromkeys(psbtctl.REQUIRED_CHECKS, True), "cleanup": {"all_owned_nodes_stopped": True}, "baseline_binary": expected},
        ]
        for index, result in enumerate(cases):
            destination = self.root / f"run-{index}.json"
            def fake_run(command, cwd):
                self.assertIn(str(source / psbtctl.FEATURE), command)
                self.assertIn(f"--baseline-bitcoind={expected}", command)
                destination.write_text(json.dumps(result))
            with self.subTest(index=index), patch.object(splitctl, "_run_stream", side_effect=fake_run):
                if index == len(cases) - 1:
                    self.assertTrue(psbtctl.native_test(destination, root=self.root)["tested"])
                else:
                    with self.assertRaisesRegex(psbtctl.ControlError, "Native report"):
                        psbtctl.native_test(destination, root=self.root)

    def test_native_report_cannot_skip_or_upgrade_requested_advisory(self):
        baseline = self.base / "build/bin/bitcoind"
        result = {"success": True, "checks": dict.fromkeys(psbtctl.REQUIRED_CHECKS, True),
                  "cleanup": {"all_owned_nodes_stopped": True}, "baseline_binary": str(baseline)}
        with self.assertRaisesRegex(psbtctl.ControlError, "advisory checks"):
            psbtctl.validate_native_report(result, baseline, naza_required=True)
        result["checks"].update(dict.fromkeys(psbtctl.REQUIRED_ADVISORY_CHECKS, True))
        with self.assertRaisesRegex(psbtctl.ControlError, "advisory evidence"):
            psbtctl.validate_native_report(result, baseline, naza_required=True)
        result["intent_advisory"] = {
            "report": {"success": True, "source_provenance": "SIMULATED", "unsigned_intent_digest": "12" * 32,
                       "spending_authority": False, "consensus_authority": False, "physical_claim_verified": False, "private_keys_saved": False},
            "signed_verification": {"status": "AUTHENTICATED_INTENT_ADVISORY", "unsigned_intent_digest": "12" * 32,
                                    "spending_authority": False, "consensus_authority": False, "sequence_consumed": False},
        }
        self.assertEqual(psbtctl.validate_native_report(result, baseline, naza_required=True), result["checks"])
        result["intent_advisory"]["report"]["spending_authority"] = True
        with self.assertRaisesRegex(psbtctl.ControlError, "advisory result"):
            psbtctl.validate_native_report(result, baseline, naza_required=True)


if __name__ == "__main__":
    unittest.main()
