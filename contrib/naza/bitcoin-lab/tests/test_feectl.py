"""Exact local source preservation and native result gates for the fee increment."""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import shutil
import unittest
from unittest.mock import patch

import feectl
import psbtctl
import splitctl
import test_psbtctl as fixtures


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@unittest.skipUnless(shutil.which("git"), "Git is required for local workflow checks")
class FeeControlTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.PSBTControlTests("runTest")
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.root = self.fixture.root
        self.base = self.fixture.base
        self.git = self.fixture.git
        psbtctl.prepare(self.root)
        self.original = psbtctl.source_path(self.root)
        content = (
            "diff --git a/src/state.txt b/src/state.txt\n"
            "--- a/src/state.txt\n+++ b/src/state.txt\n@@ -1 +1 @@\n-psbt\n+fee\n"
            "diff --git a/test/functional/feature_labsplit_fee.py b/test/functional/feature_labsplit_fee.py\n"
            "new file mode 100644\n--- /dev/null\n+++ b/test/functional/feature_labsplit_fee.py\n"
            "@@ -0,0 +1 @@\n+# synthetic fee fixture\n"
        )
        (self.root / feectl.PATCH).write_text(content)
        self.lock = copy.deepcopy(self.fixture.lock)
        self.lock["previous_lock_sha256"] = digest((self.root / "psbt.lock.json").read_bytes())
        self.lock["patches"].append({"path": feectl.PATCH, "sha256": digest(content.encode())})
        for entry in self.lock["files"]:
            entry["fee_sha256"] = entry["psbt_sha256"]
            if entry["path"] == "src/state.txt":
                entry["fee_sha256"] = digest(b"fee\n")
        self.lock["files"].append({"path": feectl.FEATURE, "upstream_sha256": None,
                                   "baseline_sha256": None, "split_sha256": None,
                                   "psbt_sha256": None, "fee_sha256": digest(b"# synthetic fee fixture\n")})
        self.save_lock()

    def save_lock(self):
        (self.root / "fee.lock.json").write_text(json.dumps(self.lock))

    def prepared(self):
        self.assertEqual(feectl.prepare(self.root)["state"], "fee")
        return feectl.source_path(self.root)

    def report(self, *, advisory=False):
        reviews = []
        for version, old, new in [(0, "11", "22"), (2, "33", "44")]:
            reviews.append({"psbt_version": version, "review": {
                "status": "FEE_REPLACEMENT_REVIEWED", "approved": True, "passes_selected_review_policy": True,
                "original": {"unsigned_intent_digest": old * 32},
                "replacement": {"unsigned_intent_digest": new * 32},
                "authority": {name: False for name in ("spending_authority", "consensus_authority", "owner_authorization_supplied", "broadcast_authority")},
            }})
        result = {"success": True, "checks": dict.fromkeys(feectl.REQUIRED_CHECKS, True),
                  "cleanup": {"all_owned_nodes_stopped": True},
                  "baseline_binary": str(self.base / "build/bin/bitcoind"), "fee_reviews": reviews}
        if advisory:
            result["checks"].update(dict.fromkeys(feectl.REQUIRED_ADVISORY_CHECKS, True))
            def advisory_report(intent):
                return {"success": True, "source_provenance": "SIMULATED", "unsigned_intent_digest": intent * 32,
                        "spending_authority": False, "consensus_authority": False,
                        "physical_claim_verified": False, "private_keys_saved": False}
            result["fee_advisory"] = {
                "old_advisory_rejected": True, "old_error": "WRONG_CONTEXT",
                "original_report": advisory_report("33"), "replacement_report": advisory_report("44"),
                "signed_verification": {"status": "AUTHENTICATED_INTENT_ADVISORY", "unsigned_intent_digest": "44" * 32,
                                        "spending_authority": False, "consensus_authority": False, "sequence_consumed": False},
            }
        return result

    def validate(self, result, *, advisory=False):
        return feectl.validate_native_report(result, self.base / "build/bin/bitcoind", naza_required=advisory)

    def test_four_patches_preserve_originals_and_prepare_is_idempotent(self):
        trees = (self.base, splitctl.source_path(self.root), self.original)
        before = [(tree / "src/state.txt").read_bytes() for tree in trees]
        source = self.prepared()
        self.assertEqual((source / "src/state.txt").read_bytes(), b"fee\n")
        self.assertEqual(feectl.prepare(self.root)["state"], "fee")
        self.assertEqual(before, [(tree / "src/state.txt").read_bytes() for tree in trees])
        self.assertEqual(psbtctl.verify(self.root)["state"], "psbt")

    def test_registered_worktree_resumes_after_exact_previous_stage(self):
        source = feectl.source_path(self.root)
        self.git(self.base, "worktree", "add", "--detach", str(source), self.fixture.fixture.commit)
        self.assertEqual(feectl.verify(self.root)["state"], "upstream")
        for entry in self.lock["patches"][:3]:
            self.git(source, "apply", str(self.root / entry["path"]))
        self.assertEqual(feectl.verify(self.root)["state"], "psbt")
        self.assertEqual(feectl.prepare(self.root)["state"], "fee")

    def test_changed_previous_lock_or_fourth_patch_refused_before_clone(self):
        prior = self.root / "psbt.lock.json"
        original = prior.read_bytes()
        prior.write_bytes(original + b"\n")
        with self.assertRaisesRegex(feectl.ControlError, "Previous PSBT lock"):
            feectl.prepare(self.root)
        prior.write_bytes(original)
        patch_file = self.root / feectl.PATCH
        patch_file.write_text(patch_file.read_text() + "changed\n")
        with self.assertRaisesRegex(feectl.ControlError, "pinned digest"):
            feectl.prepare(self.root)
        self.assertFalse(feectl.source_path(self.root).exists())

    def test_historical_hash_cannot_be_rewritten_or_omitted(self):
        original = copy.deepcopy(self.lock)
        self.lock["files"][0]["psbt_sha256"] = "1" * 64
        self.save_lock()
        with self.assertRaisesRegex(feectl.ControlError, "historical source identity"):
            feectl.read_lock(self.root)
        self.lock = original
        self.lock["files"].pop(0)
        self.save_lock()
        with self.assertRaisesRegex(feectl.ControlError, "omits"):
            feectl.read_lock(self.root)

    def test_old_source_edits_are_preserved_and_prevent_new_prepare(self):
        p = self.original / "src/state.txt"
        p.write_text("keep this previous-stage edit\n")
        with self.assertRaises(feectl.ControlError):
            feectl.prepare(self.root)
        self.assertEqual(p.read_text(), "keep this previous-stage edit\n")
        self.assertFalse(feectl.source_path(self.root).exists())

    def test_unrelated_staged_and_untracked_changes_are_preserved(self):
        source = self.prepared()
        unrelated = source / "untouched.txt"
        unrelated.write_text("keep\n")
        with self.assertRaisesRegex(feectl.ControlError, "outside"):
            feectl.prepare(self.root)
        self.assertEqual(unrelated.read_text(), "keep\n")
        unrelated.write_text("preserve\n")
        self.git(source, "add", "src/state.txt")
        with self.assertRaisesRegex(feectl.ControlError, "Staged"):
            feectl.verify(self.root)
        self.git(source, "restore", "--staged", "src/state.txt")
        extra = source / "keep.txt"
        extra.write_text("valuable\n")
        with self.assertRaisesRegex(feectl.ControlError, "untracked"):
            feectl.verify(self.root)
        self.assertEqual(extra.read_text(), "valuable\n")

    def test_symlinks_and_hidden_index_flags_are_refused(self):
        source = self.prepared()
        self.git(source, "update-index", "--assume-unchanged", "untouched.txt")
        with self.assertRaisesRegex(feectl.ControlError, "index flags"):
            feectl.verify(self.root)
        self.git(source, "update-index", "--no-assume-unchanged", "untouched.txt")
        target = self.root / feectl.PATCH
        saved = self.root / "copy.patch"
        saved.write_bytes(target.read_bytes())
        target.unlink()
        target.symlink_to(saved)
        with self.assertRaisesRegex(feectl.ControlError, "symlink"):
            feectl.read_lock(self.root)

    def test_build_job_and_cache_identity_limits(self):
        source = self.prepared()
        with self.assertRaisesRegex(feectl.ControlError, "jobs"):
            feectl.build(9, root=self.root)
        (source / "build").mkdir()
        (source / "build/CMakeCache.txt").write_text("CMAKE_HOME_DIRECTORY:INTERNAL=/another/source\n")
        with patch.object(splitctl, "_run_stream") as run:
            with self.assertRaisesRegex(feectl.ControlError, "different source"):
                feectl.build(root=self.root)
            run.assert_not_called()

    def test_report_cannot_overwrite_or_escape(self):
        self.prepared()
        destination = self.root / "existing.json"
        destination.write_text("keep\n")
        with self.assertRaisesRegex(feectl.ControlError, "never overwritten"):
            feectl.native_test(destination, root=self.root)
        with self.assertRaisesRegex(feectl.ControlError, "inside this project"):
            feectl.native_test(self.root.parent / "outside.json", root=self.root)
        self.assertEqual(destination.read_text(), "keep\n")

    def test_native_wrapper_uses_fixed_binary_source_and_external_cache(self):
        source = self.prepared()
        self.fixture.build_fixtures(source)
        destination = self.root / "new-report.json"
        result = self.report()
        def native_run(command, cwd):
            self.assertIn(str(source / feectl.FEATURE), command)
            self.assertIn(f"--baseline-bitcoind={self.base / 'build/bin/bitcoind'}", command)
            self.assertTrue(any(arg.startswith(f"--cachedir={self.root / '.state/fee-tests'}/") for arg in command))
            destination.write_text(json.dumps(result))
        with patch.object(splitctl, "_run_stream", side_effect=native_run):
            self.assertTrue(feectl.native_test(destination, root=self.root)["tested"])

    def test_missing_false_checks_wrong_baseline_or_cleanup_rejected(self):
        self.assertEqual(self.validate(self.report()), self.report()["checks"])
        for change in ("missing", "false", "baseline", "cleanup"):
            result = self.report()
            if change == "missing": result["checks"].pop("private_fee_psbt_v2")
            if change == "false": result["checks"]["independent_fee_review_passed"] = False
            if change == "baseline": result["baseline_binary"] = "different"
            if change == "cleanup": result["cleanup"] = {"all_owned_nodes_stopped": False}
            with self.subTest(change=change), self.assertRaisesRegex(feectl.ControlError, "Native fee report"):
                self.validate(result)

    def test_fee_reviews_require_both_versions_complete_evidence_and_no_authority(self):
        for change in ("missing", "duplicate", "wrong-type", "incomplete", "authority", "same-intent"):
            result = self.report()
            if change == "missing": result.pop("fee_reviews")
            if change == "duplicate": result["fee_reviews"][1]["psbt_version"] = 0
            if change == "wrong-type": result["fee_reviews"][1]["psbt_version"] = {}
            if change == "incomplete": result["fee_reviews"][1]["review"]["approved"] = False
            if change == "authority": result["fee_reviews"][1]["review"]["authority"]["spending_authority"] = True
            if change == "same-intent": result["fee_reviews"][0]["review"]["replacement"] = result["fee_reviews"][0]["review"]["original"]
            with self.subTest(change=change), self.assertRaisesRegex(feectl.ControlError, "Native fee report"):
                self.validate(result)

    def test_requested_advisory_cannot_be_skipped_or_bind_unrelated_replacement(self):
        with self.assertRaisesRegex(feectl.ControlError, "advisory checks"):
            self.validate(self.report(), advisory=True)
        self.assertEqual(self.validate(self.report(advisory=True), advisory=True), self.report(advisory=True)["checks"])
        for change in ("old-accepted", "same-intent", "unrelated", "authority", "wrong-new-binding"):
            result = self.report(advisory=True)
            advisory = result["fee_advisory"]
            if change == "old-accepted": advisory["old_advisory_rejected"] = False
            if change == "same-intent": advisory["replacement_report"]["unsigned_intent_digest"] = "33" * 32
            if change == "unrelated": advisory["original_report"]["unsigned_intent_digest"] = "55" * 32
            if change == "authority": advisory["replacement_report"]["consensus_authority"] = True
            if change == "wrong-new-binding": advisory["signed_verification"]["unsigned_intent_digest"] = "33" * 32
            with self.subTest(change=change), self.assertRaisesRegex(feectl.ControlError, "Native fee report"):
                self.validate(result, advisory=True)


if __name__ == "__main__":
    unittest.main()
