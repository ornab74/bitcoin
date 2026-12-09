"""Recovery source preservation, native launch selection and result boundaries."""
from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import feectl
import recoveryctl
import recovery_policy
import splitctl
from test_recovery_policy import KEYS


class RecoveryControlTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / ".work/bitcoin-fee"
        self.base = self.root / ".work/bitcoin"
        self.source.mkdir(parents=True)
        self.base.mkdir(parents=True)
        (self.root / "fee.lock.json").write_text('{"fixture":"fee"}\n')
        for name in recoveryctl.LOCKED_FILES:
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("# fixture: " + name + "\n")
        self.lock = {
            "schema": recoveryctl.LOCK_SCHEMA, "native_stage": "fee", "native_patch_added": False,
            "native_parent": {"path": "fee.lock.json", "sha256": splitctl._sha(self.root / "fee.lock.json")},
            "files": [{"path": name, "sha256": splitctl._sha(self.root / name)} for name in sorted(recoveryctl.LOCKED_FILES)],
        }
        self.save_lock()
        for directory, names in [(self.base, ["bitcoind"]), (self.source, ["bitcoind", "bitcoin-cli", "bitcoin-util"])]:
            for name in names:
                binary = directory / "build/bin" / name
                binary.parent.mkdir(parents=True, exist_ok=True)
                binary.write_text("#!/bin/sh\nexit 0\n")
                binary.chmod(0o700)
        self.config = self.source / "build/test/config.ini"
        self.config.parent.mkdir(parents=True)
        self.config.write_text(
            f"[environment]\nSRCDIR={self.source}\nBUILDDIR={self.source / 'build'}\n"
            f"RPCAUTH={self.source / 'share/rpcauth/rpcauth.py'}\nEXEEXT=\n"
            "[components]\nENABLE_WALLET=true\nENABLE_CLI=true\nENABLE_BITCOIND=true\nENABLE_BITCOIN_UTIL=true\n")
        self.addCleanup(patch.stopall)
        patch.object(feectl, "verify", return_value={"state": "fee", "source": str(self.source), "commit": "11" * 20}).start()
        patch.object(feectl, "_original_psbt", return_value=self.root / ".work/bitcoin-psbt").start()
        patch.object(splitctl, "_baseline_verified", return_value=self.base).start()

    def save_lock(self):
        (self.root / "recovery.lock.json").write_text(json.dumps(self.lock))

    def report(self, advisory=False):
        reviews = []
        policy = recovery_policy.make_policy(KEYS[0], KEYS[1:], 6)
        policy_digest = recovery_policy.digest(policy)
        identities = [("owner-v0", 0, "owner"), ("owner-v2", 2, "owner"),
                      ("recovery-v0", 0, "recovery"), ("recovery-v2", 2, "recovery"),
                      ("mature-owner-alternative-v2", 2, "owner"), ("reorg-recovery-v2", 2, "recovery")]
        for index, (label, version, branch) in enumerate(identities, 1):
            reviews.append({"label": label, "psbt_version": version, "requested_branch": branch,
                "review": {"status": "RECOVERY_PROPOSAL_REVIEWED", "approved": True,
                    "passes_selected_review_policy": True,
                    "selection": {"requested_branch": branch, "expected_policy_digest": policy_digest},
                    "policy": policy, "container": {"psbt_version": version},
                    "branch": {"requested": branch, "executed_branch_verified": False, "maturity_verified": False},
                    "unsigned_intent_digest": f"{index:064x}",
                    "authority": {name: False for name in ("spending_authority", "consensus_authority", "owner_authorization_supplied", "broadcast_authority")}}})
        value = {"success": True, "checks": {name: True for name in recoveryctl.REQUIRED_CHECKS},
                 "baseline_binary": str(self.base / "build/bin/bitcoind"),
                 "cleanup": {"all_owned_nodes_stopped": True}, "recovery_reviews": reviews,
                 "policy": policy, "policy_digest": policy_digest,
                 "maturity": {"funding_height": 104, "delay_blocks": 6, "earliest_inclusion_height": 110,
                              "observed_before_tip": 108, "eligible_tip": 109}}
        if advisory:
            value["checks"].update({name: True for name in recoveryctl.REQUIRED_ADVISORY_CHECKS})
            intent = reviews[-1]["review"]["unsigned_intent_digest"]
            value["recovery_advisory"] = {
                "report": {"success": True, "source_provenance": "SIMULATED", "unsigned_intent_digest": intent,
                           **{name: False for name in ("spending_authority", "consensus_authority", "physical_claim_verified", "private_keys_saved")}},
                "signed_verification": {"status": "AUTHENTICATED_INTENT_ADVISORY", "unsigned_intent_digest": intent,
                                        "spending_authority": False, "consensus_authority": False, "sequence_consumed": False}}
        return value

    def validate(self, value, advisory=False):
        return recoveryctl.validate_native_report(value, self.base / "build/bin/bitcoind", naza_required=advisory)

    def test_helper_and_parent_changes_are_detected(self):
        self.assertEqual(recoveryctl.verify(self.root)["helper_count"], 12)
        target = self.root / "recovery_policy.py"
        original = target.read_bytes()
        target.write_bytes(original + b"# changed\n")
        with self.assertRaisesRegex(recoveryctl.ControlError, "pinned digest"):
            recoveryctl.verify(self.root)
        target.write_bytes(original)
        (self.root / "fee.lock.json").write_text("{}")
        with self.assertRaisesRegex(recoveryctl.ControlError, "preserved fee parent"):
            recoveryctl.verify(self.root)

    def test_lock_cannot_omit_duplicate_or_redirect_helpers(self):
        original = copy.deepcopy(self.lock)
        for mode in ("omit", "duplicate", "traverse", "schema"):
            self.lock = copy.deepcopy(original)
            if mode == "omit": self.lock["files"].pop()
            if mode == "duplicate": self.lock["files"][1] = self.lock["files"][0]
            if mode == "traverse": self.lock["files"][0]["path"] = "../outside.py"
            if mode == "schema": self.lock["native_patch_added"] = True
            self.save_lock()
            with self.subTest(mode=mode), self.assertRaises(recoveryctl.ControlError):
                recoveryctl.read_lock(self.root)

    def test_symlink_helper_and_config_paths_are_refused(self):
        target = self.root / "recovery_policy.py"
        saved = self.root / "copy.py"
        target.rename(saved)
        target.symlink_to(saved)
        with self.assertRaisesRegex(recoveryctl.ControlError, "symlink"):
            recoveryctl.verify(self.root)
        self.config.write_text(self.config.read_text().replace(str(self.source / "build"), str(self.base / "build")))
        with self.assertRaisesRegex(recoveryctl.ControlError, "outside"):
            recoveryctl._read_native_config(self.source)

    def test_native_stage_must_be_complete(self):
        with patch.object(feectl, "verify", return_value={"state": "psbt"}):
            with self.assertRaisesRegex(recoveryctl.ControlError, "completed existing fee source"):
                recoveryctl.verify(self.root)

    def test_report_and_companion_files_are_never_overwritten(self):
        destination = self.root / "new.json"
        companion = self.root / "new-vectors"
        companion.mkdir()
        with patch.object(recoveryctl, "_run_stream") as run:
            with self.assertRaisesRegex(recoveryctl.ControlError, "never overwritten"):
                recoveryctl.native_test(destination, root=self.root)
            run.assert_not_called()
        self.assertTrue(companion.is_dir())

    def test_report_cannot_escape_or_mutate_native_source(self):
        for destination in (self.root.parent / "outside.json", self.source / "untracked.json"):
            with self.subTest(destination=destination), self.assertRaisesRegex(recoveryctl.ControlError, "outside source checkouts"):
                recoveryctl.native_test(destination, root=self.root)

    def test_wrapper_fixes_binary_overrides_and_keeps_cache_outside_source(self):
        destination = self.root / "new.json"
        def execute(command, cwd, environment):
            self.assertEqual(cwd, self.root)
            self.assertIn(str(self.root / recoveryctl.FEATURE), command)
            self.assertIn(f"--configfile={self.config}", command)
            self.assertIn(f"--baseline-bitcoind={self.base / 'build/bin/bitcoind'}", command)
            self.assertEqual(environment["BITCOIND"], str(self.source / "build/bin/bitcoind"))
            self.assertNotIn("BITCOIN_CMD", environment)
            self.assertTrue(any(arg.startswith(f"--cachedir={self.root / '.state/recovery-tests'}/") for arg in command))
            self.assertTrue(Path(environment["TMPDIR"]).is_relative_to(self.root))
            destination.write_text(json.dumps(self.report()))
        with patch.dict(os.environ, {"BITCOIND": "/unselected/daemon", "BITCOIN_CMD": "unselected wrapper"}), patch.object(recoveryctl, "_run_stream", side_effect=execute):
            result = recoveryctl.native_test(destination, root=self.root)
            self.assertEqual(os.environ["BITCOIND"], "/unselected/daemon")
        self.assertTrue(result["tested"])
        self.assertTrue(result["binary_identities_unchanged"])
        self.assertTrue((self.root / "new-controller.json").is_file())

    def test_binary_mutation_during_test_fails_gate(self):
        destination = self.root / "new.json"
        def execute(command, cwd, environment):
            destination.write_text(json.dumps(self.report()))
            (self.source / "build/bin/bitcoind").write_text("#!/bin/sh\nexit 1\n")
        with patch.object(recoveryctl, "_run_stream", side_effect=execute):
            with self.assertRaisesRegex(recoveryctl.ControlError, "identities changed"):
                recoveryctl.native_test(destination, root=self.root)
        self.assertFalse((self.root / "new-controller.json").exists())

    def test_missing_checks_or_cleanup_cannot_pass(self):
        for mode in ("missing", "false", "cleanup", "baseline"):
            report = self.report()
            if mode == "missing": report["checks"].pop("recovery_at_boundary_allowed")
            if mode == "false": report["checks"]["recovery_at_boundary_allowed"] = False
            if mode == "cleanup": report["cleanup"]["all_owned_nodes_stopped"] = False
            if mode == "baseline": report["baseline_binary"] = "another"
            with self.subTest(mode=mode), self.assertRaisesRegex(recoveryctl.ControlError, "required checks"):
                self.validate(report)

    def test_incomplete_or_duplicate_reviews_and_authority_claims_refused(self):
        self.validate(self.report())
        for mode in ("duplicate", "incomplete", "branch", "branch-display", "maturity", "authority", "container-version", "policy-pin"):
            report = self.report()
            review = report["recovery_reviews"][0]["review"]
            if mode == "duplicate": report["recovery_reviews"][1] = report["recovery_reviews"][0]
            if mode == "incomplete": review["approved"] = False
            if mode == "branch": review["selection"]["requested_branch"] = "recovery"
            if mode == "branch-display": review["branch"]["requested"] = "recovery"
            if mode == "maturity": review["branch"]["maturity_verified"] = True
            if mode == "authority": review["authority"]["spending_authority"] = True
            if mode == "container-version": review["container"]["psbt_version"] = 2
            if mode == "policy-pin": review["selection"]["expected_policy_digest"] = "aa" * 32
            with self.subTest(mode=mode), self.assertRaises(recoveryctl.ControlError):
                self.validate(report)

    def test_off_by_one_maturity_and_boolean_height_refused(self):
        for name in ("funding_height", "earliest_inclusion_height", "observed_before_tip", "eligible_tip", "delay_blocks"):
            report = self.report()
            report["maturity"][name] += 1
            with self.subTest(name=name), self.assertRaisesRegex(recoveryctl.ControlError, "maturity boundary"):
                self.validate(report)
        report = self.report()
        report["maturity"]["funding_height"] = True
        with self.assertRaisesRegex(recoveryctl.ControlError, "maturity boundary"):
            self.validate(report)

    def test_requested_advisory_must_match_recovery_intent_and_limits(self):
        with self.assertRaisesRegex(recoveryctl.ControlError, "advisory checks"):
            self.validate(self.report(), advisory=True)
        self.validate(self.report(advisory=True), advisory=True)
        for mode in ("owner", "unrelated", "authority", "physical", "wrong-binding"):
            report = self.report(advisory=True)
            advisory = report["recovery_advisory"]
            if mode == "owner": advisory["report"]["unsigned_intent_digest"] = report["recovery_reviews"][0]["review"]["unsigned_intent_digest"]
            if mode == "unrelated": advisory["report"]["unsigned_intent_digest"] = "ff" * 32
            if mode == "authority": advisory["signed_verification"]["consensus_authority"] = True
            if mode == "physical": advisory["report"]["physical_claim_verified"] = True
            if mode == "wrong-binding": advisory["signed_verification"]["unsigned_intent_digest"] = "ee" * 32
            with self.subTest(mode=mode), self.assertRaisesRegex(recoveryctl.ControlError, "advisory binding"):
                self.validate(report, advisory=True)


if __name__ == "__main__":
    unittest.main()
