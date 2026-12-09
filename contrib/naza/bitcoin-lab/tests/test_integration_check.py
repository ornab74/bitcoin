import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import integration_check
from labctl import LabError


class FakeLab:
    """Fault injection only; this does not represent a real-node test."""

    def __init__(self, *, preexisting=False, invalidate_error=None, restore_error=None,
                 stop_error=None, stuck=False, stop_applies_before_error=False, demo_error=None):
        self.preexisting = preexisting
        self.invalidate_error, self.restore_error = invalidate_error, restore_error
        self.stop_error, self.stuck = stop_error, stuck
        self.stop_applies_before_error, self.demo_error = stop_applies_before_error, demo_error
        self.invalidated = False
        self.running = True
        self.restore_calls = self.stop_calls = self.status_calls = 0

    def start(self):
        return {"already_running": self.preexisting}

    def demo(self):
        if self.demo_error is not None:
            raise self.demo_error
        return {"confirmations": 1}

    def _mutate(self, method, *params):
        if method == "invalidateblock":
            self.invalidated = True
            if self.invalidate_error is not None:
                raise self.invalidate_error
        elif method == "reconsiderblock":
            self.restore_calls += 1
            if self.restore_error is not None:
                raise self.restore_error
            self.invalidated = False
        else:
            raise AssertionError(f"Unexpected mutation {method}")

    def _rpc(self, method, *params):
        if method != "getblockheader":
            raise AssertionError(f"Unexpected RPC {method}")
        return {"confirmations": -1 if self.invalidated else 1}

    def stop(self):
        self.stop_calls += 1
        if self.stop_applies_before_error:
            self.running = False
        if self.stop_error is not None:
            raise self.stop_error
        if not self.stuck:
            self.running = False
        return {"shutdown_requested": True}

    def status(self):
        self.status_calls += 1
        return {"running": self.running}


class IntegrationCleanupTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.output = Path(temporary.name) / "run"

    @contextlib.contextmanager
    def injected(self, lab):
        def make_record(*args, **kwargs):
            return {"context": {"chain": "regtest"}, "seed": kwargs.get("seed", 7)}

        def verify(_lab, record, receipt):
            if record["context"]["chain"] != "regtest":
                raise ValueError("wrong context")
            if record["seed"] != 7:
                raise ValueError("different record")
            if lab.invalidated:
                raise ValueError("inactive block")
            return {"active_chain_inclusion_verified": True}

        with mock.patch.object(integration_check, "LabController", return_value=lab), \
             mock.patch.object(integration_check.oraclelab, "make_record", side_effect=make_record), \
             mock.patch.object(integration_check.anchorctl, "anchor", return_value={"blockhash": "a" * 64}), \
             mock.patch.object(integration_check.anchorctl, "verify_anchor", side_effect=verify), \
             mock.patch.object(integration_check.anchorctl, "write_new"), \
             mock.patch.object(integration_check.time, "sleep"):
            yield

    def report(self):
        return json.loads((self.output / "report.json").read_text())

    def test_invalidation_timeout_after_apply_is_restored(self):
        original = LabError("invalidation RPC timed out after apply")
        lab = FakeLab(invalidate_error=original)
        with self.injected(lab), self.assertRaises(LabError) as raised:
            integration_check.run(self.output, "fake-cli", "fake-node")
        self.assertIs(raised.exception, original)
        self.assertFalse(lab.invalidated)
        self.assertEqual(lab.restore_calls, 1)
        self.assertFalse(self.report()["success"])
        self.assertTrue(self.report()["stopped"])

    def test_restoration_failure_preserves_original_exception(self):
        original = LabError("invalidation timeout")
        lab = FakeLab(invalidate_error=original, restore_error=LabError("restoration failed"))
        with self.injected(lab), self.assertRaises(LabError) as raised:
            integration_check.run(self.output, "fake-cli", "fake-node")
        self.assertIs(raised.exception, original)
        self.assertEqual(lab.restore_calls, 1)
        self.assertEqual(self.report()["restoration_error"], "restoration failed")

    def test_stop_failure_makes_report_and_cli_unsuccessful(self):
        lab = FakeLab(stop_error=LabError("stop failed"))
        with self.injected(lab):
            result = integration_check.run(self.output, "fake-cli", "fake-node")
        self.assertFalse(result["success"])
        self.assertFalse(result["stopped"])
        self.assertEqual(result["shutdown_error"], "stop failed")
        self.assertEqual(lab.status_calls, 30)
        self.assertFalse(self.report()["success"])
        with mock.patch.object(integration_check, "run", return_value=result), \
             mock.patch("sys.argv", ["integration_check.py", "--output-dir", "unused"]), \
             contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(integration_check.main(), 1)

    def test_polling_exhaustion_makes_report_unsuccessful(self):
        lab = FakeLab(stuck=True)
        with self.injected(lab):
            result = integration_check.run(self.output, "fake-cli", "fake-node")
        self.assertFalse(result["success"])
        self.assertFalse(result["stopped"])
        self.assertIn("not confirmed", result["shutdown_error"])
        self.assertEqual(lab.status_calls, 30)

    def test_preexisting_node_is_left_running(self):
        lab = FakeLab(preexisting=True)
        with self.injected(lab):
            result = integration_check.run(self.output, "fake-cli", "fake-node")
        self.assertTrue(result["success"])
        self.assertTrue(result["preexisting_node_left_running"])
        self.assertTrue(lab.running)
        self.assertEqual(lab.stop_calls, 0)
        self.assertEqual(lab.status_calls, 0)

    def test_stop_failure_does_not_mask_primary_failure(self):
        original = ValueError("transfer failed")
        lab = FakeLab(demo_error=original, stop_error=LabError("stop also failed"))
        with self.injected(lab), self.assertRaises(ValueError) as raised:
            integration_check.run(self.output, "fake-cli", "fake-node")
        self.assertIs(raised.exception, original)
        self.assertEqual(self.report()["error"], "transfer failed")
        self.assertEqual(self.report()["shutdown_error"], "stop also failed")
        self.assertFalse(self.report()["success"])

    def test_uncertain_stop_that_is_confirmed_stopped_is_successful(self):
        lab = FakeLab(stop_error=LabError("stop response lost"), stop_applies_before_error=True)
        with self.injected(lab):
            result = integration_check.run(self.output, "fake-cli", "fake-node")
        self.assertTrue(result["success"])
        self.assertTrue(result["stopped"])
        self.assertEqual(result["shutdown_request_error"], "stop response lost")
        self.assertEqual(lab.status_calls, 1)


if __name__ == "__main__":
    unittest.main()
