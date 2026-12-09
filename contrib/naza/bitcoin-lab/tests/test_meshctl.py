"""Focused local-mesh guards; mocked checks are not native integration evidence."""
import json
from pathlib import Path
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

import meshctl


def connected_snapshots():
    ports = [31001, 31002, 31003]
    return [{"index": index, "p2p_port": port, "rpc_port": port + 10,
             "getblockchaininfo": {"chain": "regtest", "blocks": 3, "bestblockhash": "a" * 64},
             "getnetworkinfo": {"networkactive": True, "connections": 2},
             "getpeerinfo": [{"addr": f"127.0.0.1:{ports[(index + 1) % 3]}", "inbound": False},
                             {"addr": f"127.0.0.1:{ports[(index - 1) % 3]}", "inbound": True}]}
            for index, port in enumerate(ports)]


class MeshTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def node(self, deadline=None):
        return meshctl.MeshNode(0, self.root / "node", 31001, 31011, "bitcoind", "bitcoin-cli",
                                deadline if deadline is not None else time.monotonic() + 60)

    def test_convergence_requires_all_three_tips_and_ring(self):
        snapshots = connected_snapshots()
        self.assertTrue(meshctl.assess_snapshots(snapshots)["healthy_for_this_demo"])
        snapshots[2]["getblockchaininfo"]["bestblockhash"] = "b" * 64
        self.assertFalse(meshctl.assess_snapshots(snapshots)["healthy_for_this_demo"])

    def test_missing_ring_link_is_unhealthy(self):
        snapshots = connected_snapshots()
        snapshots[0]["getpeerinfo"][0]["inbound"] = True
        assessment = meshctl.assess_snapshots(snapshots)
        self.assertTrue(assessment["converged"])
        self.assertFalse(assessment["healthy_for_this_demo"])

    def test_off_loopback_peer_is_rejected(self):
        snapshots = connected_snapshots()
        snapshots[1]["getpeerinfo"][0]["addr"] = "203.0.113.5:8333"
        with self.assertRaisesRegex(meshctl.MeshError, "non-loopback"):
            meshctl.assess_snapshots(snapshots)

    def test_peer_validation_never_resolves_hostnames(self):
        with patch("socket.getaddrinfo") as resolve:
            self.assertTrue(meshctl.loopback_peer("127.0.0.1:1234"))
            self.assertTrue(meshctl.loopback_peer("[::1]:1234"))
            self.assertFalse(meshctl.loopback_peer("localhost:1234"))
            self.assertFalse(meshctl.loopback_peer("127.0.0.1"))
            self.assertFalse(meshctl.loopback_peer(None))
        resolve.assert_not_called()

    def test_snapshot_count_and_chain_are_checked(self):
        snapshots = connected_snapshots()
        with self.assertRaisesRegex(meshctl.MeshError, "three distinct"):
            meshctl.assess_snapshots(snapshots[:2])
        snapshots[0]["getblockchaininfo"]["chain"] = "main"
        with self.assertRaisesRegex(meshctl.MeshError, "non-regtest"):
            meshctl.assess_snapshots(snapshots)

    def test_incomplete_snapshot_schema_is_rejected(self):
        snapshots = connected_snapshots()
        del snapshots[0]["getpeerinfo"]
        with self.assertRaisesRegex(meshctl.MeshError, "schema"):
            meshctl.assess_snapshots(snapshots)

    def test_wrong_chain_prevents_mutation(self):
        node = self.node()
        response = subprocess.CompletedProcess([], 0, json.dumps({"chain": "main"}), "")
        with patch("meshctl.subprocess.run", return_value=response) as run:
            with self.assertRaisesRegex(meshctl.MeshError, "not regtest"):
                node.mutate("generatetoaddress", "3", "unused")
        self.assertEqual(run.call_count, 1)
        self.assertEqual(run.call_args.args[0][-1], "getblockchaininfo")
        self.assertIn("-rpcconnect=127.0.0.1", run.call_args.args[0])
        self.assertNotIn("shell", run.call_args.kwargs)

    def test_expired_deadline_prevents_subprocess(self):
        node = self.node(deadline=time.monotonic() - 1)
        with patch("meshctl.subprocess.run") as run:
            with self.assertRaisesRegex(meshctl.MeshError, "deadline"):
                node.rpc("getblockchaininfo")
        run.assert_not_called()

    def test_subprocess_timeout_has_bounded_error(self):
        node = self.node()
        with patch("meshctl.subprocess.run", side_effect=subprocess.TimeoutExpired(["bitcoin-cli"], 5)):
            with self.assertRaisesRegex(meshctl.MeshError, "timed out"):
                node.rpc("getblockchaininfo")

    def test_expired_wait_has_no_attempt(self):
        with patch("time.sleep") as sleep, patch("builtins.print") as predicate:
            with self.assertRaisesRegex(meshctl.MeshError, "expired"):
                meshctl.wait_until(predicate, time.monotonic() - 1, "expired")
        sleep.assert_not_called()
        predicate.assert_not_called()

    def test_config_keeps_network_only_settings_in_regtest_section(self):
        node = self.node()
        global_settings, regtest = node.config.read_text().split("[regtest]\n")
        self.assertNotIn("connect=", global_settings)
        self.assertNotIn("bind=", global_settings)
        self.assertIn("connect=0\n", regtest)
        self.assertIn("bind=127.0.0.1:31001\n", regtest)
        self.assertIn("rpcbind=127.0.0.1\n", regtest)

    def test_existing_output_stops_before_any_nodes(self):
        output = self.root / "report.json"
        output.write_text("untouched")
        with patch("meshctl.MeshNode") as node:
            with self.assertRaisesRegex(meshctl.MeshError, "overwrite"):
                meshctl.run_demo("bitcoind", "bitcoin-cli", output)
        node.assert_not_called()
        self.assertEqual(output.read_text(), "untouched")

    def test_failed_start_still_closes_the_owned_node(self):
        output = self.root / "report.json"
        with patch("meshctl.MeshNode") as node:
            node.return_value.start.side_effect = meshctl.MeshError("startup failed")
            with self.assertRaisesRegex(meshctl.MeshError, "startup failed"):
                meshctl.run_demo("bitcoind", "bitcoin-cli", output)
        node.return_value.close.assert_called_once()
        self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()
