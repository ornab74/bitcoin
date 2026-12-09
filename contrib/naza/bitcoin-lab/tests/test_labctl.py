"""Safety-focused unit tests. These do not run a real Bitcoin Core node."""

import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import labctl


class ControllerTests(unittest.TestCase):
    MISSING_COOKIE = ("error: Could not locate RPC credentials. No authentication cookie could be found, "
                      "and RPC password is not set. See -rpcpassword and -stdinrpcpass. "
                      "Configuration file: (managed bitcoin.conf)")

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.lab = labctl.LabController(self.root)

    @staticmethod
    def rpc_result(value):
        return subprocess.CompletedProcess([], 0, json.dumps(value), "")

    def test_prepares_private_isolated_config_idempotently(self):
        result = self.lab.prepare_config()
        self.assertEqual(result["chain"], "regtest")
        self.assertEqual(self.lab.config.read_text(), labctl.CONFIG)
        self.assertEqual(json.loads(self.lab.marker.read_text()), labctl.OWNER)
        self.assertEqual(self.lab.prepare_config(), result)
        for setting in ("regtest=1", "listen=0", "connect=0", "dnsseed=0", "fixedseeds=0",
                        "discover=0", "listenonion=0", "rpcbind=127.0.0.1", "rpcport=28443"):
            self.assertIn(setting + "\n", self.lab.config.read_text())
        self.assertEqual(self.lab.config.stat().st_mode & 0o777, 0o600)
        global_settings, regtest_settings = self.lab.config.read_text().split("[regtest]\n")
        self.assertNotIn("connect=0", global_settings)
        self.assertIn("connect=0\n", regtest_settings)

    def test_fresh_node_missing_cookie_is_offline(self):
        self.lab.prepare_config()
        missing = subprocess.CompletedProcess([], 1, "", self.MISSING_COOKIE)
        with patch("labctl.subprocess.run", return_value=missing):
            self.assertFalse(self.lab.status()["running"])

    def test_first_start_launches_without_cookie_then_checks_readiness(self):
        missing = subprocess.CompletedProcess([], 1, "", self.MISSING_COOKIE)
        responses = [missing, self.rpc_result({"chain": "regtest"}),
                     self.rpc_result({"chain": "regtest"}), self.rpc_result(0), self.rpc_result([])]
        with patch("labctl.subprocess.run", side_effect=responses), \
                patch("labctl.subprocess.Popen") as popen:
            popen.return_value.poll.return_value = None
            result = self.lab.start()
        self.assertTrue(result["running"])
        self.assertFalse(result["already_running"])
        popen.assert_called_once()
        self.assertEqual(popen.call_args.args[0],
                         ["bitcoind", "-regtest", f"-datadir={self.lab.datadir}",
                          f"-conf={self.lab.config}", "-daemon=0", "-server=1"])
        popen.return_value.terminate.assert_not_called()

    def test_missing_credentials_with_existing_cookie_is_not_treated_as_offline(self):
        self.lab.prepare_config()
        cookie = self.lab.datadir / "regtest" / ".cookie"
        cookie.parent.mkdir()
        cookie.write_text("test-only-placeholder")
        missing = subprocess.CompletedProcess([], 1, "", self.MISSING_COOKIE)
        with patch("labctl.subprocess.run", return_value=missing), \
                patch("labctl.subprocess.Popen") as popen:
            with self.assertRaises(labctl.RpcError):
                self.lab.start()
            with self.assertRaises(labctl.RpcError):
                self.lab.status()
        popen.assert_not_called()

    def test_authentication_failure_does_not_launch_another_node(self):
        self.lab.prepare_config()
        rejected = subprocess.CompletedProcess([], 1, "", "error: Authorization failed: Incorrect rpcuser or rpcpassword")
        with patch("labctl.subprocess.run", return_value=rejected), \
                patch("labctl.subprocess.Popen") as popen:
            with self.assertRaises(labctl.RpcError):
                self.lab.start()
        popen.assert_not_called()

    def test_refuses_nonempty_unowned_datadir_without_modifying_it(self):
        self.lab.datadir.mkdir(parents=True)
        existing = self.lab.datadir / "existing-wallet.dat"
        existing.write_text("untouched")
        with self.assertRaisesRegex(labctl.LabError, "ownership"):
            self.lab.prepare_config()
        self.assertEqual(existing.read_text(), "untouched")
        self.assertFalse(self.lab.marker.exists())
        self.assertFalse(self.lab.config.exists())

    def test_refuses_symlinked_datadir(self):
        outside = self.root / "external"
        outside.mkdir()
        self.lab.state.mkdir()
        self.lab.datadir.symlink_to(outside, target_is_directory=True)
        with self.assertRaisesRegex(labctl.LabError, "symbolic link"):
            self.lab.prepare_config()
        self.assertEqual(list(outside.iterdir()), [])

    def test_changed_config_is_rejected_before_rpc(self):
        self.lab.prepare_config()
        self.lab.config.write_text(labctl.CONFIG + "rpcconnect=203.0.113.8\n")
        with patch("labctl.subprocess.run") as run:
            with self.assertRaisesRegex(labctl.LabError, "configuration was changed"):
                self.lab.demo()
        run.assert_not_called()

    def test_rpc_is_loopback_bound_and_does_not_use_a_shell(self):
        self.lab.prepare_config()
        responses = [self.rpc_result({"chain": "regtest", "blocks": 0, "bestblockhash": "abc"}),
                     self.rpc_result(0)]
        with patch("labctl.subprocess.run", side_effect=responses) as run:
            self.assertTrue(self.lab.status()["running"])
        command = run.call_args_list[0].args[0]
        self.assertEqual(command[:6], ["bitcoin-cli", "-regtest", f"-datadir={self.lab.datadir}",
                                     f"-conf={self.lab.config}", "-rpcconnect=127.0.0.1", "-rpcport=28443"])
        self.assertNotIn("shell", run.call_args_list[0].kwargs)
        self.assertEqual(run.call_args_list[0].kwargs["timeout"], labctl.RPC_TIMEOUT)

    def test_wrong_chain_prevents_all_demo_mutations(self):
        self.lab.prepare_config()
        with patch("labctl.subprocess.run", return_value=self.rpc_result({"chain": "main"})) as run:
            with self.assertRaisesRegex(labctl.LabError, "not regtest"):
                self.lab.demo()
        self.assertEqual(run.call_count, 1)
        self.assertEqual(run.call_args.args[0][-1], "getblockchaininfo")

    def test_peer_connections_prevent_all_demo_mutations(self):
        self.lab.prepare_config()
        responses = [self.rpc_result({"chain": "regtest"}), self.rpc_result(1),
                     self.rpc_result([{"id": 1}])]
        with patch("labctl.subprocess.run", side_effect=responses) as run:
            with self.assertRaisesRegex(labctl.LabError, "has peers"):
                self.lab.demo()
        self.assertEqual([call.args[0][-1] for call in run.call_args_list],
                         ["getblockchaininfo", "getconnectioncount", "getpeerinfo"])

    def test_wrong_chain_prevents_stop(self):
        self.lab.prepare_config()
        with patch("labctl.subprocess.run", return_value=self.rpc_result({"chain": "signet"})) as run:
            with self.assertRaisesRegex(labctl.LabError, "not regtest"):
                self.lab.stop()
        self.assertEqual(run.call_count, 1)

    def test_every_mutation_rechecks_chain(self):
        with patch("labctl.subprocess.run", return_value=self.rpc_result({"chain": "main"})) as run:
            with self.assertRaisesRegex(labctl.LabError, "not regtest"):
                self.lab._mutate("sendtoaddress", "unused", "1", wallet=labctl.SENDER_WALLET)
        self.assertEqual(run.call_count, 1)

    def test_rpc_timeout_is_reported_without_subprocess_details(self):
        self.lab.prepare_config()
        with patch("labctl.subprocess.run", side_effect=subprocess.TimeoutExpired(["private"], 15)):
            with self.assertRaisesRegex(labctl.LabError, "bounded timeout"):
                self.lab.status()

    def test_unrecognized_wallet_is_rejected_before_subprocess(self):
        with patch("labctl.subprocess.run") as run:
            with self.assertRaisesRegex(labctl.LabError, "Unknown project wallet"):
                self.lab._rpc("getwalletinfo", wallet="external-wallet")
        run.assert_not_called()

    def test_legacy_wallet_is_rejected_before_address_generation(self):
        self.lab.prepare_config()
        responses = [self.rpc_result([labctl.SENDER_WALLET]), self.rpc_result({"descriptors": False})]
        with patch("labctl.subprocess.run", side_effect=responses) as run:
            with self.assertRaisesRegex(labctl.LabError, "descriptor wallet"):
                self.lab._ensure_wallet(labctl.SENDER_WALLET)
        self.assertEqual(run.call_count, 2)


if __name__ == "__main__":
    unittest.main()
