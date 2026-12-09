"""Offline checks for the SSH transport policy; never start a server or connect."""

import argparse
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


MODULE_PATH = Path(__file__).resolve().parents[1] / "scripts" / "pq_ssh.py"
SPEC = importlib.util.spec_from_file_location("pq_ssh", MODULE_PATH)
pq_ssh = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(pq_ssh)


def capabilities(kex=None, aes=True, pq_signatures=False):
    return {
        "hybrid_pq_kex": list(pq_ssh.PQ_KEX if kex is None else kex),
        "aes256_gcm": aes,
        "hybrid_pq_host_signatures": pq_signatures,
        "hybrid_pq_user_signatures": pq_signatures,
        "host_signature_algorithms": ["ssh-ed25519", pq_ssh.PQ_SIGNATURE],
    }


def handshake(kex=pq_ssh.PQ_KEX[0], host_key="ssh-ed25519",
              cipher=pq_ssh.CIPHER, compression="none", authentication="publickey"):
    return (
        "debug1: kex: algorithm: " + kex + "\n"
        "debug1: kex: host key algorithm: " + host_key + "\n"
        "debug1: kex: server->client cipher: " + cipher
        + " MAC: <implicit> compression: " + compression + "\n"
        "debug1: kex: client->server cipher: " + cipher
        + " MAC: <implicit> compression: " + compression + "\n"
        'Authenticated to example.invalid ([192.0.2.1]:22) using "'
        + authentication + '".\n'
    )


class PolicyTests(unittest.TestCase):
    def test_capability_queries_keep_approved_intersection_in_preference_order(self):
        query_results = {
            "kex": {pq_ssh.PQ_KEX[2], "curve25519-sha256", pq_ssh.PQ_KEX[0]},
            "cipher": {pq_ssh.CIPHER},
            "HostKeyAlgorithms": {"ssh-ed25519", pq_ssh.PQ_SIGNATURE},
            "PubkeyAcceptedAlgorithms": {pq_ssh.PQ_SIGNATURE},
        }
        with mock.patch.object(pq_ssh, "query", side_effect=lambda _, kind: query_results[kind]):
            result = pq_ssh.capabilities("ssh")
        self.assertEqual(result["hybrid_pq_kex"], [pq_ssh.PQ_KEX[0], pq_ssh.PQ_KEX[2]])
        self.assertTrue(result["hybrid_pq_host_signatures"])
        self.assertTrue(result["hybrid_pq_user_signatures"])

    def test_missing_pq_or_cipher_is_fatal(self):
        for caps in (capabilities(kex=[]), capabilities(kex=["curve25519-sha256"]),
                     capabilities(aes=False)):
            with self.subTest(caps=caps), self.assertRaises(pq_ssh.PolicyError):
                pq_ssh.select_policy(caps)

    def test_pq_signature_requirement_needs_both_capabilities(self):
        for missing in ("hybrid_pq_host_signatures", "hybrid_pq_user_signatures"):
            caps = capabilities(pq_signatures=True)
            caps[missing] = False
            with self.subTest(missing=missing), self.assertRaises(pq_ssh.PolicyError):
                pq_ssh.select_policy(caps, require_pq_signatures=True)

    def test_legacy_pq_spelling_remains_supported_without_classical_fallback(self):
        self.assertEqual(pq_ssh.select_policy(capabilities(kex=[pq_ssh.PQ_KEX[2]])),
                         [pq_ssh.PQ_KEX[2]])

    def test_invalid_connection_values_are_rejected(self):
        for host in ("-oProxyCommand=anything", "user@example.invalid", "host;whoami",
                     "host\nother", "foo..bar", "::1%interface"):
            with self.subTest(host=host), self.assertRaises(argparse.ArgumentTypeError):
                pq_ssh.host_value(host)
        for user in ("-root", "user;whoami", "user$name", "user\nname"):
            with self.subTest(user=user), self.assertRaises(argparse.ArgumentTypeError):
                pq_ssh.user_value(user)
        for port in ("0", "65536", "not-a-number", "-1"):
            with self.subTest(port=port), self.assertRaises(argparse.ArgumentTypeError):
                pq_ssh.port_value(port)
        self.assertEqual(pq_ssh.host_value("2001:db8::1"), "2001:db8::1")


class CommandTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="pq ssh policy ")
        self.addCleanup(self.directory.cleanup)
        root = Path(self.directory.name)
        self.identity = root / "identity fixture"
        self.known_hosts = root / "known hosts fixture"
        # These are deliberately not real credentials. ssh -G only parses its
        # configuration and must not authenticate or make a network connection.
        self.identity.write_text("offline configuration fixture\n", encoding="utf-8")
        self.known_hosts.write_text("offline host trust fixture\n", encoding="utf-8")
        self.args = argparse.Namespace(
            action="check", host="example.invalid", user="admin", port=2222,
            identity=str(self.identity), known_hosts=str(self.known_hosts),
            require_pq_signatures=False,
        )

    def test_command_enforces_policy_without_inherited_configuration(self):
        command = pq_ssh.build_command("/usr/bin/ssh", self.args, capabilities())
        options = [command[index + 1] for index, item in enumerate(command[:-1]) if item == "-o"]
        self.assertIn("KexAlgorithms=" + ",".join(pq_ssh.PQ_KEX), options)
        self.assertIn("Ciphers=" + pq_ssh.CIPHER, options)
        self.assertIn("StrictHostKeyChecking=yes", options)
        self.assertIn("GlobalKnownHostsFile=none", options)
        self.assertIn("UpdateHostKeys=no", options)
        self.assertIn("IdentitiesOnly=yes", options)
        self.assertIn("HostbasedAuthentication=no", options)
        self.assertIn("BatchMode=yes", options)
        self.assertEqual(command[command.index("-F") + 1], pq_ssh.os.devnull)
        self.assertEqual(command[command.index("-S") + 1], "none")
        self.assertEqual(command[-3:], ["--", "example.invalid", "true"])

    def test_required_signatures_are_enforced_for_host_and_user(self):
        self.args.require_pq_signatures = True
        command = pq_ssh.build_command("ssh", self.args, capabilities(pq_signatures=True))
        self.assertIn("HostKeyAlgorithms=" + pq_ssh.PQ_SIGNATURE, command)
        self.assertIn("PubkeyAcceptedAlgorithms=" + pq_ssh.PQ_SIGNATURE, command)

    def test_connect_does_not_execute_the_diagnostic_command(self):
        self.args.action = "connect"
        command = pq_ssh.build_command("ssh", self.args, capabilities())
        self.assertEqual(command[-2:], ["--", "example.invalid"])
        self.assertNotIn("BatchMode=yes", command)
        self.assertNotIn("true", command)

    def test_missing_empty_or_token_expanding_paths_fail(self):
        for name, content in (("missing", None), ("empty", ""), ("percent%h", "x"),
                              ("dollar$name", "x"), ("control\tname", "x")):
            candidate = Path(self.directory.name) / name
            if content is not None:
                candidate.write_text(content, encoding="utf-8")
            with self.subTest(name=name), self.assertRaises(pq_ssh.PolicyError):
                pq_ssh.existing_path(str(candidate))

    @unittest.skipUnless(shutil.which("ssh"), "Native OpenSSH unavailable")
    def test_native_effective_configuration_has_exact_policy_and_quoted_paths(self):
        binary = pq_ssh.ssh_binary()
        caps = pq_ssh.capabilities(binary)
        if not caps["hybrid_pq_kex"] or not caps["aes256_gcm"]:
            self.skipTest("Installed SSH lacks the required cryptographic capabilities")
        command = pq_ssh.build_command(binary, self.args, caps)
        result = subprocess.run(
            [command[0], "-G", *command[1:]], stdin=subprocess.DEVNULL,
            capture_output=True, text=True, timeout=10, check=False,
        )
        self.assertEqual(result.returncode, 0)
        effective = {}
        for line in result.stdout.splitlines():
            key, _, value = line.partition(" ")
            effective[key.lower()] = value.strip()
        self.assertEqual(effective["kexalgorithms"], ",".join(caps["hybrid_pq_kex"]))
        self.assertEqual(effective["ciphers"], pq_ssh.CIPHER)
        self.assertEqual(effective["stricthostkeychecking"], "true")
        self.assertEqual(effective["globalknownhostsfile"], "none")
        self.assertEqual(effective["userknownhostsfile"], str(self.known_hosts))
        self.assertEqual(effective["identityfile"], str(self.identity))
        for option in ("forwardagent", "forwardx11", "compression", "permitlocalcommand",
                       "passwordauthentication", "kbdinteractiveauthentication", "gssapiauthentication",
                       "hostbasedauthentication", "updatehostkeys"):
            self.assertIn(effective[option], ("no", "false"), option)
        self.assertEqual(effective["controlmaster"], "false")
        self.assertEqual(effective.get("controlpath", "none"), "none")
        self.assertEqual(effective["preferredauthentications"], "publickey")
        self.assertEqual(effective["batchmode"], "yes")
        self.assertEqual(effective["requesttty"], "false")


class DiagnosticTests(unittest.TestCase):
    def summarize(self, log, returncode=0, require_pq_signatures=False):
        return pq_ssh.summarize_handshake(
            log, returncode, require_pq_signatures,
            supported_host_signatures=("ssh-ed25519", pq_ssh.PQ_SIGNATURE),
        )

    def test_complete_success_is_verified(self):
        report = self.summarize(handshake())
        self.assertEqual(report["status"], "verified")
        self.assertEqual(report["selected_kex"], [pq_ssh.PQ_KEX[0]])
        self.assertEqual(report["handshakes_observed"], 1)

    def test_negotiation_or_authentication_failure_never_passes(self):
        cases = (
            (handshake(), 255),
            (handshake(kex="curve25519-sha256"), 0),
            (handshake(cipher="aes128-gcm@openssh.com"), 0),
            (handshake(compression="zlib@openssh.com"), 0),
            (handshake(authentication="password"), 0),
            (handshake(authentication="none"), 0),
            (handshake(host_key="unrecognized-key"), 0),
            (handshake().replace("debug1: kex: client->server", "omitted:"), 0),
            ("debug2: KEX algorithms: " + ",".join(pq_ssh.PQ_KEX), 0),
            ("", 0),
        )
        for log, returncode in cases:
            with self.subTest(log=log):
                self.assertEqual(self.summarize(log, returncode)["status"], "not_verified")

    def test_pq_host_signature_requirement_is_distinct_from_pq_kex(self):
        self.assertEqual(self.summarize(handshake(), require_pq_signatures=True)["status"], "not_verified")
        self.assertEqual(self.summarize(handshake(host_key=pq_ssh.PQ_SIGNATURE),
                                        require_pq_signatures=True)["status"], "verified")

    def test_raw_banner_and_spoofed_algorithm_tokens_are_never_reported(self):
        secret = "PRIVATE_BANNER_MATERIAL"
        for log in (secret + "\n" + handshake(),
                    handshake(kex=secret, host_key=secret, cipher=secret)):
            with self.subTest(log=log):
                output = json.dumps(self.summarize(log))
                self.assertNotIn(secret, output)
                self.assertNotIn("192.0.2.1", output)
                self.assertNotIn("example.invalid", output)

    def test_all_rekeys_must_meet_the_same_policy_and_report_is_bounded(self):
        report = self.summarize(handshake() * 20)
        self.assertEqual(report["status"], "verified")
        self.assertEqual(report["handshakes_observed"], 20)
        self.assertEqual(len(report["selected_kex"]), pq_ssh.MAX_REPORTED_HANDSHAKES)
        self.assertEqual(self.summarize(handshake() + handshake(kex="curve25519-sha256"))["status"],
                         "not_verified")

    def test_stdout_is_discarded_and_stderr_is_captured(self):
        command = [sys.executable, "-c",
                   "import sys; print('PRIVATE_REMOTE_STDOUT'); sys.stderr.write('diagnostic')"]
        returncode, diagnostic = pq_ssh.run_check(command)
        self.assertEqual(returncode, 0)
        self.assertEqual(diagnostic, "diagnostic")

    def test_excessive_stderr_fails_with_fixed_message(self):
        command = [sys.executable, "-c", "import sys; sys.stderr.write('x' * 8192)"]
        with self.assertRaisesRegex(pq_ssh.PolicyError, "exceeded the permitted limit"):
            pq_ssh.run_check(command, max_stderr=1024)

    def test_timeout_terminates_the_local_process(self):
        command = [sys.executable, "-c", "import time; time.sleep(5)"]
        with self.assertRaises(subprocess.TimeoutExpired):
            pq_ssh.run_check(command, timeout=0.05)

    def test_cli_errors_do_not_print_subprocess_details(self):
        output = io.StringIO()
        error = subprocess.TimeoutExpired("PRIVATE_LOCAL_PATH", 10, stderr="PRIVATE_ERROR")
        with mock.patch.object(pq_ssh, "ssh_binary", return_value="ssh"), \
                mock.patch.object(pq_ssh, "capabilities", side_effect=error), \
                contextlib.redirect_stdout(output):
            result = pq_ssh.main(["info"])
        self.assertEqual(result, 1)
        self.assertEqual(json.loads(output.getvalue())["status"], "not_verified")
        self.assertNotIn("PRIVATE", output.getvalue())


if __name__ == "__main__":
    unittest.main()
