"""Real hybrid-signature checks binding advisory bytes to a private PSBT intent."""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import naza_attest
import psbt_advisory
import psbt_review
import split_manifest


def compact(value):
    return bytes([value]) if value < 253 else b"\xfd" + value.to_bytes(2, "little")


def pair(key, value):
    return compact(len(key)) + key + compact(len(value)) + value


def fixture(manifest, *, amount=900, opaque=False):
    previous = (b"\x02\0\0\0\x01" + b"\x01" * 32 + b"\0\0\0\0\x01\x51" + b"\xff" * 4
                + b"\x01" + (1000).to_bytes(8, "little") + b"\x01\x51" + b"\0" * 4)
    prevhash = hashlib.sha256(hashlib.sha256(previous).digest()).digest()
    tx = (b"\x02\0\0\0\0\x02\x01" + prevhash + b"\0\0\0\0\0" + b"\xfe\xff\xff\xff"
          + b"\x01" + amount.to_bytes(8, "little") + b"\x01\x51"
          + bytes.fromhex(manifest["chain_id"])[::-1] + b"\0" * 4)
    context = (b"\x01" + manifest["activation_height"].to_bytes(4, "little")
               + bytes.fromhex(manifest["anchor_hash"])[::-1] + bytes.fromhex(manifest["chain_id"])[::-1])
    key = b"\xfc\x14BitcoinInnovationLab\x01"
    extra = pair(b"\xfa", b"opaque test metadata") if opaque else b""
    return b"lpsb\xff" + pair(b"\0", tx) + pair(key, context) + extra + b"\0" + pair(b"\0", previous) + b"\0\0"


class PSBTAdvisoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest = split_manifest.make_manifest(104, "12" * 32, nonce="34" * 32)
        cls.expected = split_manifest.digest(cls.manifest)
        cls.raw = fixture(cls.manifest)
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.directory = Path(cls.temp.name) / "advisory"
        cls.report = psbt_advisory.demo(cls.raw, cls.manifest, encoding="binary", expected_manifest_digest=cls.expected,
                                         observed_height=103, expires_height=248, output=cls.directory)
        cls.files = {name: json.loads((cls.directory / (name + ".json")).read_text())
                     for name in ("certificate", "record", "registry", "context")}

    def verify(self, raw=None, **changes):
        args = dict(encoding="binary", expected_manifest_digest=self.expected,
                    certificate=self.files["certificate"], record=self.files["record"],
                    registry=self.files["registry"], trusted_registry_digest=self.report["trusted_registry_digest"],
                    expected_context=self.files["context"], current_height=103)
        args.update(changes)
        return psbt_advisory.verify_binding(self.raw if raw is None else raw, self.manifest, **args)

    def test_actual_hybrid_certificate_binds_intent_without_authority(self):
        result = self.verify()
        self.assertEqual(result["status"], "AUTHENTICATED_INTENT_ADVISORY")
        self.assertFalse(result["spending_authority"])
        self.assertFalse(result["transaction_signatures_verified"])
        self.assertFalse(result["sequence_consumed"])
        self.assertTrue(self.report["success"])
        self.assertEqual(self.files["record"]["assessment"]["provenance"], "SIMULATED")
        self.assertEqual(set(p.name for p in self.directory.iterdir()),
                         {"review.json", "manifest.json", "context.json", "record.json", "registry.json", "certificate.json", "binding.json", "report.json"})

    def test_output_change_invalidates_the_advisory_binding(self):
        with self.assertRaisesRegex(naza_attest.EvidenceError, "WRONG_CONTEXT"):
            self.verify(fixture(self.manifest, amount=899))

    def test_metadata_change_changes_container_but_not_unsigned_intent(self):
        changed = self.verify(fixture(self.manifest, opaque=True))
        original = self.verify()
        self.assertEqual(changed["unsigned_intent_digest"], original["unsigned_intent_digest"])
        self.assertNotEqual(changed["container_sha256"], original["container_sha256"])
        self.assertNotEqual(changed["review_subject_digest"], original["review_subject_digest"])

    def test_crypto_tamper_and_untrusted_registry_are_rejected(self):
        bad = copy.deepcopy(self.files["certificate"])
        value = bad["signatures"][0]["mldsa65_signature"]
        bad["signatures"][0]["mldsa65_signature"] = ("00" if value[:2] != "00" else "01") + value[2:]
        with self.assertRaisesRegex(naza_attest.EvidenceError, "AUTHENTICATION_FAILED"):
            self.verify(certificate=bad)
        with self.assertRaisesRegex(naza_attest.EvidenceError, "UNTRUSTED_REGISTRY"):
            self.verify(trusted_registry_digest="00" * 32)

    def test_manifest_expectation_and_interval_are_required(self):
        with self.assertRaises(psbt_review.ReviewError):
            self.verify(expected_manifest_digest="00" * 32)
        with self.assertRaisesRegex(naza_attest.EvidenceError, "OUTSIDE_INTERVAL"):
            self.verify(current_height=249)

    def test_demo_preserves_existing_output_and_reports_publication_failure(self):
        with self.assertRaisesRegex(ValueError, "new advisory output"):
            psbt_advisory.demo(self.raw, self.manifest, encoding="binary", expected_manifest_digest=self.expected,
                               observed_height=103, expires_height=248, output=self.directory)
        failed = Path(self.temp.name) / "failed"
        original = naza_attest._write
        def fail_certificate(path, value):
            if Path(path).name == "certificate.json":
                raise OSError("injected publication failure")
            return original(path, value)
        with patch.object(naza_attest, "_write", side_effect=fail_certificate):
            with self.assertRaisesRegex(OSError, "injected publication failure"):
                psbt_advisory.demo(self.raw, self.manifest, encoding="binary", expected_manifest_digest=self.expected,
                                   observed_height=103, expires_height=248, output=failed)
        self.assertFalse(json.loads((failed / "report.json").read_text())["success"])


if __name__ == "__main__":
    unittest.main()
