"""Real hybrid signatures and durable advisory replay-state checks.

Run with .work/security-env/bin/python. All private keys are newly generated
in process memory; only public evidence and temporary SQLite state touch disk.
No NAZA model or public network is used.
"""
import copy
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest import mock

import naza_adapter
import naza_attest as attest
import split_manifest


class HybridAttestationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.signers = [attest.new_lab_signer() for _ in range(4)]
        cls.base_context = {"chain_id": "1" * 64, "manifest_hash": "2" * 64,
                            "activation_height": 120, "anchor_hash": "3" * 64,
                            "subject_digest": "4" * 64, "observed_height": 110,
                            "expires_height": 130, "purpose": "activation-readiness"}
        raw = (Path(__file__).resolve().parents[1] / "examples/naza-synthetic-export.json").read_bytes()
        cls.base_record = naza_adapter.build_record(raw, cls.base_context, source_kind="synthetic")
        cls.base_registry = attest.make_registry([s.public_member() for s in cls.signers], cls.base_context)
        body = attest.make_body(cls.base_record, cls.base_registry, sequence=1)
        cls.base_certificate = attest.make_certificate(body, [attest.sign_body(body, s) for s in cls.signers[:3]])

    def setUp(self):
        self.context = copy.deepcopy(self.base_context)
        self.record = copy.deepcopy(self.base_record)
        self.registry = copy.deepcopy(self.base_registry)
        self.cert = copy.deepcopy(self.base_certificate)
        self.trusted = attest.registry_digest(self.registry)

    def verify(self, cert=None, record=None, registry=None, **overrides):
        kwargs = {"trusted_registry_digest": self.trusted, "expected_context": self.context,
                  "current_height": 120}
        kwargs.update(overrides)
        return attest.verify_certificate(self.cert if cert is None else cert,
                                         self.record if record is None else record,
                                         self.registry if registry is None else registry, **kwargs)

    def signed(self, *, sequence=1, decision="ACKNOWLEDGE", indices=(0, 1, 2), record=None):
        body = attest.make_body(self.record if record is None else record, self.registry,
                                sequence=sequence, decision=decision)
        return attest.make_certificate(body, [attest.sign_body(body, self.signers[i]) for i in indices])

    def reject(self, code, function, *args, **kwargs):
        with self.assertRaises(attest.EvidenceError) as caught:
            function(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)

    @staticmethod
    def corrupt(cert, field):
        altered = copy.deepcopy(cert)
        raw = bytearray.fromhex(altered["signatures"][0][field])
        raw[0] ^= 1
        altered["signatures"][0][field] = raw.hex()
        return altered

    def accept(self, ledger, cert=None, record=None):
        return ledger.accept(self.cert if cert is None else cert,
                             self.record if record is None else record,
                             expected_context=self.context, current_height=120)

    def test_real_backend_self_checks_both_algorithms_and_context(self):
        result = attest.preflight()
        self.assertTrue(result["round_trip"])
        self.assertEqual(result["negative_checks"], 3)
        self.assertEqual(result["versions"], attest.PINNED_VERSIONS)
        self.assertEqual(result["ed25519_signature_bytes"], 64)
        self.assertEqual(result["mldsa65_signature_bytes"], 3309)
        self.assertFalse(result["fips_module_certification_claimed"])

    def test_three_real_pairs_authenticate_advisory_only(self):
        result = self.verify()
        self.assertEqual(result["status"], "AUTHENTICATED_ADVISORY")
        self.assertEqual(result["reviewer_key_quorum"], 3)
        self.assertEqual(result["provenance"], "SIMULATED")
        self.assertFalse(result["sequence_consumed"])
        self.assertFalse(result["original_producer_authenticated"])
        self.assertFalse(result["physical_claim_verified"])
        self.assertFalse(result["spending_authority"])
        self.assertEqual(result["consensus_effect"], "NONE")

    def test_four_configured_pairs_are_supported(self):
        self.assertEqual(self.verify(self.signed(indices=(0, 1, 2, 3)))["reviewer_key_quorum"], 4)

    def test_ed25519_is_required_even_when_mldsa_signature_is_valid(self):
        self.reject("AUTHENTICATION_FAILED", self.verify, self.corrupt(self.cert, "ed25519_signature"))

    def test_mldsa_is_required_even_when_ed25519_signature_is_valid(self):
        self.reject("AUTHENTICATION_FAILED", self.verify, self.corrupt(self.cert, "mldsa65_signature"))

    def test_mldsa_native_context_substitution_is_rejected(self):
        changed = copy.deepcopy(self.cert)
        member_id = changed["signatures"][0]["member_id"]
        signer = next(s for s in self.signers if s.public_member()["member_id"] == member_id)
        message = attest._signing_bytes(changed["body"], member_id)
        changed["signatures"][0]["mldsa65_signature"] = signer.ml_private.sign(message, b"wrong-context").hex()
        self.reject("AUTHENTICATION_FAILED", self.verify, changed)

    def test_validly_shaped_body_tampering_breaks_signature_authentication(self):
        for change in ({"decision": "REQUEST_REVIEW"}, {"sequence": 2}):
            changed = copy.deepcopy(self.cert)
            changed["body"].update(change)
            with self.subTest(change=change):
                self.reject("AUTHENTICATION_FAILED", self.verify, changed)

    def test_external_context_binds_every_dimension(self):
        changes = [{"chain_id": "5" * 64}, {"manifest_hash": "6" * 64},
                   {"activation_height": 121}, {"anchor_hash": "7" * 64},
                   {"subject_digest": "8" * 64}, {"observed_height": 111},
                   {"expires_height": 131}, {"purpose": "node-health"}]
        for change in changes:
            with self.subTest(change=change):
                self.reject("WRONG_CONTEXT", self.verify,
                            expected_context=dict(self.context, **change))

    def test_registry_and_epoch_require_external_trust(self):
        self.reject("UNTRUSTED_REGISTRY", self.verify, trusted_registry_digest="0" * 64)
        epoch_two = attest.make_registry(self.registry["members"], self.context, epoch=2)
        self.reject("UNTRUSTED_REGISTRY", self.verify, registry=epoch_two,
                    trusted_registry_digest=attest.registry_digest(epoch_two))
        replacement = attest.new_lab_signer().public_member()
        changed = attest.make_registry([self.signers[i].public_member() for i in range(3)] + [replacement], self.context)
        self.reject("UNTRUSTED_REGISTRY", self.verify, registry=changed)

    def test_no_threshold_or_algorithm_downgrade(self):
        changed = copy.deepcopy(self.cert)
        changed["signatures"] = changed["signatures"][:2]
        self.reject("INSUFFICIENT_QUORUM", self.verify, changed)
        changed = copy.deepcopy(self.cert)
        changed["signatures"][0].pop("mldsa65_signature")
        self.reject("INVALID", self.verify, changed)
        for change in ({"threshold": 2}, {"threshold": True}, {"suite": "Ed25519-only"}):
            registry = copy.deepcopy(self.registry)
            registry.update(change)
            with self.subTest(change=change):
                self.reject("INVALID", attest.validate_registry, registry)

    def test_duplicate_unknown_and_noncanonical_signer_order_rejected(self):
        changed = copy.deepcopy(self.cert)
        changed["signatures"][1] = copy.deepcopy(changed["signatures"][0])
        self.reject("INVALID_SIGNERS", self.verify, changed)
        unknown = attest.new_lab_signer()
        changed = attest.make_certificate(self.cert["body"],
                                           [attest.sign_body(self.cert["body"], s)
                                            for s in [self.signers[0], self.signers[1], unknown]])
        self.reject("INVALID_SIGNERS", self.verify, changed)
        changed = copy.deepcopy(self.cert)
        changed["signatures"].reverse()
        self.reject("INVALID_SIGNERS", self.verify, changed)

    def test_key_pair_components_must_be_distinct(self):
        mixed = attest.LabSigner(self.signers[0].ed_private, self.signers[1].ml_private)
        members = [self.signers[0].public_member(), self.signers[1].public_member(),
                   mixed.public_member(), self.signers[3].public_member()]
        self.reject("INVALID", attest.make_registry, members, self.context)
        self.reject("INVALID", attest.make_registry, [self.signers[0].public_member()] * 4, self.context)

    def test_record_and_provenance_cannot_be_substituted(self):
        changed = copy.deepcopy(self.record)
        changed["assessment"]["label"] = "High"
        naza_adapter.validate_record(changed)
        self.reject("WRONG_RECORD", self.verify, record=changed)
        changed = copy.deepcopy(self.cert)
        changed["body"]["provenance"] = "IMPORTED"
        self.reject("WRONG_RECORD", self.verify, changed)
        for field in ("consensus_authority", "spending_authority", "physical_claim_verified"):
            changed = copy.deepcopy(self.cert)
            changed["body"][field] = True
            with self.subTest(field=field):
                self.reject("INVALID", self.verify, changed)

    def test_height_interval_bounds_are_enforced(self):
        for height in (109, 131):
            with self.subTest(height=height):
                self.reject("OUTSIDE_INTERVAL", self.verify, current_height=height)
        for height in (110, 130):
            self.assertEqual(self.verify(current_height=height)["status"], "AUTHENTICATED_ADVISORY")
        self.reject("INVALID", self.verify, current_height=True)

    def test_replay_is_rejected_after_database_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "ledger.sqlite3"
            with attest.ReplayLedger(path, self.registry, trusted_registry_digest=self.trusted, create=True) as ledger:
                self.assertTrue(self.accept(ledger)["sequence_consumed"])
            with attest.ReplayLedger(path, self.registry, trusted_registry_digest=self.trusted) as ledger:
                self.reject("REPLAY", self.accept, ledger)
                self.assertEqual(ledger.db.execute("SELECT COUNT(*) FROM accepted").fetchone()[0], 1)

    def test_resigned_same_body_with_different_quorum_is_still_replay(self):
        resigned = self.signed(indices=(1, 2, 3))
        self.assertNotEqual(resigned, self.cert)
        self.assertEqual(attest.body_digest(resigned["body"]), attest.body_digest(self.cert["body"]))
        self.verify(resigned)
        with tempfile.TemporaryDirectory() as directory:
            with attest.ReplayLedger(Path(directory) / "ledger.sqlite3", self.registry,
                                     trusted_registry_digest=self.trusted, create=True) as ledger:
                self.accept(ledger)
                self.reject("REPLAY", self.accept, ledger, resigned)

    def test_older_unseen_sequence_is_stale(self):
        with tempfile.TemporaryDirectory() as directory:
            with attest.ReplayLedger(Path(directory) / "ledger.sqlite3", self.registry,
                                     trusted_registry_digest=self.trusted, create=True) as ledger:
                self.accept(ledger, self.signed(sequence=3))
                self.reject("STALE_SEQUENCE", self.accept, ledger, self.signed(sequence=2))
                self.assertEqual(ledger._quarantine(), "false")

    def test_authenticated_equivocation_quarantines_durably(self):
        conflict = self.signed(sequence=1, decision="REQUEST_REVIEW", indices=(1, 2, 3))
        self.verify(conflict)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "ledger.sqlite3"
            with attest.ReplayLedger(path, self.registry, trusted_registry_digest=self.trusted, create=True) as ledger:
                self.accept(ledger)
                self.reject("CONFLICTING", self.accept, ledger, conflict)
                self.assertEqual(ledger.db.execute("SELECT COUNT(*) FROM conflicts").fetchone()[0], 1)
            with attest.ReplayLedger(path, self.registry, trusted_registry_digest=self.trusted) as ledger:
                self.assertEqual(ledger._quarantine(), "true")
                self.reject("CONFLICTED_SCOPE", self.accept, ledger, self.signed(sequence=2))

    def test_unauthenticated_conflict_cannot_quarantine(self):
        forged = copy.deepcopy(self.cert)
        forged["body"]["decision"] = "REQUEST_REVIEW"
        with tempfile.TemporaryDirectory() as directory:
            with attest.ReplayLedger(Path(directory) / "ledger.sqlite3", self.registry,
                                     trusted_registry_digest=self.trusted, create=True) as ledger:
                self.accept(ledger)
                self.reject("AUTHENTICATION_FAILED", self.accept, ledger, forged)
                self.assertEqual(ledger._quarantine(), "false")
                self.assertEqual(ledger.db.execute("SELECT COUNT(*) FROM conflicts").fetchone()[0], 0)
                self.assertEqual(self.accept(ledger, self.signed(sequence=2))["status"], "ACCEPTED_ADVISORY")

    def test_two_independent_connections_accept_exactly_once(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "ledger.sqlite3"
            with attest.ReplayLedger(path, self.registry, trusted_registry_digest=self.trusted, create=True):
                pass
            barrier = threading.Barrier(2)
            def attempt():
                with attest.ReplayLedger(path, self.registry, trusted_registry_digest=self.trusted) as ledger:
                    barrier.wait(timeout=10)
                    try:
                        return self.accept(ledger)["status"]
                    except attest.EvidenceError as exc:
                        return exc.code
            with ThreadPoolExecutor(max_workers=2) as workers:
                futures = [workers.submit(attempt), workers.submit(attempt)]
                outcomes = [future.result(timeout=15) for future in futures]
            self.assertEqual(sorted(outcomes), ["ACCEPTED_ADVISORY", "REPLAY"])
            with attest.ReplayLedger(path, self.registry, trusted_registry_digest=self.trusted) as ledger:
                self.assertEqual(ledger.db.execute("SELECT COUNT(*) FROM accepted").fetchone()[0], 1)

    def test_existing_ledger_refuses_another_scope_without_erasing_state(self):
        other_context = dict(self.context, chain_id="5" * 64)
        other_registry = attest.make_registry(self.registry["members"], other_context)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "ledger.sqlite3"
            with attest.ReplayLedger(path, self.registry, trusted_registry_digest=self.trusted, create=True) as ledger:
                self.accept(ledger)
            self.reject("STATE_ERROR", attest.ReplayLedger, path, other_registry,
                        trusted_registry_digest=attest.registry_digest(other_registry))
            with self.assertRaises(FileExistsError):
                attest.ReplayLedger(path, self.registry, trusted_registry_digest=self.trusted, create=True)
            with attest.ReplayLedger(path, self.registry, trusted_registry_digest=self.trusted) as ledger:
                self.reject("REPLAY", self.accept, ledger)

    def test_malformed_json_and_unknown_certificate_fields_fail_closed(self):
        invalid = [b'{"x":1,"x":2}', b'{"x":{"a":1,"a":2}}', b'{"x":NaN}',
                   b'{"x":1.5}', b'{"x":123456789012345678901}', b'\xff', b'',
                   b' ' * (attest.MAX_BYTES + 1)]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "input.json"
            for raw in invalid:
                path.write_bytes(raw)
                with self.subTest(raw=raw[:30]):
                    self.reject("INVALID", attest.load_json, path)
        for change in (lambda c: c.update(extra="field"), lambda c: c.update(schema="unknown"),
                       lambda c: c["body"].update(sequence=True),
                       lambda c: c["signatures"][0].update(ed25519_signature="00" * 63)):
            changed = copy.deepcopy(self.cert)
            change(changed)
            with self.subTest(change=change):
                self.reject("INVALID", self.verify, changed)

    def test_atomic_publication_refuses_existing_files_and_symlinks(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output = root / "record.json"
            attest._write(output, self.record)
            original = output.read_bytes()
            self.assertEqual(attest.load_json(output), self.record)
            with self.assertRaises(FileExistsError):
                attest._write(output, {"changed": True})
            self.assertEqual(output.read_bytes(), original)
            alias = root / "alias.json"
            alias.symlink_to(output)
            self.reject("INVALID", attest._write, alias, self.record)
            self.assertEqual(sorted(p.name for p in root.iterdir()), ["alias.json", "record.json"])

    def test_failed_demo_publication_cannot_report_success_or_mask_primary_error(self):
        manifest = split_manifest.make_manifest(120, "1" * 64, nonce="0" * 64)
        original_write = attest._write
        with tempfile.TemporaryDirectory() as directory:
            for fail_report in (False, True):
                output = Path(directory) / ("failure-with-report" if not fail_report else "failure-without-report")
                def fail_certificate(path, value):
                    if Path(path).name == "certificate.json":
                        raise OSError("injected certificate publication failure")
                    if fail_report and Path(path).name == "report.json":
                        raise OSError("secondary report publication failure")
                    return original_write(path, value)
                with mock.patch.object(attest, "_write", side_effect=fail_certificate):
                    with self.assertRaisesRegex(OSError, "injected certificate publication failure"):
                        attest.demo(output, manifest)
                if not fail_report:
                    report = attest.load_json(output / "report.json")
                    self.assertFalse(report["success"])
                    self.assertIn("injected certificate publication failure", report["error"])
                    self.assertFalse(report["private_keys_saved"])


if __name__ == "__main__":
    unittest.main()
