"""Focused provenance, exact-byte binding, context and failure-path checks."""
import contextlib
import copy
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest

import naza_adapter as naza


class NazaAdapterTests(unittest.TestCase):
    def setUp(self):
        self.export = {
            "input": {"location": "private-location-marker", "road_type": "highway",
                      "weather": "clear", "traffic": "low", "obstacles": "none",
                      "sensor_notes": "private-notes-marker"},
            "prompt": "private-prompt-marker\nA caller-supplied unverified statement.",
            "result": "Medium", "timestamp": "2026-12-09 01:02:03",
        }
        self.raw = json.dumps(self.export).encode()
        self.context = {"chain_id": "1" * 64, "manifest_hash": "2" * 64,
                        "activation_height": 120, "anchor_hash": "3" * 64,
                        "subject_digest": "4" * 64, "observed_height": 110,
                        "expires_height": 130, "purpose": "activation-readiness"}
        self.record = naza.build_record(self.raw, self.context)

    def test_exact_source_bytes_and_private_text_not_copied(self):
        self.assertEqual(self.record["source"]["raw_sha256"], hashlib.sha256(self.raw).hexdigest())
        self.assertEqual(self.record["source"]["raw_bytes"], len(self.raw))
        data = naza.canonical_bytes(self.record)
        for private in (b"private-location-marker", b"private-prompt-marker", b"private-notes-marker"):
            self.assertNotIn(private, data)
        self.assertEqual(self.record["source"]["timestamp_local"], self.export["timestamp"])
        self.assertEqual(self.record["source"]["timestamp_timezone"], "UNKNOWN")

    def test_source_kind_labels_and_unknown_execution_identity(self):
        for kind, provenance in (("imported", "IMPORTED"), ("synthetic", "SIMULATED")):
            record = naza.build_record(self.raw, self.context, source_kind=kind)
            self.assertEqual(record["source"]["provenance"], provenance)
            self.assertEqual(record["assessment"]["provenance"], provenance)
            for field in ("executed_source_commit", "model_identity", "backend", "inference_seed", "producer_identity"):
                self.assertEqual(record["source"][field], "UNKNOWN")
            for field in ("consensus_authority", "spending_authority", "physical_claim_verified"):
                self.assertIs(record[field], False)
        with self.assertRaises(naza.AdapterError):
            naza.build_record(self.raw, self.context, source_kind="measured")

    def test_synthetic_public_fixture_is_explicit(self):
        fixture = Path(__file__).resolve().parents[1] / "examples/naza-synthetic-export.json"
        raw = fixture.read_bytes()
        self.assertIn(b"SYNTHETIC FIXTURE", raw)
        result = naza.build_record(raw, self.context, source_kind="synthetic")
        self.assertEqual(result["assessment"]["provenance"], "SIMULATED")
        self.assertFalse(naza.verify_record(result, original=raw)["producer_authenticated"])

    def test_reproducible_canonical_digest_and_context_copy(self):
        reverse = dict(reversed(list(self.record.items())))
        self.assertEqual(naza.canonical_bytes(reverse), naza.canonical_bytes(self.record))
        self.assertEqual(naza.digest(reverse), naza.digest(self.record))
        self.context["activation_height"] += 1
        self.assertEqual(self.record["context"]["activation_height"], 120)

    def test_formatting_only_source_change_requires_new_record(self):
        reformatted = json.dumps(self.export, indent=2).encode()
        other = naza.build_record(reformatted, self.context)
        self.assertEqual(other["source"]["input_sha256"], self.record["source"]["input_sha256"])
        self.assertEqual(other["source"]["prompt_sha256"], self.record["source"]["prompt_sha256"])
        self.assertNotEqual(naza.digest(other), naza.digest(self.record))
        with self.assertRaises(naza.AdapterError):
            naza.verify_record(self.record, original=reformatted)

    def test_original_comparison_detects_structurally_valid_record_change(self):
        changed = copy.deepcopy(self.record)
        changed["assessment"]["label"] = "High"
        naza.validate_record(changed)
        with self.assertRaises(naza.AdapterError):
            naza.verify_record(changed, original=self.raw)
        with self.assertRaises(naza.AdapterError):
            naza.verify_record(changed, expected_digest=naza.digest(self.record))

    def test_self_hash_is_not_reported_as_independent_verification(self):
        result = naza.verify_record(self.record)
        for field in ("original_bytes_verified", "external_digest_verified", "expected_context_verified",
                      "height_window_verified", "producer_authenticated", "physical_claim_verified"):
            self.assertIs(result[field], False)
        checked = naza.verify_record(self.record, original=self.raw, expected_digest=naza.digest(self.record),
                                     expected_context=self.context, current_height=120)
        for field in ("original_bytes_verified", "external_digest_verified", "expected_context_verified",
                      "height_window_verified"):
            self.assertIs(checked[field], True)
        self.assertIs(checked["producer_authenticated"], False)

    def test_context_domain_mismatch_and_window_boundaries(self):
        changed = dict(self.context, chain_id="5" * 64)
        with self.assertRaises(naza.AdapterError):
            naza.verify_record(self.record, expected_context=changed)
        for height in (109, 131, True):
            with self.subTest(height=height), self.assertRaises(naza.AdapterError):
                naza.verify_record(self.record, current_height=height)
        for height in (110, 130):
            self.assertTrue(naza.verify_record(self.record, current_height=height)["height_window_verified"])

    def test_context_rejects_invalid_types_hashes_purpose_and_expiry(self):
        changes = [{"chain_id": "AB" * 32}, {"manifest_hash": "bad"}, {"anchor_hash": 123},
                   {"subject_digest": None}, {"activation_height": 0}, {"activation_height": True},
                   {"observed_height": -1}, {"expires_height": 109},
                   {"expires_height": naza.MAX_HEIGHT + 1}, {"purpose": "fund-recovery"},
                   {"purpose": ["research"]}, {"extra": "field"}]
        for change in changes:
            with self.subTest(change=change), self.assertRaises(naza.AdapterError):
                naza.build_record(self.raw, dict(self.context, **change))

    def test_duplicate_nested_keys_and_unsafe_json_encodings_rejected(self):
        invalid = [self.raw.replace(b'"result":', b'"result":"Low","result":'),
                   self.raw.replace(b'"weather":', b'"weather":"rain","weather":'),
                   b'{"result": NaN}', b'{"result": 1.5}', b'{"result": Infinity}',
                   b'{"result": 12345678901234567890}', b'[]', b'\xff',
                   b'\xef\xbb\xbf' + self.raw, b'', self.raw + b'{}']
        for raw in invalid:
            with self.subTest(raw=raw[:40]), self.assertRaises(naza.AdapterError):
                naza.build_record(raw, self.context)

    def test_export_shape_and_label_are_strict(self):
        changes = [lambda r: r.update(extra="field"), lambda r: r.pop("timestamp"),
                   lambda r: r["input"].pop("sensor_notes"), lambda r: r["input"].update(device="unknown"),
                   lambda r: r["input"].update(weather=123), lambda r: r.update(prompt={}),
                   lambda r: r.update(result="medium"), lambda r: r.update(result="Medium High")]
        for change in changes:
            modified = copy.deepcopy(self.export)
            change(modified)
            with self.subTest(change=change), self.assertRaises(naza.AdapterError):
                naza.build_record(json.dumps(modified).encode(), self.context)

    def test_byte_bounds_unicode_and_local_calendar_validation(self):
        cases = [dict(self.export, prompt="x" * (naza.MAX_PROMPT_BYTES + 1)),
                 dict(self.export, prompt="\ud800"), dict(self.export, prompt="nul\0text"),
                 dict(self.export, timestamp="2026-02-30 01:00:00"),
                 dict(self.export, timestamp="2026-12-09T01:00:00Z"),
                 dict(self.export, timestamp="2026-12-09 01:00:00+00:00")]
        for changed in cases:
            with self.subTest(case=changed["timestamp"]), self.assertRaises(naza.AdapterError):
                naza.build_record(json.dumps(changed).encode(), self.context)
        with self.assertRaises(naza.AdapterError):
            naza.build_record(b" " * (naza.MAX_BYTES + 1), self.context)
        unicode_export = dict(self.export, prompt="Independent Unicode input: 雪")
        unicode_raw = json.dumps(unicode_export, ensure_ascii=False).encode()
        naza.verify_record(naza.build_record(unicode_raw, self.context), original=unicode_raw)

    def test_provenance_identity_and_authority_cannot_be_promoted(self):
        changes = [lambda r: r["source"].update(provenance="MEASURED"),
                   lambda r: r["source"].update(executed_source_commit=naza.REVIEWED_COMMIT),
                   lambda r: r["source"].update(producer_identity="engineer"),
                   lambda r: r["source"].update(timestamp_timezone="UTC"),
                   lambda r: r["source"].update(raw_bytes=True),
                   lambda r: r["assessment"].update(semantics="Bitcoin threat score"),
                   lambda r: r.update(consensus_authority=True),
                   lambda r: r.update(spending_authority=0),
                   lambda r: r.update(physical_claim_verified=True),
                   lambda r: r.update(limitations=[])]
        for change in changes:
            modified = copy.deepcopy(self.record)
            change(modified)
            with self.subTest(change=change), self.assertRaises(naza.AdapterError):
                naza.validate_record(modified)

    def test_atomic_no_clobber_roundtrip_and_symlink_refusal(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "record.json"
            naza.write_record(path, self.record)
            self.assertEqual(naza.load_record(path), self.record)
            original = path.read_bytes()
            with self.assertRaises(FileExistsError):
                naza.write_record(path, self.record)
            self.assertEqual(path.read_bytes(), original)
            alias = root / "alias.json"
            alias.symlink_to(path)
            with self.assertRaises(naza.AdapterError):
                naza.write_record(alias, self.record)
            with self.assertRaises(naza.AdapterError):
                naza.load_record(alias)
            self.assertEqual(sorted(p.name for p in root.iterdir()), ["alias.json", "record.json"])

    def test_cli_import_verify_and_existing_output_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            original, context, output = root / "export.json", root / "context.json", root / "record.json"
            original.write_bytes(self.raw)
            context.write_text(json.dumps(self.context))
            command = ["import", "--input", str(original), "--context", str(context),
                       "--output", str(output), "--source-kind", "synthetic"]
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                self.assertEqual(naza.main(command), 0)
            created = json.loads(stdout.getvalue())
            self.assertEqual(created["source_provenance"], "SIMULATED")
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                self.assertEqual(naza.main(["verify", "--record", str(output), "--original", str(original),
                                           "--context", str(context), "--height", "120",
                                           "--expected-digest", created["digest"]]), 0)
            self.assertTrue(json.loads(stdout.getvalue())["original_bytes_verified"])
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(naza.main(command), 1)


if __name__ == "__main__":
    unittest.main()
