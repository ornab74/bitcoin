import copy
import json
from pathlib import Path
import tempfile
import unittest

import oraclelab


class OracleLabTests(unittest.TestCase):
    def setUp(self):
        self.record = oraclelab.make_record(shots=128)

    def test_reproducible_and_order_independent_commitment(self):
        again = oraclelab.make_record(shots=128)
        self.assertEqual(self.record, again)
        reverse = dict(reversed(list(self.record.items())))
        self.assertEqual(oraclelab.commitment(self.record), oraclelab.commitment(reverse))
        self.assertNotEqual(oraclelab.commitment(self.record),
                            oraclelab.commitment(oraclelab.make_record(seed=8, shots=128)))

    def test_oracle_off_ablation_exactly_matches_physical_samples(self):
        record = oraclelab.make_record(shots=128, oracle_strength_ppm=0)
        physical, oracle = record["branches"]["physical"], record["branches"]["oracle"]
        for field in ("counts", "expected_chsh", "sampled_chsh", "expected_classification"):
            self.assertEqual(physical[field], oracle[field])
        self.assertEqual(oracle["provenance"], "ASSUMED-IMPOSSIBLE")

    def test_pr_box_endpoint_and_quantum_baseline(self):
        record = oraclelab.make_record(shots=128, visibility_ppm=1000000,
                                       oracle_strength_ppm=1000000)
        self.assertEqual(record["branches"]["physical"]["expected_chsh"], "2.828427124746")
        self.assertEqual(record["branches"]["physical"]["expected_classification"],
                         "quantum-compatible")
        self.assertEqual(record["branches"]["oracle"]["sampled_chsh"], "4.000000000000")
        self.assertEqual(record["branches"]["oracle"]["expected_classification"],
                         "beyond-quantum-bound")

    def test_zero_visibility_matches_null(self):
        record = oraclelab.make_record(shots=128, visibility_ppm=0)
        self.assertEqual(record["branches"]["physical"]["counts"], record["branches"]["null"]["counts"])

    def test_forbidden_schema_context_and_provenance_changes(self):
        mutations = [
            lambda r: r.update(extra="field"),
            lambda r: r["context"].update(chain="main"),
            lambda r: r["branches"]["oracle"].update(provenance="MEASURED"),
            lambda r: r["branches"]["oracle"].update(oracle_axioms=[]),
            lambda r: r["scenario"].update(provenance="MEASURED"),
            lambda r: r["limitations"].pop(),
        ]
        for mutation in mutations:
            changed = copy.deepcopy(self.record)
            mutation(changed)
            with self.subTest(mutation=mutation), self.assertRaises(oraclelab.RecordError):
                oraclelab.canonical_bytes(changed)

    def test_rejects_invalid_parameters_and_numeric_types(self):
        for kwargs in ({"shots": 0}, {"shots": oraclelab.MAX_SHOTS + 1}, {"seed": -1},
                       {"seed": True}, {"visibility_ppm": 1000001},
                       {"oracle_strength_ppm": -1}, {"scenario_id": "../escape"},
                       {"visibility_ppm": 0.93}):
            with self.subTest(kwargs=kwargs), self.assertRaises(oraclelab.RecordError):
                oraclelab.make_record(**kwargs)

    def test_counts_and_derived_statistics_are_checked(self):
        for mutation in (
            lambda r: r["branches"]["null"]["counts"]["00"].__setitem__(0, 999),
            lambda r: r["branches"]["physical"].update(sampled_chsh="4.000000000000"),
            lambda r: r["branches"]["oracle"].update(expected_chsh="0.000000000000"),
        ):
            changed = copy.deepcopy(self.record)
            mutation(changed)
            with self.subTest(mutation=mutation), self.assertRaises(oraclelab.RecordError):
                oraclelab.validate_record(changed)

    def test_external_commitment_detects_semantically_valid_tampering(self):
        trusted = oraclelab.commitment(self.record)
        self.assertEqual(oraclelab.verify_commitment(self.record, trusted), trusted)
        changed = copy.deepcopy(self.record)
        changed["scenario"]["scenario_id"] = "changed-run"
        oraclelab.validate_record(changed)
        with self.assertRaises(oraclelab.RecordError):
            oraclelab.verify_commitment(changed, trusted)
        with self.assertRaises(oraclelab.RecordError):
            oraclelab.verify_commitment(self.record, "0" * 64)
        with self.assertRaises(oraclelab.RecordError):
            oraclelab.verify_commitment(self.record, "not-a-digest")

    def test_seed_claim_must_reproduce_recorded_counts(self):
        changed = copy.deepcopy(self.record)
        changed["scenario"]["seed"] += 1
        with self.assertRaises(oraclelab.RecordError):
            oraclelab.validate_record(changed)

    def test_roundtrip_and_explicit_overwrite(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "record.json"
            oraclelab.write_record(path, self.record)
            self.assertEqual(oraclelab.load_record(path), self.record)
            with self.assertRaises(FileExistsError):
                oraclelab.write_record(path, self.record)
            oraclelab.write_record(path, self.record, overwrite=True)
            self.assertEqual(oraclelab.load_record(path), self.record)

    def test_json_rejects_duplicates_floats_nan_and_oversize(self):
        bad = [b'{"schema":"first","schema":"second"}', b'{"x":NaN}',
               b'{"x":Infinity}', b'{"x":0.25}', b" " * (oraclelab.MAX_BYTES + 1)]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "record.json"
            for data in bad:
                path.write_bytes(data)
                with self.subTest(data=data[:40]), self.assertRaises(oraclelab.RecordError):
                    oraclelab.load_record(path)


if __name__ == "__main__":
    unittest.main()
