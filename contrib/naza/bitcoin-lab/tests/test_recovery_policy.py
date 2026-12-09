import base64
import contextlib
import copy
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest

import psbt_review
import recovery_policy as recovery
import split_manifest


KEYS = [
    "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
    "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
    "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9",
    "02e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd13",
]


def compact(value):
    return psbt_review.compact(value)


def txid(raw):
    return hashlib.sha256(hashlib.sha256(raw).digest()).digest()[::-1].hex()


def tx_output(amount, script):
    return amount.to_bytes(8, "little", signed=True) + compact(len(script)) + script


def transaction(inputs, outputs, *, domain=None, version=2, locktime=0):
    raw = version.to_bytes(4, "little") + (b"\0\2" if domain else b"") + compact(len(inputs))
    for previous, index, sequence, script in inputs:
        raw += (bytes.fromhex(previous)[::-1] + index.to_bytes(4, "little")
                + compact(len(script)) + script + sequence.to_bytes(4, "little"))
    raw += compact(len(outputs)) + b"".join(tx_output(*item) for item in outputs)
    return raw + (bytes.fromhex(domain)[::-1] if domain else b"") + locktime.to_bytes(4, "little")


def map_bytes(items):
    return b"".join(compact(len(key)) + key + compact(len(value)) + value for key, value in items) + b"\0"


class RecoveryPolicyTests(unittest.TestCase):
    def setUp(self):
        self.policy = recovery.make_policy(KEYS[0], KEYS[1:], 6)
        self.policy_digest = recovery.digest(self.policy)
        self.manifest = split_manifest.make_manifest(104, "12" * 32, nonce="34" * 32)
        self.manifest_digest = split_manifest.digest(self.manifest)
        self.chain_id = self.manifest["chain_id"]
        self.context = (b"\x01" + (104).to_bytes(4, "little") + bytes.fromhex("12" * 32)[::-1]
                        + bytes.fromhex(self.chain_id)[::-1])
        self.script = bytes.fromhex(self.policy["script_pubkey_hex"])
        self.witness_script = bytes.fromhex(self.policy["witness_script_hex"])
        self.destination = b"\x00\x14" + b"\x47" * 20
        self.parent = transaction([("00" * 32, 0xFFFFFFFF, 0xFFFFFFFF, b"\x01\x01")],
                                  [(100_000, self.script)])
        self.outpoint = {"txid": txid(self.parent), "vout": 0}

    def make(self, *, branch="recovery", psbt_version=0, inputs=None, outputs=None,
             version=2, locktime=0, sequence=None, evidence="full", witness_script=True,
             extra_input=None, extra_global=None, context=None, parent=None,
             witness_amount=100_000, witness_spk=None):
        if sequence is None:
            sequence = recovery.OWNER_SEQUENCE if branch == "owner" else 6
        if inputs is None:
            inputs = [(self.outpoint["txid"], self.outpoint["vout"], sequence)]
        if outputs is None:
            outputs = [(99_000, self.destination)]
        fields = [(psbt_review.CONTEXT_KEY, self.context if context is None else context)]
        if psbt_version == 0:
            unsigned = transaction([(a, b, c, b"") for a, b, c in inputs], outputs,
                                   version=version, locktime=locktime, domain=self.chain_id)
            fields.append((b"\0", unsigned))
        else:
            fields += [(b"\xfb", (2).to_bytes(4, "little")),
                       (b"\x02", version.to_bytes(4, "little")),
                       (b"\x03", locktime.to_bytes(4, "little")),
                       (b"\x04", compact(len(inputs))), (b"\x05", compact(len(outputs)))]
        input_maps = []
        for previous, index, current_sequence in inputs:
            item = []
            if evidence in ("full", "both"):
                item.append((b"\0", self.parent if parent is None else parent))
            if evidence in ("witness", "both"):
                item.append((b"\x01", tx_output(witness_amount, self.script if witness_spk is None else witness_spk)))
            if witness_script:
                item.append((b"\x05", self.witness_script if witness_script is True else witness_script))
            if psbt_version == 2:
                item += [(b"\x0e", bytes.fromhex(previous)[::-1]), (b"\x0f", index.to_bytes(4, "little")),
                         (b"\x10", current_sequence.to_bytes(4, "little"))]
            item += extra_input or []
            input_maps.append(item)
        output_maps = [[] if psbt_version == 0 else [(b"\x03", amount.to_bytes(8, "little")), (b"\x04", script)]
                       for amount, script in outputs]
        return (psbt_review.MAGIC + map_bytes(fields + (extra_global or []))
                + b"".join(map_bytes(item) for item in input_maps + output_maps))

    def review(self, raw=None, **kwargs):
        params = {"expected_manifest_digest": self.manifest_digest,
                  "expected_policy_digest": self.policy_digest,
                  "expected_outpoint": self.outpoint,
                  "destination_script_hex": self.destination.hex(),
                  "requested_branch": "recovery", "maximum_fee_sats": 2_000}
        params.update(kwargs)
        return recovery.review_binary(self.make() if raw is None else raw,
                                      self.manifest, self.policy, **params)

    def test_exact_script_descriptor_and_output_commitment(self):
        expected = ("6321" + KEYS[0] + "ac6756b26952"
                    + "".join("21" + key for key in KEYS[1:]) + "53ae68")
        self.assertEqual(self.policy["witness_script_hex"], expected)
        self.assertEqual(self.script, b"\x00\x20" + hashlib.sha256(bytes.fromhex(expected)).digest())
        self.assertEqual(self.policy["descriptor"],
                         f"wsh(or_i(pk({KEYS[0]}),and_v(v:older(6),multi(2,{','.join(KEYS[1:])}))))")
        self.assertNotIn("chain_id", self.policy)
        self.assertEqual(recovery.verify_policy(self.policy, self.policy_digest), self.policy)

    def test_minimal_delay_encoding_boundaries(self):
        encodings = {1: "51", 16: "60", 17: "0111", 127: "017f", 128: "028000",
                     255: "02ff00", 256: "020001", 32767: "02ff7f", 32768: "03008000",
                     65535: "03ffff00"}
        for delay, expected in encodings.items():
            with self.subTest(delay=delay):
                policy = recovery.make_policy(KEYS[0], KEYS[1:], delay)
                self.assertIn("ac67" + expected + "b26952", policy["witness_script_hex"])
        for delay in (0, -1, 65536, 1 << 22, 1 << 31, True, "6", 6.0):
            with self.subTest(delay=delay), self.assertRaises(recovery.RecoveryPolicyError):
                recovery.make_policy(KEYS[0], KEYS[1:], delay)

    def test_recovery_key_order_is_preserved_and_changes_policy(self):
        ordered = [KEYS[3], KEYS[1], KEYS[2]]
        changed = recovery.make_policy(KEYS[0], ordered, 6)
        self.assertEqual(changed["recovery_pubkeys_hex"], ordered)
        self.assertNotEqual(recovery.digest(changed), self.policy_digest)
        self.assertNotEqual(changed["script_pubkey_hex"], self.policy["script_pubkey_hex"])

    def test_duplicate_keys_and_opposite_parity_roles_are_refused(self):
        cases = [[KEYS[0], KEYS[2], KEYS[3]], [KEYS[1], KEYS[1], KEYS[3]],
                 ["03" + KEYS[0][2:], KEYS[2], KEYS[3]],
                 [KEYS[1], "03" + KEYS[1][2:], KEYS[3]]]
        for keys in cases:
            with self.subTest(keys=keys), self.assertRaises(recovery.RecoveryPolicyError):
                recovery.make_policy(KEYS[0], keys, 6)

    def test_invalid_curve_points_and_key_encodings_are_refused(self):
        nonpoint = next(x for x in range(50)
                        if pow((pow(x, 3, recovery.SECP256K1_FIELD) + 7) % recovery.SECP256K1_FIELD,
                               (recovery.SECP256K1_FIELD - 1) // 2, recovery.SECP256K1_FIELD)
                        == recovery.SECP256K1_FIELD - 1)
        invalid = ["02" + nonpoint.to_bytes(32, "big").hex(),
                   "02" + recovery.SECP256K1_FIELD.to_bytes(32, "big").hex(),
                   "04" + KEYS[0][2:], KEYS[0].upper(), "00" * 33, "Kprivatekey", None]
        for key in invalid:
            with self.subTest(key=key), self.assertRaises(recovery.RecoveryPolicyError):
                recovery.make_policy(key, KEYS[1:], 6)
        for keys in ([], KEYS[1:3], KEYS, tuple(KEYS[1:]), None):
            with self.subTest(keys=keys), self.assertRaises(recovery.RecoveryPolicyError):
                recovery.make_policy(KEYS[0], keys, 6)

    def test_policy_claims_unknown_fields_and_trust_substitution_are_refused(self):
        for name, value in (("schema", "unknown"), ("profile", "unknown"), ("recovery_threshold", True),
                            ("recovery_threshold", 3), ("descriptor", "raw(51)"),
                            ("witness_script_hex", "51"), ("script_pubkey_hex", "51")):
            changed = copy.deepcopy(self.policy)
            changed[name] = value
            with self.subTest(name=name, value=value), self.assertRaises(recovery.RecoveryPolicyError):
                recovery.digest(changed)
        changed = {**self.policy, "engineer_override": True}
        with self.assertRaisesRegex(recovery.RecoveryPolicyError, "unknown fields"):
            recovery.digest(changed)
        with self.assertRaises(recovery.RecoveryPolicyError):
            recovery.digest({key: value for key, value in self.policy.items() if key != "descriptor"})
        for pin in ("00" * 32, "A" * 64, "", None):
            with self.subTest(pin=pin), self.assertRaises(recovery.RecoveryPolicyError):
                recovery.verify_policy(self.policy, pin)

    def test_complete_review_has_no_authority_or_maturity_claim(self):
        result = self.review()
        self.assertEqual(result["status"], "RECOVERY_PROPOSAL_REVIEWED")
        self.assertTrue(result["approved"])
        self.assertTrue(result["passes_selected_review_policy"])
        self.assertEqual(result["fees"]["conditional_fee_sats"], 1000)
        self.assertFalse(any(result["authority"].values()))
        self.assertFalse(any(result["advisory"].values()))
        self.assertFalse(result["branch"]["executed_branch_verified"])
        self.assertFalse(result["branch"]["maturity_verified"])
        self.assertIsNone(result["branch"]["earliest_recovery_block_height"])
        self.assertTrue(result["branch"]["recovery_sequence_also_permits_owner_branch"])

    def test_owner_and_recovery_profiles_in_both_container_versions(self):
        intents = {}
        for branch in ("owner", "recovery"):
            for version in (0, 2):
                with self.subTest(branch=branch, version=version):
                    result = self.review(self.make(branch=branch, psbt_version=version), requested_branch=branch)
                    self.assertTrue(result["approved"])
                    self.assertEqual(result["container"]["psbt_version"], version)
                    intents[(branch, version)] = result["unsigned_intent_digest"]
                    self.assertEqual(result["branch"]["recovery_sequence_also_permits_owner_branch"], branch == "recovery")
        self.assertEqual(intents[("owner", 0)], intents[("owner", 2)])
        self.assertEqual(intents[("recovery", 0)], intents[("recovery", 2)])
        self.assertNotEqual(intents[("owner", 0)], intents[("recovery", 0)])

    def test_missing_or_witness_only_value_evidence_is_explicitly_incomplete(self):
        for evidence in ("none", "witness"):
            with self.subTest(evidence=evidence):
                result = self.review(self.make(evidence=evidence))
                self.assertEqual(result["status"], "INCOMPLETE_RECOVERY_EVIDENCE")
                self.assertFalse(result["approved"])
                self.assertFalse(result["passes_selected_review_policy"])
                self.assertIsNone(result["fees"]["conditional_fee_sats"])
                self.assertIsNone(result["fees"]["fee_within_selected_cap"])
                self.assertFalse(result["branch"]["maturity_verified"])

    def test_missing_or_conflicting_witness_script_is_refused(self):
        for script in (False, b"\x51", self.witness_script + b"\x61"):
            with self.subTest(script=script), self.assertRaisesRegex(recovery.RecoveryPolicyError, "witness script"):
                self.review(self.make(witness_script=script))
        with self.assertRaisesRegex(recovery.RecoveryPolicyError, "redeem script"):
            self.review(self.make(extra_input=[(b"\x04", b"")]))

    def test_conflicting_previous_output_and_wrong_script_are_refused(self):
        with self.assertRaisesRegex(recovery.RecoveryPolicyError, "disagree"):
            self.review(self.make(evidence="both", witness_amount=100_001))
        with self.assertRaisesRegex(recovery.RecoveryPolicyError, "does not commit"):
            self.review(self.make(evidence="witness", witness_spk=b"\x51"))
        mutated = bytearray(self.parent)
        mutated[-6] ^= 1
        with self.assertRaisesRegex(recovery.RecoveryPolicyError, "does not match the input txid"):
            self.review(self.make(parent=bytes(mutated)))
        other_parent = transaction([("00" * 32, 0xFFFFFFFF, 0xFFFFFFFF, b"\x01\x01")], [(100_000, b"\x51")])
        other_outpoint = {"txid": txid(other_parent), "vout": 0}
        raw = self.make(parent=other_parent, inputs=[(other_outpoint["txid"], 0, 6)])
        with self.assertRaisesRegex(recovery.RecoveryPolicyError, "does not commit"):
            self.review(raw, expected_outpoint=other_outpoint)

    def test_exact_outpoint_destination_policy_and_manifest_pins_are_required(self):
        for kwargs in ({"expected_outpoint": {"txid": "55" * 32, "vout": 0}},
                       {"expected_outpoint": {"txid": self.outpoint["txid"], "vout": 1}},
                       {"destination_script_hex": "51"}, {"expected_policy_digest": "00" * 32},
                       {"expected_manifest_digest": "00" * 32}):
            with self.subTest(kwargs=kwargs), self.assertRaises(recovery.RecoveryPolicyError):
                self.review(**kwargs)
        changed_context = self.context[:5] + b"\x45" * 32 + self.context[37:]
        with self.assertRaises(recovery.RecoveryPolicyError):
            self.review(self.make(context=changed_context))

    def test_sequence_disable_time_reserved_and_length_variants_are_refused(self):
        for sequence in (0, 5, 7, 0x80000006, 0x400006, 0x10006, 0xFFFFFFFD, 0xFFFFFFFF):
            with self.subTest(sequence=sequence), self.assertRaisesRegex(recovery.RecoveryPolicyError, "sequence"):
                self.review(self.make(sequence=sequence))
        for sequence in (6, 0xFFFFFFFC, 0xFFFFFFFF):
            with self.subTest(owner_sequence=sequence), self.assertRaisesRegex(recovery.RecoveryPolicyError, "sequence"):
                self.review(self.make(branch="owner", sequence=sequence), requested_branch="owner")

    def test_version_locktime_input_count_and_output_count_are_bounded(self):
        for version in (0, 1, 3, 0xFFFFFFFF):
            with self.subTest(version=version), self.assertRaisesRegex(recovery.RecoveryPolicyError, "version 2"):
                self.review(self.make(version=version))
        with self.assertRaisesRegex(recovery.RecoveryPolicyError, "locktime 0"):
            self.review(self.make(locktime=104))
        extra = [(self.outpoint["txid"], 0, 6), ("55" * 32, 0, 6)]
        for raw in (self.make(inputs=[], evidence="none", psbt_version=2),
                    self.make(inputs=extra, evidence="none"),
                    self.make(outputs=[]),
                    self.make(outputs=[(98_000, self.destination), (1000, self.destination)])):
            with self.assertRaises(recovery.RecoveryPolicyError):
                self.review(raw)

    def test_fee_cap_and_positive_destination_value(self):
        self.assertTrue(self.review(maximum_fee_sats=1000)["approved"])
        with self.assertRaisesRegex(recovery.RecoveryPolicyError, "exceeds"):
            self.review(maximum_fee_sats=999)
        with self.assertRaisesRegex(recovery.RecoveryPolicyError, "positive value"):
            self.review(self.make(outputs=[(0, self.destination)]))
        with self.assertRaisesRegex(recovery.RecoveryPolicyError, "Outputs exceed"):
            self.review(self.make(outputs=[(100_001, self.destination)]))
        for cap in (True, 0, -1, 2000.0, "2000", psbt_review.MAX_MONEY + 1):
            with self.subTest(cap=cap), self.assertRaises(recovery.RecoveryPolicyError):
                self.review(maximum_fee_sats=cap)

    def test_known_signature_final_and_nonce_state_is_refused(self):
        fields = [(b"\x02" + bytes.fromhex(KEYS[0]), bytes.fromhex("300602010102010101")),
                  (b"\x07", b""), (b"\x08", b"\0"), (b"\x13", b"\x55" * 64),
                  (b"\x14" + b"\x33" * 64, b"\x55" * 64),
                  (b"\x1b", b"nonce"), (b"\x1c", b"partial")]
        for field in fields:
            with self.subTest(key=field[0].hex()), self.assertRaisesRegex(recovery.RecoveryPolicyError, "no signatures"):
                self.review(self.make(extra_input=[field]))

    def test_declared_sighash_and_modifiable_flags_are_bounded(self):
        self.assertTrue(self.review(self.make(extra_input=[(b"\x03", (1).to_bytes(4, "little"))]))["approved"])
        for sighash in (0, 2, 3, 0x81, 0x82, 0x83):
            with self.subTest(sighash=sighash), self.assertRaisesRegex(recovery.RecoveryPolicyError, "SIGHASH_ALL"):
                self.review(self.make(extra_input=[(b"\x03", sighash.to_bytes(4, "little"))]))
        for flags in (1, 2, 4, 7):
            with self.subTest(flags=flags), self.assertRaisesRegex(recovery.RecoveryPolicyError, "modifiable"):
                self.review(self.make(psbt_version=2, extra_global=[(b"\x06", bytes([flags]))]))

    def test_subject_binds_exact_container_and_independent_fee_cap(self):
        plain = self.review()
        changed_cap = self.review(maximum_fee_sats=5000)
        opaque = self.review(self.make(extra_input=[(b"\x50arbitrary", b"untrusted")] ))
        self.assertEqual(plain["unsigned_intent_digest"], changed_cap["unsigned_intent_digest"])
        self.assertEqual(plain["unsigned_intent_digest"], opaque["unsigned_intent_digest"])
        self.assertNotEqual(plain["subject_digest"], changed_cap["subject_digest"])
        self.assertNotEqual(plain["subject_digest"], opaque["subject_digest"])
        self.assertTrue(any(item["type"] == 0x50 for item in opaque["opaque_metadata"]))

    def test_malformed_binary_and_canonical_base64(self):
        params = {"expected_manifest_digest": self.manifest_digest,
                  "expected_policy_digest": self.policy_digest, "expected_outpoint": self.outpoint,
                  "destination_script_hex": self.destination.hex(), "requested_branch": "recovery",
                  "maximum_fee_sats": 2000}
        encoded = base64.b64encode(self.make())
        for value in (encoded, encoded + b"\n", encoded + b"\r\n", encoded.decode()):
            self.assertEqual(recovery.review_base64(value, self.manifest, self.policy, **params), self.review())
        for value in (encoded + b" ", encoded + b"\n\n", b"%%%", "\u2603"):
            with self.subTest(value=value), self.assertRaises(recovery.RecoveryPolicyError):
                recovery.review_base64(value, self.manifest, self.policy, **params)
        for raw in (b"", b"psbt\xff" + self.make()[5:], self.make()[:-1], self.make() + b"\0",
                    self.make(extra_input=[(b"\x05", self.witness_script)])):
            with self.assertRaises(recovery.RecoveryPolicyError):
                self.review(raw)

    def test_invalid_selection_types_are_refused(self):
        cases = [{"expected_outpoint": {}}, {"expected_outpoint": {**self.outpoint, "vout": True}},
                 {"expected_outpoint": {**self.outpoint, "vout": -1}},
                 {"expected_outpoint": {**self.outpoint, "label": "self"}},
                 {"expected_outpoint": {"txid": "GG" * 32, "vout": 0}},
                 {"requested_branch": "engineer"}, {"requested_branch": True},
                 {"destination_script_hex": ""}, {"destination_script_hex": "0"},
                 {"destination_script_hex": "AB"}, {"destination_script_hex": "00" * 10001}]
        for values in cases:
            with self.subTest(values=values), self.assertRaises(recovery.RecoveryPolicyError):
                self.review(**values)

    def test_cli_build_and_review_complete_incomplete_refused_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            policy_path, manifest_path, input_path = root / "policy.json", root / "manifest.json", root / "input.lpsbt"
            build = ["build", "--owner-pubkey", KEYS[0], "--delay-blocks", "6", "--output", str(policy_path)]
            for key in KEYS[1:]:
                build += ["--recovery-pubkey", key]
            with contextlib.redirect_stdout(io.StringIO()) as stdout:
                self.assertEqual(recovery.main(build), 0)
            self.assertEqual(json.loads(stdout.getvalue())["policy_digest"], self.policy_digest)
            self.assertEqual(recovery.load_policy(policy_path), self.policy)
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(recovery.main(build), 1)
            manifest_path.write_text(json.dumps(self.manifest))
            arguments = ["review", "--input", str(input_path), "--encoding", "binary",
                         "--manifest", str(manifest_path), "--expected-manifest-digest", self.manifest_digest,
                         "--policy", str(policy_path), "--expected-policy-digest", self.policy_digest,
                         "--expected-txid", self.outpoint["txid"], "--expected-vout", "0",
                         "--destination-script", self.destination.hex(), "--branch", "recovery", "--max-fee-sats", "2000"]
            for raw, expected in ((self.make(), 0), (self.make(evidence="witness"), 2),
                                  (self.make(sequence=0x80000006), 1)):
                input_path.write_bytes(raw)
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(recovery.main(arguments), expected)
            input_path.write_bytes(self.make())
            report_path = root / "review.json"
            with contextlib.redirect_stdout(io.StringIO()) as stdout:
                self.assertEqual(recovery.main(arguments + ["--output", str(report_path), "--human"]), 0)
            self.assertIn("Executed branch, maturity", stdout.getvalue())
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(recovery.main(arguments + ["--output", str(report_path)]), 1)

    def test_policy_loader_duplicate_fields_bounds_and_symlink_refusal(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path = root / "policy.json"
            for content in ('{"schema":1,"schema":2}', "null", "not json", " " * (recovery.POLICY_MAX_BYTES + 1)):
                path.write_text(content)
                with self.subTest(content=content[:30]), self.assertRaises(psbt_review.ReviewError):
                    recovery.load_policy(path)
            path.write_text(json.dumps(self.policy))
            link = root / "policy-link.json"
            link.symlink_to(path)
            with self.assertRaisesRegex(psbt_review.ReviewError, "Symlink"):
                recovery.load_policy(link)


if __name__ == "__main__":
    unittest.main()
