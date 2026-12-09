import base64
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest

import fee_review
import psbt_review
import split_manifest


def compact(value):
    if value < 253:
        return bytes([value])
    return b"\xfd" + value.to_bytes(2, "little")


def txid(value):
    return hashlib.sha256(hashlib.sha256(value).digest()).digest()[::-1].hex()


def output(amount, script):
    return amount.to_bytes(8, "little", signed=True) + compact(len(script)) + script


def transaction(inputs, outputs, *, domain=None, version=2, locktime=104):
    raw = version.to_bytes(4, "little") + (b"\0\2" if domain else b"") + compact(len(inputs))
    for previous, index, sequence, script in inputs:
        raw += bytes.fromhex(previous)[::-1] + index.to_bytes(4, "little") + compact(len(script)) + script + sequence.to_bytes(4, "little")
    raw += compact(len(outputs)) + b"".join(output(*item) for item in outputs)
    return raw + (bytes.fromhex(domain)[::-1] if domain else b"") + locktime.to_bytes(4, "little")


def map_bytes(items):
    return b"".join(compact(len(k)) + k + compact(len(v)) + v for k, v in items) + b"\0"


class FeeReviewTests(unittest.TestCase):
    def setUp(self):
        self.manifest = split_manifest.make_manifest(104, "12" * 32, nonce="34" * 32)
        self.manifest_digest = split_manifest.digest(self.manifest)
        self.chain_id = self.manifest["chain_id"]
        self.context = b"\x01" + (104).to_bytes(4, "little") + bytes.fromhex("12" * 32)[::-1] + bytes.fromhex(self.chain_id)[::-1]
        self.key = b"\xfc\x14BitcoinInnovationLab\x01"
        self.recipient = b"\x00\x14" + b"\x41" * 20
        self.change = b"\x51\x20" + b"\x42" * 32
        self.other = b"\x00\x14" + b"\x43" * 20
        self.parents = {}
        for nonce in [1, 2]:
            raw = transaction([("00" * 32, 0xFFFFFFFF, 0xFFFFFFFF, bytes([1, nonce]))], [(100_000, self.change)], locktime=0)
            self.parents[txid(raw)] = raw
        self.ids = list(self.parents)
        self.inputs = [(self.ids[0], 0, 0xFFFFFFFD)]
        self.outputs = [(60_000, self.recipient), (35_000, self.change)]
        self.new_outputs = [(60_000, self.recipient), (33_000, self.change)]
        self.original = self.make()
        self.replacement = self.make(outputs=self.new_outputs)
        self.original_intent = self.inspect(self.original)["unsigned_intent_digest"]

    def inspect(self, value):
        return psbt_review.review_binary(value, self.manifest, expected_manifest_digest=self.manifest_digest)

    def make(self, *, outputs=None, inputs=None, psbt_version=0, tx_version=2, locktime=104,
             evidence="full", extra_input=None, extra_global=None, witness_amount=100_000,
             context=None):
        outputs = self.outputs if outputs is None else outputs
        inputs = self.inputs if inputs is None else inputs
        context = self.context if context is None else context
        globals_ = [(self.key, context)]
        if psbt_version == 0:
            raw = transaction([(a, b, c, b"") for a, b, c in inputs], outputs,
                              domain=self.chain_id, version=tx_version, locktime=locktime)
            globals_.append((b"\0", raw))
        else:
            globals_ += [(b"\xfb", (2).to_bytes(4, "little")), (b"\x02", tx_version.to_bytes(4, "little")),
                         (b"\x03", locktime.to_bytes(4, "little")), (b"\x04", compact(len(inputs))),
                         (b"\x05", compact(len(outputs)))]
        input_maps = []
        for i, (previous, index, sequence) in enumerate(inputs):
            fields = []
            kind = evidence[i] if isinstance(evidence, list) else evidence
            if kind == "full":
                fields.append((b"\0", self.parents[previous]))
            elif kind == "witness":
                fields.append((b"\x01", output(witness_amount, self.change)))
            if psbt_version == 2:
                fields += [(b"\x0e", bytes.fromhex(previous)[::-1]), (b"\x0f", index.to_bytes(4, "little")),
                           (b"\x10", sequence.to_bytes(4, "little"))]
            fields += extra_input or []
            input_maps.append(fields)
        output_maps = [[] if psbt_version == 0 else [(b"\x03", amount.to_bytes(8, "little")), (b"\x04", script)]
                       for amount, script in outputs]
        return b"lpsb\xff" + map_bytes(globals_ + (extra_global or [])) + b"".join(map_bytes(i) for i in input_maps + output_maps)

    def compare(self, original=None, replacement=None, **kwargs):
        params = dict(expected_manifest_digest=self.manifest_digest,
                      expected_original_intent_digest=self.original_intent,
                      original_change_index=1, maximum_additional_fee_sats=50_000,
                      maximum_total_fee_sats=200_000)
        params.update(kwargs)
        return fee_review.review_binary(self.original if original is None else original,
                                        self.replacement if replacement is None else replacement,
                                        self.manifest, **params)

    def test_fee_reduction_binds_exact_original_and_preserves_recipients(self):
        result = self.compare()
        self.assertEqual(result["status"], "FEE_REPLACEMENT_REVIEWED")
        self.assertTrue(result["passes_selected_review_policy"])
        self.assertTrue(result["approved"])
        self.assertEqual(result["fees"]["original_conditional_fee_sats"], 5_000)
        self.assertEqual(result["fees"]["replacement_conditional_fee_sats"], 7_000)
        self.assertEqual(result["fees"]["additional_fee_from_same_inputs_sats"], 2_000)
        self.assertEqual(result["change"]["replacement_index"], 1)
        self.assertEqual(result["change"]["recipient_outputs_preserved"], 1)
        self.assertFalse(any(result["authority"].values()))
        self.assertFalse(result["policy"]["change_ownership_verified"])
        self.assertFalse(result["fees"]["fee_rate_evaluated"])

    def test_v0_and_v2_representations_have_equal_fee_and_intent_results(self):
        for original_version, replacement_version in [(0, 0), (0, 2), (2, 0), (2, 2)]:
            with self.subTest(original_version=original_version, replacement_version=replacement_version):
                result = self.compare(self.make(psbt_version=original_version), self.make(psbt_version=replacement_version, outputs=self.new_outputs))
                self.assertEqual(result["original"]["unsigned_intent_digest"], self.original_intent)
                self.assertEqual(result["replacement"]["unsigned_intent_digest"], self.inspect(self.replacement)["unsigned_intent_digest"])
                self.assertTrue(result["passes_selected_review_policy"])

    def test_original_signed_metadata_is_allowed_but_proposal_must_be_unsigned(self):
        original = self.make(extra_input=[(b"\x13", b"\x55" * 64)])
        result = self.compare(original)
        self.assertEqual(result["original"]["unsigned_intent_digest"], self.original_intent)
        forbidden = [
            (b"\x02\x02" + b"\x33" * 32, bytes.fromhex("300602010102010101")),
            (b"\x07", b""), (b"\x08", b"\0"), (b"\x13", b"\x55" * 64),
            (b"\x14" + b"\x33" * 64, b"\x55" * 64),
            (b"\x1b", b"opaque nonce"), (b"\x1c", b"opaque partial signature"),
        ]
        for field in forbidden:
            with self.subTest(field=field[0].hex()), self.assertRaisesRegex(fee_review.FeeReviewError, "no signatures, final fields or MuSig2"):
                self.compare(replacement=self.make(outputs=self.new_outputs, extra_input=[field]))

    def test_original_intent_advisory_is_explicitly_inapplicable_to_replacement(self):
        result = self.compare()
        self.assertNotEqual(result["original"]["unsigned_intent_digest"], result["replacement"]["unsigned_intent_digest"])
        self.assertFalse(result["advisory"]["original_intent_acknowledgement_applies_to_replacement"])
        self.assertTrue(result["advisory"]["fresh_acknowledgement_needed_for_replacement_intent"])
        self.assertFalse(result["advisory"]["any_certificate_authenticated_by_this_review"])

    def test_complete_change_removal_preserves_other_outputs(self):
        result = self.compare(replacement=self.make(outputs=self.outputs[:1]))
        self.assertTrue(result["change"]["removed"])
        self.assertIsNone(result["change"]["replacement_index"])
        self.assertEqual(result["fees"]["additional_fee_from_same_inputs_sats"], 35_000)
        self.assertEqual(result["fees"]["replacement_conditional_fee_sats"], 40_000)

    def test_duplicate_output_scripts_and_values_do_not_allow_index_substitution(self):
        old = self.make(outputs=[(35_000, self.change), (35_000, self.change)])
        pin = self.inspect(old)["unsigned_intent_digest"]
        good = self.make(outputs=[(35_000, self.change), (33_000, self.change)])
        bad = self.make(outputs=[(33_000, self.change), (35_000, self.change)])
        self.assertTrue(self.compare(old, good, expected_original_intent_digest=pin)["passes_selected_review_policy"])
        with self.assertRaisesRegex(fee_review.FeeReviewError, "Only the designated change"):
            self.compare(old, bad, expected_original_intent_digest=pin)

    def test_recipient_changes_additions_and_change_relocation_are_refused(self):
        cases = [
            [(59_999, self.recipient), (33_000, self.change)],
            [(60_000, self.other), (33_000, self.change)],
            [(60_000, self.recipient), (32_000, self.change), (1_000, self.other)],
            [(33_000, self.change), (60_000, self.recipient)],
            [(60_000, self.recipient), (33_000, self.other)],
        ]
        for outputs in cases:
            with self.subTest(outputs=outputs), self.assertRaises(fee_review.FeeReviewError):
                self.compare(replacement=self.make(outputs=outputs))

    def test_recipient_relative_order_is_retained_after_removal(self):
        old = self.make(outputs=[(20_000, self.recipient), (35_000, self.change), (40_000, self.other)])
        pin = self.inspect(old)["unsigned_intent_digest"]
        good = self.make(outputs=[(20_000, self.recipient), (40_000, self.other)])
        bad = self.make(outputs=[(40_000, self.other), (20_000, self.recipient)])
        self.assertTrue(self.compare(old, good, expected_original_intent_digest=pin)["passes_selected_review_policy"])
        with self.assertRaisesRegex(fee_review.FeeReviewError, "relative order"):
            self.compare(old, bad, expected_original_intent_digest=pin)

    def test_new_inputs_changed_outpoints_or_sequences_are_refused(self):
        variants = [self.inputs + [(self.ids[1], 0, 0xFFFFFFFD)],
                    [(self.ids[1], 0, 0xFFFFFFFD)], [(self.ids[0], 0, 0xFFFFFFFC)]]
        for inputs in variants:
            with self.subTest(inputs=inputs), self.assertRaisesRegex(fee_review.FeeReviewError, "Ordered input outpoints"):
                self.compare(replacement=self.make(inputs=inputs, outputs=self.new_outputs))

    def test_input_order_and_removal_are_not_accepted_as_fee_only_changes(self):
        inputs = self.inputs + [(self.ids[1], 0, 0xFFFFFFFD)]
        old = self.make(inputs=inputs)
        pin = self.inspect(old)["unsigned_intent_digest"]
        for new_inputs in [inputs[::-1], inputs[:1]]:
            with self.subTest(inputs=new_inputs), self.assertRaisesRegex(fee_review.FeeReviewError, "Ordered input outpoints"):
                self.compare(old, self.make(inputs=new_inputs, outputs=self.new_outputs), expected_original_intent_digest=pin)

    def test_version_and_actual_locktime_are_preserved(self):
        for change in [{"tx_version": 3}, {"locktime": 105}]:
            with self.subTest(change=change), self.assertRaisesRegex(fee_review.FeeReviewError, "version, locktime"):
                self.compare(replacement=self.make(outputs=self.new_outputs, **change))

    def test_original_intent_pin_prevents_pair_substitution(self):
        changed = self.make(outputs=[(60_000, self.other), (35_000, self.change)])
        changed_replacement = self.make(outputs=[(60_000, self.other), (33_000, self.change)])
        with self.assertRaisesRegex(fee_review.FeeReviewError, "independently expected digest"):
            self.compare(changed, changed_replacement)
        for pin in [None, "00" * 32, self.original_intent.upper(), "wrong"]:
            with self.subTest(pin=pin), self.assertRaises(fee_review.FeeReviewError):
                self.compare(expected_original_intent_digest=pin)

    def test_manifest_context_and_private_format_are_required(self):
        with self.assertRaises(fee_review.FeeReviewError):
            self.compare(expected_manifest_digest="00" * 32)
        for context in [self.context[:-1], self.context[:1] + (105).to_bytes(4, "little") + self.context[5:], self.context[:5] + bytes(32) + self.context[37:]]:
            with self.subTest(context=context.hex()), self.assertRaises(fee_review.FeeReviewError):
                self.compare(replacement=self.make(outputs=self.new_outputs, context=context))
        with self.assertRaisesRegex(fee_review.FeeReviewError, "private lpsb magic"):
            self.compare(replacement=b"psbt\xff" + self.replacement[5:])

    def test_change_selection_and_fee_caps_require_actual_integer_trust_inputs(self):
        for index in [True, -1, 2, None, 1.0]:
            with self.subTest(index=index), self.assertRaises(fee_review.FeeReviewError):
                self.compare(original_change_index=index)
        for key in ["maximum_additional_fee_sats", "maximum_total_fee_sats"]:
            for value in [True, False, 0, -1, 1.5, "2000", fee_review.MAX_MONEY + 1]:
                with self.subTest(key=key, value=value), self.assertRaises(fee_review.FeeReviewError):
                    self.compare(**{key: value})

    def test_total_and_additional_caps_are_separate_and_inclusive(self):
        self.assertTrue(self.compare(maximum_additional_fee_sats=2_000, maximum_total_fee_sats=7_000)["passes_selected_review_policy"])
        with self.assertRaisesRegex(fee_review.FeeReviewError, "Additional fee exceeds"):
            self.compare(maximum_additional_fee_sats=1_999)
        with self.assertRaisesRegex(fee_review.FeeReviewError, "Total replacement fee exceeds"):
            self.compare(maximum_total_fee_sats=6_999)

    def test_zero_or_decreased_fee_does_not_pass_as_replacement(self):
        for amount in [35_000, 36_000]:
            with self.subTest(amount=amount), self.assertRaisesRegex(fee_review.FeeReviewError, "must decrease"):
                self.compare(replacement=self.make(outputs=[(60_000, self.recipient), (amount, self.change)]))

    def test_witness_only_or_missing_values_yield_incomplete_fee_evidence(self):
        for evidence in ["witness", "none"]:
            old = self.make(evidence=evidence)
            new = self.make(outputs=self.new_outputs, evidence=evidence)
            with self.subTest(evidence=evidence):
                result = self.compare(old, new)
                self.assertEqual(result["status"], "INCOMPLETE_FEE_EVIDENCE")
                self.assertFalse(result["approved"])
                self.assertFalse(result["passes_selected_review_policy"])
                self.assertIsNone(result["fees"]["original_conditional_fee_sats"])
                self.assertIsNone(result["fees"]["replacement_conditional_fee_sats"])
                self.assertIsNone(result["fees"]["total_fee_within_selected_cap"])
                self.assertEqual(result["fees"]["additional_fee_from_same_inputs_sats"], 2_000)
                self.assertFalse(any(result["authority"].values()))

    def test_each_container_must_supply_complete_bound_values_for_full_status(self):
        for old_evidence, new_evidence in [("full", "witness"), ("witness", "full"), ("none", "full")]:
            with self.subTest(old=old_evidence, new=new_evidence):
                result = self.compare(self.make(evidence=old_evidence), self.make(outputs=self.new_outputs, evidence=new_evidence))
                self.assertEqual(result["status"], "INCOMPLETE_FEE_EVIDENCE")
                self.assertFalse(result["fees"]["complete_txid_bound_evidence_in_both_containers"])

    def test_partial_prevout_evidence_cannot_be_combined_into_a_false_full_result(self):
        inputs = self.inputs + [(self.ids[1], 0, 0xFFFFFFFD)]
        old = self.make(inputs=inputs, evidence=["full", "witness"])
        new = self.make(inputs=inputs, outputs=self.new_outputs, evidence=["witness", "full"])
        result = self.compare(old, new, expected_original_intent_digest=self.inspect(old)["unsigned_intent_digest"])
        self.assertFalse(result["passes_selected_review_policy"])
        self.assertIsNone(result["fees"]["original_conditional_fee_sats"])
        self.assertIsNone(result["fees"]["replacement_conditional_fee_sats"])

    def test_conflicting_old_and_new_prevout_claims_are_rejected(self):
        for old_evidence in ["full", "witness"]:
            with self.subTest(old=old_evidence), self.assertRaisesRegex(fee_review.FeeReviewError, "previous-output evidence disagree"):
                self.compare(self.make(evidence=old_evidence), self.make(outputs=self.new_outputs, evidence="witness", witness_amount=100_001))

    def test_empty_output_or_input_drafts_cannot_be_fee_replacement_approvals(self):
        old = self.make(outputs=[(95_000, self.change)])
        with self.assertRaisesRegex(fee_review.FeeReviewError, "nonempty inputs and outputs"):
            self.compare(old, self.make(outputs=[]), expected_original_intent_digest=self.inspect(old)["unsigned_intent_digest"], original_change_index=0)
        old = self.make(inputs=[], psbt_version=2)
        new = self.make(inputs=[], outputs=self.new_outputs, psbt_version=2)
        with self.assertRaisesRegex(fee_review.FeeReviewError, "nonempty inputs and outputs"):
            self.compare(old, new, expected_original_intent_digest=self.inspect(old)["unsigned_intent_digest"])

    def test_review_subject_binds_exact_containers_and_selected_policy(self):
        a = self.compare()
        b = self.compare(maximum_total_fee_sats=200_001)
        c = self.compare(replacement=self.make(outputs=self.new_outputs, extra_global=[(b"\xf0", b"untrusted note")]))
        self.assertEqual(a["replacement"]["unsigned_intent_digest"], c["replacement"]["unsigned_intent_digest"])
        self.assertNotEqual(a["subject_digest"], b["subject_digest"])
        self.assertNotEqual(a["subject_digest"], c["subject_digest"])
        body = {"original_review_subject": a["original"]["review_subject_digest"],
                "replacement_review_subject": a["replacement"]["review_subject_digest"], "policy": a["policy"]}
        expected = hashlib.sha256(b"BitcoinInnovationLab/LPSBT/FeeReview/v1\0" + json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        self.assertEqual(a["subject_digest"], expected)

    def test_base64_variant_reuses_the_same_byte_review_and_rejects_noncanonical_text(self):
        kwargs = dict(expected_manifest_digest=self.manifest_digest, expected_original_intent_digest=self.original_intent,
                      original_change_index=1, maximum_additional_fee_sats=50_000, maximum_total_fee_sats=200_000)
        a = fee_review.review_base64(base64.b64encode(self.original).decode(), base64.b64encode(self.replacement) + b"\r\n", self.manifest, **kwargs)
        self.assertEqual(a, self.compare())
        with self.assertRaises(fee_review.FeeReviewError):
            fee_review.review_base64(base64.b64encode(self.original), b" " + base64.b64encode(self.replacement), self.manifest, **kwargs)

    def test_cli_keeps_inputs_unchanged_refuses_overwrite_and_marks_incomplete(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            original, replacement, manifest = root / "original.lpsbt", root / "replacement.lpsbt", root / "manifest.json"
            original.write_bytes(self.original)
            replacement.write_bytes(self.replacement)
            split_manifest.write_manifest(manifest, self.manifest)
            args = ["--original", str(original), "--replacement", str(replacement), "--encoding", "binary", "--manifest", str(manifest),
                    "--expected-manifest-digest", self.manifest_digest, "--expected-original-intent-digest", self.original_intent,
                    "--original-change-index", "1", "--max-additional-fee-sats", "50000", "--max-total-fee-sats", "200000"]
            output_path = root / "review.json"
            with contextlib.redirect_stdout(io.StringIO()) as stream:
                self.assertEqual(fee_review.main(args + ["--output", str(output_path)]), 0)
            self.assertEqual(json.loads(stream.getvalue()), json.loads(output_path.read_text()))
            self.assertEqual(os.stat(output_path).st_mode & 0o777, 0o600)
            saved = output_path.read_bytes()
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(fee_review.main(args + ["--output", str(output_path)]), 1)
            self.assertEqual(output_path.read_bytes(), saved)
            self.assertEqual(original.read_bytes(), self.original)
            self.assertEqual(replacement.read_bytes(), self.replacement)
            replacement.write_bytes(self.make(outputs=self.new_outputs, evidence="witness"))
            with contextlib.redirect_stdout(io.StringIO()) as stream:
                self.assertEqual(fee_review.main(args + ["--human"]), 2)
            self.assertIn("INCOMPLETE_FEE_EVIDENCE", stream.getvalue())
            self.assertIn("Absolute replacement fee: unavailable", stream.getvalue())
            alias = root / "replacement-alias.lpsbt"
            alias.symlink_to(replacement)
            changed = list(args); changed[changed.index("--replacement") + 1] = str(alias)
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(fee_review.main(changed), 1)
            self.assertFalse(any(p.name.startswith(".lpsbt-review-") for p in root.iterdir()))


if __name__ == "__main__":
    unittest.main()
