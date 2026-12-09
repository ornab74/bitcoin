import base64
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest

import psbt_review as review
import split_manifest


def cs(value):
    if value < 253:
        return bytes([value])
    if value <= 65535:
        return b"\xfd" + value.to_bytes(2, "little")
    return b"\xfe" + value.to_bytes(4, "little")


def txid(raw):
    return hashlib.sha256(hashlib.sha256(raw).digest()).digest()[::-1].hex()


def output(amount=90_000, script=b"\x00\x14" + b"\x42" * 20):
    return amount.to_bytes(8, "little", signed=True) + cs(len(script)) + script


def transaction(inputs, outputs, *, domain=None, locktime=0, version=2, witnesses=None):
    flags = (2 if domain is not None else 0) | (1 if witnesses is not None else 0)
    raw = version.to_bytes(4, "little") + (b"\x00" + bytes([flags]) if flags else b"") + cs(len(inputs))
    for previous, index, script, sequence in inputs:
        raw += bytes.fromhex(previous)[::-1] + index.to_bytes(4, "little") + cs(len(script)) + script + sequence.to_bytes(4, "little")
    raw += cs(len(outputs)) + b"".join(outputs)
    if witnesses is not None:
        for stack in witnesses:
            raw += cs(len(stack)) + b"".join(cs(len(item)) + item for item in stack)
    if domain is not None:
        raw += bytes.fromhex(domain)[::-1]
    return raw + locktime.to_bytes(4, "little")


def map_bytes(pairs):
    return b"".join(cs(len(key)) + key + cs(len(value)) + value for key, value in pairs) + b"\0"


def envelope(globals_, inputs, outputs):
    return b"lpsb\xff" + map_bytes(globals_) + b"".join(map_bytes(item) for item in inputs + outputs)


class PrivatePSBTReviewTests(unittest.TestCase):
    def setUp(self):
        self.manifest = split_manifest.make_manifest(104, "12" * 32, nonce="34" * 32)
        self.digest = split_manifest.digest(self.manifest)
        self.domain = self.manifest["chain_id"]
        self.context = b"\x01" + (104).to_bytes(4, "little") + bytes.fromhex("12" * 32)[::-1] + bytes.fromhex(self.domain)[::-1]
        self.key = b"\xfc\x14BitcoinInnovationLab\x01"
        self.previous = transaction([("00" * 32, 0xFFFFFFFF, b"\x01\x01", 0xFFFFFFFF)], [output(100_000)])
        self.previous_id = txid(self.previous)
        self.ins = [(self.previous_id, 0, b"", 0xFFFFFFFD)]
        self.outs = [output()]
        self.unsigned = transaction(self.ins, self.outs, domain=self.domain)

    def parse(self, raw):
        return review.review_binary(raw, self.manifest, expected_manifest_digest=self.digest)

    def v0(self, *, metadata=None, globals_extra=None, unsigned=None, context=None, output_metadata=None):
        globals_ = [(b"\x00", self.unsigned if unsigned is None else unsigned),
                    (self.key, self.context if context is None else context)]
        return envelope(globals_ + (globals_extra or []),
                        [[(b"\x00", self.previous)] if metadata is None else metadata],
                        [[] if output_metadata is None else output_metadata])

    def v2(self, *, metadata=None, globals_extra=None, context=None, input_fields=None, output_fields=None):
        globals_ = [(b"\xfb", (2).to_bytes(4, "little")), (b"\x02", (2).to_bytes(4, "little")),
                    (b"\x04", b"\x01"), (b"\x05", b"\x01"),
                    (self.key, self.context if context is None else context)]
        inputs = [(b"\x0e", bytes.fromhex(self.previous_id)[::-1]), (b"\x0f", bytes(4)),
                  (b"\x10", (0xFFFFFFFD).to_bytes(4, "little"))]
        outputs = [(b"\x03", (90_000).to_bytes(8, "little")), (b"\x04", b"\x00\x14" + b"\x42" * 20)]
        return envelope(globals_ + (globals_extra or []),
                        [inputs + ([(b"\x00", self.previous)] if metadata is None else metadata) + (input_fields or [])],
                        [outputs + (output_fields or [])])

    def test_v0_inspects_context_and_txid_bound_fee_without_granting_authority(self):
        raw = self.v0()
        result = self.parse(raw)
        self.assertEqual(result["schema"], review.SCHEMA)
        self.assertEqual(result["transaction"]["unsigned_base_hex"], self.unsigned.hex())
        self.assertEqual(result["transaction"]["unsigned_txid"], txid(self.unsigned))
        self.assertEqual(result["transaction"]["psbt_unique_id"], txid(self.unsigned))
        self.assertEqual(result["container"]["sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(result["amounts"]["fee_from_txid_bound_prevouts_sats"], 10_000)
        self.assertTrue(result["amounts"]["all_input_values_bound_to_txids"])
        self.assertEqual(result["transaction"]["inputs"][0]["value_source"], "TXID_BOUND_PREVIOUS_TRANSACTION")
        self.assertFalse(result["transaction"]["inputs"][0]["unspent_status_verified"])
        self.assertFalse(any(result["authority"].values()))
        self.assertFalse(result["signing_metadata"]["signatures_verified"])
        self.assertIn("consensus or mempool acceptance", result["not_verified"])

    def test_v2_reconstructs_same_intent_and_its_distinct_unique_id(self):
        a, b = self.parse(self.v0()), self.parse(self.v2())
        self.assertEqual(a["transaction"]["unsigned_base_hex"], b["transaction"]["unsigned_base_hex"])
        self.assertEqual(a["unsigned_intent_digest"], b["unsigned_intent_digest"])
        self.assertNotEqual(a["subject_digest"], b["subject_digest"])
        unique = transaction([(self.previous_id, 0, b"", 0)], self.outs, domain=self.domain)
        self.assertEqual(b["transaction"]["psbt_unique_id"], txid(unique))
        self.assertNotEqual(b["transaction"]["psbt_unique_id"], b["transaction"]["unsigned_txid"])

    def test_digests_bind_manifest_exact_bytes_and_stable_unsigned_intent(self):
        raw = self.v0()
        result = self.parse(raw)
        expected = hashlib.sha256(b"BitcoinInnovationLab/LPSBT/ReviewSubject/v1\0" + bytes.fromhex(self.digest) + raw).hexdigest()
        self.assertEqual(result["subject_digest"], expected)
        intent = json.dumps({"manifest_hash": self.digest, "unsigned_base_hex": self.unsigned.hex()}, sort_keys=True, separators=(",", ":")).encode()
        self.assertEqual(result["unsigned_intent_digest"], hashlib.sha256(b"BitcoinInnovationLab/LPSBT/UnsignedIntent/v1\0" + intent).hexdigest())
        changed = self.parse(self.v0(metadata=[(b"\x00", self.previous), (b"\xf0", b"untrusted annotation")]))
        self.assertEqual(result["unsigned_intent_digest"], changed["unsigned_intent_digest"])
        self.assertNotEqual(result["subject_digest"], changed["subject_digest"])
        self.assertEqual(changed["opaque_metadata"][0]["type"], 0xF0)

    def test_signature_metadata_does_not_change_intent_or_become_authenticated(self):
        dummy_der = bytes.fromhex("300602010102010101")
        signed = self.parse(self.v0(metadata=[(b"\x00", self.previous),
                                             (b"\x02\x02" + b"\x11" * 32, dummy_der)]))
        self.assertEqual(signed["unsigned_intent_digest"], self.parse(self.v0())["unsigned_intent_digest"])
        self.assertEqual(signed["signing_metadata"]["signature_entries"], 1)
        self.assertFalse(signed["signing_metadata"]["signatures_verified"])
        self.assertTrue(signed["opaque_metadata"])

    def test_unverified_witness_amounts_and_missing_values_do_not_produce_fees(self):
        for metadata, source in [([], "UNAVAILABLE"), ([(b"\x01", output(9_999_999))], "UNVERIFIED_WITNESS_UTXO")]:
            with self.subTest(source=source):
                result = self.parse(self.v0(metadata=metadata))
                self.assertIsNone(result["amounts"]["fee_from_txid_bound_prevouts_sats"])
                self.assertFalse(result["amounts"]["all_input_values_bound_to_txids"])
                self.assertEqual(result["transaction"]["inputs"][0]["value_source"], source)

    def test_partial_value_knowledge_cannot_create_total_fee(self):
        inputs = self.ins + [("56" * 32, 1, b"", 0xFFFFFFFF)]
        unsigned = transaction(inputs, self.outs, domain=self.domain)
        raw = envelope([(b"\0", unsigned), (self.key, self.context)], [[(b"\0", self.previous)], [(b"\x01", output(20_000))]], [[]])
        result = self.parse(raw)
        self.assertEqual(result["amounts"]["txid_bound_input_total_sats"], 100_000)
        self.assertIsNone(result["amounts"]["fee_from_txid_bound_prevouts_sats"])

    def test_wrong_prior_transaction_hash_and_missing_output_are_rejected(self):
        with self.assertRaisesRegex(review.ReviewError, "does not match.*txid"):
            self.parse(self.v0(metadata=[(b"\0", self.previous[:-4] + b"\x01\0\0\0")]))
        bad_index = transaction([(self.previous_id, 1, b"", 0xFFFFFFFD)], self.outs, domain=self.domain)
        with self.assertRaisesRegex(review.ReviewError, "no requested output"):
            self.parse(self.v0(unsigned=bad_index))

    def test_witness_utxo_is_crosschecked_against_complete_previous_transaction(self):
        result = self.parse(self.v0(metadata=[(b"\0", self.previous), (b"\x01", output(100_000))]))
        self.assertEqual(result["amounts"]["fee_from_txid_bound_prevouts_sats"], 10_000)
        for wrong in (output(100_001), output(100_000, b"\x51")):
            with self.subTest(wrong=wrong.hex()), self.assertRaisesRegex(review.ReviewError, "disagree"):
                self.parse(self.v0(metadata=[(b"\0", self.previous), (b"\x01", wrong)]))

    def test_prior_transaction_witness_is_excluded_but_its_domain_is_retained(self):
        parent_inputs = [("23" * 32, 4, b"", 0xFFFFFFFF)]
        parent_base = transaction(parent_inputs, [output(100_000)], domain=self.domain)
        parent_witness = transaction(parent_inputs, [output(100_000)], domain=self.domain, witnesses=[[b"signature", b"public-key"]])
        unsigned = transaction([(txid(parent_base), 0, b"", 0xFFFFFFFD)], self.outs, domain=self.domain)
        result = self.parse(self.v0(unsigned=unsigned, metadata=[(b"\0", parent_witness)]))
        self.assertEqual(result["amounts"]["fee_from_txid_bound_prevouts_sats"], 10_000)
        other = transaction(parent_inputs, [output(100_000)], domain="aa" * 32)
        wrong_unsigned = transaction([(txid(other), 0, b"", 0xFFFFFFFD)], self.outs, domain=self.domain)
        with self.assertRaisesRegex(review.ReviewError, "wrong split domain"):
            self.parse(self.v0(unsigned=wrong_unsigned, metadata=[(b"\0", other)]))

    def test_context_height_anchor_chain_and_profile_are_checked(self):
        for index in (0, 1, 5, 37):
            altered = bytearray(self.context)
            altered[index] ^= 1
            with self.subTest(index=index), self.assertRaises(review.ReviewError):
                self.parse(self.v0(context=bytes(altered)))
        for context in (self.context[:-1], self.context + b"\0"):
            with self.assertRaises(review.ReviewError):
                self.parse(self.v2(context=context))

    def test_external_manifest_digest_is_mandatory_and_not_self_authenticated(self):
        for digest in (None, "00" * 32, self.digest.upper(), "z" * 64):
            with self.subTest(digest=digest), self.assertRaises(review.ReviewError):
                review.review_binary(self.v0(), self.manifest, expected_manifest_digest=digest)
        changed = dict(self.manifest, activation_height=105)
        with self.assertRaises(review.ReviewError):
            review.review_binary(self.v0(), changed, expected_manifest_digest=self.digest)

    def test_reserved_context_cannot_be_absent_aliased_or_moved(self):
        globals_ = [(b"\0", self.unsigned)]
        for key in (None, self.key + b"x", self.key[:-1] + b"\x02", b"\xfc\x14BitcoinInnovationLab\xfd\x01\0"):
            raw = envelope(globals_ + ([] if key is None else [(key, self.context)]), [[(b"\0", self.previous)]], [[]])
            with self.subTest(key=key), self.assertRaises(review.ReviewError):
                self.parse(raw)
        with self.assertRaisesRegex(review.ReviewError, "misplaced"):
            self.parse(self.v0(metadata=[(self.key, self.context)]))
        result = self.parse(self.v0(globals_extra=[(b"\xfc\x04test\x01", b"opaque")]))
        self.assertTrue(result["opaque_metadata"])

    def test_duplicate_keys_in_each_map_are_rejected(self):
        cases = [self.v0(globals_extra=[(self.key, self.context)]),
                 self.v0(metadata=[(b"\0", self.previous), (b"\0", self.previous)]),
                 self.v0(output_metadata=[(b"\xf0", b"a"), (b"\xf0", b"b")])]
        for raw in cases:
            with self.assertRaisesRegex(review.ReviewError, "Duplicate key"):
                self.parse(raw)

    def test_version_specific_required_and_forbidden_fields(self):
        cases = [self.v0(globals_extra=[(b"\x02", bytes(4))]),
                 self.v0(metadata=[(b"\x0e", bytes(32))]),
                 self.v0(output_metadata=[(b"\x03", bytes(8))]),
                 self.v2(globals_extra=[(b"\0", self.unsigned)])]
        for raw in cases:
            with self.assertRaises(review.ReviewError):
                self.parse(raw)
        for version in (1, 3, 0xFFFFFFFF):
            with self.assertRaises(review.ReviewError):
                self.parse(self.v0(globals_extra=[(b"\xfb", version.to_bytes(4, "little"))]))
        for missing in (b"\x02", b"\x04", b"\x05"):
            globals_ = [(b"\xfb", (2).to_bytes(4, "little")), (b"\x02", bytes(4)),
                        (b"\x04", b"\0"), (b"\x05", b"\0"), (self.key, self.context)]
            with self.assertRaises(review.ReviewError):
                self.parse(envelope([entry for entry in globals_ if entry[0] != missing], [], []))

    def test_noncanonical_compactsize_is_rejected_in_lengths_types_and_counts(self):
        raw = self.v0()
        cases = [raw[:5] + b"\xfd\x01\0" + raw[6:],
                 b"lpsb\xff" + map_bytes([(b"\xfd\0\0", self.unsigned), (self.key, self.context)]) + b"\0\0",
                 self.v2().replace(b"\x01\x04\x01\x01", b"\x01\x04\x03\xfd\x01\0", 1)]
        for data in cases:
            with self.assertRaisesRegex(review.ReviewError, "Noncanonical"):
                self.parse(data)

    def test_oversized_declared_lengths_and_counts_fail_before_allocation(self):
        cases = [b"lpsb\xff" + cs(review.MAX_KEY_BYTES + 1),
                 b"lpsb\xff\x01\0" + cs(review.MAX_VALUE_BYTES + 1),
                 self.v2().replace(b"\x01\x04\x01\x01", b"\x01\x04" + cs(len(cs(review.MAX_IO + 1))) + cs(review.MAX_IO + 1), 1)]
        for raw in cases:
            with self.assertRaisesRegex(review.ReviewError, "limit"):
                self.parse(raw)

    def test_truncation_trailing_data_and_wrong_map_counts_are_rejected(self):
        raw = self.v0()
        for altered in (raw[:-1], raw[:-2], raw[:5], raw + b"\0", raw + b"trailer", b""):
            with self.subTest(length=len(altered)), self.assertRaises(review.ReviewError):
                self.parse(altered)
        with self.assertRaises(review.ReviewError):
            self.parse(self.v2().replace(b"\x01\x04\x01\x01", b"\x01\x04\x01\x02", 1))

    def test_standard_magic_is_never_upgraded(self):
        for magic in (b"psbt\xff", b"lpsb\0", b"other"):
            with self.assertRaisesRegex(review.ReviewError, "Only the private"):
                self.parse(magic + self.v0()[5:])

    def test_unsigned_transaction_cannot_contain_scripts_witnesses_or_wrong_domain(self):
        cases = [transaction([(self.previous_id, 0, b"sig", 0xFFFFFFFD)], self.outs, domain=self.domain),
                 transaction(self.ins, self.outs, domain=self.domain, witnesses=[[b"sig"]]),
                 transaction(self.ins, self.outs), transaction(self.ins, self.outs, domain="ab" * 32),
                 transaction(self.ins, self.outs, domain="00" * 32)]
        for tx in cases:
            with self.assertRaises(review.ReviewError):
                self.parse(self.v0(unsigned=tx))

    def test_v2_locktime_fallback_and_height_preference(self):
        result = self.parse(self.v2(globals_extra=[(b"\x03", (78).to_bytes(4, "little"))]))
        self.assertEqual(result["transaction"]["locktime"], 78)
        both = [(b"\x11", (500_000_100).to_bytes(4, "little")), (b"\x12", (125).to_bytes(4, "little"))]
        result = self.parse(self.v2(input_fields=both))
        self.assertEqual(result["transaction"]["locktime"], 125)
        time_only = self.parse(self.v2(input_fields=both[:1]))
        self.assertEqual(time_only["transaction"]["locktime"], 500_000_100)

    def test_v2_rejects_incompatible_or_invalid_locktimes(self):
        for key, value in [(b"\x11", 499_999_999), (b"\x12", 0), (b"\x12", 500_000_000)]:
            with self.assertRaises(review.ReviewError):
                self.parse(self.v2(input_fields=[(key, value.to_bytes(4, "little"))]))
        globals_ = [(b"\xfb", (2).to_bytes(4, "little")), (b"\x02", (2).to_bytes(4, "little")),
                    (b"\x04", b"\x02"), (b"\x05", b"\0"), (self.key, self.context)]
        inputs = [[(b"\x0e", b"\x11" * 32), (b"\x0f", bytes(4)), (b"\x11", (500_000_000).to_bytes(4, "little"))],
                  [(b"\x0e", b"\x22" * 32), (b"\x0f", bytes(4)), (b"\x12", (100).to_bytes(4, "little"))]]
        with self.assertRaisesRegex(review.ReviewError, "Incompatible"):
            self.parse(envelope(globals_, inputs, []))

    def test_v2_empty_draft_and_default_sequence_are_explicit(self):
        globals_ = [(b"\xfb", (2).to_bytes(4, "little")), (b"\x02", (2).to_bytes(4, "little")),
                    (b"\x04", b"\0"), (b"\x05", b"\0"), (self.key, self.context)]
        result = self.parse(envelope(globals_, [], []))
        self.assertEqual(result["transaction"]["inputs"], [])
        self.assertIsNone(result["amounts"]["fee_from_txid_bound_prevouts_sats"])
        default = self.v2().replace(b"\x01\x10\x04\xfd\xff\xff\xff", b"", 1)
        self.assertEqual(self.parse(default)["transaction"]["inputs"][0]["sequence"], 0xFFFFFFFF)
        v0_draft = envelope([(b"\0", transaction([], [], domain=self.domain)), (self.key, self.context)], [], [])
        self.assertEqual(self.parse(v0_draft)["transaction"]["inputs"], [])

    def test_duplicate_and_coinbase_inputs_are_refused_for_wallet_intent(self):
        repeated = transaction(self.ins * 2, self.outs, domain=self.domain)
        with self.assertRaisesRegex(review.ReviewError, "Duplicate transaction inputs"):
            self.parse(envelope([(b"\0", repeated), (self.key, self.context)], [[], []], [[]]))
        coinbase = transaction([("00" * 32, 0xFFFFFFFF, b"", 0xFFFFFFFF)], self.outs, domain=self.domain)
        with self.assertRaisesRegex(review.ReviewError, "Coinbase"):
            self.parse(self.v0(unsigned=coinbase, metadata=[]))

    def test_invalid_amounts_and_negative_verified_fee_are_rejected(self):
        for amount in (-1, review.MAX_MONEY + 1, 100_001):
            tx = transaction(self.ins, [output(amount)], domain=self.domain)
            with self.subTest(amount=amount), self.assertRaises(review.ReviewError):
                self.parse(self.v0(unsigned=tx))
        tx = transaction(self.ins, [output(review.MAX_MONEY), output(1)], domain=self.domain)
        raw = envelope([(b"\0", tx), (self.key, self.context)], [[]], [[], []])
        with self.assertRaisesRegex(review.ReviewError, "Aggregate amount"):
            self.parse(raw)

    def test_known_scalar_key_shapes_and_signature_shapes_are_checked(self):
        cases = [self.v0(globals_extra=[(b"\xfbextra", bytes(4))]),
                 self.v0(metadata=[(b"\x03", b"\x01")]),
                 self.v0(metadata=[(b"\x13", b"short")]),
                 self.v0(metadata=[(b"\x02\x02" + b"\x33" * 32, b"bad-der")]),
                 self.v0(metadata=[(b"\x17", bytes(31))]),
                 self.v0(metadata=[(b"\x08", b"\x01\x02\x01")]),
                 self.v0(output_metadata=[(b"\x05", bytes(31))])]
        for raw in cases:
            with self.assertRaises(review.ReviewError):
                self.parse(raw)

    def test_modifiable_flags_are_reported_and_unknown_bits_rejected(self):
        result = self.parse(self.v2(globals_extra=[(b"\x06", b"\x07")]))
        self.assertTrue(result["signing_metadata"]["inputs_modifiable"])
        self.assertTrue(result["signing_metadata"]["outputs_modifiable"])
        self.assertTrue(result["signing_metadata"]["has_sighash_single_flag"])
        for value in (b"", b"\x08", b"\x01\0"):
            with self.assertRaises(review.ReviewError):
                self.parse(self.v2(globals_extra=[(b"\x06", value)]))

    def test_base64_is_canonical_single_line_with_optional_one_line_ending(self):
        encoded = base64.b64encode(self.v0())
        for value in (encoded, encoded.decode(), encoded + b"\n", encoded + b"\r\n"):
            self.assertEqual(review.review_base64(value, self.manifest, expected_manifest_digest=self.digest), self.parse(self.v0()))
        for value in (encoded + b"\n\n", b" " + encoded, encoded + b" ", encoded[:8] + b"\n" + encoded[8:], "☃", b"a==="):
            with self.subTest(value=str(value)[:30]), self.assertRaises(review.ReviewError):
                review.review_base64(value, self.manifest, expected_manifest_digest=self.digest)

    def test_cli_json_output_is_exclusive_and_keeps_input_unchanged(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = root / "manifest.json"
            split_manifest.write_manifest(manifest, self.manifest)
            source = root / "unsigned.lpsbt"
            source.write_bytes(base64.b64encode(self.v0()) + b"\n")
            before = source.read_bytes()
            output_path = root / "review.json"
            args = ["--input", str(source), "--manifest", str(manifest), "--expected-manifest-digest", self.digest, "--output", str(output_path)]
            with contextlib.redirect_stdout(io.StringIO()) as stream:
                self.assertEqual(review.main(args), 0)
            result = json.loads(stream.getvalue())
            self.assertEqual(json.loads(output_path.read_text()), result)
            self.assertEqual(source.read_bytes(), before)
            self.assertEqual(os.stat(output_path).st_mode & 0o777, 0o600)
            saved = output_path.read_bytes()
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(review.main(args), 1)
            self.assertEqual(output_path.read_bytes(), saved)
            alias = root / "alias.lpsbt"
            alias.symlink_to(source)
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(review.main(["--input", str(alias), "--manifest", str(manifest), "--expected-manifest-digest", self.digest]), 1)
            self.assertFalse(any(p.name.startswith(".lpsbt-review-") for p in root.iterdir()))

    def test_human_summary_and_binary_cli_disclose_limits(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = root / "manifest.json"
            split_manifest.write_manifest(manifest, self.manifest)
            source = root / "unsigned.lpsbt"
            source.write_bytes(self.v0(metadata=[]))
            with contextlib.redirect_stdout(io.StringIO()) as stream:
                self.assertEqual(review.main(["--input", str(source), "--encoding", "binary", "--manifest", str(manifest), "--expected-manifest-digest", self.digest, "--human"]), 0)
            summary = stream.getvalue()
            self.assertIn("Fee: unavailable", summary)
            self.assertIn("spending authority are not established", summary)
            self.assertIn(self.domain, summary)


if __name__ == "__main__":
    unittest.main()
