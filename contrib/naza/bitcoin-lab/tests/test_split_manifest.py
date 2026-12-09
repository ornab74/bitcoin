"""Manifest identity, domain separation, private scope and file integrity."""
import contextlib
import copy
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import split_manifest as split


class SplitManifestTests(unittest.TestCase):
    def setUp(self):
        self.manifest = split.make_manifest(120, "1" * 64, nonce="0" * 64)

    def test_deterministic_identity_and_golden_vector(self):
        self.assertEqual(self.manifest, split.make_manifest(120, "1" * 64, nonce="0" * 64))
        self.assertEqual(self.manifest["chain_id"],
                         "0c6b444383b15dff084922e013554a7d56c18e3a8ace9888b069236969588487")
        self.assertEqual(split.digest(self.manifest),
                         "78b90c7674776b82528d0a3a7e5d2de43340f8fab359d171318a247b0e6a0add")
        reversed_manifest = dict(reversed(list(self.manifest.items())))
        self.assertEqual(split.canonical_bytes(reversed_manifest), split.canonical_bytes(self.manifest))

    def test_chain_id_covers_canonical_base_and_is_not_circular(self):
        base = {k: v for k, v in self.manifest.items() if k != "chain_id"}
        canonical = json.dumps(base, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
        tag = hashlib.sha256(split.CHAIN_ID_TAG.encode()).digest()
        self.assertEqual(self.manifest["chain_id"], hashlib.sha256(tag + tag + canonical).hexdigest())
        self.assertEqual(split.digest(self.manifest),
                         hashlib.sha256(split.DIGEST_DOMAIN + split.canonical_bytes(self.manifest)).hexdigest())

    def test_changing_anchor_height_or_nonce_changes_both_ids(self):
        variants = [split.make_manifest(121, "1" * 64, nonce="0" * 64),
                    split.make_manifest(120, "2" * 64, nonce="0" * 64),
                    split.make_manifest(120, "1" * 64, nonce="a" * 64)]
        self.assertEqual(len({m["chain_id"] for m in [self.manifest] + variants}), 4)
        self.assertEqual(len({split.digest(m) for m in [self.manifest] + variants}), 4)

    def test_default_nonce_uses_secrets_and_explicit_nonce_is_reproducible(self):
        with mock.patch.object(split.secrets, "token_hex", return_value="ab" * 32) as rng:
            generated = split.make_manifest(1, split.PARENT_GENESIS)
        rng.assert_called_once_with(32)
        self.assertEqual(generated["nonce"], "ab" * 32)
        self.assertEqual(generated, split.make_manifest(1, split.PARENT_GENESIS, nonce="ab" * 32))

    def test_height_bounds_and_strict_types(self):
        self.assertEqual(split.MAX_HEIGHT, 2147483646)
        for value in (0, -1, split.MAX_HEIGHT + 1, True, 1.0, "120", None):
            with self.subTest(value=value), self.assertRaises(split.ManifestError):
                split.make_manifest(value, "1" * 64, nonce="0" * 64)
        for value in (1, split.MAX_HEIGHT):
            self.assertEqual(split.make_manifest(value, "1" * 64, nonce="0" * 64)["activation_height"], value)

    def test_anchor_nonce_and_chain_id_encoding(self):
        for anchor in ("0" * 64, "A" * 64, "1" * 63, "zz" * 32, 1, None):
            with self.subTest(anchor=anchor), self.assertRaises(split.ManifestError):
                split.make_manifest(120, anchor, nonce="0" * 64)
        for nonce in ("a" * 63, "AB" * 32, True, 123):
            with self.subTest(nonce=nonce), self.assertRaises(split.ManifestError):
                split.make_manifest(120, "1" * 64, nonce=nonce)
        for chain_id in ("0" * 64, "A" * 64, "f" * 64, b"a" * 32):
            changed = copy.deepcopy(self.manifest)
            changed["chain_id"] = chain_id
            with self.subTest(chain_id=chain_id), self.assertRaises(split.ManifestError):
                split.validate_manifest(changed)

    def test_fixed_private_scope_and_upstream_parameters(self):
        mutations = [{"network": "main"}, {"network": "test"}, {"schema": "other"},
                     {"parent_genesis": "2" * 64}, {"upstream_commit": "3" * 40}]
        for mutation in mutations:
            changed = copy.deepcopy(self.manifest)
            changed.update(mutation)
            with self.subTest(mutation=mutation), self.assertRaises(split.ManifestError):
                split.validate_manifest(changed)

    def test_drift_unknown_fields_and_rule_type_confusion_rejected(self):
        mutations = [lambda m: m.update(activation_height=121), lambda m: m.update(anchor_hash="2" * 64),
                     lambda m: m.update(nonce="3" * 64), lambda m: m.update(extra="field"),
                     lambda m: m.pop("rules"), lambda m: m["rules"].update(extra="field"),
                     lambda m: m["rules"].update(version=True),
                     lambda m: m["rules"].update(domain_in_base_serialization=1),
                     lambda m: m["rules"].update(transaction_wire_flag=1),
                     lambda m: m["rules"].update(naza_authority="may-freeze-funds"),
                     lambda m: m["rules"].update(signature_tag="different")]
        for mutation in mutations:
            changed = copy.deepcopy(self.manifest)
            mutation(changed)
            with self.subTest(mutation=mutation), self.assertRaises(split.ManifestError):
                split.validate_manifest(changed)

    def test_native_arguments_are_fixed_to_regtest_and_full_history_validation(self):
        self.assertEqual(split.native_args(self.manifest),
                         ["-regtest=1", "-assumevalid=0", "-labsplitheight=120",
                          "-labsplitanchor=" + "1" * 64,
                          "-labsplitchainid=" + self.manifest["chain_id"]])

    def test_signature_domain_versions_and_native_byte_order(self):
        original = bytes(range(32))
        expected = ["23f35ec86c8c309bafb0320797f9a6ca703a4a8c8cc1021338473b06868e00dd",
                    "461dca51035ddd42cf5b5d13f95f874d31046c841ffbda36a1efd92ac448b44d",
                    "db3e6dbc3813af4b44afa5d04f9926fc800b5c8968b418f34767d8e1bbb9f504",
                    "60d5b0d9697191029f8bdcbcc8c3e1c20d768089a93379673c94b0fbf9737ad4"]
        for version in range(4):
            self.assertEqual(split.fork_signature_digest(None, version, original), original)
            self.assertEqual(split.fork_signature_digest(self.manifest["chain_id"], version, original).hex(), expected[version])
        other = split.make_manifest(120, "1" * 64, nonce="a" * 64)["chain_id"]
        self.assertNotEqual(split.fork_signature_digest(other, 0, original).hex(), expected[0])
        tag = hashlib.sha256(split.SIGNATURE_TAG.encode()).digest()
        native_payload = bytes.fromhex(self.manifest["chain_id"])[::-1] + b"\0" + original
        self.assertEqual(expected[0], hashlib.sha256(tag + tag + native_payload).hexdigest())

    def test_signature_digest_rejects_ambiguous_or_invalid_inputs(self):
        for version in (-1, 4, True, 0.0, "0"):
            with self.subTest(version=version), self.assertRaises(split.ManifestError):
                split.fork_signature_digest(None, version, bytes(32))
        for upstream in (bytes(31), bytes(33), bytearray(32), "0" * 32):
            with self.subTest(upstream=type(upstream)), self.assertRaises(split.ManifestError):
                split.fork_signature_digest(None, 0, upstream)
        for chain_id in ("0" * 64, "AB" * 32, "a" * 63, True):
            with self.subTest(chain_id=chain_id), self.assertRaises(split.ManifestError):
                split.fork_signature_digest(chain_id, 0, bytes(32))

    def test_integrity_report_does_not_claim_anchor_or_history_verification(self):
        result = split.verify_manifest(self.manifest)
        self.assertFalse(result["external_digest_verified"])
        self.assertFalse(result["anchor_existence_verified"])
        self.assertFalse(result["history_verified"])
        self.assertFalse(result["activation_performed"])
        self.assertTrue(split.verify_manifest(self.manifest, split.digest(self.manifest))["external_digest_verified"])
        with self.assertRaises(split.ManifestError):
            split.verify_manifest(self.manifest, "0" * 64)

    def test_bounded_duplicate_free_json_and_exclusive_atomic_storage(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "manifest.json"
            split.write_manifest(path, self.manifest)
            self.assertEqual(split.load_manifest(path), self.manifest)
            original = path.read_bytes()
            with self.assertRaises(FileExistsError):
                split.write_manifest(path, self.manifest)
            self.assertEqual(path.read_bytes(), original)
            for raw in (original.replace(b'"network":', b'"network":"main","network":'),
                        original.replace(b'"version":', b'"version":1,"version":'),
                        b'{"activation_height": NaN}', b'{"activation_height": 1.0}',
                        b'\xff', b'[]', b'', b' ' * (split.MAX_BYTES + 1)):
                path.write_bytes(raw)
                with self.subTest(raw=raw[:25]), self.assertRaises(split.ManifestError):
                    split.load_manifest(path)
            alias = root / "alias.json"
            alias.symlink_to(path)
            with self.assertRaises(split.ManifestError):
                split.write_manifest(alias, self.manifest)
            with self.assertRaises(split.ManifestError):
                split.load_manifest(alias)
            self.assertEqual(sorted(p.name for p in root.iterdir()), ["alias.json", "manifest.json"])

    def test_cli_create_verify_and_no_clobber_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "manifest.json"
            command = ["create", "--height", "120", "--anchor", "1" * 64,
                       "--nonce", "0" * 64, "--output", str(path)]
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(split.main(command), 0)
            created = json.loads(output.getvalue())
            self.assertEqual(created["digest"], split.digest(self.manifest))
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(split.main(["verify", "--input", str(path),
                                             "--expected-digest", created["digest"]]), 0)
            verified = json.loads(output.getvalue())
            self.assertTrue(verified["external_digest_verified"])
            self.assertFalse(verified["history_verified"])
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(split.main(command), 1)


if __name__ == "__main__":
    unittest.main()
