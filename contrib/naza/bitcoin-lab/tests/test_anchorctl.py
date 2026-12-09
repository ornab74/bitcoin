"""Controlled inclusion-check tests; native node tests are reported separately."""
import copy
import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock

import anchorctl
from labctl import LabError
import oraclelab


class AnchorTests(unittest.TestCase):
    def setUp(self):
        self.record = oraclelab.make_record(shots=64)
        header = bytes(80)
        self.blockhash = hashlib.sha256(hashlib.sha256(header).digest()).digest()[::-1].hex()
        self.txid = "11" * 32
        self.receipt = {"schema": "bitcoin-innovation-lab/anchor-v1", "chain": "regtest",
                        "lab_id": anchorctl.LAB_ID, "genesis_hash": anchorctl.GENESIS,
                        "record_commitment": oraclelab.commitment(self.record), "txid": self.txid,
                        "blockhash": self.blockhash, "blockheight": 102, "proof_hex": header.hex() + "00"}
        self.responses = {
            ("getblockhash", "0"): anchorctl.GENESIS,
            ("verifytxoutproof", self.receipt["proof_hex"]): [self.txid],
            ("getblockheader", self.blockhash): {"hash": self.blockhash, "height": 102, "confirmations": 1},
            ("getblockhash", "102"): self.blockhash,
            ("getrawtransaction", self.txid, "true", self.blockhash): {
                "txid": self.txid, "blockhash": self.blockhash, "in_active_chain": True,
                "vout": [{"value": 0, "scriptPubKey": {"hex": anchorctl.script_for(self.record)}}]},
        }
        self.lab = Mock()
        self.lab._rpc.side_effect = lambda *args: copy.deepcopy(self.responses[args])

    def test_verified_commitment_does_not_claim_physical_truth(self):
        result = anchorctl.verify_anchor(self.lab, self.record, self.receipt)
        self.assertTrue(result["commitment_verified"])
        self.assertTrue(result["active_chain_inclusion_verified"])
        self.assertFalse(result["physical_claim_verified"])
        self.assertEqual(result["branch_provenance"]["oracle"], "ASSUMED-IMPOSSIBLE")
        self.lab._mutate.assert_not_called()

    def test_different_record_rejected_before_rpc(self):
        changed = oraclelab.make_record(seed=8, shots=64)
        with self.assertRaisesRegex(ValueError, "commitment"):
            anchorctl.verify_anchor(self.lab, changed, self.receipt)
        self.lab._rpc.assert_not_called()

    def test_proof_header_substitution_is_rejected(self):
        receipt = dict(self.receipt, blockhash="22" * 32)
        with self.assertRaisesRegex(ValueError, "header"):
            anchorctl.verify_anchor(self.lab, self.record, receipt)
        self.lab._rpc.assert_not_called()

    def test_wrong_merkle_transaction_is_rejected(self):
        self.responses[("verifytxoutproof", self.receipt["proof_hex"])] = ["33" * 32]
        with self.assertRaisesRegex(ValueError, "Merkle"):
            anchorctl.verify_anchor(self.lab, self.record, self.receipt)

    def test_reorganized_block_is_rejected(self):
        self.responses[("getblockheader", self.blockhash)]["confirmations"] = -1
        with self.assertRaisesRegex(ValueError, "confirmed"):
            anchorctl.verify_anchor(self.lab, self.record, self.receipt)

    def test_inactive_height_is_rejected(self):
        self.responses[("getblockhash", "102")] = "44" * 32
        with self.assertRaisesRegex(ValueError, "active chain"):
            anchorctl.verify_anchor(self.lab, self.record, self.receipt)

    def test_wrong_data_output_is_rejected(self):
        self.responses[("getrawtransaction", self.txid, "true", self.blockhash)]["vout"][0]["scriptPubKey"]["hex"] = "6a00"
        with self.assertRaisesRegex(ValueError, "record commitment"):
            anchorctl.verify_anchor(self.lab, self.record, self.receipt)

    def test_transaction_orphaned_during_verification_is_rejected(self):
        self.responses[("getrawtransaction", self.txid, "true", self.blockhash)]["in_active_chain"] = False
        with self.assertRaisesRegex(ValueError, "inactive"):
            anchorctl.verify_anchor(self.lab, self.record, self.receipt)

    def test_wrong_chain_guard_prevents_anchor(self):
        self.lab._require_isolated.side_effect = LabError("not regtest")
        with self.assertRaises(LabError):
            anchorctl.anchor(self.lab, self.record)
        self.lab._mutate.assert_not_called()

    def test_receipt_publication_preserves_existing_file(self):
        with tempfile.TemporaryDirectory() as directory:
            p = Path(directory) / "receipt.json"
            p.write_text("keep")
            with self.assertRaises(FileExistsError):
                anchorctl.write_new(p, self.receipt)
            self.assertEqual(p.read_text(), "keep")

    def test_duplicate_receipt_keys_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            p = Path(directory) / "receipt.json"
            p.write_text('{"schema":"a","schema":"b"}')
            with self.assertRaisesRegex(ValueError, "Duplicate"):
                anchorctl.read_receipt(p)


if __name__ == "__main__":
    unittest.main()
