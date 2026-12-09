#!/usr/bin/env python3
# Copyright (c) 2026 The Bitcoin Innovation Lab contributors
# Distributed under the MIT software license, see the accompanying COPYING.
"""Native private PSBT v0/v2 workflows on owned loopback regtest nodes only."""

import base64
import copy
import hashlib
import json
import struct
import subprocess
from pathlib import Path

from feature_labsplit import HEIGHT, LabSplitTest
from test_framework.descriptors import descsum_create
from test_framework.messages import CTransaction, COIN, tx_from_hex
from test_framework.psbt import (
    PSBT, PSBT_GLOBAL_UNSIGNED_TX, PSBT_IN_NON_WITNESS_UTXO,
    PSBT_IN_WITNESS_UTXO, PSBT_IN_FINAL_SCRIPTSIG,
)
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.wallet_util import bytes_to_wif, get_generate_key


CONTEXT_KEY = b"\xfc\x14BitcoinInnovationLab\x01"
PRIVATE_MAGIC = b"lpsb\xff"


def unpack_private(value):
    raw = base64.b64decode(value, validate=True)
    assert_equal(raw[:5], PRIVATE_MAGIC)
    return PSBT.from_base64(base64.b64encode(b"psbt\xff" + raw[5:]).decode())


def pack_private(value):
    return base64.b64encode(PRIVATE_MAGIC + value.serialize()[5:]).decode()


class LabSplitPSBTTest(LabSplitTest):
    def set_test_params(self):
        super().set_test_params()
        self.results["scope"] = "actual private regtest fork-aware PSBT v0/v2 workflows"

    def vector(self, name, value):
        raw = base64.b64decode(value, validate=True)
        binary = self.vector_dir / (name + ".lpsbt")
        binary.write_bytes(raw)
        (self.vector_dir / (name + ".base64.txt")).write_text(value + "\n")
        self.results.setdefault("vectors", []).append({"name": name, "path": str(binary), "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()})
        import psbt_review
        import split_manifest
        review = psbt_review.review_binary(raw, self.results["manifest"], expected_manifest_digest=split_manifest.digest(self.results["manifest"]))
        native = self.nodes[1].decodepsbt(value)
        assert_equal(review["transaction"]["unsigned_txid"], native["unsigned_txid"])
        assert_equal(review["transaction"]["psbt_unique_id"], native["psbt_unique_id"])
        (self.vector_dir / (name + ".review.json")).write_text(json.dumps(review, indent=2) + "\n")

    def check_context(self, psbt):
        decoded = self.nodes[1].decodepsbt(psbt)
        assert_equal(decoded["lab_split"], {"version": 1, "activation_height": HEIGHT, "anchor_hash": self.anchor, "chain_id": self.domain})
        value = unpack_private(psbt).g.map[CONTEXT_KEY]
        assert_equal(value, b"\x01" + struct.pack("<I", HEIGHT) + bytes.fromhex(self.anchor)[::-1] + bytes.fromhex(self.domain)[::-1])
        return decoded

    def run_test(self):
        base, split, wrong = self.nodes
        self.vector_dir = Path(self.options.report).with_name(Path(self.options.report).stem + "-vectors")
        self.vector_dir.mkdir(exist_ok=False)
        (self.vector_dir / "manifest.json").write_text(json.dumps(self.results["manifest"], indent=2) + "\n")
        self.results["vector_directory"] = str(self.vector_dir)
        split.createwallet("psbt_owner")
        owner = split.get_wallet_rpc("psbt_owner")
        segwit_address = owner.getnewaddress("", "bech32")
        taproot_address = owner.getnewaddress("", "bech32m")
        change_address = owner.getnewaddress()

        # Separate signing wallets each hold one independently generated lab key.
        key_a, key_b = get_generate_key(), get_generate_key()
        public_descriptors = [descsum_create(f"wsh(multi(2,{key_a.pubkey},{key_b.pubkey}))"), descsum_create(f"wsh(multi(2,{key_b.pubkey},{key_a.pubkey}))")]
        private_a = [descsum_create(f"wsh(multi(2,{key_a.privkey},{key_b.pubkey}))"), descsum_create(f"wsh(multi(2,{key_b.pubkey},{key_a.privkey}))")]
        private_b = [descsum_create(f"wsh(multi(2,{key_a.pubkey},{key_b.privkey}))"), descsum_create(f"wsh(multi(2,{key_b.privkey},{key_a.pubkey}))")]
        split.createwallet("psbt_watch", disable_private_keys=True, blank=True)
        split.createwallet("psbt_signer_a", blank=True)
        split.createwallet("psbt_signer_b", blank=True)
        watch = split.get_wallet_rpc("psbt_watch")
        signer_a = split.get_wallet_rpc("psbt_signer_a")
        signer_b = split.get_wallet_rpc("psbt_signer_b")
        for wallet, descriptors in [(watch, public_descriptors), (signer_a, private_a), (signer_b, private_b)]:
            for result in wallet.importdescriptors([{"desc": descriptor, "timestamp": "now"} for descriptor in descriptors]):
                assert_equal(result["success"], True)
        multisig_addresses = [split.deriveaddresses(descriptor)[0] for descriptor in public_descriptors]

        coinbase_id = base.getblock(base.getblockhash(1), 2)["tx"][0]["txid"]
        inherited = {"txid": coinbase_id, "vout": 0}
        historical_raw = base.getrawtransaction(coinbase_id, False, base.getblockhash(1))
        historical = split.createpsbt([inherited], {change_address: 49}, psbt_version=0)
        assert_equal(base64.b64decode(historical)[:5], b"psbt\xff")
        assert "lab_split" not in split.decodepsbt(historical)
        assert "lab_split" not in base.decodepsbt(historical)
        historical2 = split.createpsbt([inherited], {change_address: 49}, psbt_version=2)
        assert_equal(base.decodepsbt(historical2)["psbt_version"], 2)
        self.record("historical_standard_psbt_v0_v2_preserved")

        # Establish the exact checkpoint and prospective activation context.
        anchor_raw = base.getblock(self.anchor, 0)
        assert_equal(split.submitblock(anchor_raw), None)
        assert_equal(wrong.submitblock(anchor_raw), None)
        assert_raises_rpc_error(-8, "context differs", owner.walletprocesspsbt, historical)
        assert_raises_rpc_error(-8, "context differs", split.finalizepsbt, historical)
        assert_raises_rpc_error(-8, "ancestry is not established", wrong.createpsbt, [inherited], {change_address: 49})
        self.record("active_height_and_anchor_signing_policy")

        outputs = [{segwit_address: 10}, {taproot_address: 10}, {multisig_addresses[0]: 10}, {multisig_addresses[1]: 10}, {change_address: 9.99}]
        if self.naza_payload is not None:
            outputs.append({"data": self.naza_payload.hex()})
        inherited_psbt = split.createpsbt([inherited], outputs, psbt_version=0)
        supplied = unpack_private(inherited_psbt)
        supplied.i[0].map[PSBT_IN_NON_WITNESS_UTXO] = bytes.fromhex(historical_raw)
        inherited_psbt = pack_private(supplied)
        self.check_context(inherited_psbt)
        assert_raises_rpc_error(-22, "Invalid PSBT magic", base.decodepsbt, inherited_psbt)
        legacy_descriptor = descsum_create(f"pk({bytes_to_wif((1).to_bytes(32, 'big'))})")
        processed = split.descriptorprocesspsbt(inherited_psbt, [legacy_descriptor])
        assert_equal(processed["complete"], True)
        finalized = split.finalizepsbt(processed["psbt"])
        assert_equal(finalized["complete"], True)
        assert_equal(split.decoderawtransaction(finalized["hex"])["split_domain"], self.domain)
        assert_equal(split.testmempoolaccept([finalized["hex"]])[0]["allowed"], True)
        fork_txid = split.sendrawtransaction(finalized["hex"])
        fork_block = self.generatetodescriptor(split, 1, self.base_wallet.get_descriptor(), sync_fun=self.no_op)[0]
        self.results["inherited_psbt_spend"] = {"txid": fork_txid, "blockhash": fork_block, "height": HEIGHT}
        self.vector("inherited-legacy-v0", processed["psbt"])
        self.record("inherited_legacy_psbt_signed_and_mined")
        self.record("baseline_rejects_private_container_magic")

        # Exercise default-funded native single-owner signing for both versions.
        funded_vectors = {}
        signed_vectors = {}
        txids = []
        for version, vout, label in [(0, 0, "segwit-v0"), (2, 1, "taproot-v2")]:
            funded = owner.walletcreatefundedpsbt(
                [{"txid": fork_txid, "vout": vout}], {owner.getnewaddress(): 9},
                options={"add_inputs": False, "fee_rate": 2, "changeAddress": change_address}, psbt_version=version)
            self.check_context(funded["psbt"])
            funded_vectors[version] = funded["psbt"]
            self.vector("funded-" + label, funded["psbt"])
            if version == 2 and self.options.naza_python:
                import split_manifest
                self.intent_advisory_dir = self.vector_dir / "intent-advisory"
                self.intent_common = ["--encoding", "base64", "--manifest", str(self.vector_dir / "manifest.json"),
                                      "--expected-manifest-digest", split_manifest.digest(self.results["manifest"]),
                                      "--height", str(split.getblockcount())]
                command = [self.options.naza_python, str(Path(self.options.project_root) / "psbt_advisory.py"), "demo",
                           "--input", str(self.vector_dir / "funded-taproot-v2.base64.txt"), *self.intent_common,
                           "--expires-height", str(split.getblockcount() + 144), "--output-dir", str(self.intent_advisory_dir)]
                subprocess.run(command, check=True, capture_output=True, text=True, timeout=120)
                self.intent_report = json.loads((self.intent_advisory_dir / "report.json").read_text())
                assert_equal(self.intent_report["success"], True)
            updated = split.utxoupdatepsbt(funded["psbt"])
            self.check_context(updated)
            result = owner.walletprocesspsbt(updated, finalize=False)
            assert_equal(result["complete"], False)
            signed_vectors[version] = result["psbt"]
            self.vector("signed-" + label, result["psbt"])
            if version == 2 and self.options.naza_python:
                command = [self.options.naza_python, str(Path(self.options.project_root) / "psbt_advisory.py"), "verify",
                           "--input", str(self.vector_dir / "signed-taproot-v2.base64.txt"), *self.intent_common,
                           "--trusted-registry-digest", self.intent_report["trusted_registry_digest"]]
                for field in ["certificate", "record", "registry", "context"]:
                    command.extend(["--" + field, str(self.intent_advisory_dir / (field + ".json"))])
                verified = json.loads(subprocess.run(command, check=True, capture_output=True, text=True, timeout=120).stdout)
                assert_equal(verified["unsigned_intent_digest"], self.intent_report["unsigned_intent_digest"])
                assert verified["container_sha256"] != self.intent_report["verification"]["container_sha256"]
                (self.intent_advisory_dir / "signed-verification.json").write_text(json.dumps(verified, indent=2) + "\n")
                self.results["intent_advisory"] = {"directory": str(self.intent_advisory_dir), "report": self.intent_report, "signed_verification": verified}
                self.record("hybrid_advisory_survives_owner_signatures_without_authority")
            combined = split.combinepsbt([funded["psbt"], result["psbt"]])
            self.check_context(combined)
            finalized = split.finalizepsbt(combined)
            assert_equal(finalized["complete"], True)
            assert_equal(split.decoderawtransaction(finalized["hex"])["split_domain"], self.domain)
            assert_equal(split.testmempoolaccept([finalized["hex"]])[0]["allowed"], True)
            txids.append(split.sendrawtransaction(finalized["hex"]))
            raw_unsigned = tx_from_hex(finalized["hex"])
            for txin in raw_unsigned.vin:
                txin.scriptSig = b""
            raw_unsigned.wit.vtxinwit = []
            for target_version in [0, 2]:
                converted = split.converttopsbt(raw_unsigned.serialize().hex(), psbt_version=target_version)
                assert_equal(self.check_context(converted)["psbt_version"], target_version)
            self.record("native_wallet_" + label + "_fund_sign_finalize")
        self.record("raw_conversion_preserves_domain_v0_v2")

        # Both signers receive the same unsigned statement, then their independently
        # produced partial signatures are combined and actually accepted by the node.
        for version, vout in [(0, 2), (2, 3)]:
            funded = watch.walletcreatefundedpsbt(
                [{"txid": fork_txid, "vout": vout}], {owner.getnewaddress(): 9},
                options={"add_inputs": False, "fee_rate": 2, "changeAddress": change_address}, psbt_version=version)
            a = signer_a.walletprocesspsbt(funded["psbt"], finalize=False)
            b = signer_b.walletprocesspsbt(funded["psbt"], finalize=False)
            assert_equal(a["complete"], False)
            assert_equal(b["complete"], False)
            assert_equal(split.finalizepsbt(a["psbt"])["complete"], False)
            assert_equal(split.finalizepsbt(b["psbt"])["complete"], False)
            combined = split.combinepsbt([a["psbt"], b["psbt"]])
            self.check_context(combined)
            finalized = split.finalizepsbt(combined)
            assert_equal(finalized["complete"], True)
            assert_equal(split.testmempoolaccept([finalized["hex"]])[0]["allowed"], True)
            txids.append(split.sendrawtransaction(finalized["hex"]))
            self.vector(f"multisig-v{version}-combined", combined)
            self.record(f"two_wallet_multisig_v{version}_combine_finalize")

        self.log.info("Exercise private-container context, metadata and final-script refusals")
        for version, funded in funded_vectors.items():
            original = unpack_private(funded)
            for offset in [1, 5, 37]:
                altered = copy.deepcopy(original)
                context = bytearray(altered.g.map[CONTEXT_KEY])
                context[offset] ^= 1
                altered.g.map[CONTEXT_KEY] = bytes(context)
                if version == 2 and offset == 37:
                    for item in altered.i:
                        item.map.pop(PSBT_IN_NON_WITNESS_UTXO, None)
                # v0 embeds C as well; let the parser reject contradictory domains.
                error = -22 if version == 0 and offset == 37 else -8
                message = "domain differs" if error == -22 else "context differs"
                value = pack_private(altered)
                assert_raises_rpc_error(error, message, owner.walletprocesspsbt, value)
                assert_raises_rpc_error(error, message, split.finalizepsbt, value)
            altered = copy.deepcopy(original)
            del altered.g.map[CONTEXT_KEY]
            assert_raises_rpc_error(-22, "requires lab split context", split.decodepsbt, pack_private(altered))
            stripped_magic = base64.b64encode(b"psbt\xff" + base64.b64decode(funded)[5:]).decode()
            assert_raises_rpc_error(-22, "Standard PSBT cannot carry", split.decodepsbt, stripped_magic)
            changed_anchor = copy.deepcopy(original)
            context = bytearray(changed_anchor.g.map[CONTEXT_KEY])
            context[5] ^= 1
            changed_anchor.g.map[CONTEXT_KEY] = bytes(context)
            assert_raises_rpc_error(-8, "not compatible", split.combinepsbt, [funded, pack_private(changed_anchor)])
            mismatch = copy.deepcopy(original)
            prior_raw = split.getrawtransaction(fork_txid, False, fork_block)
            mismatch.i[0].map[PSBT_IN_NON_WITNESS_UTXO] = bytes.fromhex(prior_raw)
            witness = bytearray(tx_from_hex(prior_raw).vout[0 if version == 0 else 1].serialize())
            witness[0] ^= 1
            mismatch.i[0].map[PSBT_IN_WITNESS_UTXO] = bytes(witness)
            assert_raises_rpc_error(-22, "UTXO data", split.decodepsbt, pack_private(mismatch))
        self.record("wrong_height_anchor_chain_and_mixed_context_rejected")
        self.record("context_removal_and_magic_downgrade_rejected")
        self.record("contradictory_utxo_metadata_rejected")

        # Joining is available only for unsigned v0 containers with identical context.
        first = split.createpsbt([{"txid": fork_txid, "vout": 0}], {owner.getnewaddress(): 1}, psbt_version=0)
        second = split.createpsbt([{"txid": fork_txid, "vout": 1}], {owner.getnewaddress(): 1}, psbt_version=0)
        joined = split.joinpsbts([first, second])
        assert_equal(len(self.check_context(joined)["inputs"]), 2)
        assert_raises_rpc_error(-8, "unsigned inputs", split.joinpsbts, [signed_vectors[0], second])
        altered = unpack_private(second)
        context = bytearray(altered.g.map[CONTEXT_KEY])
        context[5] ^= 1
        altered.g.map[CONTEXT_KEY] = bytes(context)
        assert_raises_rpc_error(-8, "different lab split", split.joinpsbts, [first, pack_private(altered)])
        self.vector("joined-unsigned-v0", joined)
        self.record("unsigned_join_retains_context_and_refuses_signed_or_mixed")

        fake_final = unpack_private(funded_vectors[0])
        fake_final.i[0].map[PSBT_IN_FINAL_SCRIPTSIG] = b"\x51"
        assert_equal(split.finalizepsbt(pack_private(fake_final))["complete"], False)
        self.record("invalid_final_script_cannot_extract_complete_transaction")
        assert_raises_rpc_error(-8, "automatic sending is unsupported", owner.sendtoaddress, change_address, 1)
        assert_raises_rpc_error(-8, "requires explicit fee_rate and original_change_index", owner.psbtbumpfee, txids[0])
        self.record("unsupported_automatic_wallet_paths_fail_explicitly")

        if self.options.naza_python:
            # Review a transaction, then anchor its certificate in a separate spend.
            # The certificate does not commit to a transaction containing its own hash.
            intent_certificate_hash = hashlib.sha256((self.intent_advisory_dir / "certificate.json").read_bytes()).digest()
            intent_payload = b"NZAR" + intent_certificate_hash
            funded = owner.walletcreatefundedpsbt(
                [{"txid": fork_txid, "vout": 4}], [{owner.getnewaddress(): 9}, {"data": intent_payload.hex()}],
                options={"add_inputs": False, "fee_rate": 2, "changeAddress": change_address}, psbt_version=2)
            signed = owner.walletprocesspsbt(funded["psbt"])
            assert_equal(signed["complete"], True)
            extracted = split.finalizepsbt(signed["psbt"])
            assert_equal(extracted["complete"], True)
            assert_equal(split.testmempoolaccept([extracted["hex"]])[0]["allowed"], True)
            self.intent_anchor_txid = split.sendrawtransaction(extracted["hex"])
            txids.append(self.intent_anchor_txid)
            self.vector("intent-advisory-anchor-v2", signed["psbt"])
            self.results["intent_advisory"]["certificate_sha256"] = intent_certificate_hash.hex()
            self.results["intent_advisory"]["anchor_txid"] = self.intent_anchor_txid
            self.record("separate_psbt_commits_unsigned_intent_advisory_certificate")

        last_block = self.generatetodescriptor(split, 1, self.base_wallet.get_descriptor(), sync_fun=self.no_op)[0]
        for txid in txids:
            assert_equal(split.getrawtransaction(txid, True, last_block)["confirmations"], 1)
        self.results["psbt_transactions"] = txids
        self.record("all_psbt_wallet_transactions_mined")

        # Returning below activation makes the same private signing context ineligible.
        split.invalidateblock(fork_block)
        split.invalidateblock(self.anchor)
        assert_equal(split.getblockcount(), HEIGHT - 2)
        assert_raises_rpc_error(-8, "context differs", owner.walletprocesspsbt, funded_vectors[0])
        assert_raises_rpc_error(-8, "context differs", split.finalizepsbt, signed_vectors[2])
        split.reconsiderblock(self.anchor)
        split.reconsiderblock(fork_block)
        assert_equal(split.getbestblockhash(), last_block)
        self.record("reorg_across_activation_rechecks_signing_context")
        self.restart_node(1, extra_args=self.split_args + ["-reindex-chainstate"])
        self.wait_until(lambda: self.nodes[1].getbestblockhash() == last_block)
        for txid in txids:
            assert_equal(self.nodes[1].getrawtransaction(txid, True, last_block)["confirmations"], 1)
        self.record("psbt_spends_survive_reindex_and_restart")
        self.record("independent_parser_matches_native_transaction_identities")

        if self.naza_payload is not None:
            proof = self.nodes[1].gettxoutproof([fork_txid], fork_block)
            assert_equal(self.nodes[1].verifytxoutproof(proof), [fork_txid])
            observed = self.nodes[1].getrawtransaction(fork_txid, True, fork_block)
            expected_script = "6a24" + self.naza_payload.hex()
            assert_equal(sum(out["value"] == 0 and out["scriptPubKey"]["hex"] == expected_script for out in observed["vout"]), 1)
            receipt = {"schema": "bitcoin-innovation-lab/naza-private-psbt-anchor/v1", "chain_id": self.domain,
                       "certificate_sha256": self.results["naza"]["certificate_sha256"], "txid": fork_txid,
                       "blockhash": fork_block, "height": HEIGHT, "script_pubkey": expected_script,
                       "txoutproof": proof, "active_chain_verified_after_reindex": True, "physical_claim_verified": False}
            receipt_path = self.vector_dir / "naza-anchor-receipt.json"
            receipt_path.write_text(json.dumps(receipt, indent=2) + "\n")
            self.results["naza"]["anchor_receipt"] = str(receipt_path)
            self.record("hybrid_advisory_anchor_via_native_psbt")
            proof = self.nodes[1].gettxoutproof([self.intent_anchor_txid], last_block)
            assert_equal(self.nodes[1].verifytxoutproof(proof), [self.intent_anchor_txid])
            observed = self.nodes[1].getrawtransaction(self.intent_anchor_txid, True, last_block)
            expected_script = "6a24" + intent_payload.hex()
            assert_equal(sum(out["value"] == 0 and out["scriptPubKey"]["hex"] == expected_script for out in observed["vout"]), 1)
            receipt = {"schema": "bitcoin-innovation-lab/naza-private-psbt-intent-anchor/v1", "chain_id": self.domain,
                       "certificate_sha256": intent_certificate_hash.hex(), "unsigned_intent_digest": self.intent_report["unsigned_intent_digest"],
                       "reviewed_transaction": txids[1], "anchor_transaction": self.intent_anchor_txid,
                       "blockhash": last_block, "height": HEIGHT + 1, "script_pubkey": expected_script,
                       "txoutproof": proof, "active_chain_verified_after_reindex": True, "spending_authority": False, "physical_claim_verified": False}
            receipt_path = self.intent_advisory_dir / "anchor-receipt.json"
            receipt_path.write_text(json.dumps(receipt, indent=2) + "\n")
            self.results["intent_advisory"]["anchor_receipt"] = str(receipt_path)
            self.record("intent_advisory_anchor_verified_after_reorg_reindex")

        self.results["success"] = True
        self.results["final_height"] = self.nodes[1].getblockcount()
        self.results["final_tip"] = self.nodes[1].getbestblockhash()
        self.results["limitations"] = ["Private regtest only", "Private lpsb dialect requires fork-aware software", "No hardware wallet or external pool integration", "All signer wallets run on one local node", "No universal replay guarantee for inherited signature-free paths"]
        self.record("all_assertions_passed")


if __name__ == "__main__":
    LabSplitPSBTTest(__file__).main()
