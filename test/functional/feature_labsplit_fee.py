#!/usr/bin/env python3
# Copyright (c) 2026 The Bitcoin Innovation Lab contributors
# Distributed under the MIT software license, see the accompanying COPYING.
"""Exercise bounded private fee proposals on owned loopback regtest nodes."""

import base64
import copy
import hashlib
import json
import subprocess
from decimal import Decimal
from pathlib import Path

from feature_labsplit import HEIGHT
from feature_labsplit_psbt import LabSplitPSBTTest, pack_private, unpack_private, CONTEXT_KEY
from test_framework.descriptors import descsum_create
from test_framework.messages import COIN, tx_from_hex
from test_framework.psbt import PSBT_IN_NON_WITNESS_UTXO
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.wallet_util import bytes_to_wif


SIGNING_TYPES = {0x02, 0x07, 0x08, 0x13, 0x14, 0x1B, 0x1C}


class LabSplitFeeTest(LabSplitPSBTTest):
    def set_test_params(self):
        super().set_test_params()
        self.results["scope"] = "actual private regtest bounded unsigned PSBT fee replacement"

    def full_parent(self, value):
        """Add the exact known funding transaction as public input evidence."""
        parsed = unpack_private(value)
        for item in parsed.i:
            item.map[PSBT_IN_NON_WITNESS_UTXO] = bytes.fromhex(self.funding_raw)
        enriched = pack_private(parsed)
        self.check_context(enriched)
        return enriched

    def save_vector(self, name, value):
        self.vector(name, value)
        return json.loads((self.vector_dir / (name + ".review.json")).read_text())

    def assert_unsigned(self, value):
        for item in unpack_private(value).i:
            assert not any((key if isinstance(key, int) else key[0]) in SIGNING_TYPES for key in item.map)
        assert_equal(self.nodes[1].finalizepsbt(value)["complete"], False)

    def advisory_demo(self, name, vector_name):
        import split_manifest
        directory = self.vector_dir / name
        command = [self.options.naza_python, str(Path(self.options.project_root) / "psbt_advisory.py"), "demo",
                   "--input", str(self.vector_dir / (vector_name + ".base64.txt")), "--encoding", "base64",
                   "--manifest", str(self.vector_dir / "manifest.json"),
                   "--expected-manifest-digest", split_manifest.digest(self.results["manifest"]),
                   "--height", str(self.nodes[1].getblockcount()), "--expires-height", str(HEIGHT + 144),
                   "--output-dir", str(directory)]
        subprocess.run(command, check=True, capture_output=True, text=True, timeout=120)
        report = json.loads((directory / "report.json").read_text())
        assert_equal(report["success"], True)
        assert_equal(report["source_provenance"], "SIMULATED")
        assert_equal(report["spending_authority"], False)
        assert_equal(report["consensus_authority"], False)
        assert_equal(report["private_keys_saved"], False)
        return directory, report

    def advisory_verify(self, directory, report, vector_name, *, rejected=False):
        import split_manifest
        command = [self.options.naza_python, str(Path(self.options.project_root) / "psbt_advisory.py"), "verify",
                   "--input", str(self.vector_dir / (vector_name + ".base64.txt")), "--encoding", "base64",
                   "--manifest", str(self.vector_dir / "manifest.json"),
                   "--expected-manifest-digest", split_manifest.digest(self.results["manifest"]),
                   "--height", str(self.nodes[1].getblockcount()),
                   "--trusted-registry-digest", report["trusted_registry_digest"]]
        for field in ["certificate", "record", "registry", "context"]:
            command.extend(["--" + field, str(directory / (field + ".json"))])
        process = subprocess.run(command, capture_output=True, text=True, timeout=120)
        if rejected:
            assert_equal(process.returncode, 1)
            assert "WRONG_CONTEXT" in process.stderr, process.stderr
            refusal = {"exit_code": 1, "error": "WRONG_CONTEXT", "stderr": process.stderr,
                       "old_advisory_rejected": True, "replacement_vector": vector_name}
            (directory / "replacement-refusal.json").write_text(json.dumps(refusal, indent=2) + "\n")
            return refusal
        assert_equal(process.returncode, 0)
        verified = json.loads(process.stdout)
        assert_equal(verified["status"], "AUTHENTICATED_INTENT_ADVISORY")
        assert_equal(verified["unsigned_intent_digest"], report["unsigned_intent_digest"])
        assert_equal(verified["spending_authority"], False)
        assert_equal(verified["consensus_authority"], False)
        (directory / "signed-verification.json").write_text(json.dumps(verified, indent=2) + "\n")
        return verified

    def original(self, *, version, inputs, recipient, amount, name):
        owner, split = self.owner, self.nodes[1]
        funded = owner.walletcreatefundedpsbt(
            inputs, {recipient: amount}, locktime=101,
            options={"add_inputs": False, "fee_rate": 2, "changeAddress": owner.getrawchangeaddress(), "changePosition": 1},
            psbt_version=version)
        assert_equal(funded["changepos"], 1)
        funded["psbt"] = self.full_parent(funded["psbt"])
        review = self.save_vector(name + "-original-funded", funded["psbt"])
        signed = owner.walletprocesspsbt(funded["psbt"], finalize=False)
        signed_value = self.full_parent(signed["psbt"])
        self.save_vector(name + "-original-signed", signed_value)
        finalized = split.finalizepsbt(signed_value)
        assert_equal(finalized["complete"], True)
        txid = split.sendrawtransaction(finalized["hex"])
        assert txid in split.getrawmempool()
        assert_equal(owner.gettransaction(txid)["confirmations"], 0)
        return {"funded": funded, "signed": signed_value, "review": review, "txid": txid, "hex": finalized["hex"]}

    def inspect_fee(self, original, proposed, change_index, *, name):
        import fee_review
        import split_manifest
        review = fee_review.review_base64(
            original["funded"]["psbt"], proposed, self.results["manifest"],
            expected_manifest_digest=split_manifest.digest(self.results["manifest"]),
            expected_original_intent_digest=original["review"]["unsigned_intent_digest"],
            original_change_index=change_index, maximum_additional_fee_sats=100000, maximum_total_fee_sats=200000)
        assert_equal(review["status"], "FEE_REPLACEMENT_REVIEWED")
        assert_equal(review["approved"], True)
        assert_equal(review["passes_selected_review_policy"], True)
        assert_equal(review["authority"]["spending_authority"], False)
        assert_equal(review["authority"]["consensus_authority"], False)
        (self.vector_dir / (name + ".fee-review.json")).write_text(json.dumps(review, indent=2) + "\n")
        return review

    def run_test(self):
        base, split, wrong = self.nodes
        self.vector_dir = Path(self.options.report).with_name(Path(self.options.report).stem + "-vectors")
        self.vector_dir.mkdir(exist_ok=False)
        (self.vector_dir / "manifest.json").write_text(json.dumps(self.results["manifest"], indent=2) + "\n")
        self.results["vector_directory"] = str(self.vector_dir)
        self.results["input_evidence"] = {
            "native_proposals_retained_exactly": True,
            "review_containers_enriched_with_full_funding_transaction": True,
            "enrichment_source": "Exact locally validated funding transaction; same parent supplied for each referenced output",
            "unsigned_intent_unchanged_by_enrichment": True,
            "native_taproot_rpc_full_previous_transaction_guaranteed": False,
        }
        split.createwallet("fee_owner")
        split.createwallet("fee_recipient")
        wrong.createwallet("wrong_fee_context")
        self.owner = split.get_wallet_rpc("fee_owner")
        receiver = split.get_wallet_rpc("fee_recipient")
        wrong_wallet = wrong.get_wallet_rpc("wrong_fee_context")
        funding_destinations = [self.owner.getnewaddress("", kind) for kind in ["bech32", "bech32m", "bech32", "bech32", "bech32", "bech32"]]
        assert_equal(split.submitblock(base.getblock(self.anchor, 0)), None)
        assert_equal(wrong.submitblock(base.getblock(self.anchor, 0)), None)

        # Spend an inherited, mature legacy coin into independent wallet UTXOs.
        coinbase_id = base.getblock(base.getblockhash(1), 2)["tx"][0]["txid"]
        historical_raw = base.getrawtransaction(coinbase_id, False, base.getblockhash(1))
        outputs = [{address: amount} for address, amount in zip(funding_destinations, [10, 10, Decimal("0.005"), Decimal("0.005"), 10, Decimal("19.98")])]
        if self.naza_payload is not None:
            outputs.append({"data": self.naza_payload.hex()})
        funding = split.createpsbt([{"txid": coinbase_id, "vout": 0}], outputs, psbt_version=0)
        supplied = unpack_private(funding)
        supplied.i[0].map[PSBT_IN_NON_WITNESS_UTXO] = bytes.fromhex(historical_raw)
        descriptor = descsum_create(f"pk({bytes_to_wif((1).to_bytes(32, 'big'))})")
        processed = split.descriptorprocesspsbt(pack_private(supplied), [descriptor])
        assert_equal(processed["complete"], True)
        self.funding_raw = split.finalizepsbt(processed["psbt"])["hex"]
        funding_id = split.sendrawtransaction(self.funding_raw)
        funding_block = self.generatetodescriptor(split, 1, self.base_wallet.get_descriptor(), sync_fun=self.no_op)[0]
        self.results["funding"] = {"txid": funding_id, "blockhash": funding_block, "height": HEIGHT}
        self.results["fee_reviews"] = []
        self.results["fee_cases"] = []
        replacements = []

        for version, vout, label in [(0, 0, "segwit-v0"), (2, 1, "taproot-v2")]:
            original = self.original(version=version, inputs=[{"txid": funding_id, "vout": vout, "sequence": 0xFFFFFFFC}],
                                     recipient=receiver.getnewaddress(), amount=1, name=label)
            txid = original["txid"]
            options = {"fee_rate": 10, "original_change_index": 1, "psbt_version": version}
            for missing in [{}, {"fee_rate": 10}, {"original_change_index": 1}]:
                assert_raises_rpc_error(-8, "requires explicit fee_rate and original_change_index", self.owner.psbtbumpfee, txid, missing)
            assert_raises_rpc_error(-8, "does not allow output overrides", self.owner.psbtbumpfee, txid, {**options, "outputs": [{receiver.getnewaddress(): 1}]})
            assert_raises_rpc_error(-8, "does not belong to this wallet", self.owner.psbtbumpfee, txid, {**options, "original_change_index": 0})
            assert_raises_rpc_error(-8, "Change position is out of range", self.owner.psbtbumpfee, txid, {**options, "original_change_index": 100})
            assert_raises_rpc_error(-8, "preserves input sequences", self.owner.psbtbumpfee, txid, {**options, "replaceable": False})
            assert_raises_rpc_error(-8, "Insufficient total fee", self.owner.psbtbumpfee, txid, {**options, "fee_rate": 1})
            assert_raises_rpc_error(-8, "automatic fee bumping is unsupported", self.owner.bumpfee, txid, {"fee_rate": 10})
            assert_raises_rpc_error(-8, "ancestry is not established", wrong_wallet.psbtbumpfee, txid, options)
            pool_before = split.getrawmempool()
            proposal = self.owner.psbtbumpfee(txid, options)
            assert_equal(split.getrawmempool(), pool_before)
            assert_equal(proposal["errors"], [])
            self.check_context(proposal["psbt"])
            self.assert_unsigned(proposal["psbt"])
            native_review = self.save_vector(label + "-native-proposal", proposal["psbt"])
            proposal["psbt"] = self.full_parent(proposal["psbt"])
            replacement_review = self.save_vector(label + "-replacement-unsigned", proposal["psbt"])
            assert_equal(native_review["unsigned_intent_digest"], replacement_review["unsigned_intent_digest"])
            fee_review = self.inspect_fee(original, proposal["psbt"], 1, name=label)
            self.results["fee_reviews"].append({"psbt_version": version, "review": fee_review})
            assert_equal(int(proposal["origfee"] * COIN), fee_review["fees"]["original_conditional_fee_sats"])
            assert_equal(int(proposal["fee"] * COIN), fee_review["fees"]["replacement_conditional_fee_sats"])
            assert proposal["fee"] > proposal["origfee"]

            # Copying ordinary ALL/DEFAULT signatures from the old intent cannot
            # finalize this changed output. No universal sighash claim is made.
            copied, previous = unpack_private(proposal["psbt"]), unpack_private(original["signed"])
            copied_signatures = 0
            for new_input, old_input in zip(copied.i, previous.i):
                for key, value in old_input.map.items():
                    if (key if isinstance(key, int) else key[0]) in SIGNING_TYPES:
                        new_input.map[key] = value
                        copied_signatures += 1
            assert copied_signatures > 0
            assert_equal(split.finalizepsbt(pack_private(copied))["complete"], False)

            altered = copy.deepcopy(unpack_private(proposal["psbt"]))
            context = bytearray(altered.g.map[CONTEXT_KEY]); context[5] ^= 1
            altered.g.map[CONTEXT_KEY] = bytes(context)
            assert_raises_rpc_error(-8, "context differs", self.owner.walletprocesspsbt, pack_private(altered))
            if version == 2 and self.options.naza_python:
                old_directory, old_report = self.advisory_demo("original-intent-advisory", label + "-original-funded")
                refusal = self.advisory_verify(old_directory, old_report, label + "-replacement-unsigned", rejected=True)
                new_directory, new_report = self.advisory_demo("replacement-intent-advisory", label + "-replacement-unsigned")
                assert old_report["unsigned_intent_digest"] != new_report["unsigned_intent_digest"]

            signed = self.owner.walletprocesspsbt(proposal["psbt"], finalize=False)
            signed_value = self.full_parent(signed["psbt"])
            signed_review = self.save_vector(label + "-replacement-signed", signed_value)
            assert_equal(signed_review["unsigned_intent_digest"], replacement_review["unsigned_intent_digest"])
            assert signed_review["container"]["sha256"] != replacement_review["container"]["sha256"]
            if version == 2 and self.options.naza_python:
                verified = self.advisory_verify(new_directory, new_report, label + "-replacement-signed")
                self.results["fee_advisory"] = {"old_advisory_rejected": refusal["old_advisory_rejected"], "old_error": refusal["error"],
                                                "original_report": old_report, "replacement_report": new_report, "signed_verification": verified,
                                                "original_directory": str(old_directory), "replacement_directory": str(new_directory)}
                self.record("old_intent_advisory_rejected_for_replacement")
                self.record("fresh_replacement_advisory_verified_after_signing")
                self.new_advisory_directory = new_directory
            finalized = split.finalizepsbt(signed_value)
            assert_equal(finalized["complete"], True)
            decoded = split.decoderawtransaction(finalized["hex"])
            assert_equal(decoded["split_domain"], self.domain)
            assert_equal(split.testmempoolaccept([finalized["hex"]])[0]["allowed"], True)
            replacement_id = split.sendrawtransaction(finalized["hex"])
            assert replacement_id in split.getrawmempool()
            assert txid not in split.getrawmempool()
            assert_raises_rpc_error(-4, "not in the mempool", self.owner.psbtbumpfee, txid, options)
            replacements.append(replacement_id)
            self.results["fee_cases"].append({"name": label, "psbt_version": version, "original_txid": txid, "replacement_txid": replacement_id,
                                               "original_change_index": 1, "replacement_change_index": 1, "requested_fee_rate_sat_vb": 10,
                                               "original_fee_sats": int(proposal["origfee"] * COIN), "replacement_fee_sats": int(proposal["fee"] * COIN),
                                               "recipient_output_preserved": True, "original_in_mempool_after_replacement": False})
            self.record(f"private_fee_psbt_v{version}")

        # Two ordered inputs with different nondefault sequences exercise the
        # bounded-selection branch; an economical remainder is removed as change.
        removal_inputs = [{"txid": funding_id, "vout": 3, "sequence": 0xFFFFFFFC}, {"txid": funding_id, "vout": 2, "sequence": 0xFFFFFFFD}]
        removal_recipient = receiver.getnewaddress()
        probe = self.owner.walletcreatefundedpsbt(removal_inputs, {removal_recipient: Decimal("0.0099")}, locktime=101,
                                                  options={"add_inputs": False, "fee_rate": 2, "changePosition": 1}, psbt_version=0)
        estimated_size = int(probe["fee"] * COIN) // 2
        budget = estimated_size * 10 + 100
        payment = Decimal(1000000 - budget) / COIN
        removal = self.original(version=0, inputs=removal_inputs, recipient=removal_recipient, amount=payment, name="change-removal-v0")
        removal_options = {"fee_rate": 10, "original_change_index": 1, "psbt_version": 0}
        assert_raises_rpc_error(-4, "without adding inputs", self.owner.psbtbumpfee, removal["txid"], {**removal_options, "fee_rate": 40})
        proposed_removal = self.owner.psbtbumpfee(removal["txid"], removal_options)
        native_removal_review = self.save_vector("change-removal-v0-native-proposal", proposed_removal["psbt"])
        proposed_removal["psbt"] = self.full_parent(proposed_removal["psbt"])
        self.assert_unsigned(proposed_removal["psbt"])
        removal_review = self.save_vector("change-removal-v0-replacement-unsigned", proposed_removal["psbt"])
        assert_equal(native_removal_review["unsigned_intent_digest"], removal_review["unsigned_intent_digest"])
        assert_equal(len(removal_review["transaction"]["outputs"]), 1)
        assert_equal([item["vout"] for item in removal_review["transaction"]["inputs"]], [3, 2])
        assert_equal([item["sequence"] for item in removal_review["transaction"]["inputs"]], [0xFFFFFFFC, 0xFFFFFFFD])
        self.results["change_removal_review"] = self.inspect_fee(removal, proposed_removal["psbt"], 1, name="change-removal-v0")
        signed_removal = self.owner.walletprocesspsbt(proposed_removal["psbt"], finalize=False)
        self.save_vector("change-removal-v0-replacement-signed", self.full_parent(signed_removal["psbt"]))
        final_removal = split.finalizepsbt(signed_removal["psbt"])
        assert_equal(final_removal["complete"], True)
        removal_id = split.sendrawtransaction(final_removal["hex"])
        replacements.append(removal_id)
        self.results["change_removal"] = {"original_txid": removal["txid"], "replacement_txid": removal_id,
                                           "original_change_index": 1, "replacement_change_index": None,
                                           "original_fee_sats": int(proposed_removal["origfee"] * COIN), "replacement_fee_sats": int(proposed_removal["fee"] * COIN)}
        self.record("multi_input_order_and_change_deletion_exercised")

        if self.options.naza_python:
            certificate_hash = hashlib.sha256((self.new_advisory_directory / "certificate.json").read_bytes()).digest()
            payload = b"NZAR" + certificate_hash
            anchor = self.owner.walletcreatefundedpsbt([{"txid": funding_id, "vout": 4}], [{self.owner.getnewaddress(): 9}, {"data": payload.hex()}],
                                                       options={"add_inputs": False, "fee_rate": 2}, psbt_version=2)
            signed = self.owner.walletprocesspsbt(anchor["psbt"])
            finalized = split.finalizepsbt(signed["psbt"])
            assert_equal(finalized["complete"], True)
            anchor_id = split.sendrawtransaction(finalized["hex"])
            self.save_vector("replacement-advisory-anchor-v2", self.full_parent(signed["psbt"]))
            self.results["fee_advisory"]["certificate_sha256"] = certificate_hash.hex()
            self.results["fee_advisory"]["anchor_txid"] = anchor_id

        last_block = self.generatetodescriptor(split, 1, self.base_wallet.get_descriptor(), sync_fun=self.no_op)[0]
        for txid in replacements:
            assert_equal(split.getrawtransaction(txid, True, last_block)["confirmations"], 1)
            assert_raises_rpc_error(-4, "not in the mempool", self.owner.psbtbumpfee, txid, {"fee_rate": 20, "original_change_index": 1})
        self.results["replacement_txids"] = replacements
        self.results["replacement_block"] = last_block

        split.invalidateblock(funding_block)
        split.invalidateblock(self.anchor)
        assert_equal(split.getblockcount(), HEIGHT - 2)
        assert_raises_rpc_error(-8, "domain differs", self.owner.psbtbumpfee, replacements[0], {"fee_rate": 20, "original_change_index": 1})
        split.reconsiderblock(self.anchor)
        split.reconsiderblock(funding_block)
        assert_equal(split.getbestblockhash(), last_block)
        self.restart_node(1, extra_args=self.split_args + ["-reindex-chainstate"])
        self.wait_until(lambda: self.nodes[1].getbestblockhash() == last_block)
        split = self.nodes[1]
        for txid in replacements:
            assert_equal(split.getrawtransaction(txid, True, last_block)["confirmations"], 1)
        if self.options.naza_python:
            proof = split.gettxoutproof([anchor_id], last_block)
            assert_equal(split.verifytxoutproof(proof), [anchor_id])
            observed = split.getrawtransaction(anchor_id, True, last_block)
            script = "6a24" + payload.hex()
            assert_equal(sum(out["value"] == 0 and out["scriptPubKey"]["hex"] == script for out in observed["vout"]), 1)
            receipt = {"schema": "bitcoin-innovation-lab/naza-fee-replacement-anchor/v1", "chain_id": self.domain,
                       "certificate_sha256": certificate_hash.hex(), "reviewed_replacement_txid": replacements[1], "anchor_txid": anchor_id,
                       "unsigned_intent_digest": self.results["fee_advisory"]["replacement_report"]["unsigned_intent_digest"],
                       "blockhash": last_block, "height": HEIGHT + 1, "script_pubkey": script, "txoutproof": proof,
                       "active_chain_verified_after_reindex": True, "spending_authority": False, "physical_claim_verified": False}
            receipt_path = self.new_advisory_directory / "anchor-receipt.json"
            receipt_path.write_text(json.dumps(receipt, indent=2) + "\n")
            self.results["fee_advisory"]["anchor_receipt"] = str(receipt_path)
            self.record("fresh_replacement_advisory_anchor_verified_after_reindex")

        for name in ["explicit_rate_and_change_required", "recipient_override_and_nonowned_change_rejected", "insufficient_fee_and_change_rejected",
                     "exact_context_and_unsigned_proposal", "original_inputs_sequences_version_locktime_preserved", "only_designated_change_reduced_or_removed",
                     "proposal_does_not_sign_or_broadcast", "default_all_owner_signatures_invalid_for_replacement", "replacement_signed_admitted_and_mined",
                     "stale_and_confirmed_original_rejected", "wrong_context_and_inactive_context_rejected", "automatic_bumpfee_still_refused",
                     "independent_parser_matches_native_identities", "independent_fee_review_passed", "reindex_preserves_replacement_chain"]:
            self.record(name)
        self.results["success"] = True
        self.results["final_height"] = split.getblockcount()
        self.results["final_tip"] = split.getbestblockhash()
        self.results["limitations"] = ["Private regtest only", "Current-mempool original required", "Caller-selected wallet-owned change is not proof of original change intent",
                                       "No new inputs or changed recipients", "No automatic signing or broadcast", "Default ALL/DEFAULT signature test does not cover every sighash mode",
                                       "NAZA fixture simulated; actual hybrid signatures; all test wallets and reviewer identities local"]
        self.record("all_assertions_passed")


if __name__ == "__main__":
    LabSplitFeeTest(__file__).main()
