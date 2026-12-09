#!/usr/bin/env python3
# Copyright (c) 2026 The Bitcoin Innovation Lab contributors
# Distributed under the MIT software license, see the accompanying COPYING.
"""Owner-opt-in recovery on isolated private regtest using existing scripts.

Pinned phase-four source and binaries are read-only dependencies. Signing keys
and wallets are ephemeral test fixtures. Public output never exports keys.
"""

import hashlib
import json
import sys
from decimal import Decimal
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))
sys.path.insert(0, str(PROJECT_ROOT / ".work/bitcoin-fee/test/functional"))

from feature_labsplit import HEIGHT
from feature_labsplit_fee import LabSplitFeeTest
from feature_labsplit_psbt import CONTEXT_KEY, pack_private, unpack_private
from test_framework.address import address_to_scriptpubkey
from test_framework.descriptors import descsum_create
from test_framework.messages import CTransaction, CTxOut, COIN, tx_from_hex
from test_framework.psbt import PSBT_IN_NON_WITNESS_UTXO, PSBT_IN_WITNESS_SCRIPT
from test_framework.script import CScript
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.wallet_util import get_generate_key

import recovery_policy
import split_manifest

DELAY = 6
VAULT_VALUE = 8 * COIN
SPEND_FEE = 1000


class LabSplitRecoveryTest(LabSplitFeeTest):
    def set_test_params(self):
        super().set_test_params()
        self.results["schema"] = "bitcoin-innovation-lab/native-recovery/v1"
        self.results["scope"] = "existing-script owner-opt-in recovery on isolated private regtest"
        self.results["recovery_reviews"] = []
        self.results["cases"] = []
        self.results["refusals"] = []

    def write_json(self, name, value):
        (self.vector_dir / name).write_text(json.dumps(value, indent=2) + "\n")

    def rejection(self, name, raw, *, contains=None):
        result = self.nodes[1].testmempoolaccept([raw])[0]
        assert_equal(result["allowed"], False)
        if contains is not None:
            assert contains in result.get("reject-reason", ""), result
        self.results["refusals"].append({"name": name, "result": result,
                                         "observed_tip_height": self.nodes[1].getblockcount()})
        return result

    def proposal(self, *, label, version, vout, branch):
        split = self.nodes[1]
        destination = self.recipient.getnewaddress("", "bech32")
        destination_script = self.recipient.getaddressinfo(destination)["scriptPubKey"]
        outpoint = {"txid": self.funding_id, "vout": vout}
        sequence = 0xfffffffd if branch == "owner" else DELAY
        created = split.createpsbt(
            [{**outpoint, "sequence": sequence}],
            [{destination: Decimal(VAULT_VALUE - SPEND_FEE) / COIN}],
            locktime=0, psbt_version=version,
        )
        value = unpack_private(created)
        value.i[0].map[PSBT_IN_NON_WITNESS_UTXO] = bytes.fromhex(self.funding_raw)
        value.i[0].map[PSBT_IN_WITNESS_SCRIPT] = bytes.fromhex(self.policy["witness_script_hex"])
        unsigned = split.descriptorprocesspsbt(pack_private(value), [self.public_descriptor], finalize=False)["psbt"]
        self.assert_unsigned(unsigned)
        self.check_context(unsigned)
        review = recovery_policy.review_base64(
            unsigned, self.results["manifest"], self.policy,
            expected_manifest_digest=split_manifest.digest(self.results["manifest"]),
            expected_policy_digest=recovery_policy.digest(self.policy),
            expected_outpoint=outpoint, destination_script_hex=destination_script,
            requested_branch=branch, maximum_fee_sats=SPEND_FEE,
        )
        assert_equal(review["status"], "RECOVERY_PROPOSAL_REVIEWED")
        assert_equal(review["passes_selected_review_policy"], True)
        self.save_vector(label + "-unsigned", unsigned)
        self.write_json(label + "-recovery-review.json", review)
        self.results["recovery_reviews"].append({"label": label, "psbt_version": version,
                                                "requested_branch": branch, "review": review})
        if label in {"owner-v0", "owner-v2", "recovery-v0", "recovery-v2"}:
            self.record(f"independent_{branch}_v{version}_review")
        return {"label": label, "psbt_version": version, "requested_branch": branch,
                "outpoint": outpoint, "destination_script_hex": destination_script,
                "sequence": sequence, "fee_sats": SPEND_FEE, "unsigned": unsigned}

    def finalize(self, case, signed):
        split = self.nodes[1]
        self.save_vector(case["label"] + "-signed", signed)
        final = split.finalizepsbt(signed)
        assert_equal(final["complete"], True)
        decoded = split.decoderawtransaction(final["hex"])
        assert_equal(decoded["version"], 2)
        assert_equal(decoded["locktime"], 0)
        assert_equal(len(decoded["vin"]), 1)
        assert_equal(len(decoded["vout"]), 1)
        assert_equal(decoded["vin"][0]["sequence"], case["sequence"])
        witness = decoded["vin"][0]["txinwitness"]
        assert_equal(witness[-1], self.policy["witness_script_hex"])
        selector = "01" if case["requested_branch"] == "owner" else ""
        assert_equal(witness[-2], selector)
        assert_equal(len(witness), 3 if case["requested_branch"] == "owner" else 5)
        case.update({"signed": signed, "raw": final["hex"], "txid": decoded["txid"],
                     "witness_selector_hex": selector, "witness_items": len(witness)})
        (self.vector_dir / (case["label"] + ".rawtx.hex")).write_text(final["hex"] + "\n")
        return case

    def recovery_signatures(self, case):
        split = self.nodes[1]
        first = self.recovery_wallets[0].walletprocesspsbt(case["unsigned"], finalize=False)["psbt"]
        second = self.recovery_wallets[1].walletprocesspsbt(case["unsigned"], finalize=False)["psbt"]
        decoded_a = split.decodepsbt(first)["inputs"][0]["partial_signatures"]
        decoded_b = split.decodepsbt(second)["inputs"][0]["partial_signatures"]
        assert_equal(set(decoded_a), {self.recovery_keys[0].pubkey})
        assert_equal(set(decoded_b), {self.recovery_keys[1].pubkey})
        assert_equal(split.finalizepsbt(first)["complete"], False)
        assert_equal(split.finalizepsbt(second)["complete"], False)
        duplicate = split.combinepsbt([first, first])
        assert_equal(split.finalizepsbt(duplicate)["complete"], False)
        self.save_vector(case["label"] + "-partial-a", first)
        self.save_vector(case["label"] + "-partial-b", second)
        combined = split.combinepsbt([first, second])
        assert_equal(set(split.decodepsbt(combined)["inputs"][0]["partial_signatures"]),
                     {self.recovery_keys[0].pubkey, self.recovery_keys[1].pubkey})
        if case["label"] != "reorg-recovery-v2":
            self.record(f"recovery_v{case['psbt_version']}_one_signature_incomplete")
            self.record(f"recovery_v{case['psbt_version']}_two_distinct_signers")
        return self.finalize(case, combined)

    def run_test(self):
        base, split, wrong = self.nodes
        assert_equal(Path(self.options.project_root).resolve(), PROJECT_ROOT)
        self.vector_dir = Path(self.options.report).with_name(Path(self.options.report).stem + "-vectors")
        self.vector_dir.mkdir(exist_ok=False)
        self.write_json("manifest.json", self.results["manifest"])
        self.results["vector_directory"] = str(self.vector_dir)

        # Test keys are generated locally and do not represent independent humans.
        owner_key = get_generate_key()
        self.recovery_keys = sorted([get_generate_key() for _ in range(3)], key=lambda item: item.pubkey)
        self.policy = recovery_policy.make_policy(owner_key.pubkey, [key.pubkey for key in self.recovery_keys], DELAY)
        self.results["policy"] = self.policy
        self.results["policy_digest"] = recovery_policy.digest(self.policy)
        self.results["keys"] = {"provenance": "locally generated ephemeral regtest fixtures",
                                "independent_human_membership_demonstrated": False,
                                "private_keys_exported": False}
        self.write_json("policy.json", self.policy)
        self.public_descriptor = descsum_create(self.policy["descriptor"])
        assert_equal(split.getdescriptorinfo(self.public_descriptor)["hasprivatekeys"], False)
        split.createwallet("recovery_recipient")
        self.recipient = split.get_wallet_rpc("recovery_recipient")
        split.createwallet("recovery_watch", disable_private_keys=True, blank=True)
        self.watch = split.get_wallet_rpc("recovery_watch")
        split.createwallet("recovery_owner", blank=True)
        self.owner = split.get_wallet_rpc("recovery_owner")
        self.recovery_wallets = []
        for index in range(3):
            name = f"recovery_signer_{index}"
            split.createwallet(name, blank=True)
            self.recovery_wallets.append(split.get_wallet_rpc(name))
        imports = [(self.watch, self.public_descriptor),
                   (self.owner, descsum_create(self.policy["descriptor"].replace(owner_key.pubkey, owner_key.privkey)))]
        for wallet, key in zip(self.recovery_wallets, self.recovery_keys):
            imports.append((wallet, descsum_create(self.policy["descriptor"].replace(key.pubkey, key.privkey))))
        for wallet, descriptor in imports:
            result = wallet.importdescriptors([{"desc": descriptor, "timestamp": "now", "active": False}])
            assert_equal(result[0]["success"], True)
        vault_address = split.deriveaddresses(self.public_descriptor)[0]
        assert_equal(self.watch.getaddressinfo(vault_address)["scriptPubKey"], self.policy["script_pubkey_hex"])
        self.results["public_descriptor_with_checksum"] = self.public_descriptor
        self.results["vault_address"] = vault_address
        self.record("policy_matches_native_descriptor")

        # This explicit owner-authorized funding transaction opts five outputs in.
        anchor_raw = base.getblock(self.anchor, 0)
        assert_equal(split.submitblock(anchor_raw), None)
        assert_equal(wrong.submitblock(anchor_raw), None)
        coinbase_id = base.getblock(base.getblockhash(1), 2)["tx"][0]["txid"]
        original = self.base_wallet.create_self_transfer(
            utxo_to_spend=self.base_wallet.get_utxo(txid=coinbase_id, vout=0))["tx"]
        funding = CTransaction(original)
        funding.split_domain = int(self.domain, 16)
        funding.vout = [CTxOut(VAULT_VALUE, CScript(bytes.fromhex(self.policy["script_pubkey_hex"]))) for _ in range(5)]
        funding.vout.append(CTxOut(10 * COIN - 10000, address_to_scriptpubkey(self.recipient.getnewaddress())))
        self.base_wallet.sign_tx(funding, fixed_length=False)
        self.funding_raw = funding.serialize().hex()
        assert_equal(split.testmempoolaccept([self.funding_raw])[0]["allowed"], True)
        self.funding_id = split.sendrawtransaction(self.funding_raw)
        funding_block = self.generatetodescriptor(split, 1, self.base_wallet.get_descriptor(), sync_fun=self.no_op)[0]
        assert_equal(split.getblockcount(), HEIGHT)
        assert_equal(len(self.watch.listunspent(addresses=[vault_address])), 5)
        self.results["funding"] = {"txid": self.funding_id, "initial_blockhash": funding_block,
                                   "initial_height": HEIGHT, "vault_outputs": 5,
                                   "vault_output_value_sats": VAULT_VALUE,
                                   "inherited_funds_changed_without_owner_spend": False}
        (self.vector_dir / "funding.rawtx.hex").write_text(self.funding_raw + "\n")
        self.record("explicit_opt_in_funding")

        owners = []
        for version, vout in [(0, 0), (2, 1)]:
            case = self.proposal(label=f"owner-v{version}", version=version, vout=vout, branch="owner")
            signed = self.owner.walletprocesspsbt(case["unsigned"], finalize=False)["psbt"]
            case = self.finalize(case, signed)
            assert_equal(split.testmempoolaccept([case["raw"]])[0]["allowed"], True)
            assert_equal(split.sendrawtransaction(case["raw"]), case["txid"])
            owners.append(case)
            self.record(f"owner_v{version}_before_delay")
        owner_block = self.generatetodescriptor(split, 1, self.base_wallet.get_descriptor(), sync_fun=self.no_op)[0]
        assert_equal(split.getblockcount(), HEIGHT + 1)
        for case in owners:
            assert_equal(split.getrawtransaction(case["txid"], True, owner_block)["confirmations"], 1)
            case["initial_blockhash"] = owner_block
            case["initial_inclusion_height"] = HEIGHT + 1
        self.record("owner_witness_branch_selected")

        recoveries = []
        for version, vout in [(0, 2), (2, 3)]:
            case = self.proposal(label=f"recovery-v{version}", version=version, vout=vout, branch="recovery")
            if version == 2 and self.options.naza_python:
                advisory_directory, advisory_report = self.advisory_demo("recovery-intent-advisory", case["label"] + "-unsigned")
                unsigned_verified = self.advisory_verify(advisory_directory, advisory_report, case["label"] + "-unsigned")
                (advisory_directory / "unsigned-verification.json").write_text(json.dumps(unsigned_verified, indent=2) + "\n")
            case = self.recovery_signatures(case)
            self.rejection(case["label"] + "-immature", case["raw"], contains="non-BIP68-final")
            if version == 2 and self.options.naza_python:
                signed_verified = self.advisory_verify(advisory_directory, advisory_report, case["label"] + "-signed")
                self.results["recovery_advisory"] = {"directory": str(advisory_directory), "report": advisory_report,
                                                     "unsigned_verification": unsigned_verified,
                                                     "signed_verification": signed_verified,
                                                     "does_not_attest_review_policy_or_branch": True}
                self.record("recovery_advisory_verified_unsigned_and_signed")
            recoveries.append(case)
        self.record("recovery_witness_branch_selected")

        earliest = HEIGHT + DELAY
        self.generatetodescriptor(split, earliest - 2 - split.getblockcount(), self.base_wallet.get_descriptor(), sync_fun=self.no_op)
        before_tip = split.getblockcount()
        assert_equal(before_tip + 1, earliest - 1)
        for case in recoveries:
            self.rejection(case["label"] + "-one-block-before-boundary", case["raw"], contains="non-BIP68-final")
        self.record("recovery_before_boundary_refused")
        self.generatetodescriptor(split, 1, self.base_wallet.get_descriptor(), sync_fun=self.no_op)
        eligible_tip = split.getblockcount()
        assert_equal(eligible_tip + 1, earliest)
        for case in recoveries:
            assert_equal(split.testmempoolaccept([case["raw"]])[0]["allowed"], True)
        self.results["maturity"] = {"funding_height": HEIGHT, "delay_blocks": DELAY,
                                    "earliest_inclusion_height": earliest,
                                    "observed_before_tip": before_tip, "eligible_tip": eligible_tip,
                                    "candidate_height_rule": "funding_height + delay_blocks"}
        self.record("recovery_at_boundary_allowed")

        # An independently owner-signed alternative remains valid after maturity.
        competition = self.proposal(label="mature-owner-alternative-v2", version=2, vout=3, branch="owner")
        competition = self.finalize(competition, self.owner.walletprocesspsbt(competition["unsigned"], finalize=False)["psbt"])
        assert_equal(split.testmempoolaccept([competition["raw"]])[0]["allowed"], True)
        self.results["mature_owner_alternative"] = {"txid": competition["txid"], "conflicts_with": recoveries[1]["txid"],
                                                    "outpoint": competition["outpoint"], "broadcast": False,
                                                    "observed_tip_height": split.getblockcount()}
        self.record("owner_remains_eligible_after_recovery_maturity")

        # At an eligible height, v1/short/disabled sequences hit CSV itself.
        valid = tx_from_hex(recoveries[0]["raw"])
        wrong_version = CTransaction(valid)
        wrong_version.version = 1
        self.rejection("recovery-version-one", wrong_version.serialize().hex(), contains="Locktime requirement not satisfied")
        self.record("recovery_wrong_version_refused")
        for label, sequence in [("short", DELAY - 1), ("disabled", 0x80000000 | DELAY), ("time-type", 0x00400000 | DELAY)]:
            changed = CTransaction(valid)
            changed.vin[0].nSequence = sequence
            result = self.rejection("recovery-sequence-" + label, changed.serialize().hex())
            assert "Locktime requirement not satisfied" in result["reject-reason"] or "non-BIP68-final" in result["reject-reason"], result
        self.record("recovery_wrong_sequence_refused")
        changed = CTransaction(valid)
        changed.split_domain = int("22" * 32, 16)
        self.rejection("recovery-domain", changed.serialize().hex(), contains="bad-labsplit-domain")
        context = unpack_private(recoveries[0]["unsigned"])
        context.g.map[CONTEXT_KEY] = context.g.map[CONTEXT_KEY][:1] + (HEIGHT + 1).to_bytes(4, "little") + context.g.map[CONTEXT_KEY][5:]
        assert_raises_rpc_error(-8, "context differs", self.recovery_wallets[0].walletprocesspsbt, pack_private(context))
        self.record("recovery_wrong_domain_refused")

        for case in recoveries:
            assert_equal(split.sendrawtransaction(case["raw"]), case["txid"])
        recovery_block = self.generatetodescriptor(split, 1, self.base_wallet.get_descriptor(), sync_fun=self.no_op)[0]
        assert_equal(split.getblockcount(), earliest)
        for case in recoveries:
            assert_equal(split.getrawtransaction(case["txid"], True, recovery_block)["confirmations"], 1)
            case["initial_blockhash"] = recovery_block
            case["initial_inclusion_height"] = earliest
        self.record("native_recovery_spends_mined")

        reorg_case = self.proposal(label="reorg-recovery-v2", version=2, vout=4, branch="recovery")
        reorg_case = self.recovery_signatures(reorg_case)
        assert_equal(split.testmempoolaccept([reorg_case["raw"]])[0]["allowed"], True)
        split.sendrawtransaction(reorg_case["raw"])
        assert reorg_case["txid"] in split.getrawmempool()

        # Reconfirm the same funding transaction one block later on a new branch.
        split.invalidateblock(funding_block)
        assert_equal(split.getblockcount(), HEIGHT - 1)
        assert reorg_case["txid"] not in split.getrawmempool()
        self.record("reorg_evicts_immature_recovery")
        empty_block = self.generateblock(split, "raw(51)", [], sync_fun=self.no_op)["hash"]
        assert_equal(split.getblockcount(), HEIGHT)
        assert_equal(split.gettxout(self.funding_id, 4, False), None)
        shifted_block = self.generateblock(split, "raw(51)", [self.funding_raw], sync_fun=self.no_op)["hash"]
        shifted_height = split.getblockcount()
        assert_equal(shifted_height, HEIGHT + 1)
        assert_equal(split.gettxout(self.funding_id, 4, False)["confirmations"], 1)
        shifted_earliest = shifted_height + DELAY
        self.results["reorganization"] = {"invalidated_funding_block": funding_block,
                                          "empty_replacement_block": empty_block,
                                          "funding_txid_unchanged": self.funding_id,
                                          "new_funding_block": shifted_block,
                                          "new_funding_height": shifted_height,
                                          "new_earliest_inclusion_height": shifted_earliest}
        self.record("funding_reconfirmation_moves_maturity")
        self.generatetodescriptor(split, shifted_earliest - 2 - split.getblockcount(), self.base_wallet.get_descriptor(), sync_fun=self.no_op)
        assert_equal(split.getblockcount() + 1, shifted_earliest - 1)
        self.rejection("recovery-shifted-funding-before-boundary", reorg_case["raw"], contains="non-BIP68-final")
        self.results["reorganization"]["before_new_boundary_tip"] = split.getblockcount()
        self.record("reorg_before_new_boundary_refused")
        self.generatetodescriptor(split, 1, self.base_wallet.get_descriptor(), sync_fun=self.no_op)
        assert_equal(split.getblockcount() + 1, shifted_earliest)
        assert_equal(split.testmempoolaccept([reorg_case["raw"]])[0]["allowed"], True)
        self.results["reorganization"]["eligible_new_boundary_tip"] = split.getblockcount()
        self.record("reorg_at_new_boundary_allowed")
        for case in recoveries + [reorg_case]:
            if case["txid"] not in split.getrawmempool():
                split.sendrawtransaction(case["raw"])
        final_recovery_block = self.generatetodescriptor(split, 1, self.base_wallet.get_descriptor(), sync_fun=self.no_op)[0]
        assert_equal(split.getblockcount(), shifted_earliest)
        for case in recoveries + [reorg_case]:
            assert_equal(split.getrawtransaction(case["txid"], True, final_recovery_block)["confirmations"], 1)

        if self.options.naza_python:
            certificate_hash = hashlib.sha256((advisory_directory / "certificate.json").read_bytes()).digest()
            payload = b"NZAR" + certificate_hash
            anchor = self.recipient.walletcreatefundedpsbt(
                [{"txid": self.funding_id, "vout": 5}], [{"data": payload.hex()}],
                options={"add_inputs": False, "fee_rate": 2}, psbt_version=2,
            )
            signed_anchor = self.recipient.walletprocesspsbt(anchor["psbt"])["psbt"]
            anchor_full = unpack_private(signed_anchor)
            anchor_full.i[0].map[PSBT_IN_NON_WITNESS_UTXO] = bytes.fromhex(self.funding_raw)
            signed_anchor = pack_private(anchor_full)
            self.save_vector("recovery-advisory-anchor-v2", signed_anchor)
            finalized_anchor = split.finalizepsbt(signed_anchor)
            assert_equal(finalized_anchor["complete"], True)
            anchor_id = split.sendrawtransaction(finalized_anchor["hex"])
            anchor_block = self.generatetodescriptor(split, 1, self.base_wallet.get_descriptor(), sync_fun=self.no_op)[0]
            self.results["recovery_advisory"]["certificate_sha256"] = certificate_hash.hex()
            self.results["recovery_advisory"]["anchor_txid"] = anchor_id

        final_tip = split.getbestblockhash()
        self.restart_node(1, extra_args=self.split_args + ["-reindex-chainstate"])
        self.wait_until(lambda: self.nodes[1].getbestblockhash() == final_tip)
        split = self.nodes[1]
        split.loadwallet("recovery_recipient")
        recipient = split.get_wallet_rpc("recovery_recipient")
        for case in owners + recoveries + [reorg_case]:
            wallet_tx = recipient.gettransaction(case["txid"])
            assert wallet_tx["confirmations"] >= 1
            observed = split.getrawtransaction(case["txid"], True, wallet_tx["blockhash"])
            assert_equal(observed["in_active_chain"], True)
            public_case = {key: value for key, value in case.items() if key not in {"unsigned", "signed", "raw"}}
            public_case["final_blockhash"] = wallet_tx["blockhash"]
            public_case["final_inclusion_height"] = split.getblockheader(wallet_tx["blockhash"])["height"]
            public_case["confirmations_after_reindex"] = wallet_tx["confirmations"]
            self.results["cases"].append(public_case)
        self.record("reindex_preserves_recovery_chain")

        if self.options.naza_python:
            proof = split.gettxoutproof([anchor_id], anchor_block)
            assert_equal(split.verifytxoutproof(proof), [anchor_id])
            observed = split.getrawtransaction(anchor_id, True, anchor_block)
            script = "6a24" + payload.hex()
            assert_equal(observed["in_active_chain"], True)
            assert_equal(sum(output["value"] == 0 and output["scriptPubKey"]["hex"] == script for output in observed["vout"]), 1)
            receipt = {"schema": "bitcoin-innovation-lab/naza-recovery-anchor/v1", "chain_id": self.domain,
                       "certificate_sha256": certificate_hash.hex(), "acknowledged_txid": recoveries[1]["txid"],
                       "anchor_txid": anchor_id, "blockhash": anchor_block,
                       "height": split.getblockheader(anchor_block)["height"],
                       "unsigned_intent_digest": advisory_report["unsigned_intent_digest"],
                       "script_pubkey": script, "txoutproof": proof,
                       "active_chain_verified_after_reindex": True,
                       "spending_authority": False, "physical_claim_verified": False}
            (advisory_directory / "anchor-receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
            self.results["recovery_advisory"]["anchor_receipt"] = str(advisory_directory / "anchor-receipt.json")
            self.record("recovery_advisory_separate_commitment_verified")

        self.results["final_height"] = split.getblockcount()
        self.results["final_tip"] = final_tip
        self.results["limitations"] = [
            "Private regtest only; no new consensus code or spending opcode",
            "Locally generated fixture keys do not demonstrate independent human custody",
            "Delay starts at funding confirmation; it does not detect owner inactivity",
            "After maturity the recovery threshold can race the owner",
            "Requested branch is a review intent; final witness identifies the branch actually used",
            "Advisory binds unsigned intent, not automatically policy, branch, fee caps or current maturity",
            "ECDSA spending remains classical; hybrid advisory does not make this quantum-resistant spending",
        ]
        self.results["success"] = True
        self.record("all_checks_passed")


if __name__ == "__main__":
    LabSplitRecoveryTest(__file__).main()
