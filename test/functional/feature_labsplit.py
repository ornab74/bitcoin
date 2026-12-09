#!/usr/bin/env python3
# Copyright (c) 2026 The Bitcoin Innovation Lab contributors
# Distributed under the MIT software license, see the accompanying COPYING.
"""Exercise a history-preserving split using three owned loopback-only nodes.

Node zero MUST be the original baseline daemon, supplied explicitly. Public
networks, user wallets and production keys are outside this functional test.
"""
import json
import sys
import hashlib
import subprocess
from pathlib import Path

from test_framework.address import address_to_scriptpubkey
from test_framework.authproxy import JSONRPCException
from test_framework.messages import CTransaction, CTxOut, COIN, tx_from_hex
from test_framework.script import CScript, OP_RETURN
from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import ErrorMatch
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.wallet import MiniWallet, MiniWalletMode


HEIGHT = 104


class LabSplitTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3
        self.setup_clean_chain = True
        self.common = ["-connect=0", "-dnsseed=0", "-discover=0", "-assumevalid=0", "-fallbackfee=0.0002"]
        self.extra_args = [self.common[:] for _ in range(3)]
        self.results = {"schema": 1, "scope": "actual isolated regtest history split", "checks": {}, "success": False}

    def add_options(self, parser):
        parser.add_argument("--baseline-bitcoind", required=True)
        parser.add_argument("--report", required=True)
        parser.add_argument("--project-root", required=True)
        parser.add_argument("--naza-python")

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def record(self, name, value=True):
        self.results["checks"][name] = value
        Path(self.options.report).write_text(json.dumps(self.results, indent=2) + "\n")

    def setup_network(self):
        self.add_nodes(self.num_nodes, self.extra_args)
        self.nodes[0].args[0] = str(Path(self.options.baseline_bitcoind).resolve())
        self.start_node(0)
        self.base_wallet = MiniWallet(self.nodes[0], mode=MiniWalletMode.RAW_P2PK)
        self.generate(self.base_wallet, HEIGHT - 1, sync_fun=self.no_op)
        self.anchor = self.nodes[0].getblockhash(HEIGHT - 1)
        sys.path.insert(0, str(Path(self.options.project_root).resolve(strict=True)))
        from split_manifest import make_manifest
        manifest = make_manifest(HEIGHT, self.anchor, nonce="31" * 32)
        self.domain = manifest["chain_id"]
        self.results["manifest"] = manifest
        self.naza_payload = None
        if self.options.naza_python:
            report_path = Path(self.options.report)
            manifest_path = report_path.with_name(report_path.stem + "-manifest.json")
            bundle_path = report_path.with_name(report_path.stem + "-naza")
            manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
            process = subprocess.run([self.options.naza_python,
                                      str(Path(self.options.project_root) / "naza_attest.py"), "demo",
                                      "--manifest", str(manifest_path), "--output-dir", str(bundle_path)],
                                     check=True, capture_output=True, text=True, timeout=120)
            crypto_report = json.loads((bundle_path / "report.json").read_text())
            assert_equal(crypto_report["success"], True)
            certificate_hash = hashlib.sha256((bundle_path / "certificate.json").read_bytes()).digest()
            self.naza_payload = b"NZAR" + certificate_hash
            self.results["naza"] = {"public_bundle": str(bundle_path), "certificate_sha256": certificate_hash.hex(),
                                    "crypto_report": crypto_report, "source_provenance": "SIMULATED",
                                    "physical_claim_verified": False}

        self.split_args = self.common + [f"-labsplitheight={HEIGHT}", f"-labsplitanchor={self.anchor}", f"-labsplitchainid={self.domain}"]
        self.wrong_args = self.common + [f"-labsplitheight={HEIGHT}", f"-labsplitanchor={'11' * 32}", f"-labsplitchainid={self.domain}"]
        self.nodes[1].extra_args = self.split_args
        self.nodes[2].extra_args = self.wrong_args
        self.start_node(1)
        self.start_node(2)
        for height in range(1, HEIGHT - 1):
            raw = self.nodes[0].getblock(self.nodes[0].getblockhash(height), 0)
            assert_equal(self.nodes[1].submitblock(raw), None)
            assert_equal(self.nodes[2].submitblock(raw), None)
        self.results["activation"] = {"height": HEIGHT, "anchor": self.anchor, "chain_id": self.domain}
        self.results["baseline_binary"] = str(Path(self.options.baseline_bitcoind).resolve())

    def shutdown(self):
        # This lab stops its owned nodes even if an assertion fails.
        try:
            self.stop_nodes()
            self.results["cleanup"] = {"all_owned_nodes_stopped": all(not node.running for node in self.nodes)}
        except Exception as exc:
            self.results["success"] = False
            self.results["cleanup"] = {"error": str(exc), "all_owned_nodes_stopped": False}
            for node in self.nodes:
                if node.process is not None and node.process.poll() is None:
                    node.process.kill()
                    node.process.wait(timeout=10)
                    node.running = False
        Path(self.options.report).write_text(json.dumps(self.results, indent=2) + "\n")
        return super().shutdown()

    def run_test(self):
        base, split, wrong = self.nodes
        self.log.info("Check inherited history and pre-activation mempool eligibility")
        assert_equal(split.getblockcount(), HEIGHT - 2)
        assert_equal(split.getbestblockhash(), base.getblockhash(HEIGHT - 2))
        self.results["shared_prefix"] = {"height": HEIGHT - 2, "hash": split.getbestblockhash()}
        first_coinbase = base.getblock(base.getblockhash(1), 2)["tx"][0]["txid"]
        old_tx = self.base_wallet.create_self_transfer(utxo_to_spend=self.base_wallet.get_utxo(txid=first_coinbase, vout=0))["tx"]
        old_hex = old_tx.serialize().hex()
        outpoint = old_tx.vin[0].prevout
        prior_coin = base.gettxout(f"{outpoint.hash:064x}", outpoint.n)
        inherited_coin = split.gettxout(f"{outpoint.hash:064x}", outpoint.n)
        assert_equal(prior_coin["value"], inherited_coin["value"])
        assert_equal(prior_coin["scriptPubKey"], inherited_coin["scriptPubKey"])
        self.results["inherited_utxo"] = {"txid": f"{outpoint.hash:064x}", "vout": outpoint.n, "value_btc": str(inherited_coin["value"]), "script": inherited_coin["scriptPubKey"]["hex"]}
        assert_equal(split.testmempoolaccept([old_hex])[0]["allowed"], True)
        injected = CTransaction(old_tx)
        injected.split_domain = int(self.domain, 16)
        assert_equal(split.testmempoolaccept([injected.serialize().hex()])[0]["reject-reason"], "bad-labsplit-domain")
        split.sendrawtransaction(old_hex)
        self.record("historical_prefix_and_inherited_utxo")
        self.record("preactivation_tagged_transaction_rejected")

        anchor_raw = base.getblock(self.anchor, 0)
        assert_equal(split.submitblock(anchor_raw), None)
        assert_equal(wrong.submitblock(anchor_raw), None)
        assert_equal(split.getblockcount(), HEIGHT - 1)
        assert_equal(split.getrawmempool(), [])
        assert_equal(split.testmempoolaccept([old_hex])[0]["reject-reason"], "bad-labsplit-domain")
        injection_result = split.testmempoolaccept([injected.serialize().hex()])[0]
        assert_equal(injection_result["allowed"], False)
        assert "script" in injection_result["reject-reason"], injection_result
        self.record("activation_clears_old_mempool")
        self.record("postactivation_untagged_rejected")
        self.record("bitcoin_signature_domain_injection_rejected")
        assert_raises_rpc_error(-1, "getblocktemplate is unsupported", split.getblocktemplate, {"rules": ["segwit"]})
        self.record("external_template_refused")

        split.createwallet("split_raw")
        wallet = split.get_wallet_rpc("split_raw")
        destinations = [wallet.getnewaddress("", "bech32"), wallet.getnewaddress("", "bech32m")]
        fork_tx = CTransaction(old_tx)
        fork_tx.split_domain = int(self.domain, 16)
        original_value = fork_tx.vout[0].nValue
        fork_tx.vout = [CTxOut(10 * COIN, address_to_scriptpubkey(destinations[0])), CTxOut(original_value - 10 * COIN, address_to_scriptpubkey(destinations[1]))]
        if self.naza_payload is not None:
            fork_tx.vout.append(CTxOut(0, CScript([OP_RETURN, self.naza_payload])))
        self.base_wallet.sign_tx(fork_tx, fixed_length=False)
        fork_hex = fork_tx.serialize().hex()
        assert_equal(split.testmempoolaccept([fork_hex])[0]["allowed"], True)
        assert_raises_rpc_error(-22, "TX decode failed", base.decoderawtransaction, fork_hex)
        self.record("original_bitcoin_parser_rejects_fork_envelope")
        stripped = CTransaction(fork_tx)
        stripped.split_domain = 0
        strip_result = base.testmempoolaccept([stripped.serialize().hex()])[0]
        assert_equal(strip_result["allowed"], False)
        assert "script" in strip_result["reject-reason"], strip_result
        self.record("fork_signature_stripping_rejected")
        fork_txid = split.sendrawtransaction(fork_hex)
        fork_hash = self.generatetodescriptor(split, 1, self.base_wallet.get_descriptor(), sync_fun=self.no_op)[0]
        decoded_coinbase = split.getblock(fork_hash, 2)["tx"][0]
        assert_equal(decoded_coinbase["split_domain"], self.domain)
        assert_equal(split.getrawtransaction(fork_txid, True, fork_hash)["confirmations"], 1)
        self.results["first_fork_block"] = fork_hash
        self.results["inherited_coin_spend"] = fork_txid
        self.record("native_fork_coinbase_and_inherited_spend")
        if self.naza_payload is not None:
            observed_tx = split.getrawtransaction(fork_txid, True, fork_hash)
            expected_script = CScript([OP_RETURN, self.naza_payload]).hex()
            assert_equal(sum(out["value"] == 0 and out["scriptPubKey"]["hex"] == expected_script for out in observed_tx["vout"]), 1)
            assert_equal(observed_tx["in_active_chain"], True)
            proof = split.gettxoutproof([fork_txid], fork_hash)
            assert_equal(split.verifytxoutproof(proof), [fork_txid])
            receipt = {"schema": "bitcoin-innovation-lab/naza-fork-anchor/v1", "chain_id": self.domain,
                       "certificate_sha256": self.results["naza"]["certificate_sha256"],
                       "txid": fork_txid, "blockhash": fork_hash, "height": HEIGHT,
                       "script_pubkey": expected_script, "txoutproof": proof,
                       "active_chain_verified": True, "physical_claim_verified": False}
            receipt_path = Path(self.options.report).with_name(Path(self.options.report).stem + "-naza-receipt.json")
            receipt_path.write_text(json.dumps(receipt, indent=2) + "\n")
            self.results["naza"]["anchor_receipt"] = str(receipt_path)
            self.record("naza_hybrid_certificate_commitment_and_merkle_proof")


        self.log.info("Exercise raw wallet funding and signing for SegWit v0 and Taproot")
        signed_txids = []
        for index, mode in enumerate(["segwit_v0", "taproot_keypath"]):
            amount = 9 if index == 0 else 30
            raw = wallet.createrawtransaction([{"txid": fork_txid, "vout": index}], {wallet.getnewaddress(): amount})
            unsigned = tx_from_hex(raw)
            unsigned.split_domain = int(self.domain, 16)
            funded = wallet.fundrawtransaction(unsigned.serialize().hex(), {"add_inputs": False, "fee_rate": 1})
            assert_equal(split.decoderawtransaction(funded["hex"])["split_domain"], self.domain)
            converted = split.converttopsbt(funded["hex"])
            assert_equal(split.decodepsbt(converted)["lab_split"]["chain_id"], self.domain)
            signed = wallet.signrawtransactionwithwallet(funded["hex"])
            assert_equal(signed["complete"], True)
            assert_equal(split.testmempoolaccept([signed["hex"]])[0]["allowed"], True)
            signed_txids.append(split.sendrawtransaction(signed["hex"]))
            self.record(f"native_raw_wallet_{mode}")
        self.record("psbt_domain_conversion_preserves_context")
        last_hash = self.generatetodescriptor(split, 1, self.base_wallet.get_descriptor(), sync_fun=self.no_op)[0]
        self.results["wallet_spends"] = signed_txids
        self.results["final_block_before_reorg"] = last_hash

        # The competing original branch is valid Bitcoin history but fails the pinned anchor.
        base.invalidateblock(self.anchor)
        alternate = self.generatetodescriptor(base, 2, "raw(51)", sync_fun=self.no_op)
        assert alternate[0] != self.anchor
        assert split.submitblock(base.getblock(alternate[0], 0)) in (None, "inconclusive")
        assert_equal(split.getblockheader(alternate[0])["height"], HEIGHT - 1)
        assert_equal(split.submitblock(base.getblock(alternate[1], 0)), "bad-labsplit-anchor")
        self.results["rejected_competing_parent"] = alternate[0]
        self.record("wrong_ancestor_branch_rejected")
        try:
            self.generatetodescriptor(wrong, 1, self.base_wallet.get_descriptor(), sync_fun=self.no_op)
        except JSONRPCException as exc:
            assert "bad-labsplit-anchor" in exc.error["message"], exc.error
        else:
            raise AssertionError("Wrong-anchor node mined an activation block")
        self.record("wrong_anchor_configuration_cannot_activate")

        split.invalidateblock(fork_hash)
        assert_equal(split.getblockcount(), HEIGHT - 1)
        split.invalidateblock(self.anchor)
        # Alternate pre-activation block may be selected; its next block is pinned out.
        if split.getblockcount() == HEIGHT - 1:
            split.invalidateblock(alternate[0])
        assert_equal(split.getblockcount(), HEIGHT - 2)
        assert_equal(split.getrawmempool(), [])
        assert_equal(split.testmempoolaccept([fork_hex])[0]["reject-reason"], "bad-labsplit-domain")
        assert_equal(split.testmempoolaccept([old_hex])[0]["allowed"], True)
        split.reconsiderblock(self.anchor)
        split.reconsiderblock(fork_hash)
        assert_equal(split.getbestblockhash(), last_hash)
        self.record("reorg_across_activation_revalidates_mempool")

        self.restart_node(1, extra_args=self.split_args + ["-reindex-chainstate"])
        self.wait_until(lambda: self.nodes[1].getbestblockhash() == last_hash)
        self.record("reindex_chainstate_preserves_valid_split")
        self.stop_node(1)
        changed = [arg if not arg.startswith("-labsplitchainid=") else "-labsplitchainid=" + "22" * 32 for arg in self.split_args]
        self.nodes[1].assert_start_raises_init_error(extra_args=changed, expected_msg="Lab split context differs", match=ErrorMatch.PARTIAL_REGEX)
        self.nodes[1].assert_start_raises_init_error(extra_args=self.common, expected_msg="Lab split context differs", match=ErrorMatch.PARTIAL_REGEX)
        self.nodes[1].assert_start_raises_init_error(extra_args=self.common + [f"-labsplitheight={HEIGHT}"], expected_msg="requires height, anchor, and chain ID together", match=ErrorMatch.PARTIAL_REGEX)
        self.start_node(1, extra_args=self.split_args)
        self.record("startup_tuple_changes_and_partial_config_rejected")
        if self.naza_payload is not None:
            assert_equal(self.nodes[1].verifytxoutproof(proof), [fork_txid])
            self.record("naza_anchor_verified_after_reorg_and_reindex")

        self.results["success"] = True
        self.results["final_height"] = self.nodes[1].getblockcount()
        self.results["final_tip"] = self.nodes[1].getbestblockhash()
        self.results["limitations"] = ["Private regtest only; no Bitcoin mainnet history imported", "No external pool/IPC or standard-tool private PSBT interoperability", "No universal semantic replay guarantee for inherited signature-free scripts"]
        self.record("all_assertions_passed")


if __name__ == "__main__":
    LabSplitTest(__file__).main()
