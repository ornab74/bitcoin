#!/usr/bin/env python3
"""Commit an experimental record to the isolated regtest chain and verify it.

This authenticates a byte commitment and local-chain inclusion. It does not
establish a physical claim, producer identity, post-quantum security, or new
consensus rules. Every on-chain operation uses the task-owned regtest wallet.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile
from typing import Any

from labctl import LabController, LabError, SENDER_WALLET
import oraclelab

ROOT = Path(__file__).resolve().parent
PREFIX = b"ORL1"
GENESIS = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
LAB_ID = "bitcoin-innovation-lab-v1"
MAX_RECEIPT_BYTES = 1024 * 1024
RECEIPT_FIELDS = {"schema", "chain", "lab_id", "genesis_hash", "record_commitment",
                  "txid", "blockhash", "blockheight", "proof_hex"}


def hex_string(value: Any, size: int | None = None) -> bool:
    return (isinstance(value, str) and len(value) % 2 == 0
            and bool(re.fullmatch(r"[0-9a-f]+", value))
            and (size is None or len(value) == size * 2))


def script_for(record: dict[str, Any]) -> str:
    digest = oraclelab.commitment(record)
    if not hex_string(digest, 32):
        raise ValueError("Record commitment must be a SHA-256 hex digest")
    data = PREFIX + bytes.fromhex(digest)
    return "6a" + bytes([len(data)]).hex() + data.hex()


def check_context(record: dict[str, Any]) -> None:
    # canonical_bytes performs the complete record-schema validation.
    oraclelab.canonical_bytes(record)
    if record["context"]["chain"] != "regtest" or record["context"]["lab_id"] != LAB_ID:
        raise ValueError("Record context is not this private regtest experiment")


def check_receipt(receipt: Any) -> dict[str, Any]:
    if not isinstance(receipt, dict) or set(receipt) != RECEIPT_FIELDS:
        raise ValueError("Unexpected anchor receipt schema")
    if receipt["schema"] != "bitcoin-innovation-lab/anchor-v1":
        raise ValueError("Unsupported anchor receipt version")
    if receipt["chain"] != "regtest" or receipt["lab_id"] != LAB_ID or receipt["genesis_hash"] != GENESIS:
        raise ValueError("Anchor receipt belongs to a different context")
    for name in ("txid", "blockhash", "record_commitment"):
        if not hex_string(receipt[name], 32):
            raise ValueError(f"Invalid receipt {name}")
    if type(receipt["blockheight"]) is not int or not 1 <= receipt["blockheight"] <= 2147483647:
        raise ValueError("Invalid anchor height")
    proof = receipt["proof_hex"]
    if not hex_string(proof) or not 80 <= len(proof) // 2 <= 262144:
        raise ValueError("Invalid or oversized Merkle proof")
    header_digest = hashlib.sha256(hashlib.sha256(bytes.fromhex(proof[:160])).digest()).digest()[::-1].hex()
    if header_digest != receipt["blockhash"]:
        raise ValueError("Proof header does not match the claimed block")
    return receipt


def no_duplicate_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate receipt field")
        result[key] = value
    return result


def read_receipt(path: Path) -> dict[str, Any]:
    if path.stat().st_size > MAX_RECEIPT_BYTES:
        raise ValueError("Receipt exceeds size limit")
    data = path.read_bytes()
    if len(data) > MAX_RECEIPT_BYTES:
        raise ValueError("Receipt exceeds size limit")
    return check_receipt(json.loads(data, object_pairs_hook=no_duplicate_pairs))


def write_new(path: Path, data: dict[str, Any]) -> None:
    """Atomic publication, refusing replacement of any existing path."""
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = (json.dumps(data, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
    descriptor, temporary = tempfile.mkstemp(prefix=".anchor-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "wb") as out:
            out.write(payload)
            out.flush()
            os.fsync(out.fileno())
        os.link(temporary, path)
    finally:
        os.unlink(temporary)


def require_lab(lab: LabController) -> None:
    lab._assert_prepared()
    lab._require_isolated()
    if lab._rpc("getblockhash", "0") != GENESIS:
        raise LabError("Unexpected regtest genesis")


def verify_anchor(lab: LabController, record: dict[str, Any], receipt: dict[str, Any]) -> dict[str, Any]:
    check_context(record)
    check_receipt(receipt)
    if oraclelab.commitment(record) != receipt["record_commitment"]:
        raise ValueError("Record does not match the anchored commitment")
    require_lab(lab)
    # Core's proof RPC rejects a proof whose block is not in the best chain.
    if lab._rpc("verifytxoutproof", receipt["proof_hex"]) != [receipt["txid"]]:
        raise ValueError("Merkle inclusion proof does not commit to the specified transaction")
    header = lab._rpc("getblockheader", receipt["blockhash"])
    if (not isinstance(header, dict) or type(header.get("confirmations")) is not int
            or header["confirmations"] < 1 or header.get("height") != receipt["blockheight"]
            or header.get("hash") != receipt["blockhash"]):
        raise ValueError("Anchor block is not confirmed at the claimed height")
    if lab._rpc("getblockhash", str(receipt["blockheight"])) != receipt["blockhash"]:
        raise ValueError("Anchor is no longer on the current active chain")
    transaction = lab._rpc("getrawtransaction", receipt["txid"], "true", receipt["blockhash"])
    if (not isinstance(transaction, dict) or transaction.get("txid") != receipt["txid"]
            or transaction.get("blockhash") != receipt["blockhash"]
            or transaction.get("in_active_chain") is not True
            or not isinstance(transaction.get("vout"), list)):
        raise ValueError("Unexpected or inactive transaction at the anchor block")
    expected_script = script_for(record)
    matches = [output for output in transaction["vout"] if isinstance(output, dict)
               and isinstance(output.get("scriptPubKey"), dict)
               and output["scriptPubKey"].get("hex") == expected_script
               and output.get("value") == 0]
    if len(matches) != 1:
        raise ValueError("Transaction does not contain exactly one expected record commitment")
    return {"commitment_verified": True, "active_chain_inclusion_verified": True,
            "chain": "regtest", "record_commitment": receipt["record_commitment"],
            "txid": receipt["txid"], "blockhash": receipt["blockhash"],
            "blockheight": receipt["blockheight"], "confirmations": header["confirmations"],
            "physical_claim_verified": False,
            "branch_provenance": {name: branch["provenance"]
                                  for name, branch in record["branches"].items()}}


def anchor(lab: LabController, record: dict[str, Any]) -> dict[str, Any]:
    check_context(record)
    require_lab(lab)
    lab._ensure_wallet(SENDER_WALLET)
    address = lab._mutate("getnewaddress", "experiment-miner", "bech32", wallet=SENDER_WALLET)
    # Explicit demo funding using freshly generated test coins; never imports keys.
    lab._mutate("generatetoaddress", "101", address)
    payload_hex = (PREFIX + bytes.fromhex(oraclelab.commitment(record))).hex()
    funded = lab._mutate("walletcreatefundedpsbt", "[]",
                         json.dumps([{"data": payload_hex}]), "0",
                         json.dumps({"add_inputs": True, "fee_rate": 1}), wallet=SENDER_WALLET)
    if not isinstance(funded, dict) or not isinstance(funded.get("psbt"), str):
        raise LabError("Node did not return a funded PSBT")
    signed = lab._mutate("walletprocesspsbt", funded["psbt"], wallet=SENDER_WALLET)
    if not isinstance(signed, dict) or signed.get("complete") is not True:
        raise LabError("Project wallet did not complete the PSBT")
    final = lab._rpc("finalizepsbt", signed["psbt"])
    if not isinstance(final, dict) or final.get("complete") is not True or not hex_string(final.get("hex")):
        raise LabError("Node did not return a complete serialized transaction")
    txid = lab._mutate("sendrawtransaction", final["hex"])
    if not hex_string(txid, 32):
        raise LabError("Node returned an invalid transaction identifier")
    blocks = lab._mutate("generatetoaddress", "1", address)
    if not isinstance(blocks, list) or len(blocks) != 1 or not hex_string(blocks[0], 32):
        raise LabError("Expected exactly one mined confirmation block")
    blockhash = blocks[0]
    header = lab._rpc("getblockheader", blockhash)
    proof = lab._rpc("gettxoutproof", json.dumps([txid]), blockhash)
    receipt = {"schema": "bitcoin-innovation-lab/anchor-v1", "chain": "regtest",
               "lab_id": LAB_ID, "genesis_hash": GENESIS,
               "record_commitment": oraclelab.commitment(record), "txid": txid,
               "blockhash": blockhash, "blockheight": header["height"], "proof_hex": proof}
    verify_anchor(lab, record, receipt)
    return receipt


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bitcoin-cli", default="bitcoin-cli")
    sub = parser.add_subparsers(dest="command", required=True)
    create = sub.add_parser("anchor", help="Mine test coins and commit an experiment record")
    create.add_argument("--record", type=Path, required=True)
    create.add_argument("--receipt", type=Path, required=True)
    check = sub.add_parser("verify", help="Verify record bytes and active-chain inclusion")
    check.add_argument("--record", type=Path, required=True)
    check.add_argument("--receipt", type=Path, required=True)
    args = parser.parse_args()
    try:
        record = oraclelab.load_record(args.record)
        lab = LabController(ROOT, bitcoin_cli=args.bitcoin_cli)
        if args.command == "anchor":
            if args.receipt.exists() or args.receipt.is_symlink():
                raise ValueError("Receipt already exists; choose a new filename")
            receipt = anchor(lab, record)
            write_new(args.receipt, receipt)
            result = {"anchored": True, "receipt": str(args.receipt), **receipt}
        else:
            result = verify_anchor(lab, record, read_receipt(args.receipt))
        print(json.dumps(result, indent=2))
        return 0
    except (LabError, ValueError, OSError, KeyError, TypeError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
