#!/usr/bin/env python3
"""Read-only intent inspection for the private LPSBT laboratory profile.

This tool does not sign, finalize, broadcast, execute scripts, or authenticate
chain state. It independently parses bounded v0/v2 transaction data and binds
the result to an externally expected split-manifest digest. Ordinary Bitcoin
PSBTs are deliberately refused. Other signing metadata is shape-checked where
implemented and otherwise identified as opaque; this is not a full PSBT or
consensus validator.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import hmac
import json
import os
from pathlib import Path
import sys
import tempfile
from typing import Any

import split_manifest


SCHEMA = "bitcoin-innovation-lab/lpsbt-intent-review/v1"
MAGIC = b"lpsb\xff"
IDENTIFIER = b"BitcoinInnovationLab"
CONTEXT_KEY = b"\xfc\x14" + IDENTIFIER + b"\x01"
MAX_BYTES = 8 * 1024 * 1024
MAX_VALUE_BYTES = 4 * 1024 * 1024
MAX_KEY_BYTES = 10_000
MAX_SCRIPT_BYTES = 10_000
MAX_IO = 4096
MAX_MAP_ENTRIES = 4096
MAX_TOTAL_ENTRIES = 20_000
MAX_WITNESS_ITEMS = 10_000
MAX_MONEY = 21_000_000 * 100_000_000
LOCKTIME_THRESHOLD = 500_000_000
UINT32_MAX = 2**32 - 1
SUBJECT_DOMAIN = b"BitcoinInnovationLab/LPSBT/ReviewSubject/v1\0"
INTENT_DOMAIN = b"BitcoinInnovationLab/LPSBT/UnsignedIntent/v1\0"


class ReviewError(ValueError):
    """Bounded format, trust-context, or transaction-consistency failure."""


class Reader:
    def __init__(self, data: bytes):
        self.data = data
        self.offset = 0

    def take(self, length: int) -> bytes:
        if type(length) is not int or length < 0 or length > len(self.data) - self.offset:
            raise ReviewError("Truncated or invalid declared length")
        start = self.offset
        self.offset += length
        return self.data[start:self.offset]

    def uint(self, length: int) -> int:
        return int.from_bytes(self.take(length), "little")

    def compact(self, maximum: int = 2**64 - 1) -> int:
        first = self.uint(1)
        if first < 253:
            value = first
        else:
            length = {253: 2, 254: 4, 255: 8}[first]
            value = self.uint(length)
            if value < {253: 253, 254: 65536, 255: 2**32}[first]:
                raise ReviewError("Noncanonical CompactSize")
        if value > maximum:
            raise ReviewError("Declared count or length exceeds the inspection limit")
        return value

    def vector(self, maximum: int) -> bytes:
        return self.take(self.compact(maximum))

    def finish(self) -> None:
        if self.offset != len(self.data):
            raise ReviewError("Trailing bytes are not permitted")


def compact(value: int) -> bytes:
    if type(value) is not int or not 0 <= value <= 2**64 - 1:
        raise ReviewError("Invalid CompactSize value")
    if value < 253:
        return bytes([value])
    if value <= 65535:
        return b"\xfd" + value.to_bytes(2, "little")
    if value <= UINT32_MAX:
        return b"\xfe" + value.to_bytes(4, "little")
    return b"\xff" + value.to_bytes(8, "little")


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _txid(data: bytes) -> str:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()[::-1].hex()


def _canonical(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def _money(raw: bytes) -> int:
    if len(raw) != 8:
        raise ReviewError("Amount must be exactly eight bytes")
    value = int.from_bytes(raw, "little", signed=True)
    if not 0 <= value <= MAX_MONEY:
        raise ReviewError("Amount is outside the inherited money range")
    return value


def _sum_money(values) -> int:
    total = sum(values)
    if not 0 <= total <= MAX_MONEY:
        raise ReviewError("Aggregate amount is outside the inherited money range")
    return total


def _u32(data: bytes) -> int:
    if len(data) != 4:
        raise ReviewError("Field must contain exactly four bytes")
    return int.from_bytes(data, "little")


def _count(data: bytes) -> int:
    reader = Reader(data)
    value = reader.compact(MAX_IO)
    reader.finish()
    return value


def _key_type(key: bytes) -> tuple[int, bytes]:
    reader = Reader(key)
    kind = reader.compact()
    return kind, reader.take(len(key) - reader.offset)


def _proprietary(keydata: bytes) -> tuple[bytes, int, bytes]:
    reader = Reader(keydata)
    identifier = reader.vector(MAX_KEY_BYTES)
    subtype = reader.compact()
    return identifier, subtype, reader.take(len(keydata) - reader.offset)


def _map(reader: Reader, budget: list[int], scope: str) -> dict[bytes, bytes]:
    fields: dict[bytes, bytes] = {}
    while True:
        length = reader.compact(MAX_KEY_BYTES)
        if length == 0:
            return fields
        key = reader.take(length)
        _key_type(key)
        if key in fields:
            raise ReviewError(f"Duplicate key in {scope}")
        budget[0] += 1
        if len(fields) >= MAX_MAP_ENTRIES or budget[0] > MAX_TOTAL_ENTRIES:
            raise ReviewError("Too many map entries")
        value = reader.vector(MAX_VALUE_BYTES)
        fields[key] = value


def _witness(data: bytes) -> None:
    reader = Reader(data)
    for _ in range(reader.compact(MAX_WITNESS_ITEMS)):
        reader.vector(MAX_VALUE_BYTES)
    reader.finish()


def _pubkey_shape(value: bytes) -> bool:
    return ((len(value) == 33 and value[0] in (2, 3))
            or (len(value) == 65 and value[0] == 4))


def _der_shape(signature: bytes) -> None:
    if not 9 <= len(signature) <= 73 or signature[0] != 0x30 or signature[1] != len(signature) - 3:
        raise ReviewError("Malformed DER signature metadata")
    if signature[2] != 2:
        raise ReviewError("Malformed DER R metadata")
    rlen = signature[3]
    if rlen == 0 or 5 + rlen >= len(signature):
        raise ReviewError("Malformed DER R length")
    if signature[4] & 0x80 or (rlen > 1 and signature[4] == 0 and not signature[5] & 0x80):
        raise ReviewError("Noncanonical DER R metadata")
    if signature[4 + rlen] != 2:
        raise ReviewError("Malformed DER S metadata")
    slen = signature[5 + rlen]
    if slen == 0 or rlen + slen + 7 != len(signature):
        raise ReviewError("Malformed DER S length")
    if signature[6 + rlen] & 0x80 or (slen > 1 and signature[6 + rlen] == 0 and not signature[7 + rlen] & 0x80):
        raise ReviewError("Noncanonical DER S metadata")
    if signature[-1] not in (1, 2, 3, 0x81, 0x82, 0x83):
        raise ReviewError("Unsupported ECDSA sighash byte in metadata")


def _tap_sig_shape(value: bytes) -> None:
    if len(value) not in (64, 65) or (len(value) == 65 and value[-1] not in (1, 2, 3, 0x81, 0x82, 0x83)):
        raise ReviewError("Malformed Taproot signature metadata")


def _derivation(value: bytes, *, taproot: bool = False) -> None:
    reader = Reader(value)
    if taproot:
        reader.take(32 * reader.compact(MAX_IO))
    remaining = len(value) - reader.offset
    if remaining < 4 or remaining % 4:
        raise ReviewError("Malformed key-origin metadata")


def _field_shapes(fields: dict[bytes, bytes], scope: str) -> list[dict]:
    """Validate interpreted shapes and identify all remaining opaque fields."""
    opaque = []
    singleton = {
        "global": {0, 2, 3, 4, 5, 6, 0xFB},
        "input": {0, 1, 3, 4, 5, 7, 8, 0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x17, 0x18},
        "output": {0, 1, 3, 4, 5, 6},
    }[scope]
    for key, value in fields.items():
        kind, data = _key_type(key)
        if kind in singleton and data:
            raise ReviewError(f"Unexpected key data in {scope} field {kind}")
        understood = False
        if kind == 0xFC:
            identifier, subtype, extra = _proprietary(data)
            if identifier == IDENTIFIER:
                if scope != "global" or subtype != 1 or extra or key != CONTEXT_KEY:
                    raise ReviewError("Unsupported or misplaced reserved laboratory context key")
                understood = True
        if scope == "global":
            if kind in (2, 3, 0xFB):
                _u32(value)
                understood = True
            elif kind in (4, 5):
                _count(value)
                understood = True
            elif kind == 6:
                if len(value) != 1 or value[0] & ~7:
                    raise ReviewError("Unknown or malformed transaction-modifiable flags")
                understood = True
            elif kind == 1:
                if len(data) != 78:
                    raise ReviewError("Malformed global extended-public-key metadata")
                _derivation(value)
            elif kind == 0:
                understood = True
        elif scope == "input":
            if kind in (3, 0x0F, 0x10, 0x11, 0x12):
                _u32(value)
                understood = True
            elif kind in (0x0E, 0x17, 0x18):
                if len(value) != 32:
                    raise ReviewError("Malformed 32-byte input field")
                understood = kind == 0x0E
            elif kind in (4, 5, 7):
                if len(value) > MAX_SCRIPT_BYTES:
                    raise ReviewError("Script metadata exceeds the inspection limit")
            elif kind == 8:
                _witness(value)
            elif kind == 2:
                if not _pubkey_shape(data):
                    raise ReviewError("Malformed partial-signature public-key metadata")
                _der_shape(value)
            elif kind == 6:
                if not _pubkey_shape(data):
                    raise ReviewError("Malformed derivation public-key metadata")
                _derivation(value)
            elif kind == 0x13:
                _tap_sig_shape(value)
            elif kind == 0x14:
                if len(data) != 64:
                    raise ReviewError("Malformed Taproot script-signature key")
                _tap_sig_shape(value)
            elif kind == 0x15:
                if not 33 <= len(data) <= 33 + 32 * 128 or (len(data) - 33) % 32 or not value:
                    raise ReviewError("Malformed Taproot leaf/control-block metadata")
                if len(value) - 1 > MAX_SCRIPT_BYTES or value[-1] & 1 or (data[0] & 0xFE) != value[-1]:
                    raise ReviewError("Inconsistent Taproot leaf-version metadata")
            elif kind == 0x16:
                if len(data) != 32:
                    raise ReviewError("Malformed Taproot derivation key")
                _derivation(value, taproot=True)
            elif kind in (0x0A, 0x0B, 0x0C, 0x0D):
                expected_length = 20 if kind in (0x0A, 0x0C) else 32
                if len(data) != expected_length:
                    raise ReviewError("Malformed preimage key")
                try:
                    if kind == 0x0A:
                        calculated = hashlib.new("ripemd160", value).digest()
                    elif kind == 0x0B:
                        calculated = hashlib.sha256(value).digest()
                    elif kind == 0x0C:
                        calculated = hashlib.new("ripemd160", hashlib.sha256(value).digest()).digest()
                    else:
                        calculated = hashlib.sha256(hashlib.sha256(value).digest()).digest()
                except ValueError as exc:
                    raise ReviewError("Required preimage hash is unavailable") from exc
                if not hmac.compare_digest(calculated, data):
                    raise ReviewError("Preimage metadata does not match its hash")
            elif kind in (0, 1):
                understood = True
        else:
            if kind in (0, 1, 4):
                if len(value) > MAX_SCRIPT_BYTES:
                    raise ReviewError("Output script exceeds the inspection limit")
                understood = kind == 4
            elif kind == 2:
                if not _pubkey_shape(data):
                    raise ReviewError("Malformed output derivation key")
                _derivation(value)
            elif kind == 3:
                _money(value)
                understood = True
            elif kind == 5:
                if len(value) != 32:
                    raise ReviewError("Malformed output Taproot internal key")
            elif kind == 7:
                if len(data) != 32:
                    raise ReviewError("Malformed output Taproot derivation key")
                _derivation(value, taproot=True)
        if not understood:
            opaque.append({"type": kind, "key_sha256": _sha(key),
                           "value_bytes": len(value), "value_sha256": _sha(value)})
    return opaque


def _parse_output(reader: Reader) -> dict:
    amount = _money(reader.take(8))
    return {"amount_sats": amount, "script_pubkey": reader.vector(MAX_SCRIPT_BYTES)}


def _serialize_base(tx: dict, *, zero_sequences: bool = False) -> bytes:
    pieces = [tx["version"].to_bytes(4, "little")]
    domain = tx["domain"]
    if domain is not None:
        pieces.append(b"\x00\x02")
    pieces.append(compact(len(tx["inputs"])))
    for item in tx["inputs"]:
        script = item["script_sig"]
        pieces += [bytes.fromhex(item["txid"])[::-1], item["vout"].to_bytes(4, "little"),
                   compact(len(script)), script,
                   (0 if zero_sequences else item["sequence"]).to_bytes(4, "little")]
    pieces.append(compact(len(tx["outputs"])))
    for item in tx["outputs"]:
        script = item["script_pubkey"]
        pieces += [item["amount_sats"].to_bytes(8, "little"), compact(len(script)), script]
    if domain is not None:
        pieces.append(bytes.fromhex(domain)[::-1])
    pieces.append(tx["locktime"].to_bytes(4, "little"))
    return b"".join(pieces)


def _parse_transaction(raw: bytes, *, unsigned: bool) -> dict:
    if not raw or len(raw) > MAX_VALUE_BYTES:
        raise ReviewError("Transaction exceeds the inspection limit")
    reader = Reader(raw)
    version = reader.uint(4)
    count = reader.compact(MAX_IO)
    flags = 0
    if count == 0:
        flags = reader.uint(1)
        if flags not in (1, 2, 3):
            raise ReviewError("Invalid transaction marker or optional-data flags")
        count = reader.compact(MAX_IO)
    if unsigned and flags != 2:
        raise ReviewError("Private v0 unsigned transaction must have domain-only encoding")
    inputs = []
    for _ in range(count):
        item = {"txid": reader.take(32)[::-1].hex(), "vout": reader.uint(4),
                "script_sig": reader.vector(MAX_SCRIPT_BYTES), "sequence": reader.uint(4)}
        if unsigned and item["script_sig"]:
            raise ReviewError("Unsigned transaction has a scriptSig")
        inputs.append(item)
    outputs = [_parse_output(reader) for _ in range(reader.compact(MAX_IO))]
    _sum_money(item["amount_sats"] for item in outputs)
    if flags & 1:
        witness_present = False
        for _ in inputs:
            stack_count = reader.compact(MAX_WITNESS_ITEMS)
            witness_present |= stack_count > 0
            for _ in range(stack_count):
                reader.vector(MAX_VALUE_BYTES)
        if not witness_present:
            raise ReviewError("Superfluous witness encoding")
    domain = reader.take(32)[::-1].hex() if flags & 2 else None
    if domain == "00" * 32:
        raise ReviewError("Zero transaction domain")
    locktime = reader.uint(4)
    reader.finish()
    return {"version": version, "locktime": locktime, "domain": domain,
            "inputs": inputs, "outputs": outputs}


def _context(raw: bytes, manifest: dict) -> dict:
    if len(raw) != 69 or raw[0] != 1:
        raise ReviewError("Unsupported private context version or length")
    value = {"profile_version": 1, "activation_height": _u32(raw[1:5]),
             "anchor_hash": raw[5:37][::-1].hex(), "chain_id": raw[37:69][::-1].hex()}
    for name in ("activation_height", "anchor_hash", "chain_id"):
        if value[name] != manifest[name]:
            raise ReviewError(f"Private context {name} does not match the trusted manifest")
    return value


def _locktime(inputs: list[dict[bytes, bytes]], fallback: int) -> int:
    height_possible = time_possible = True
    heights, times = [], []
    for fields in inputs:
        time_value = _u32(fields[b"\x11"]) if b"\x11" in fields else None
        height_value = _u32(fields[b"\x12"]) if b"\x12" in fields else None
        if time_value is not None:
            if time_value < LOCKTIME_THRESHOLD:
                raise ReviewError("Required time locktime is below its threshold")
            times.append(time_value)
        if height_value is not None:
            if not 0 < height_value < LOCKTIME_THRESHOLD:
                raise ReviewError("Required height locktime is outside its range")
            heights.append(height_value)
        if time_value is not None and height_value is None:
            height_possible = False
        if height_value is not None and time_value is None:
            time_possible = False
    if not height_possible and not time_possible:
        raise ReviewError("Incompatible required locktime types")
    if height_possible and heights:
        return max(heights)
    if time_possible and times:
        return max(times)
    return fallback


def _script_type(script: bytes) -> str:
    if len(script) == 25 and script[:3] == b"\x76\xa9\x14" and script[-2:] == b"\x88\xac":
        return "p2pkh"
    if len(script) == 23 and script[:2] == b"\xa9\x14" and script[-1:] == b"\x87":
        return "p2sh"
    if len(script) == 22 and script[:2] == b"\x00\x14":
        return "p2wpkh"
    if len(script) == 34 and script[:2] == b"\x00\x20":
        return "p2wsh"
    if len(script) == 34 and script[:2] == b"\x51\x20":
        return "p2tr"
    if script[:1] == b"\x6a":
        return "op_return"
    if script == b"\x51":
        return "op_true"
    return "unclassified"


def _output_report(item: dict) -> dict:
    amount = item["amount_sats"]
    return {"amount_sats": amount, "amount_btc": f"{amount // 100_000_000}.{amount % 100_000_000:08d}",
            "script_pubkey_hex": item["script_pubkey"].hex(),
            "script_type_hint": _script_type(item["script_pubkey"])}


def review_binary(raw: bytes, manifest: dict, *, expected_manifest_digest: str) -> dict:
    """Inspect exact binary bytes against separately selected manifest trust.

    The digest argument is mandatory. Its source must be trusted independently;
    this function cannot establish how a caller chose it. A successful result is
    an intent/context review, not authorization or consensus validation.
    """
    if type(raw) is not bytes or not 5 <= len(raw) <= MAX_BYTES:
        raise ReviewError("Private PSBT must be bounded nonempty bytes")
    if type(expected_manifest_digest) is not str or not split_manifest.HEX32.fullmatch(expected_manifest_digest):
        raise ReviewError("An externally expected manifest digest is required")
    try:
        split_manifest.verify_manifest(manifest, expected_manifest_digest)
    except (split_manifest.ManifestError, TypeError, KeyError) as exc:
        raise ReviewError(f"Manifest verification failed: {exc}") from exc
    reader = Reader(raw)
    if reader.take(5) != MAGIC:
        raise ReviewError("Only the private lpsb magic is accepted; ordinary PSBTs are not upgraded")
    budget = [0]
    global_map = _map(reader, budget, "global")
    opaque = [{"scope": "global", **entry} for entry in _field_shapes(global_map, "global")]
    if CONTEXT_KEY not in global_map:
        raise ReviewError("Private PSBT has no mandatory laboratory context")
    context = _context(global_map[CONTEXT_KEY], manifest)
    context["manifest_hash"] = expected_manifest_digest
    version = _u32(global_map[b"\xfb"]) if b"\xfb" in global_map else 0
    if version not in (0, 2):
        raise ReviewError("Only private PSBT versions zero and two are supported")
    if version == 0:
        if b"\x00" not in global_map or any(bytes([kind]) in global_map for kind in range(2, 7)):
            raise ReviewError("Version zero requires an unsigned transaction and forbids version-two globals")
        tx = _parse_transaction(global_map[b"\x00"], unsigned=True)
        if tx["domain"] != context["chain_id"]:
            raise ReviewError("Unsigned transaction domain differs from the mandatory context")
        input_count, output_count = len(tx["inputs"]), len(tx["outputs"])
    else:
        if b"\x00" in global_map or any(key not in global_map for key in (b"\x02", b"\x04", b"\x05")):
            raise ReviewError("Version two requires transaction version/counts and forbids an unsigned-transaction field")
        input_count, output_count = _count(global_map[b"\x04"]), _count(global_map[b"\x05"])
        tx = {"version": _u32(global_map[b"\x02"]), "domain": context["chain_id"],
              "inputs": [], "outputs": []}
    inputs, outputs = [], []
    for scope, count, collection in (("input", input_count, inputs), ("output", output_count, outputs)):
        for index in range(count):
            fields = _map(reader, budget, f"{scope} {index}")
            opaque += [{"scope": scope, "index": index, **entry}
                       for entry in _field_shapes(fields, scope)]
            collection.append(fields)
    reader.finish()
    if version == 0:
        if any(any(bytes([kind]) in item for kind in range(0x0E, 0x13)) for item in inputs):
            raise ReviewError("Version-two input fields occur in version zero")
        if any(b"\x03" in item or b"\x04" in item for item in outputs):
            raise ReviewError("Version-two output fields occur in version zero")
    else:
        for fields in inputs:
            if b"\x0e" not in fields or b"\x0f" not in fields:
                raise ReviewError("Version-two input is missing its outpoint")
            tx["inputs"].append({"txid": fields[b"\x0e"][::-1].hex(), "vout": _u32(fields[b"\x0f"]),
                                  "script_sig": b"", "sequence": _u32(fields[b"\x10"]) if b"\x10" in fields else UINT32_MAX})
        for fields in outputs:
            if b"\x03" not in fields or b"\x04" not in fields:
                raise ReviewError("Version-two output is missing amount or script")
            tx["outputs"].append({"amount_sats": _money(fields[b"\x03"]), "script_pubkey": fields[b"\x04"]})
        fallback = _u32(global_map[b"\x03"]) if b"\x03" in global_map else 0
        tx["locktime"] = _locktime(inputs, fallback)
    outpoints = [(item["txid"], item["vout"]) for item in tx["inputs"]]
    if len(set(outpoints)) != len(outpoints):
        raise ReviewError("Duplicate transaction inputs")
    if any(txid == "00" * 32 and index == UINT32_MAX for txid, index in outpoints):
        raise ReviewError("Coinbase inputs are outside the wallet intent profile")
    output_total = _sum_money(item["amount_sats"] for item in tx["outputs"])
    input_reports, bound_amounts = [], []
    all_bound = bool(inputs)
    signatures, finalized = 0, 0
    for index, (item, fields) in enumerate(zip(tx["inputs"], inputs)):
        bound = None
        witness_claim = None
        if b"\x00" in fields:
            previous = _parse_transaction(fields[b"\x00"], unsigned=False)
            if not previous["inputs"]:
                raise ReviewError("A supplied prior transaction has no inputs")
            if previous["domain"] not in (None, context["chain_id"]):
                raise ReviewError("A supplied prior transaction has the wrong split domain")
            if _txid(_serialize_base(previous)) != item["txid"]:
                raise ReviewError("Supplied prior transaction does not match the input txid")
            if item["vout"] >= len(previous["outputs"]):
                raise ReviewError("Supplied prior transaction has no requested output")
            bound = previous["outputs"][item["vout"]]
        if b"\x01" in fields:
            utxo_reader = Reader(fields[b"\x01"])
            witness_claim = _parse_output(utxo_reader)
            utxo_reader.finish()
        if bound is not None and witness_claim is not None and bound != witness_claim:
            raise ReviewError("Witness and non-witness UTXO data disagree")
        selected = bound if bound is not None else witness_claim
        if bound is None:
            all_bound = False
        else:
            bound_amounts.append(bound["amount_sats"])
        claimed_types = [_key_type(key)[0] for key in fields]
        signatures += sum(kind in (2, 0x13, 0x14) for kind in claimed_types)
        finalized += int(7 in claimed_types or 8 in claimed_types)
        input_reports.append({"index": index, "txid": item["txid"], "vout": item["vout"],
                              "sequence": item["sequence"],
                              "supplied_prevout": None if selected is None else _output_report(selected),
                              "value_source": "TXID_BOUND_PREVIOUS_TRANSACTION" if bound is not None else
                              ("UNVERIFIED_WITNESS_UTXO" if witness_claim is not None else "UNAVAILABLE"),
                              "unspent_status_verified": False,
                              "declared_sighash": _u32(fields[b"\x03"]) if b"\x03" in fields else None})
    bound_total = _sum_money(bound_amounts)
    fee = bound_total - output_total if all_bound else None
    if fee is not None and fee < 0:
        raise ReviewError("Outputs exceed the txid-bound supplied input amounts")
    unsigned = _serialize_base(tx)
    unique = _serialize_base(tx, zero_sequences=version == 2)
    flags = global_map.get(b"\x06", b"\x00")[0]
    intent = {"manifest_hash": expected_manifest_digest, "unsigned_base_hex": unsigned.hex()}
    report = {
        "schema": SCHEMA, "source_provenance": "IMPORTED", "context": context,
        "container": {"format": "PRIVATE_LPSBT", "psbt_version": version,
                      "byte_length": len(raw), "sha256": _sha(raw)},
        "transaction": {"unsigned_txid": _txid(unsigned), "psbt_unique_id": _txid(unique),
                        "unsigned_base_hex": unsigned.hex(), "base_bytes": len(unsigned),
                        "version": tx["version"], "locktime": tx["locktime"], "chain_id": tx["domain"],
                        "inputs": input_reports,
                        "outputs": [{"index": index, **_output_report(item)} for index, item in enumerate(tx["outputs"])]},
        "amounts": {"output_total_sats": output_total, "txid_bound_input_total_sats": bound_total,
                    "all_input_values_bound_to_txids": all_bound,
                    "fee_from_txid_bound_prevouts_sats": fee,
                    "fee_is_conditional_on_chain_and_spend_validity": True},
        "signing_metadata": {"signature_entries": signatures, "inputs_with_final_fields": finalized,
                             "v2_modifiable_flags": flags if version == 2 else None,
                             "inputs_modifiable": bool(flags & 1), "outputs_modifiable": bool(flags & 2),
                             "has_sighash_single_flag": bool(flags & 4),
                             "signatures_verified": False},
        "opaque_metadata": opaque,
        "checks": {"expected_manifest_digest_matches": True, "context_matches_manifest": True,
                   "unsigned_domain_matches_context": True, "bounded_canonical_structure_parsed": True},
        "authority": {"spending_authority": False, "consensus_authority": False,
                      "naza_required_for_spending": False},
        "not_verified": ["manifest trust origin", "anchor existence and active ancestry", "input unspent status",
                         "signatures and public-key curve membership", "script execution", "consensus or mempool acceptance",
                         "opaque metadata semantics", "recipient identity or output ownership"],
        "subject_digest": hashlib.sha256(SUBJECT_DOMAIN + bytes.fromhex(expected_manifest_digest) + raw).hexdigest(),
        "unsigned_intent_digest": hashlib.sha256(INTENT_DOMAIN + _canonical(intent)).hexdigest(),
    }
    return report


def review_base64(encoded: str | bytes, manifest: dict, *, expected_manifest_digest: str) -> dict:
    """Decode canonical single-line base64, allowing one final LF or CRLF."""
    if type(encoded) is str:
        try:
            encoded = encoded.encode("ascii")
        except UnicodeEncodeError as exc:
            raise ReviewError("Base64 must be ASCII") from exc
    if type(encoded) is not bytes or len(encoded) > 4 * ((MAX_BYTES + 2) // 3) + 2:
        raise ReviewError("Base64 input exceeds its inspection limit")
    if encoded.endswith(b"\r\n"):
        encoded = encoded[:-2]
    elif encoded.endswith(b"\n"):
        encoded = encoded[:-1]
    try:
        raw = base64.b64decode(encoded, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise ReviewError("Invalid single-line base64") from exc
    if base64.b64encode(raw) != encoded:
        raise ReviewError("Noncanonical base64 encoding")
    return review_binary(raw, manifest, expected_manifest_digest=expected_manifest_digest)


def _safe_path(path: Path) -> Path:
    result = Path(os.path.abspath(path))
    for item in [*reversed(result.parents), result]:
        if item.is_symlink():
            raise ReviewError("Symlinked input or output paths are refused")
    return result


def _read(path: Path, maximum: int) -> bytes:
    path = _safe_path(path)
    with path.open("rb") as handle:
        data = handle.read(maximum + 1)
    if not data or len(data) > maximum:
        raise ReviewError("Input file is empty or exceeds its inspection limit")
    return data


def _write(path: Path, report: dict) -> None:
    destination = _safe_path(path)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(prefix=".lpsbt-review-", dir=destination.parent, delete=False) as handle:
            temporary = Path(handle.name)
            os.chmod(temporary, 0o600)
            handle.write(_canonical(report) + b"\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.link(temporary, destination)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def human_summary(report: dict) -> str:
    tx, amounts = report["transaction"], report["amounts"]
    lines = [f"Private LPSBT v{report['container']['psbt_version']} intent inspection",
             f"Chain: {report['context']['chain_id']}",
             f"Activation height: {report['context']['activation_height']}",
             f"Unsigned transaction: {tx['unsigned_txid']}",
             f"Locktime: {tx['locktime']}; inputs: {len(tx['inputs'])}; outputs: {len(tx['outputs'])}"]
    for item in tx["outputs"]:
        lines.append(f"Output {item['index']}: {item['amount_btc']} BTC; {item['script_type_hint']}; script {item['script_pubkey_hex']}")
    fee = amounts["fee_from_txid_bound_prevouts_sats"]
    lines.append("Fee: unavailable; not every input amount is bound to a supplied previous transaction" if fee is None
                 else f"Conditional fee from txid-bound previous transactions: {fee} sats")
    lines += [f"Exact-container review subject: {report['subject_digest']}",
              "Signatures, current chain state, recipient identity, and spending authority are not established."]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--encoding", choices=("base64", "binary"), default="base64")
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--expected-manifest-digest", required=True)
    parser.add_argument("--output", type=Path, help="Write a new JSON report; existing files are refused")
    parser.add_argument("--human", action="store_true", help="Print a concise human-readable summary")
    args = parser.parse_args(argv)
    try:
        manifest = split_manifest.load_manifest(_safe_path(args.manifest))
        maximum = MAX_BYTES if args.encoding == "binary" else 4 * ((MAX_BYTES + 2) // 3) + 2
        raw = _read(args.input, maximum)
        inspector = review_binary if args.encoding == "binary" else review_base64
        report = inspector(raw, manifest, expected_manifest_digest=args.expected_manifest_digest)
        if args.output is not None:
            _write(args.output, report)
        print(human_summary(report) if args.human else json.dumps(report, sort_keys=True, indent=2))
        return 0
    except (ReviewError, split_manifest.ManifestError, OSError) as exc:
        print(f"LPSBT inspection refused: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
