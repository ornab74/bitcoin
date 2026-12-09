#!/usr/bin/env python3
"""Deterministic manifests for the private regtest history-split laboratory.

A manifest names an activation height and parent anchor; its integrity does
not prove that the anchor exists or that parent history was validated. No
public-chain configuration or activation is performed by this module.

Manifest digest: SHA256(b"bitcoin-innovation-lab:history-split-manifest:v1\\0"
                       + canonical full manifest JSON).
Chain ID: BIP340-style tagged SHA256 of canonical base manifest JSON excluding
chain_id, with tag BitcoinInnovationLab/HistorySplit/ChainID/v1.

Python 3.10+; standard library only.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import sys
import tempfile
from typing import Any


SCHEMA = "bitcoin-innovation-lab/history-split-manifest/v1"
NETWORK = "regtest"
PARENT_GENESIS = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
UPSTREAM_COMMIT = "f0de87f040621468b956f01f526a43a010310501"
CHAIN_ID_TAG = "BitcoinInnovationLab/HistorySplit/ChainID/v1"
SIGNATURE_TAG = "BitcoinInnovationLab/HistorySplit/Sig/v1"
DIGEST_DOMAIN = b"bitcoin-innovation-lab:history-split-manifest:v1\0"
MAX_BYTES = 16 * 1024
# The native parser reserves INT_MAX; activation needs a representable successor.
MAX_HEIGHT = 2**31 - 2
HEX32 = re.compile(r"[0-9a-f]{64}\Z")
RULES = {
    "version": 1,
    "activation": "height-and-parent-anchor",
    "transaction_wire_flag": 2,
    "domain_in_base_serialization": True,
    "signature_tag": SIGNATURE_TAG,
    "inherited_utxos": "unchanged",
    "economics": "unchanged-parent-regtest",
    "proof_of_work": "unchanged-parent-regtest",
    "naza_authority": "advisory-only",
}
BASE_FIELDS = {"schema", "network", "parent_genesis", "upstream_commit",
               "activation_height", "anchor_hash", "nonce", "rules"}


class ManifestError(ValueError):
    """Malformed or inconsistent development manifest/signature context."""


def _object(value: Any, fields: set[str], name: str) -> dict:
    if type(value) is not dict or set(value) != fields or any(type(k) is not str for k in value):
        raise ManifestError(f"{name} has missing or unknown fields")
    return value


def _hash32(value: Any, name: str, *, nonzero: bool = False) -> str:
    if type(value) is not str or HEX32.fullmatch(value) is None:
        raise ManifestError(f"{name} must be 64 lowercase hexadecimal characters")
    if nonzero and value == "0" * 64:
        raise ManifestError(f"{name} must not be zero")
    return value


def _height(value: Any) -> int:
    if type(value) is not int or not 1 <= value <= MAX_HEIGHT:
        raise ManifestError(f"activation_height must be an integer in [1, {MAX_HEIGHT}]")
    return value


def _encoded(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def tagged_hash(tag: str, payload: bytes) -> bytes:
    """BIP340-style domain separation; this helper does not sign anything."""
    if type(tag) is not str or type(payload) is not bytes:
        raise ManifestError("tagged_hash requires a string tag and bytes payload")
    tag_digest = hashlib.sha256(tag.encode("utf-8")).digest()
    return hashlib.sha256(tag_digest + tag_digest + payload).digest()


def _chain_id(base: dict) -> str:
    return tagged_hash(CHAIN_ID_TAG, _encoded(base)).hex()


def make_manifest(activation_height: int, anchor_hash: str, *, nonce: str | None = None) -> dict:
    """Name a private split; a fresh CSPRNG nonce is used unless one is supplied."""
    _height(activation_height)
    _hash32(anchor_hash, "anchor_hash", nonzero=True)
    if nonce is None:
        nonce = secrets.token_hex(32)
    _hash32(nonce, "nonce")
    base = {"schema": SCHEMA, "network": NETWORK, "parent_genesis": PARENT_GENESIS,
            "upstream_commit": UPSTREAM_COMMIT, "activation_height": activation_height,
            "anchor_hash": anchor_hash, "nonce": nonce, "rules": dict(RULES)}
    manifest = {**base, "chain_id": _chain_id(base)}
    return validate_manifest(manifest)


def validate_manifest(manifest: dict) -> dict:
    _object(manifest, BASE_FIELDS | {"chain_id"}, "manifest")
    fixed = {"schema": SCHEMA, "network": NETWORK, "parent_genesis": PARENT_GENESIS,
             "upstream_commit": UPSTREAM_COMMIT}
    for name, expected in fixed.items():
        if type(manifest[name]) is not str or manifest[name] != expected:
            raise ManifestError(f"Unexpected {name}; this manifest supports only the pinned regtest laboratory")
    _height(manifest["activation_height"])
    _hash32(manifest["anchor_hash"], "anchor_hash", nonzero=True)
    _hash32(manifest["nonce"], "nonce")
    rules = _object(manifest["rules"], set(RULES), "rules")
    for name, expected in RULES.items():
        if type(rules[name]) is not type(expected) or rules[name] != expected:
            raise ManifestError(f"Unexpected rules.{name}; rule changes need a new schema")
    supplied = _hash32(manifest["chain_id"], "chain_id", nonzero=True)
    base = {name: value for name, value in manifest.items() if name != "chain_id"}
    if not hmac.compare_digest(supplied, _chain_id(base)):
        raise ManifestError("chain_id does not match the canonical base manifest")
    if len(_encoded(manifest)) > MAX_BYTES:
        raise ManifestError("Manifest exceeds its byte limit")
    return manifest


def canonical_bytes(manifest: dict) -> bytes:
    return _encoded(validate_manifest(manifest))


def digest(manifest: dict) -> str:
    return hashlib.sha256(DIGEST_DOMAIN + canonical_bytes(manifest)).hexdigest()


def native_args(manifest: dict) -> list[str]:
    validate_manifest(manifest)
    return ["-regtest=1", "-assumevalid=0",
            f"-labsplitheight={manifest['activation_height']}",
            f"-labsplitanchor={manifest['anchor_hash']}",
            f"-labsplitchainid={manifest['chain_id']}"]


def fork_signature_digest(chain_id: str | None, sigversion: int, upstream_digest: bytes) -> bytes:
    """Match native uint256 byte order and domain-wrap each signature version.

    sigversion: 0=BASE, 1=WITNESS_V0, 2=TAPROOT, 3=TAPSCRIPT.
    The caller supplies the existing 32-byte digest in native byte order.
    None preserves it. A zero chain ID is refused rather than confused with
    the native unset-domain sentinel.
    """
    if type(sigversion) is not int or sigversion not in (0, 1, 2, 3):
        raise ManifestError("sigversion must be an integer 0, 1, 2, or 3")
    if type(upstream_digest) is not bytes or len(upstream_digest) != 32:
        raise ManifestError("upstream_digest must contain exactly 32 bytes")
    if chain_id is None:
        return upstream_digest
    _hash32(chain_id, "chain_id", nonzero=True)
    return tagged_hash(SIGNATURE_TAG, bytes.fromhex(chain_id)[::-1] + bytes([sigversion]) + upstream_digest)


def _pairs(items: list[tuple[str, Any]]) -> dict:
    result = {}
    for key, value in items:
        if key in result:
            raise ManifestError("Duplicate JSON key")
        result[key] = value
    return result


def _number_forbidden(value: str) -> None:
    raise ManifestError("Floating-point and non-finite JSON values are not supported")


def _parse_integer(value: str) -> int:
    if len(value.lstrip("-")) > 10:
        raise ManifestError("JSON integer is too large")
    return int(value)


def load_manifest(path: Path) -> dict:
    path = Path(path)
    if path.is_symlink():
        raise ManifestError("Refusing a symlinked manifest input")
    with path.open("rb") as handle:
        raw = handle.read(MAX_BYTES + 1)
    if not 1 <= len(raw) <= MAX_BYTES:
        raise ManifestError("Manifest is empty or exceeds its byte limit")
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs,
                           parse_float=_number_forbidden, parse_constant=_number_forbidden,
                           parse_int=_parse_integer)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ManifestError("Invalid bounded UTF-8 manifest JSON") from exc
    return validate_manifest(value)


def write_manifest(path: Path, manifest: dict) -> None:
    destination = Path(path).absolute()
    if destination.is_symlink():
        raise ManifestError("Refusing a symlinked manifest output")
    data = canonical_bytes(manifest) + b"\n"
    temporary: str | None = None
    try:
        with tempfile.NamedTemporaryFile(prefix=".split-manifest-", dir=destination.parent, delete=False) as handle:
            temporary = handle.name
            os.chmod(temporary, 0o600)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.link(temporary, destination)
    finally:
        if temporary is not None:
            Path(temporary).unlink(missing_ok=True)


def verify_manifest(manifest: dict, expected_digest: str | None = None) -> dict:
    calculated = digest(manifest)
    if expected_digest is not None:
        _hash32(expected_digest, "expected_digest")
        if not hmac.compare_digest(calculated, expected_digest):
            raise ManifestError("Manifest does not match the independently expected digest")
    return {"valid_manifest": True, "digest": calculated, "chain_id": manifest["chain_id"],
            "external_digest_verified": expected_digest is not None,
            "anchor_existence_verified": False, "history_verified": False,
            "activation_performed": False, "native_args": native_args(manifest)}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("create", help="Create a private split manifest without activating a chain")
    create.add_argument("--activation-height", "--height", type=int, required=True)
    create.add_argument("--anchor-hash", "--anchor", required=True)
    create.add_argument("--nonce")
    create.add_argument("--output", type=Path, required=True)
    check = commands.add_parser("verify", help="Verify manifest integrity and an optional external digest")
    check.add_argument("--manifest", "--input", type=Path, required=True)
    check.add_argument("--expected-digest")
    args = parser.parse_args(argv)
    try:
        if args.command == "create":
            manifest = make_manifest(args.activation_height, args.anchor_hash, nonce=args.nonce)
            write_manifest(args.output, manifest)
            result = {"created": str(args.output), **verify_manifest(manifest)}
        else:
            result = verify_manifest(load_manifest(args.manifest), args.expected_digest)
        print(json.dumps(result, indent=2))
        return 0
    except (ManifestError, OSError, ValueError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
