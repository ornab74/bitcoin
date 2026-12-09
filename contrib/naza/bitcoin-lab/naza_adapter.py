#!/usr/bin/env python3
"""Import bounded NAZA exports as context-bound advisory evidence.

This independent adapter does not import or execute NAZA, its model, its device
collector, or its encryption code. A reviewed source revision identifies code
we inspected; it does not establish which code produced an input file. Export
hashes and an optional external digest establish byte consistency, not producer
identity, physical truth, Bitcoin validity, or spending authority.

Python 3.10+; standard library only.
"""
from __future__ import annotations

import argparse
from datetime import datetime
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import sys
import tempfile
from typing import Any


SCHEMA = "bitcoin-innovation-lab/naza-evidence-v1"
DOMAIN = b"bitcoin-innovation-lab:naza-evidence:v1\0"
REPOSITORY = "https://github.com/ornab74/naza"
REVIEWED_COMMIT = "65914e1a5f950f8a6b43811bfd54c792ce8c4cd1"
MAX_BYTES = 64 * 1024
MAX_RECORD_BYTES = 16 * 1024
MAX_INPUT_BYTES = 4096
MAX_PROMPT_BYTES = 32 * 1024
MAX_HEIGHT = 2**31 - 1
HEX = re.compile(r"[0-9a-f]{64}\Z")
TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}\Z")
INPUT_FIELDS = {"location", "road_type", "weather", "traffic", "obstacles", "sensor_notes"}
PURPOSES = {"activation-readiness", "node-health", "research"}
CONTEXT_FIELDS = {"chain_id", "manifest_hash", "activation_height", "anchor_hash",
                  "subject_digest", "observed_height", "expires_height", "purpose"}
SOURCE_FIELDS = {"source_kind", "format", "repository", "adapter_reviewed_source_commit",
                 "executed_source_commit", "model_identity", "backend", "inference_seed",
                 "producer_identity", "raw_sha256", "raw_bytes", "input_sha256",
                 "prompt_sha256", "timestamp_local", "timestamp_timezone", "provenance"}
SEMANTICS = "Unvalidated road-scanner label; no Bitcoin threat interpretation."
LIMITATIONS = [
    "Source kind is caller-declared; this adapter does not authenticate a producer.",
    "The reviewed source commit is not proof of the revision that produced this export.",
    "The original local timestamp has no timezone and is not an activation clock.",
    "An imported label is not a calibrated Bitcoin threat probability or physical measurement.",
    "This record cannot change consensus, fork choice, coin ownership, or spending authority.",
]


class AdapterError(ValueError):
    """Invalid export, evidence record, context, or independent comparison."""


def _object(value: Any, fields: set[str], name: str) -> dict:
    if type(value) is not dict or set(value) != fields or any(type(k) is not str for k in value):
        raise AdapterError(f"{name} has missing or unknown fields")
    return value


def _integer(value: Any, minimum: int, maximum: int, name: str) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise AdapterError(f"{name} must be an integer in [{minimum}, {maximum}]")
    return value


def _text(value: Any, maximum: int, name: str) -> str:
    if type(value) is not str:
        raise AdapterError(f"{name} must be a string")
    try:
        size = len(value.encode("utf-8"))
    except UnicodeEncodeError as exc:
        raise AdapterError(f"{name} is not valid Unicode text") from exc
    if not 1 <= size <= maximum or "\0" in value:
        raise AdapterError(f"{name} must contain 1..{maximum} UTF-8 bytes without NUL")
    return value


def _hash(value: Any, name: str) -> str:
    if type(value) is not str or HEX.fullmatch(value) is None:
        raise AdapterError(f"{name} must be 64 lowercase hexadecimal characters")
    return value


def _timestamp(value: Any) -> str:
    if type(value) is not str or TIMESTAMP.fullmatch(value) is None:
        raise AdapterError("timestamp must be an unzoned YYYY-MM-DD HH:MM:SS string")
    try:
        datetime.strptime(value, "%Y-%m-%d %H:%M:%S")
    except ValueError as exc:
        raise AdapterError("timestamp is not a valid local calendar date/time") from exc
    return value


def _pairs(items: list[tuple[str, Any]]) -> dict:
    result: dict = {}
    for key, value in items:
        if key in result:
            raise AdapterError("Duplicate JSON key")
        result[key] = value
    return result


def _number_forbidden(value: str) -> None:
    raise AdapterError("JSON floats and non-finite values are not allowed")


def _parse_integer(value: str) -> int:
    if len(value.lstrip("-")) > 10:
        raise AdapterError("JSON integer is too large")
    return int(value)


def _json(raw: bytes, limit: int) -> dict:
    if type(raw) is not bytes or not 1 <= len(raw) <= limit:
        raise AdapterError(f"Input must contain 1..{limit} bytes")
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs,
                           parse_float=_number_forbidden, parse_constant=_number_forbidden,
                           parse_int=_parse_integer)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise AdapterError("Invalid bounded UTF-8 JSON") from exc
    if type(value) is not dict:
        raise AdapterError("JSON root must be an object")
    return value


def _encoded(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def validate_context(context: dict) -> dict:
    _object(context, CONTEXT_FIELDS, "context")
    for name in ("chain_id", "manifest_hash", "anchor_hash", "subject_digest"):
        _hash(context[name], name)
    _integer(context["activation_height"], 1, MAX_HEIGHT, "activation_height")
    observed = _integer(context["observed_height"], 0, MAX_HEIGHT, "observed_height")
    _integer(context["expires_height"], observed, MAX_HEIGHT, "expires_height")
    if type(context["purpose"]) is not str or context["purpose"] not in PURPOSES:
        raise AdapterError("purpose is not supported")
    return context


def parse_export(raw: bytes) -> dict:
    export = _object(_json(raw, MAX_BYTES), {"input", "prompt", "result", "timestamp"}, "export")
    inputs = _object(export["input"], INPUT_FIELDS, "input")
    for name, value in inputs.items():
        _text(value, MAX_INPUT_BYTES, f"input.{name}")
    _text(export["prompt"], MAX_PROMPT_BYTES, "prompt")
    if type(export["result"]) is not str or export["result"] not in {"Low", "Medium", "High"}:
        raise AdapterError("result must be exactly Low, Medium, or High")
    _timestamp(export["timestamp"])
    return export


def build_record(raw: bytes, context: dict, *, source_kind: str = "imported") -> dict:
    """Build an advisory record; source_kind is a caller declaration, not attestation."""
    if type(source_kind) is not str or source_kind not in {"imported", "synthetic"}:
        raise AdapterError("source_kind must be imported or synthetic")
    validate_context(context)
    export = parse_export(raw)
    provenance = "IMPORTED" if source_kind == "imported" else "SIMULATED"
    record = {
        "schema": SCHEMA,
        "context": dict(context),
        "source": {
            "source_kind": source_kind,
            "format": "naza-road-scanner-json",
            "repository": REPOSITORY,
            "adapter_reviewed_source_commit": REVIEWED_COMMIT,
            "executed_source_commit": "UNKNOWN",
            "model_identity": "UNKNOWN",
            "backend": "UNKNOWN",
            "inference_seed": "UNKNOWN",
            "producer_identity": "UNKNOWN",
            "raw_sha256": hashlib.sha256(raw).hexdigest(),
            "raw_bytes": len(raw),
            "input_sha256": hashlib.sha256(_encoded(export["input"])).hexdigest(),
            "prompt_sha256": hashlib.sha256(export["prompt"].encode("utf-8")).hexdigest(),
            "timestamp_local": export["timestamp"],
            "timestamp_timezone": "UNKNOWN",
            "provenance": provenance,
        },
        "assessment": {"label": export["result"], "provenance": provenance, "semantics": SEMANTICS},
        "consensus_authority": False,
        "spending_authority": False,
        "physical_claim_verified": False,
        "limitations": list(LIMITATIONS),
    }
    return validate_record(record)


def validate_record(record: dict) -> dict:
    """Check structure/semantics only; original bytes or a trusted digest are separate."""
    _object(record, {"schema", "context", "source", "assessment", "consensus_authority",
                     "spending_authority", "physical_claim_verified", "limitations"}, "record")
    if record["schema"] != SCHEMA:
        raise AdapterError("Unknown evidence schema")
    validate_context(record["context"])
    source = _object(record["source"], SOURCE_FIELDS, "source")
    kind = source["source_kind"]
    if type(kind) is not str or kind not in {"imported", "synthetic"}:
        raise AdapterError("Invalid source_kind")
    provenance = "IMPORTED" if kind == "imported" else "SIMULATED"
    expected = {"format": "naza-road-scanner-json", "repository": REPOSITORY,
                "adapter_reviewed_source_commit": REVIEWED_COMMIT,
                "executed_source_commit": "UNKNOWN", "model_identity": "UNKNOWN",
                "backend": "UNKNOWN", "inference_seed": "UNKNOWN", "producer_identity": "UNKNOWN",
                "timestamp_timezone": "UNKNOWN", "provenance": provenance}
    for name, value in expected.items():
        if type(source[name]) is not str or source[name] != value:
            raise AdapterError(f"Unsupported or misrepresented source.{name}")
    for name in ("raw_sha256", "input_sha256", "prompt_sha256"):
        _hash(source[name], name)
    _integer(source["raw_bytes"], 1, MAX_BYTES, "raw_bytes")
    _timestamp(source["timestamp_local"])
    assessment = _object(record["assessment"], {"label", "provenance", "semantics"}, "assessment")
    if type(assessment["label"]) is not str or assessment["label"] not in {"Low", "Medium", "High"}:
        raise AdapterError("Invalid advisory label")
    if assessment["provenance"] != provenance or assessment["semantics"] != SEMANTICS:
        raise AdapterError("Advisory provenance or semantics cannot be changed")
    for name in ("consensus_authority", "spending_authority", "physical_claim_verified"):
        if record[name] is not False:
            raise AdapterError(f"{name} must remain false")
    if type(record["limitations"]) is not list or record["limitations"] != LIMITATIONS:
        raise AdapterError("Evidence limitations cannot be changed")
    if len(_encoded(record)) > MAX_RECORD_BYTES:
        raise AdapterError("Evidence record is too large")
    return record


def canonical_bytes(record: dict) -> bytes:
    return _encoded(validate_record(record))


def digest(record: dict) -> str:
    return hashlib.sha256(DOMAIN + canonical_bytes(record)).hexdigest()


def verify_record(record: dict, *, original: bytes | None = None,
                  expected_digest: str | None = None, expected_context: dict | None = None,
                  current_height: int | None = None) -> dict:
    """Report explicitly which independent comparisons were actually supplied."""
    validate_record(record)
    calculated = digest(record)
    if expected_digest is not None and not hmac.compare_digest(calculated, _hash(expected_digest, "expected_digest")):
        raise AdapterError("Record does not match the independently expected digest")
    if expected_context is not None and record["context"] != validate_context(expected_context):
        raise AdapterError("Record does not match the independently expected context")
    if original is not None:
        rebuilt = build_record(original, record["context"], source_kind=record["source"]["source_kind"])
        if not hmac.compare_digest(canonical_bytes(record), canonical_bytes(rebuilt)):
            raise AdapterError("Record does not match the exact original export bytes")
    if current_height is not None:
        height = _integer(current_height, 0, MAX_HEIGHT, "current_height")
        if not record["context"]["observed_height"] <= height <= record["context"]["expires_height"]:
            raise AdapterError("Record is outside its declared height window")
    return {"valid_structure": True, "digest": calculated,
            "original_bytes_verified": original is not None,
            "external_digest_verified": expected_digest is not None,
            "expected_context_verified": expected_context is not None,
            "height_window_verified": current_height is not None,
            "source_provenance": record["source"]["provenance"],
            "producer_authenticated": False, "physical_claim_verified": False,
            "consensus_authority": False, "spending_authority": False}


def _read(path: Path, limit: int) -> bytes:
    if path.is_symlink():
        raise AdapterError("Refusing a symlinked input path")
    with path.open("rb") as handle:
        raw = handle.read(limit + 1)
    if len(raw) > limit:
        raise AdapterError("Input file exceeds the byte limit")
    return raw


def load_record(path: Path) -> dict:
    return validate_record(_json(_read(Path(path), MAX_RECORD_BYTES), MAX_RECORD_BYTES))


def write_record(path: Path, record: dict) -> None:
    """Atomically publish a complete record without replacing an existing path."""
    destination = Path(path).absolute()
    if destination.is_symlink():
        raise AdapterError("Refusing a symlinked output path")
    data = canonical_bytes(record) + b"\n"
    temporary: str | None = None
    try:
        with tempfile.NamedTemporaryFile(prefix=".naza-record-", dir=destination.parent, delete=False) as handle:
            temporary = handle.name
            os.chmod(temporary, 0o600)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.link(temporary, destination)
    finally:
        if temporary is not None:
            Path(temporary).unlink(missing_ok=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    ingest = commands.add_parser("import", help="Wrap an explicit external or synthetic NAZA-format JSON export")
    ingest.add_argument("--input", type=Path, required=True)
    ingest.add_argument("--context", type=Path, required=True)
    ingest.add_argument("--output", type=Path, required=True)
    ingest.add_argument("--source-kind", choices=("imported", "synthetic"), default="imported")
    check = commands.add_parser("verify", help="Validate structure and optional independent comparisons")
    check.add_argument("--record", type=Path, required=True)
    check.add_argument("--original", type=Path)
    check.add_argument("--expected-digest")
    check.add_argument("--context", type=Path, help="Independently expected context")
    check.add_argument("--height", type=int)
    args = parser.parse_args(argv)
    try:
        context = (_json(_read(args.context, MAX_RECORD_BYTES), MAX_RECORD_BYTES)
                   if args.context is not None else None)
        if args.command == "import":
            record = build_record(_read(args.input, MAX_BYTES), context, source_kind=args.source_kind)
            write_record(args.output, record)
            result = {"created": str(args.output), **verify_record(record)}
        else:
            record = load_record(args.record)
            result = verify_record(record,
                                   original=_read(args.original, MAX_BYTES) if args.original is not None else None,
                                   expected_digest=args.expected_digest, expected_context=context,
                                   current_height=args.height)
        print(json.dumps(result, indent=2))
        return 0
    except (AdapterError, OSError, ValueError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
