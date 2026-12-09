#!/usr/bin/env python3
"""Experimental hybrid review certificates for NAZA advisory records.

Three of four explicitly trusted public-key pairs must sign identical bytes with
both Ed25519 and ML-DSA-65. Reviewers authenticate their review, not the original
NAZA producer or a physical claim. Certificates have no consensus/spend powers.
The SQLite ledger prevents repeat/out-of-order acceptance across normal restarts;
it cannot defeat an administrator restoring an old database or compromising keys.
"""
from __future__ import annotations

import argparse
import copy
from dataclasses import dataclass, field
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import re
import sqlite3
import tempfile
from typing import Any

import naza_adapter

SUITE = "Ed25519+ML-DSA-65-BOTH/v1"
REGISTRY_SCHEMA = "bitcoin-innovation-lab/naza-reviewer-registry/v1"
BODY_SCHEMA = "bitcoin-innovation-lab/naza-review-body/v1"
CERT_SCHEMA = "bitcoin-innovation-lab/naza-review-certificate/v1"
SIGN_DOMAIN = b"BitcoinInnovationLab/NAZA/Review/v1\0"
MLDSA_CONTEXT = b"BitcoinInnovationLab/NAZA/Review/v1"
PINNED_VERSIONS = {"cryptography": "51.0.1", "cffi": "2.1.1", "pycparser": "3.12"}
SCOPE_FIELDS = {"chain_id", "manifest_hash", "activation_height", "anchor_hash"}
DECISIONS = {"ACKNOWLEDGE", "REQUEST_REVIEW"}
HEX = re.compile(r"[0-9a-f]+\Z")
MAX_BYTES = 96 * 1024
MAX_SEQUENCE = 2**63 - 1


class EvidenceError(ValueError):
    def __init__(self, code: str, detail: str):
        self.code = code
        super().__init__(f"{code}: {detail}")


def _fail(code: str, detail: str):
    raise EvidenceError(code, detail)


def _object(value, fields, name):
    if type(value) is not dict or set(value) != set(fields):
        _fail("INVALID", f"Unexpected {name} fields")
    return value


def _integer(value, minimum, maximum, name):
    if type(value) is not int or not minimum <= value <= maximum:
        _fail("INVALID", f"Invalid {name}")
    return value


def _hex(value, size, name):
    if type(value) is not str or len(value) != size * 2 or HEX.fullmatch(value) is None:
        _fail("INVALID", f"Invalid {name} encoding or length")
    return bytes.fromhex(value)


def _canonical(value):
    try:
        raw = json.dumps(value, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (ValueError, TypeError, UnicodeError, RecursionError) as exc:
        raise EvidenceError("INVALID", "Invalid canonical JSON") from exc
    if len(raw) > MAX_BYTES:
        _fail("INVALID", "Object exceeds size limit")
    return raw


def _digest(label: bytes, value):
    return hashlib.sha256(label + b"\0" + _canonical(value)).hexdigest()


def _backend():
    try:
        for package, version in PINNED_VERSIONS.items():
            if importlib.metadata.version(package) != version:
                _fail("BACKEND_UNAVAILABLE", f"Use the pinned security environment ({package}=={version})")
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa
        return ed25519, mldsa, InvalidSignature
    except (ImportError, importlib.metadata.PackageNotFoundError) as exc:
        raise EvidenceError("BACKEND_UNAVAILABLE", "Pinned hybrid signature backend unavailable") from exc


def preflight():
    ed, ml, invalid = _backend()
    from cryptography.hazmat.backends.openssl.backend import backend
    message = b"Isolated NAZA signature self-check; no user data"
    e, p = ed.Ed25519PrivateKey.generate(), ml.MLDSA65PrivateKey.generate()
    se, sp = e.sign(message), p.sign(message, MLDSA_CONTEXT)
    e.public_key().verify(se, message)
    p.public_key().verify(sp, message, MLDSA_CONTEXT)
    checks = 0
    for public, sig, context in [(e.public_key(), se, None), (p.public_key(), sp, MLDSA_CONTEXT)]:
        try:
            if context is None:
                public.verify(sig, message + b"changed")
            else:
                public.verify(sig, message + b"changed", context)
        except invalid:
            checks += 1
        else:
            _fail("BACKEND_UNAVAILABLE", "Tamper self-check unexpectedly accepted")
    try:
        p.public_key().verify(sp, message, b"different-context")
    except invalid:
        checks += 1
    else:
        _fail("BACKEND_UNAVAILABLE", "Context self-check unexpectedly accepted")
    return {"suite": SUITE, "versions": dict(PINNED_VERSIONS),
            "openssl": backend.openssl_version_text(), "round_trip": True,
            "negative_checks": checks, "ed25519_signature_bytes": len(se),
            "mldsa65_signature_bytes": len(sp), "experimental_profile": True,
            "fips_module_certification_claimed": False}


@dataclass(repr=False)
class LabSigner:
    """Ephemeral lab signing handles. Never serialized by the demo."""
    ed_private: Any = field(repr=False)
    ml_private: Any = field(repr=False)

    def public_member(self):
        pair = {"ed25519": self.ed_private.public_key().public_bytes_raw().hex(),
                "mldsa65": self.ml_private.public_key().public_bytes_raw().hex()}
        return {"member_id": _digest(b"BitcoinInnovationLab/NAZA/Reviewer/v1", pair), **pair}


def new_lab_signer():
    ed, ml, _ = _backend()
    return LabSigner(ed.Ed25519PrivateKey.generate(), ml.MLDSA65PrivateKey.generate())


def _scope(context):
    naza_adapter.validate_context(context)
    return {name: context[name] for name in sorted(SCOPE_FIELDS)}


def make_registry(members: list[dict], context: dict, *, epoch: int = 1):
    result = {"schema": REGISTRY_SCHEMA, "suite": SUITE, "scope": _scope(context),
              "epoch": epoch, "threshold": 3, "members": sorted(copy.deepcopy(members), key=lambda m: m["member_id"]),
              "authorization_scope": "advisory-review-only"}
    return validate_registry(result)


def validate_registry(registry):
    _object(registry, {"schema", "suite", "scope", "epoch", "threshold", "members", "authorization_scope"}, "registry")
    if registry["schema"] != REGISTRY_SCHEMA or registry["suite"] != SUITE or registry["authorization_scope"] != "advisory-review-only":
        _fail("INVALID", "Unknown registry suite or authority")
    _object(registry["scope"], SCOPE_FIELDS, "registry scope")
    for name in ("chain_id", "manifest_hash", "anchor_hash"):
        _hex(registry["scope"][name], 32, name)
    _integer(registry["scope"]["activation_height"], 1, 2**31 - 1, "activation_height")
    _integer(registry["epoch"], 1, 2**31 - 1, "epoch")
    if type(registry["threshold"]) is not int or registry["threshold"] != 3:
        _fail("INVALID", "This experimental profile requires threshold three")
    if type(registry["members"]) is not list or len(registry["members"]) != 4:
        _fail("INVALID", "This experimental profile requires four configured key pairs")
    ids, edkeys, mlkeys = [], set(), set()
    for member in registry["members"]:
        _object(member, {"member_id", "ed25519", "mldsa65"}, "member")
        _hex(member["member_id"], 32, "member_id")
        _hex(member["ed25519"], 32, "Ed25519 public key")
        _hex(member["mldsa65"], 1952, "ML-DSA-65 public key")
        expected = _digest(b"BitcoinInnovationLab/NAZA/Reviewer/v1", {k: member[k] for k in ("ed25519", "mldsa65")})
        if member["member_id"] != expected:
            _fail("INVALID", "Reviewer identifier does not bind the key pair")
        ids.append(member["member_id"])
        edkeys.add(member["ed25519"])
        mlkeys.add(member["mldsa65"])
    if ids != sorted(set(ids)) or len(edkeys) != 4 or len(mlkeys) != 4:
        _fail("INVALID", "Reviewer key components must be distinct and sorted")
    _canonical(registry)
    return registry


def registry_digest(registry):
    return _digest(b"BitcoinInnovationLab/NAZA/Registry/v1", validate_registry(registry))


def make_body(record, registry, *, sequence: int, decision: str = "ACKNOWLEDGE"):
    naza_adapter.validate_record(record)
    validate_registry(registry)
    if _scope(record["context"]) != registry["scope"]:
        _fail("WRONG_CONTEXT", "Record does not belong to the configured registry scope")
    body = {"schema": BODY_SCHEMA, "suite": SUITE, "context": copy.deepcopy(record["context"]),
            "record_digest": naza_adapter.digest(record), "registry_digest": registry_digest(registry),
            "epoch": registry["epoch"], "sequence": sequence, "decision": decision,
            "provenance": record["assessment"]["provenance"],
            "consensus_authority": False, "spending_authority": False, "physical_claim_verified": False}
    return validate_body(body)


def validate_body(body):
    _object(body, {"schema", "suite", "context", "record_digest", "registry_digest", "epoch", "sequence", "decision", "provenance", "consensus_authority", "spending_authority", "physical_claim_verified"}, "review body")
    if body["schema"] != BODY_SCHEMA or body["suite"] != SUITE:
        _fail("INVALID", "Unknown review schema or signature suite")
    naza_adapter.validate_context(body["context"])
    _hex(body["record_digest"], 32, "record_digest")
    _hex(body["registry_digest"], 32, "registry_digest")
    _integer(body["epoch"], 1, 2**31 - 1, "epoch")
    _integer(body["sequence"], 1, MAX_SEQUENCE, "sequence")
    if type(body["decision"]) is not str or body["decision"] not in DECISIONS:
        _fail("INVALID", "Unknown advisory review decision")
    if body["provenance"] not in ("IMPORTED", "SIMULATED"):
        _fail("INVALID", "Unsupported provenance")
    for name in ("consensus_authority", "spending_authority", "physical_claim_verified"):
        if body[name] is not False:
            _fail("INVALID", "Advisory certificates cannot acquire other authority")
    _canonical(body)
    return body


def _signing_bytes(body, member_id):
    validate_body(body)
    _hex(member_id, 32, "member_id")
    return SIGN_DOMAIN + _canonical({"body": body, "member_id": member_id})


def sign_body(body, signer: LabSigner):
    _backend()
    member_id = signer.public_member()["member_id"]
    message = _signing_bytes(body, member_id)
    return {"member_id": member_id, "ed25519_signature": signer.ed_private.sign(message).hex(),
            "mldsa65_signature": signer.ml_private.sign(message, MLDSA_CONTEXT).hex()}


def make_certificate(body, signatures):
    return {"schema": CERT_SCHEMA, "body": copy.deepcopy(validate_body(body)),
            "signatures": sorted(copy.deepcopy(signatures), key=lambda s: s["member_id"])}


def body_digest(body):
    return _digest(b"BitcoinInnovationLab/NAZA/ReviewBody/v1", validate_body(body))


def verify_certificate(certificate, record, registry, *, trusted_registry_digest: str,
                       expected_context: dict, current_height: int):
    """Authenticate a review against EXTERNALLY selected registry/context/height.

    This pure verifier does not consume a sequence; use ReplayLedger.accept for
    stateful freshness. Height is supplied by the caller, not network-verified.
    """
    _object(certificate, {"schema", "body", "signatures"}, "certificate")
    if certificate["schema"] != CERT_SCHEMA:
        _fail("INVALID", "Unknown certificate schema")
    _canonical(certificate)
    validate_registry(registry)
    _hex(trusted_registry_digest, 32, "trusted_registry_digest")
    actual_registry_digest = registry_digest(registry)
    if actual_registry_digest != trusted_registry_digest:
        _fail("UNTRUSTED_REGISTRY", "Registry does not match the separately trusted digest")
    naza_adapter.validate_context(expected_context)
    _integer(current_height, 0, 2**31 - 1, "current_height")
    naza_adapter.validate_record(record)
    body = validate_body(certificate["body"])
    if body["context"] != expected_context or record["context"] != expected_context or _scope(expected_context) != registry["scope"]:
        _fail("WRONG_CONTEXT", "Chain, manifest, checkpoint, subject, purpose, or interval differs")
    if body["registry_digest"] != actual_registry_digest or body["epoch"] != registry["epoch"]:
        _fail("UNTRUSTED_REGISTRY", "Review belongs to a different registry or epoch")
    if body["record_digest"] != naza_adapter.digest(record) or body["provenance"] != record["assessment"]["provenance"]:
        _fail("WRONG_RECORD", "Review does not bind this record and provenance")
    if not expected_context["observed_height"] <= current_height <= expected_context["expires_height"]:
        _fail("OUTSIDE_INTERVAL", "Review is not applicable at the supplied block height")
    signatures = certificate["signatures"]
    if type(signatures) is not list or not 3 <= len(signatures) <= 4:
        _fail("INSUFFICIENT_QUORUM", "Three distinct configured reviewers are required")
    members = {m["member_id"]: m for m in registry["members"]}
    ids = []
    ed, ml, invalid = _backend()
    for signature in signatures:
        _object(signature, {"member_id", "ed25519_signature", "mldsa65_signature"}, "signature")
        member_id = signature["member_id"]
        _hex(member_id, 32, "member_id")
        se = _hex(signature["ed25519_signature"], 64, "Ed25519 signature")
        sp = _hex(signature["mldsa65_signature"], 3309, "ML-DSA-65 signature")
        if member_id not in members or member_id in ids:
            _fail("INVALID_SIGNERS", "Unknown or repeated reviewer")
        ids.append(member_id)
        message = _signing_bytes(body, member_id)
        try:
            ed.Ed25519PublicKey.from_public_bytes(bytes.fromhex(members[member_id]["ed25519"])).verify(se, message)
            ml.MLDSA65PublicKey.from_public_bytes(bytes.fromhex(members[member_id]["mldsa65"])).verify(sp, message, MLDSA_CONTEXT)
        except (invalid, ValueError) as exc:
            raise EvidenceError("AUTHENTICATION_FAILED", "Required hybrid signature verification failed") from exc
    if ids != sorted(ids):
        _fail("INVALID_SIGNERS", "Signatures must use canonical reviewer order")
    return {"status": "AUTHENTICATED_ADVISORY", "suite": SUITE, "reviewer_key_quorum": len(ids),
            "configured_key_pairs": 4, "body_digest": body_digest(body), "registry_digest": actual_registry_digest,
            "record_digest": body["record_digest"], "decision": body["decision"], "provenance": body["provenance"],
            "original_producer_authenticated": False, "physical_claim_verified": False,
            "consensus_effect": "NONE", "spending_authority": False, "sequence_consumed": False}


class ReplayLedger:
    """Owned local anti-replay state, bound to one externally trusted key epoch."""
    def __init__(self, path: Path, registry: dict, *, trusted_registry_digest: str, create: bool = False):
        self.path = Path(path).absolute()
        self.registry = copy.deepcopy(validate_registry(registry))
        self.trusted_digest = trusted_registry_digest
        if registry_digest(registry) != _hex(trusted_registry_digest, 32, "trusted_registry_digest").hex():
            _fail("UNTRUSTED_REGISTRY", "Registry digest mismatch")
        if self.path.is_symlink() or any(p.is_symlink() for p in self.path.parents):
            _fail("STATE_ERROR", "Replay state cannot use symlinks")
        if create:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
            os.close(fd)
        elif not self.path.is_file():
            _fail("STATE_ERROR", "Initialize a new replay ledger explicitly")
        self.db = sqlite3.connect(str(self.path), timeout=5, isolation_level=None)
        try:
            self.db.execute("PRAGMA trusted_schema=OFF")
            self.db.execute("PRAGMA synchronous=FULL")
            if create:
                self.db.executescript("BEGIN IMMEDIATE; CREATE TABLE meta (name TEXT PRIMARY KEY, value TEXT NOT NULL); CREATE TABLE accepted (body_digest TEXT PRIMARY KEY, certificate_digest TEXT NOT NULL, sequence INTEGER NOT NULL); CREATE TABLE votes (member_id TEXT NOT NULL, purpose TEXT NOT NULL, sequence INTEGER NOT NULL, body_digest TEXT NOT NULL, PRIMARY KEY(member_id,purpose,sequence)); CREATE TABLE highwater (member_id TEXT NOT NULL, purpose TEXT NOT NULL, sequence INTEGER NOT NULL, PRIMARY KEY(member_id,purpose)); CREATE TABLE conflicts (body_digest TEXT PRIMARY KEY, certificate_digest TEXT NOT NULL); COMMIT;")
                self.db.execute("BEGIN IMMEDIATE")
                self.db.executemany("INSERT INTO meta(name,value) VALUES (?,?)", [("schema", "naza-replay-ledger/v1"), ("registry_digest", trusted_registry_digest), ("quarantined", "false")])
                self.db.commit()
            if dict(self.db.execute("SELECT name,value FROM meta")) != {"schema": "naza-replay-ledger/v1", "registry_digest": trusted_registry_digest, "quarantined": self._quarantine()}:
                _fail("STATE_ERROR", "Replay ledger schema or registry scope differs")
        except Exception:
            self.db.close()
            raise

    def _quarantine(self):
        row = self.db.execute("SELECT value FROM meta WHERE name='quarantined'").fetchone()
        if row is None or row[0] not in ("true", "false"):
            _fail("STATE_ERROR", "Invalid quarantine state")
        return row[0]

    def close(self):
        self.db.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def accept(self, certificate, record, *, expected_context: dict, current_height: int):
        certificate, record, expected_context = copy.deepcopy((certificate, record, expected_context))
        result = verify_certificate(certificate, record, self.registry, trusted_registry_digest=self.trusted_digest,
                                    expected_context=expected_context, current_height=current_height)
        body = certificate["body"]
        digest = body_digest(body)
        certificate_digest = _digest(b"BitcoinInnovationLab/NAZA/Certificate/v1", certificate)
        purpose, sequence = body["context"]["purpose"], body["sequence"]
        ids = [s["member_id"] for s in certificate["signatures"]]
        self.db.execute("BEGIN IMMEDIATE")
        try:
            if self._quarantine() == "true":
                _fail("CONFLICTED_SCOPE", "Authenticated equivocation requires operator review and a new trusted epoch")
            if self.db.execute("SELECT 1 FROM accepted WHERE body_digest=?", (digest,)).fetchone():
                _fail("REPLAY", "Review body was already consumed")
            for member_id in ids:
                previous = self.db.execute("SELECT body_digest FROM votes WHERE member_id=? AND purpose=? AND sequence=?", (member_id, purpose, sequence)).fetchone()
                if previous is not None and previous[0] != digest:
                    self.db.execute("INSERT OR IGNORE INTO conflicts VALUES (?,?)", (digest, certificate_digest))
                    self.db.execute("UPDATE meta SET value='true' WHERE name='quarantined'")
                    self.db.commit()
                    _fail("CONFLICTING", "Authenticated reviewer equivocation; advisory epoch quarantined")
            for member_id in ids:
                previous = self.db.execute("SELECT sequence FROM highwater WHERE member_id=? AND purpose=?", (member_id, purpose)).fetchone()
                if previous is not None and sequence <= previous[0]:
                    _fail("STALE_SEQUENCE", "Review sequence is older than accepted state")
            self.db.execute("INSERT INTO accepted VALUES (?,?,?)", (digest, certificate_digest, sequence))
            for member_id in ids:
                self.db.execute("INSERT INTO votes VALUES (?,?,?,?)", (member_id, purpose, sequence, digest))
                self.db.execute("INSERT INTO highwater VALUES (?,?,?) ON CONFLICT(member_id,purpose) DO UPDATE SET sequence=excluded.sequence", (member_id, purpose, sequence))
            self.db.commit()
        except Exception:
            if self.db.in_transaction:
                self.db.rollback()
            raise
        return {**result, "status": "ACCEPTED_ADVISORY", "sequence_consumed": True,
                "durable_local_replay_check": True, "rollback_resistant_hardware": False}


def load_json(path: Path):
    path = Path(path)
    if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_BYTES:
        _fail("INVALID", "Invalid or oversized JSON file")
    def pairs(items):
        result = {}
        for k, v in items:
            if k in result:
                _fail("INVALID", "Duplicate JSON key")
            result[k] = v
        return result
    def bad_number(_):
        _fail("INVALID", "Floats/non-finite values are forbidden")
    def number(s):
        if len(s.lstrip("-")) > 19:
            _fail("INVALID", "Integer is too large")
        return int(s)
    try:
        with path.open("rb") as stream:
            raw = stream.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            _fail("INVALID", "JSON exceeds the size limit")
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs,
                           parse_float=bad_number, parse_constant=bad_number, parse_int=number)
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise EvidenceError("INVALID", "Invalid bounded UTF-8 JSON") from exc
    _canonical(value)
    return value


def _write(path, value):
    path = Path(path)
    if path.is_symlink() or any(parent.is_symlink() for parent in path.absolute().parents):
        _fail("INVALID", "Output cannot use symlinks")
    data = _canonical(value) + b"\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".naza-review-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(temporary, path)
    finally:
        os.unlink(temporary)


def demo(output: Path, manifest: dict):
    import split_manifest
    split_manifest.validate_manifest(manifest)
    output = Path(output)
    if output.exists() or output.is_symlink():
        _fail("INVALID", "Choose a new demo output directory")
    output.mkdir(parents=True)
    report = {"scope": "Synthetic NAZA export; real cryptographic review signatures", "success": False,
              "original_naza_model_executed": False, "physical_claim_verified": False,
              "independent_human_reviewers_demonstrated": False, "private_keys_saved": False,
              "context_anchor_existence_verified_by_this_demo": False, "checks": {}}
    run_error = None
    try:
        report["backend"] = preflight()
        raw = (Path(__file__).resolve().parent / "examples/naza-synthetic-export.json").read_bytes()
        context = {"chain_id": manifest["chain_id"], "manifest_hash": split_manifest.digest(manifest),
                   "activation_height": manifest["activation_height"], "anchor_hash": manifest["anchor_hash"],
                   "subject_digest": hashlib.sha256(b"synthetic activation-readiness subject").hexdigest(),
                   "observed_height": manifest["activation_height"] - 1,
                   "expires_height": min(2**31 - 1, manifest["activation_height"] + 144), "purpose": "activation-readiness"}
        height = context["observed_height"]
        record = naza_adapter.build_record(raw, context, source_kind="synthetic")
        signers = [new_lab_signer() for _ in range(4)]
        registry = make_registry([s.public_member() for s in signers], context)
        trusted = registry_digest(registry)
        body = make_body(record, registry, sequence=1)
        cert = make_certificate(body, [sign_body(body, s) for s in signers[:3]])
        verify_kwargs = {"trusted_registry_digest": trusted, "expected_context": context, "current_height": height}
        report["verification"] = verify_certificate(cert, record, registry, **verify_kwargs)
        for name, field in [("ed25519_tamper_rejected", "ed25519_signature"), ("mldsa65_tamper_rejected", "mldsa65_signature")]:
            altered = copy.deepcopy(cert)
            data = bytearray.fromhex(altered["signatures"][0][field]); data[0] ^= 1
            altered["signatures"][0][field] = data.hex()
            try:
                verify_certificate(altered, record, registry, **verify_kwargs)
            except EvidenceError as exc:
                report["checks"][name] = exc.code
            else:
                raise AssertionError("Tampered signature accepted")
        wrong = dict(context, chain_id="00" * 32)
        try:
            verify_certificate(cert, record, registry, **{**verify_kwargs, "expected_context": wrong})
        except EvidenceError as exc:
            report["checks"]["wrong_chain_rejected"] = exc.code
        else:
            raise AssertionError("Wrong chain accepted")
        try:
            verify_certificate(cert, record, registry, **{**verify_kwargs, "current_height": context["expires_height"] + 1})
        except EvidenceError as exc:
            report["checks"]["expired_rejected"] = exc.code
        else:
            raise AssertionError("Expired certificate accepted")
        with tempfile.TemporaryDirectory(prefix="naza-review-ledger-") as tmp:
            state = Path(tmp) / "replay.sqlite3"
            with ReplayLedger(state, registry, trusted_registry_digest=trusted, create=True) as ledger:
                report["accepted"] = ledger.accept(cert, record, expected_context=context, current_height=height)
            with ReplayLedger(state, registry, trusted_registry_digest=trusted) as ledger:
                try:
                    ledger.accept(cert, record, expected_context=context, current_height=height)
                except EvidenceError as exc:
                    report["checks"]["replay_after_restart_rejected"] = exc.code
                else:
                    raise AssertionError("Replay accepted")
                conflict_body = make_body(record, registry, sequence=1, decision="REQUEST_REVIEW")
                conflict = make_certificate(conflict_body, [sign_body(conflict_body, s) for s in signers[1:]])
                try:
                    ledger.accept(conflict, record, expected_context=context, current_height=height)
                except EvidenceError as exc:
                    report["checks"]["authenticated_conflict_quarantined"] = exc.code
                else:
                    raise AssertionError("Conflicting review accepted")
                next_body = make_body(record, registry, sequence=2)
                next_cert = make_certificate(next_body, [sign_body(next_body, s) for s in signers[:3]])
                try:
                    ledger.accept(next_cert, record, expected_context=context, current_height=height)
                except EvidenceError as exc:
                    report["checks"]["quarantine_persists"] = exc.code
                else:
                    raise AssertionError("Quarantined epoch accepted")
        report["trusted_registry_digest"] = trusted
        for name, obj in [("manifest.json", manifest), ("context.json", context), ("record.json", record), ("registry.json", registry), ("certificate.json", cert)]:
            _write(output / name, obj)
        report["success"] = True
        return report
    except BaseException as exc:
        run_error = exc
        report["error"] = str(exc)
        raise
    finally:
        try:
            _write(output / "report.json", report)
        except Exception:
            if run_error is None:
                raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("preflight")
    d = sub.add_parser("demo")
    d.add_argument("--manifest", type=Path, required=True)
    d.add_argument("--output-dir", type=Path, required=True)
    for command in ("verify", "accept"):
        v = sub.add_parser(command)
        for name in ("certificate", "record", "registry", "context"):
            v.add_argument("--" + name, type=Path, required=True)
        v.add_argument("--trusted-registry-digest", required=True)
        v.add_argument("--height", type=int, required=True)
        if command == "accept":
            v.add_argument("--ledger", type=Path, required=True)
            v.add_argument("--initialize-ledger", action="store_true")
    args = parser.parse_args()
    try:
        if args.command == "preflight":
            result = preflight()
        elif args.command == "demo":
            result = demo(args.output_dir, load_json(args.manifest))
        else:
            cert, record, registry, context = [load_json(getattr(args, key)) for key in ("certificate", "record", "registry", "context")]
            if args.command == "verify":
                result = verify_certificate(cert, record, registry, trusted_registry_digest=args.trusted_registry_digest, expected_context=context, current_height=args.height)
            else:
                with ReplayLedger(args.ledger, registry, trusted_registry_digest=args.trusted_registry_digest, create=args.initialize_ledger) as ledger:
                    result = ledger.accept(cert, record, expected_context=context, current_height=args.height)
        print(json.dumps(result, indent=2))
        return 0
    except (EvidenceError, naza_adapter.AdapterError, OSError, sqlite3.Error, ValueError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
