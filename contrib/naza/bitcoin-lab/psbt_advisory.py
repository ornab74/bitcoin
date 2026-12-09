#!/usr/bin/env python3
"""Bind a hybrid NAZA advisory certificate to a private PSBT's unsigned intent.

The demo uses a visibly synthetic NAZA payload and ephemeral lab reviewer keys.
It does not sign the transaction, approve its recipients, validate chain state,
or authorize spending. Its subject survives adding transaction signatures but
changes with the trusted manifest or reconstructed unsigned transaction.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

import naza_adapter
import naza_attest
import psbt_review
import split_manifest

SCHEMA = "bitcoin-innovation-lab/lpsbt-advisory-binding/v1"


def _review(raw: bytes, manifest: dict, expected_manifest_digest: str, encoding: str) -> dict:
    if encoding == "binary":
        return psbt_review.review_binary(raw, manifest, expected_manifest_digest=expected_manifest_digest)
    if encoding == "base64":
        return psbt_review.review_base64(raw, manifest, expected_manifest_digest=expected_manifest_digest)
    raise ValueError("Unsupported private PSBT transport encoding")


def verify_binding(raw: bytes, manifest: dict, *, encoding: str,
                   expected_manifest_digest: str, certificate: dict, record: dict,
                   registry: dict, trusted_registry_digest: str,
                   expected_context: dict, current_height: int) -> dict:
    """Verify an advisory against explicitly selected manifest/registry/context.

    This performs no ledger acceptance or RPC call. In particular, it does not
    establish whether the transaction is signed, valid, unspent, or mined.
    """
    review = _review(raw, manifest, expected_manifest_digest, encoding)
    naza_adapter.validate_context(expected_context)
    required = {"chain_id": manifest["chain_id"], "manifest_hash": expected_manifest_digest,
                "activation_height": manifest["activation_height"], "anchor_hash": manifest["anchor_hash"],
                "subject_digest": review["unsigned_intent_digest"], "purpose": "research"}
    if any(expected_context[name] != value for name, value in required.items()):
        raise naza_attest.EvidenceError("WRONG_CONTEXT", "Certificate context does not bind the reviewed unsigned intent")
    verified = naza_attest.verify_certificate(
        certificate, record, registry, trusted_registry_digest=trusted_registry_digest,
        expected_context=expected_context, current_height=current_height,
    )
    return {"schema": SCHEMA, "status": "AUTHENTICATED_INTENT_ADVISORY",
            "unsigned_intent_digest": review["unsigned_intent_digest"],
            "review_subject_digest": review["subject_digest"],
            "container_sha256": review["container"]["sha256"],
            "unsigned_txid": review["transaction"]["unsigned_txid"],
            "certificate_verification": verified,
            "transaction_signatures_verified": False, "chain_state_verified": False,
            "spending_authority": False, "consensus_authority": False,
            "sequence_consumed": False}


def demo(raw: bytes, manifest: dict, *, encoding: str, expected_manifest_digest: str,
         observed_height: int, expires_height: int, output: Path) -> dict:
    """Create public demonstration material; private reviewer keys stay in memory."""
    review = _review(raw, manifest, expected_manifest_digest, encoding)
    context = {"chain_id": manifest["chain_id"], "manifest_hash": expected_manifest_digest,
               "activation_height": manifest["activation_height"], "anchor_hash": manifest["anchor_hash"],
               "subject_digest": review["unsigned_intent_digest"], "purpose": "research",
               "observed_height": observed_height, "expires_height": expires_height}
    naza_adapter.validate_context(context)
    if observed_height < manifest["activation_height"] - 1:
        raise ValueError("This demo requires a declared observation at or after the parent checkpoint height")
    output = psbt_review._safe_path(Path(output))
    if output.exists():
        raise ValueError("Choose a new advisory output directory")
    # Exclusive directory creation protects pre-existing output. Individual
    # writes are also no-clobber. On failure partial PUBLIC files are retained.
    output.mkdir(parents=True, mode=0o700, exist_ok=False)
    report = {"schema": SCHEMA, "success": False,
              "scope": "Synthetic NAZA payload; real hybrid signatures acknowledging a parsed unsigned intent",
              "source_provenance": "SIMULATED", "original_naza_model_executed": False,
              "independent_human_reviewers_demonstrated": False,
              "private_keys_saved": False, "transaction_signed_by_this_demo": False,
              "chain_state_verified_by_this_demo": False, "physical_claim_verified": False,
              "spending_authority": False, "consensus_authority": False}
    original_error = None
    try:
        report["backend"] = naza_attest.preflight()
        source = (Path(__file__).resolve().parent / "examples/naza-synthetic-export.json").read_bytes()
        record = naza_adapter.build_record(source, context, source_kind="synthetic")
        signers = [naza_attest.new_lab_signer() for _ in range(4)]
        registry = naza_attest.make_registry([signer.public_member() for signer in signers], context)
        trusted = naza_attest.registry_digest(registry)
        body = naza_attest.make_body(record, registry, sequence=1, decision="ACKNOWLEDGE")
        certificate = naza_attest.make_certificate(body, [naza_attest.sign_body(body, signer) for signer in signers[:3]])
        verified = verify_binding(raw, manifest, encoding=encoding,
                                  expected_manifest_digest=expected_manifest_digest,
                                  certificate=certificate, record=record, registry=registry,
                                  trusted_registry_digest=trusted, expected_context=context,
                                  current_height=observed_height)
        report.update({"trusted_registry_digest": trusted, "unsigned_intent_digest": review["unsigned_intent_digest"],
                       "review_subject_digest": review["subject_digest"], "verification": verified})
        # The review may be larger than the bounded certificate schema. Its
        # size is indirectly bounded by the inspector's input/structure limits.
        psbt_review._write(output / "review.json", review)
        for name, value in [("manifest.json", manifest), ("context.json", context),
                            ("record.json", record), ("registry.json", registry),
                            ("certificate.json", certificate), ("binding.json", verified)]:
            naza_attest._write(output / name, value)
        report["success"] = True
        return report
    except BaseException as exc:
        original_error = exc
        report["error"] = str(exc)
        raise
    finally:
        try:
            naza_attest._write(output / "report.json", report)
        except Exception:
            if original_error is None:
                raise


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for command in ("demo", "verify"):
        sub = commands.add_parser(command)
        sub.add_argument("--input", type=Path, required=True)
        sub.add_argument("--encoding", choices=("binary", "base64"), default="base64")
        sub.add_argument("--manifest", type=Path, required=True)
        sub.add_argument("--expected-manifest-digest", required=True)
        sub.add_argument("--height", type=int, required=True)
        if command == "demo":
            sub.add_argument("--expires-height", type=int, required=True)
            sub.add_argument("--output-dir", type=Path, required=True)
        else:
            for name in ("certificate", "record", "registry", "context"):
                sub.add_argument("--" + name, type=Path, required=True)
            sub.add_argument("--trusted-registry-digest", required=True)
    args = parser.parse_args(argv)
    try:
        manifest = split_manifest.load_manifest(psbt_review._safe_path(args.manifest))
        maximum = psbt_review.MAX_BYTES if args.encoding == "binary" else 4 * ((psbt_review.MAX_BYTES + 2) // 3) + 2
        raw = psbt_review._read(args.input, maximum)
        if args.command == "demo":
            result = demo(raw, manifest, encoding=args.encoding,
                          expected_manifest_digest=args.expected_manifest_digest,
                          observed_height=args.height, expires_height=args.expires_height,
                          output=args.output_dir)
        else:
            supplied = {name: naza_attest.load_json(psbt_review._safe_path(getattr(args, name)))
                        for name in ("certificate", "record", "registry", "context")}
            result = verify_binding(raw, manifest, encoding=args.encoding,
                                    expected_manifest_digest=args.expected_manifest_digest,
                                    certificate=supplied["certificate"], record=supplied["record"],
                                    registry=supplied["registry"], trusted_registry_digest=args.trusted_registry_digest,
                                    expected_context=supplied["context"], current_height=args.height)
        print(json.dumps(result, sort_keys=True, indent=2))
        return 0
    except (ValueError, OSError) as exc:
        print(f"Lab PSBT advisory refused: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
