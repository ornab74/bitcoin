#!/usr/bin/env python3
"""Bounded, read-only comparison of a private PSBT fee replacement proposal.

The selected profile preserves version, locktime, ordered inputs/sequences and
all recipient outputs. Only one independently designated original change output
may be reduced or removed. Trust inputs and fee caps are explicit. This tool
does not establish output ownership, execute scripts, query chain state, sign,
broadcast, or decide native replacement policy.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
from pathlib import Path
import sys
from typing import Callable

import psbt_review
import split_manifest


SCHEMA = "bitcoin-innovation-lab/lpsbt-fee-review/v1"
PROFILE = "same-inputs-one-change/v1"
SUBJECT_DOMAIN = b"BitcoinInnovationLab/LPSBT/FeeReview/v1\0"
MAX_MONEY = psbt_review.MAX_MONEY


class FeeReviewError(psbt_review.ReviewError):
    """A malformed, conflicting or out-of-profile replacement proposal."""


def _positive_amount(value: int, name: str) -> int:
    if type(value) is not int or not 1 <= value <= MAX_MONEY:
        raise FeeReviewError(f"{name} must be an integer in 1..MAX_MONEY")
    return value


def _output(value: dict) -> tuple[int, str]:
    return value["amount_sats"], value["script_pubkey_hex"]


def _identity(report: dict) -> dict:
    return {
        "container": report["container"],
        "review_subject_digest": report["subject_digest"],
        "unsigned_intent_digest": report["unsigned_intent_digest"],
        "unsigned_txid": report["transaction"]["unsigned_txid"],
        "psbt_unique_id": report["transaction"]["psbt_unique_id"],
        "transaction_version": report["transaction"]["version"],
        "locktime": report["transaction"]["locktime"],
        "input_count": len(report["transaction"]["inputs"]),
        "output_count": len(report["transaction"]["outputs"]),
        "all_input_values_bound_to_txids": report["amounts"]["all_input_values_bound_to_txids"],
        "conditional_fee_sats": report["amounts"]["fee_from_txid_bound_prevouts_sats"],
    }


def _compare(original: dict, replacement: dict, *, expected_original_intent_digest: str,
             original_change_index: int, maximum_additional_fee_sats: int,
             maximum_total_fee_sats: int) -> dict:
    if (type(expected_original_intent_digest) is not str
            or not split_manifest.HEX32.fullmatch(expected_original_intent_digest)):
        raise FeeReviewError("An independently expected original unsigned-intent digest is required")
    if not hmac.compare_digest(original["unsigned_intent_digest"], expected_original_intent_digest):
        raise FeeReviewError("Original unsigned intent differs from the independently expected digest")
    _positive_amount(maximum_additional_fee_sats, "maximum_additional_fee_sats")
    _positive_amount(maximum_total_fee_sats, "maximum_total_fee_sats")
    if original["context"] != replacement["context"]:
        raise FeeReviewError("Original and replacement contexts differ")

    old_tx, new_tx = original["transaction"], replacement["transaction"]
    if not old_tx["inputs"] or not old_tx["outputs"] or not new_tx["outputs"]:
        raise FeeReviewError("The fee-review profile requires nonempty inputs and outputs")
    if type(original_change_index) is not int or not 0 <= original_change_index < len(old_tx["outputs"]):
        raise FeeReviewError("Original change index is outside the selected transaction")
    if (old_tx["version"], old_tx["locktime"], old_tx["chain_id"]) != (
            new_tx["version"], new_tx["locktime"], new_tx["chain_id"]):
        raise FeeReviewError("Transaction version, locktime and chain identity must remain unchanged")
    input_identity = lambda tx: [(i["txid"], i["vout"], i["sequence"]) for i in tx["inputs"]]
    if input_identity(old_tx) != input_identity(new_tx):
        raise FeeReviewError("Ordered input outpoints and sequences must remain unchanged; additional inputs are unsupported")

    # Independently inspected containers must not contradict each other about
    # the same prevout, even when one of the two amounts is only a witness claim.
    for old_input, new_input in zip(old_tx["inputs"], new_tx["inputs"]):
        old_value, new_value = old_input["supplied_prevout"], new_input["supplied_prevout"]
        if old_value is not None and new_value is not None and _output(old_value) != _output(new_value):
            raise FeeReviewError("Original and replacement supplied previous-output evidence disagree")

    metadata = replacement["signing_metadata"]
    nonce_or_musig_signature = any(
        item["scope"] == "input" and item["type"] in (0x1B, 0x1C)
        for item in replacement["opaque_metadata"])
    if metadata["signature_entries"] or metadata["inputs_with_final_fields"] or nonce_or_musig_signature:
        raise FeeReviewError("Replacement proposal must contain no signatures, final fields or MuSig2 nonce state")

    old_outputs = [_output(item) for item in old_tx["outputs"]]
    new_outputs = [_output(item) for item in new_tx["outputs"]]
    old_change = old_outputs[original_change_index]
    recipients = old_outputs[:original_change_index] + old_outputs[original_change_index + 1:]
    if len(new_outputs) == len(old_outputs) - 1:
        if new_outputs != recipients:
            raise FeeReviewError("Removing change must preserve every recipient amount, script and relative order")
        new_change_index, new_change_amount = None, 0
        removed = True
    elif len(new_outputs) == len(old_outputs):
        new_change_index = original_change_index
        new_change = new_outputs[new_change_index]
        if (new_outputs[:new_change_index] + new_outputs[new_change_index + 1:] != recipients
                or new_change[1] != old_change[1]):
            raise FeeReviewError("Only the designated change amount may change; recipient amounts, scripts and positions must remain exact")
        new_change_amount = new_change[0]
        removed = False
    else:
        raise FeeReviewError("Replacement may only retain or remove the one designated change output")
    additional_fee = old_change[0] - new_change_amount
    if additional_fee <= 0:
        raise FeeReviewError("Designated change must decrease and the conditional fee must increase")
    if additional_fee > maximum_additional_fee_sats:
        raise FeeReviewError("Additional fee exceeds the independently selected maximum")
    if additional_fee != original["amounts"]["output_total_sats"] - replacement["amounts"]["output_total_sats"]:
        raise FeeReviewError("Output conservation does not match the designated change reduction")
    if hmac.compare_digest(original["unsigned_intent_digest"], replacement["unsigned_intent_digest"]):
        raise FeeReviewError("A fee replacement must change the unsigned transaction intent")

    old_fee = original["amounts"]["fee_from_txid_bound_prevouts_sats"]
    new_fee = replacement["amounts"]["fee_from_txid_bound_prevouts_sats"]
    complete = old_fee is not None and new_fee is not None
    if new_fee is not None and new_fee > maximum_total_fee_sats:
        raise FeeReviewError("Total replacement fee exceeds the independently selected maximum")
    if complete and new_fee - old_fee != additional_fee:
        raise FeeReviewError("Txid-bound fee amounts disagree with the same-input output reduction")
    policy = {
        "profile": PROFILE,
        "expected_original_intent_digest": expected_original_intent_digest,
        "original_change_index": original_change_index,
        "maximum_additional_fee_sats": maximum_additional_fee_sats,
        "maximum_total_fee_sats": maximum_total_fee_sats,
        "change_selection_source": "INDEPENDENT_CALLER_SELECTION_REQUIRED",
        "change_ownership_verified": False,
    }
    subject = {
        "original_review_subject": original["subject_digest"],
        "replacement_review_subject": replacement["subject_digest"],
        "policy": policy,
    }
    canonical = json.dumps(subject, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()
    return {
        "schema": SCHEMA,
        "source_provenance": "IMPORTED",
        "status": "FEE_REPLACEMENT_REVIEWED" if complete else "INCOMPLETE_FEE_EVIDENCE",
        "passes_selected_review_policy": complete,
        "approved": complete,
        "approval_scope": "Restricted offline byte/evidence predicates only; no owner authorization",
        "context": original["context"],
        "policy": policy,
        "original": _identity(original),
        "replacement": _identity(replacement),
        "change": {
            "original_index": original_change_index,
            "replacement_index": new_change_index,
            "removed": removed,
            "script_pubkey_hex": old_change[1],
            "original_amount_sats": old_change[0],
            "replacement_amount_sats": new_change_amount,
            "recipient_outputs_preserved": len(recipients),
        },
        "fees": {
            "original_conditional_fee_sats": old_fee,
            "replacement_conditional_fee_sats": new_fee,
            "additional_fee_from_same_inputs_sats": additional_fee,
            "additional_fee_within_selected_cap": True,
            "total_fee_within_selected_cap": True if new_fee is not None else None,
            "complete_txid_bound_evidence_in_both_containers": complete,
            "conditional_on_chain_and_spend_validity": True,
            "fee_rate_evaluated": False,
        },
        "checks": {
            "trusted_manifest_and_original_intent_match": True,
            "exact_context_preserved": True,
            "version_and_locktime_preserved": True,
            "ordered_input_outpoints_and_sequences_preserved": True,
            "recipient_outputs_preserved": True,
            "only_selected_change_reduced_or_removed": True,
            "known_signature_final_and_nonce_fields_absent": True,
            "unsigned_intent_changed": True,
        },
        "advisory": {
            "original_intent_acknowledgement_applies_to_replacement": False,
            "fresh_acknowledgement_needed_for_replacement_intent": True,
            "any_certificate_authenticated_by_this_review": False,
        },
        "authority": {
            "spending_authority": False,
            "consensus_authority": False,
            "owner_authorization_supplied": False,
            "broadcast_authority": False,
        },
        "not_verified": [
            "independent origin of manifest, original intent, change selection and fee caps",
            "change ownership or recipient identity",
            "original transaction broadcast, confirmation or replacement status",
            "anchor existence, active ancestry and current chain height",
            "input unspent status and all consensus conditions",
            "owner signatures, script execution and opaque metadata semantics",
            "final signed size, fee rate and native mempool replacement policy",
            "advisory authentication, expiry and durable replay state",
        ],
        "subject_digest": hashlib.sha256(SUBJECT_DOMAIN + canonical).hexdigest(),
    }


def _review(inspector: Callable, original, replacement, manifest: dict, *,
            expected_manifest_digest: str, expected_original_intent_digest: str,
            original_change_index: int, maximum_additional_fee_sats: int,
            maximum_total_fee_sats: int) -> dict:
    reports = []
    for label, raw in (("Original", original), ("Replacement", replacement)):
        try:
            reports.append(inspector(raw, manifest, expected_manifest_digest=expected_manifest_digest))
        except psbt_review.ReviewError as exc:
            raise FeeReviewError(f"{label} inspection failed: {exc}") from exc
    return _compare(*reports, expected_original_intent_digest=expected_original_intent_digest,
                    original_change_index=original_change_index,
                    maximum_additional_fee_sats=maximum_additional_fee_sats,
                    maximum_total_fee_sats=maximum_total_fee_sats)


def review_binary(original: bytes, replacement: bytes, manifest: dict, *,
                  expected_manifest_digest: str, expected_original_intent_digest: str,
                  original_change_index: int, maximum_additional_fee_sats: int,
                  maximum_total_fee_sats: int) -> dict:
    """Compare private binary containers using explicit independent trust inputs."""
    return _review(psbt_review.review_binary, original, replacement, manifest,
                   expected_manifest_digest=expected_manifest_digest,
                   expected_original_intent_digest=expected_original_intent_digest,
                   original_change_index=original_change_index,
                   maximum_additional_fee_sats=maximum_additional_fee_sats,
                   maximum_total_fee_sats=maximum_total_fee_sats)


def review_base64(original: str | bytes, replacement: str | bytes, manifest: dict, *,
                  expected_manifest_digest: str, expected_original_intent_digest: str,
                  original_change_index: int, maximum_additional_fee_sats: int,
                  maximum_total_fee_sats: int) -> dict:
    """Compare canonical single-line base64 containers; one final LF/CRLF is allowed."""
    return _review(psbt_review.review_base64, original, replacement, manifest,
                   expected_manifest_digest=expected_manifest_digest,
                   expected_original_intent_digest=expected_original_intent_digest,
                   original_change_index=original_change_index,
                   maximum_additional_fee_sats=maximum_additional_fee_sats,
                   maximum_total_fee_sats=maximum_total_fee_sats)


def human_summary(report: dict) -> str:
    fees = report["fees"]
    return "\n".join([
        f"Private fee replacement review: {report['status']}",
        f"Selected original intent: {report['original']['unsigned_intent_digest']}",
        f"Replacement intent: {report['replacement']['unsigned_intent_digest']}",
        f"Recipient outputs preserved: {report['change']['recipient_outputs_preserved']}",
        f"Additional fee from same inputs: {fees['additional_fee_from_same_inputs_sats']} sats",
        "Absolute replacement fee: unavailable" if fees["replacement_conditional_fee_sats"] is None
        else f"Conditional replacement fee: {fees['replacement_conditional_fee_sats']} sats",
        "The original-intent advisory does not apply to the changed replacement intent.",
        "Owner authorization, change ownership, chain state, fee rate and native acceptance are not established.",
    ])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", type=Path, required=True)
    parser.add_argument("--replacement", type=Path, required=True)
    parser.add_argument("--encoding", choices=("base64", "binary"), default="base64")
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--expected-manifest-digest", required=True)
    parser.add_argument("--expected-original-intent-digest", required=True)
    parser.add_argument("--original-change-index", type=int, required=True)
    parser.add_argument("--max-additional-fee-sats", type=int, required=True)
    parser.add_argument("--max-total-fee-sats", type=int, required=True)
    parser.add_argument("--output", type=Path, help="Write a new JSON report; existing outputs are refused")
    parser.add_argument("--human", action="store_true")
    args = parser.parse_args(argv)
    try:
        manifest = split_manifest.load_manifest(psbt_review._safe_path(args.manifest))
        maximum = psbt_review.MAX_BYTES if args.encoding == "binary" else 4 * ((psbt_review.MAX_BYTES + 2) // 3) + 2
        original = psbt_review._read(args.original, maximum)
        replacement = psbt_review._read(args.replacement, maximum)
        inspector = review_binary if args.encoding == "binary" else review_base64
        report = inspector(original, replacement, manifest,
                           expected_manifest_digest=args.expected_manifest_digest,
                           expected_original_intent_digest=args.expected_original_intent_digest,
                           original_change_index=args.original_change_index,
                           maximum_additional_fee_sats=args.max_additional_fee_sats,
                           maximum_total_fee_sats=args.max_total_fee_sats)
        if args.output is not None:
            psbt_review._write(args.output, report)
        print(human_summary(report) if args.human else json.dumps(report, sort_keys=True, indent=2))
        return 0 if report["passes_selected_review_policy"] else 2
    except (FeeReviewError, psbt_review.ReviewError, split_manifest.ManifestError, OSError) as exc:
        print(f"Private fee review refused: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
