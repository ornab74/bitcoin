#!/usr/bin/env python3
"""Build and inspect a bounded owner-opt-in P2WSH recovery policy.

The immediate owner branch and delayed two-of-three recovery branch use
existing Bitcoin script conditions. This module creates public policy data and
reviews unsigned private PSBT bytes. It does not generate private keys, sign,
execute scripts, query chain state, establish maturity or confer authority.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
from pathlib import Path
import re
import sys

import psbt_review
import split_manifest


POLICY_SCHEMA = "bitcoin-innovation-lab/owner-recovery-policy/v1"
REVIEW_SCHEMA = "bitcoin-innovation-lab/lpsbt-recovery-review/v1"
PROFILE = "p2wsh-owner-or-delayed-2of3/v1"
POLICY_DOMAIN = b"BitcoinInnovationLab/OwnerRecovery/Policy/v1\0"
REVIEW_DOMAIN = b"BitcoinInnovationLab/OwnerRecovery/Review/v1\0"
POLICY_MAX_BYTES = 16 * 1024
MAX_DELAY_BLOCKS = 65535
OWNER_SEQUENCE = 0xFFFFFFFD
SECP256K1_FIELD = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
POLICY_FIELDS = {"schema", "profile", "owner_pubkey_hex", "recovery_pubkeys_hex",
                 "recovery_threshold", "delay_blocks", "descriptor",
                 "witness_script_hex", "script_pubkey_hex"}


class RecoveryPolicyError(psbt_review.ReviewError):
    """Malformed policy, conflicting evidence, or unsupported proposal."""


def _canonical(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def _hash32(value: str, name: str) -> str:
    if type(value) is not str or split_manifest.HEX32.fullmatch(value) is None:
        raise RecoveryPolicyError(f"{name} must be 64 lowercase hexadecimal characters")
    return value


def _pubkey(value: str, name: str) -> bytes:
    if (type(value) is not str or len(value) != 66
            or re.fullmatch(r"0[23][0-9a-f]{64}", value) is None):
        raise RecoveryPolicyError(f"{name} must be a compressed lowercase SEC public key")
    raw = bytes.fromhex(value)
    x = int.from_bytes(raw[1:], "big")
    if x >= SECP256K1_FIELD:
        raise RecoveryPolicyError(f"{name} has a noncanonical secp256k1 coordinate")
    rhs = (pow(x, 3, SECP256K1_FIELD) + 7) % SECP256K1_FIELD
    y = pow(rhs, (SECP256K1_FIELD + 1) // 4, SECP256K1_FIELD)
    if pow(y, 2, SECP256K1_FIELD) != rhs:
        raise RecoveryPolicyError(f"{name} is not a secp256k1 curve point")
    if y == 0 and raw[0] == 3:
        raise RecoveryPolicyError(f"{name} has impossible secp256k1 parity")
    return raw


def _scriptnum_push(value: int) -> bytes:
    if value <= 16:
        return bytes([0x50 + value])
    result = value.to_bytes((value.bit_length() + 7) // 8, "little")
    if result[-1] & 0x80:
        result += b"\0"
    return bytes([len(result)]) + result


def make_policy(owner_pubkey_hex: str, recovery_pubkeys_hex: list[str],
                delay_blocks: int) -> dict:
    """Construct a public policy; preserve the supplied recovery-key order.

    The returned descriptor has no checksum. A native descriptor tool can add
    one. Delay is measured from the funding output's active-chain confirmation,
    not from a request, alert, elapsed wall time or period of owner inactivity.
    """
    owner = _pubkey(owner_pubkey_hex, "owner_pubkey_hex")
    if type(recovery_pubkeys_hex) is not list or len(recovery_pubkeys_hex) != 3:
        raise RecoveryPolicyError("Exactly three ordered recovery public keys are required")
    recovery = [_pubkey(value, f"recovery_pubkeys_hex[{index}]")
                for index, value in enumerate(recovery_pubkeys_hex)]
    if len(set([owner, *recovery])) != 4:
        raise RecoveryPolicyError("Owner and recovery public keys must be four distinct points")
    # Opposite SEC parities are distinct points but have the same private-key
    # knowledge: possession of d also reveals n-d. Keep roles independent at
    # this necessary structural level by disallowing duplicate x coordinates.
    if len({point[1:] for point in [owner, *recovery]}) != 4:
        raise RecoveryPolicyError("Opposite-parity versions of one key cannot occupy distinct roles")
    if type(delay_blocks) is not int or not 1 <= delay_blocks <= MAX_DELAY_BLOCKS:
        raise RecoveryPolicyError("delay_blocks must be an integer in 1..65535")
    script = (b"\x63\x21" + owner + b"\xac\x67" + _scriptnum_push(delay_blocks)
              + b"\xb2\x69\x52" + b"".join(b"\x21" + key for key in recovery)
              + b"\x53\xae\x68")
    descriptor = (f"wsh(or_i(pk({owner_pubkey_hex}),and_v(v:older({delay_blocks}),"
                  f"multi(2,{','.join(recovery_pubkeys_hex)}))))")
    return {
        "schema": POLICY_SCHEMA,
        "profile": PROFILE,
        "owner_pubkey_hex": owner_pubkey_hex,
        "recovery_pubkeys_hex": list(recovery_pubkeys_hex),
        "recovery_threshold": 2,
        "delay_blocks": delay_blocks,
        "descriptor": descriptor,
        "witness_script_hex": script.hex(),
        "script_pubkey_hex": (b"\x00\x20" + hashlib.sha256(script).digest()).hex(),
    }


def validate_policy(policy: dict) -> dict:
    if type(policy) is not dict or set(policy) != POLICY_FIELDS:
        raise RecoveryPolicyError("Policy has missing or unknown fields")
    expected = make_policy(policy["owner_pubkey_hex"], policy["recovery_pubkeys_hex"],
                           policy["delay_blocks"])
    if any(type(policy[key]) is not type(expected[key]) or policy[key] != expected[key]
           for key in POLICY_FIELDS):
        raise RecoveryPolicyError("Policy claims differ from the exact supported script and descriptor")
    if len(_canonical(policy)) > POLICY_MAX_BYTES:
        raise RecoveryPolicyError("Policy exceeds its byte limit")
    return expected


def digest(policy: dict) -> str:
    """Hash the complete canonical, validated policy in its own domain."""
    return hashlib.sha256(POLICY_DOMAIN + _canonical(validate_policy(policy))).hexdigest()


def verify_policy(policy: dict, expected_policy_digest: str) -> dict:
    _hash32(expected_policy_digest, "Independently expected policy digest")
    result = validate_policy(policy)
    if not hmac.compare_digest(digest(result), expected_policy_digest):
        raise RecoveryPolicyError("Policy differs from the independently expected digest")
    return result


def _unique_json(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise RecoveryPolicyError("Duplicate JSON object field")
        result[key] = value
    return result


def load_policy(path: Path) -> dict:
    try:
        policy = json.loads(psbt_review._read(path, POLICY_MAX_BYTES), object_pairs_hook=_unique_json)
    except (json.JSONDecodeError, UnicodeError) as exc:
        raise RecoveryPolicyError("Policy must be valid UTF-8 JSON") from exc
    return validate_policy(policy)


def _outpoint(value: dict) -> dict:
    if type(value) is not dict or set(value) != {"txid", "vout"}:
        raise RecoveryPolicyError("An independently selected exact outpoint is required")
    _hash32(value["txid"], "Expected input txid")
    if type(value["vout"]) is not int or not 0 <= value["vout"] <= psbt_review.UINT32_MAX:
        raise RecoveryPolicyError("Expected input vout must be an unsigned 32-bit integer")
    return dict(value)


def _destination(value: str) -> str:
    if (type(value) is not str or not 2 <= len(value) <= 2 * psbt_review.MAX_SCRIPT_BYTES
            or len(value) % 2 or re.fullmatch(r"[0-9a-f]+", value) is None):
        raise RecoveryPolicyError("Destination must be a bounded nonempty lowercase script hex string")
    return value


def _input_map(raw: bytes) -> dict[bytes, bytes]:
    """Access the one input map after the complete parser validated its shape."""
    reader = psbt_review.Reader(raw)
    reader.take(5)
    budget = [0]
    psbt_review._map(reader, budget, "global")
    result = psbt_review._map(reader, budget, "input")
    psbt_review._map(reader, budget, "output")
    reader.finish()
    return result


def review_binary(raw: bytes, manifest: dict, policy: dict, *,
                  expected_manifest_digest: str, expected_policy_digest: str,
                  expected_outpoint: dict, destination_script_hex: str,
                  requested_branch: str, maximum_fee_sats: int) -> dict:
    """Review an unsigned one-input/one-output sweep against explicit pins.

    A requested recovery branch is compatible with the proposed sequence; it
    is not committed as the executed branch by an unsigned transaction. The
    final witness and native script evaluation determine which branch executes.
    """
    policy = verify_policy(policy, expected_policy_digest)
    outpoint = _outpoint(expected_outpoint)
    destination = _destination(destination_script_hex)
    if type(requested_branch) is not str or requested_branch not in ("owner", "recovery"):
        raise RecoveryPolicyError("requested_branch must be owner or recovery")
    if type(maximum_fee_sats) is not int or not 1 <= maximum_fee_sats <= psbt_review.MAX_MONEY:
        raise RecoveryPolicyError("maximum_fee_sats must be an integer in 1..MAX_MONEY")
    try:
        inspected = psbt_review.review_binary(raw, manifest,
                                             expected_manifest_digest=expected_manifest_digest)
    except psbt_review.ReviewError as exc:
        raise RecoveryPolicyError(f"Private PSBT inspection failed: {exc}") from exc
    tx = inspected["transaction"]
    if len(tx["inputs"]) != 1 or len(tx["outputs"]) != 1:
        raise RecoveryPolicyError("The sweep profile requires exactly one input and one output")
    if tx["version"] != 2 or tx["locktime"] != 0:
        raise RecoveryPolicyError("The sweep profile requires transaction version 2 and locktime 0")
    item = tx["inputs"][0]
    if (item["txid"], item["vout"]) != (outpoint["txid"], outpoint["vout"]):
        raise RecoveryPolicyError("Input differs from the independently selected outpoint")
    expected_sequence = OWNER_SEQUENCE if requested_branch == "owner" else policy["delay_blocks"]
    if item["sequence"] != expected_sequence:
        raise RecoveryPolicyError("Input sequence differs from the exact selected branch profile")
    recipient = tx["outputs"][0]
    if recipient["script_pubkey_hex"] != destination:
        raise RecoveryPolicyError("Output differs from the independently selected destination script")
    if recipient["amount_sats"] <= 0:
        raise RecoveryPolicyError("The sweep output must have positive value")

    metadata = inspected["signing_metadata"]
    fields = _input_map(raw)
    nonce_or_musig = any(psbt_review._key_type(key)[0] in (0x1B, 0x1C) for key in fields)
    if metadata["signature_entries"] or metadata["inputs_with_final_fields"] or nonce_or_musig:
        raise RecoveryPolicyError("Proposal must contain no signatures, final fields or MuSig2 nonce state")
    if metadata["v2_modifiable_flags"] not in (None, 0):
        raise RecoveryPolicyError("The bounded proposal forbids transaction-modifiable flags")
    if item["declared_sighash"] not in (None, 1):
        raise RecoveryPolicyError("A declared sighash must be SIGHASH_ALL for this profile")
    if b"\x04" in fields:
        raise RecoveryPolicyError("Native P2WSH proposals must not contain a redeem script")
    if fields.get(b"\x05") != bytes.fromhex(policy["witness_script_hex"]):
        raise RecoveryPolicyError("Exact policy witness script is required in the proposal")
    previous = item["supplied_prevout"]
    if previous is not None and previous["script_pubkey_hex"] != policy["script_pubkey_hex"]:
        raise RecoveryPolicyError("Supplied previous output does not commit the selected recovery policy")

    complete = item["value_source"] == "TXID_BOUND_PREVIOUS_TRANSACTION"
    fee = inspected["amounts"]["fee_from_txid_bound_prevouts_sats"]
    if complete != (fee is not None):
        raise RecoveryPolicyError("Inconsistent previous-output fee evidence")
    if fee is not None and fee > maximum_fee_sats:
        raise RecoveryPolicyError("Conditional total fee exceeds the independently selected maximum")
    selection = {
        "profile": PROFILE,
        "expected_policy_digest": expected_policy_digest,
        "expected_manifest_digest": expected_manifest_digest,
        "expected_outpoint": outpoint,
        "destination_script_hex": destination,
        "requested_branch": requested_branch,
        "maximum_fee_sats": maximum_fee_sats,
    }
    subject = {"container_review_subject": inspected["subject_digest"], "selection": selection}
    return {
        "schema": REVIEW_SCHEMA,
        "source_provenance": "IMPORTED",
        "status": "RECOVERY_PROPOSAL_REVIEWED" if complete else "INCOMPLETE_RECOVERY_EVIDENCE",
        "passes_selected_review_policy": complete,
        "approved": complete,
        "approval_scope": "Restricted offline byte/evidence predicates only; no spending authorization",
        "context": inspected["context"],
        "selection": selection,
        "policy": policy,
        "container": inspected["container"],
        "container_review_subject_digest": inspected["subject_digest"],
        "unsigned_intent_digest": inspected["unsigned_intent_digest"],
        "transaction": {"unsigned_txid": tx["unsigned_txid"], "version": tx["version"],
                        "locktime": tx["locktime"], "input": item, "output": recipient},
        "fees": {"conditional_fee_sats": fee,
                 "maximum_fee_sats": maximum_fee_sats,
                 "fee_within_selected_cap": True if complete else None,
                 "complete_txid_bound_previous_output": complete,
                 "conditional_on_chain_and_spend_validity": True,
                 "fee_rate_evaluated": False},
        "branch": {"requested": requested_branch,
                   "sequence_matches_selected_profile": True,
                   "executed_branch_verified": False,
                   "recovery_sequence_also_permits_owner_branch": requested_branch == "recovery",
                   "maturity_verified": False,
                   "earliest_recovery_block_height": None,
                   "delay_origin": "Funding output confirmation in the currently active chain",
                   "final_witness_and_native_evaluation_required": True},
        "checks": {"expected_manifest_and_policy_digests_match": True,
                   "exact_single_outpoint_and_destination_match": True,
                   "version_locktime_sequence_match_selected_profile": True,
                   "witness_script_matches_precommitted_policy": True,
                   "supplied_prevout_script_matches_policy": True if previous is not None else None,
                   "known_signature_final_and_nonce_fields_absent": True,
                   "declared_sighash_absent_or_all": True},
        "opaque_metadata": inspected["opaque_metadata"],
        "advisory": {"naza_required_for_spending": False,
                     "any_certificate_authenticated_by_this_review": False,
                     "intent_acknowledgement_automatically_covers_review_policy": False},
        "authority": {"spending_authority": False, "consensus_authority": False,
                      "owner_authorization_supplied": False, "broadcast_authority": False},
        "not_verified": [
            "independent origin of policy, manifest, outpoint, destination and fee limit",
            "private-key ownership, independence of people or intended recipient identity",
            "funding confirmation, active ancestry, relative maturity and current unspent status",
            "final witness branch, signatures, script execution and all consensus conditions",
            "final signed size, fee rate, mempool policy and later admission",
            "opaque metadata semantics or hardware/external signer support",
            "advisory truth, authentication, expiry or durable replay state",
        ],
        "subject_digest": hashlib.sha256(REVIEW_DOMAIN + _canonical(subject)).hexdigest(),
    }


def review_base64(encoded: str | bytes, manifest: dict, policy: dict, *,
                  expected_manifest_digest: str, expected_policy_digest: str,
                  expected_outpoint: dict, destination_script_hex: str,
                  requested_branch: str, maximum_fee_sats: int) -> dict:
    """Review canonical base64 using the same explicit trust inputs."""
    try:
        # Reuse the existing bounded canonical-base64 validator before decoding.
        psbt_review.review_base64(encoded, manifest,
                                  expected_manifest_digest=expected_manifest_digest)
    except psbt_review.ReviewError as exc:
        raise RecoveryPolicyError(f"Private PSBT inspection failed: {exc}") from exc
    return review_binary(base64.b64decode(encoded), manifest, policy,
                         expected_manifest_digest=expected_manifest_digest,
                         expected_policy_digest=expected_policy_digest,
                         expected_outpoint=expected_outpoint,
                         destination_script_hex=destination_script_hex,
                         requested_branch=requested_branch, maximum_fee_sats=maximum_fee_sats)


def human_summary(report: dict) -> str:
    fee = report["fees"]["conditional_fee_sats"]
    return "\n".join([
        f"Private recovery proposal review: {report['status']}",
        f"Policy digest: {report['selection']['expected_policy_digest']}",
        f"Requested branch: {report['selection']['requested_branch']}",
        f"Recovery delay: {report['policy']['delay_blocks']} blocks from funding confirmation",
        f"Unsigned intent: {report['unsigned_intent_digest']}",
        "Absolute fee: unavailable" if fee is None else f"Conditional absolute fee: {fee} sats",
        "Executed branch, maturity, owner authorization and current chain state are not established.",
        "NAZA evidence supplies no spending authority.",
    ])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    build = commands.add_parser("build", help="Write a new public policy from owner-selected keys")
    build.add_argument("--owner-pubkey", required=True)
    build.add_argument("--recovery-pubkey", action="append", required=True)
    build.add_argument("--delay-blocks", type=int, required=True)
    build.add_argument("--output", type=Path, required=True)
    review = commands.add_parser("review", help="Inspect a bounded unsigned private sweep proposal")
    review.add_argument("--input", type=Path, required=True)
    review.add_argument("--encoding", choices=("base64", "binary"), default="base64")
    review.add_argument("--manifest", type=Path, required=True)
    review.add_argument("--expected-manifest-digest", required=True)
    review.add_argument("--policy", type=Path, required=True)
    review.add_argument("--expected-policy-digest", required=True)
    review.add_argument("--expected-txid", required=True)
    review.add_argument("--expected-vout", type=int, required=True)
    review.add_argument("--destination-script", required=True)
    review.add_argument("--branch", choices=("owner", "recovery"), required=True)
    review.add_argument("--max-fee-sats", type=int, required=True)
    review.add_argument("--output", type=Path)
    review.add_argument("--human", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.command == "build":
            policy = make_policy(args.owner_pubkey, args.recovery_pubkey, args.delay_blocks)
            psbt_review._write(args.output, policy)
            print(json.dumps({"policy_digest": digest(policy), "descriptor": policy["descriptor"],
                              "script_pubkey_hex": policy["script_pubkey_hex"],
                              "policy_output": str(args.output)}, sort_keys=True, indent=2))
            return 0
        manifest = split_manifest.load_manifest(psbt_review._safe_path(args.manifest))
        policy = load_policy(args.policy)
        maximum = psbt_review.MAX_BYTES if args.encoding == "binary" else 4 * ((psbt_review.MAX_BYTES + 2) // 3) + 2
        raw = psbt_review._read(args.input, maximum)
        inspector = review_binary if args.encoding == "binary" else review_base64
        result = inspector(raw, manifest, policy,
                           expected_manifest_digest=args.expected_manifest_digest,
                           expected_policy_digest=args.expected_policy_digest,
                           expected_outpoint={"txid": args.expected_txid, "vout": args.expected_vout},
                           destination_script_hex=args.destination_script, requested_branch=args.branch,
                           maximum_fee_sats=args.max_fee_sats)
        if args.output is not None:
            psbt_review._write(args.output, result)
        print(human_summary(result) if args.human else json.dumps(result, sort_keys=True, indent=2))
        return 0 if result["passes_selected_review_policy"] else 2
    except (RecoveryPolicyError, psbt_review.ReviewError, split_manifest.ManifestError, OSError) as exc:
        print(f"Private recovery policy refused: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
