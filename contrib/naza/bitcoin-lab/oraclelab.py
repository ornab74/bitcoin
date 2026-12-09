#!/usr/bin/env python3
"""Synthetic, provenance-labeled CHSH experiment receipts for the local devnet.

This is a centralized classical sampler, not a physical Bell experiment, a
private-key inference method, a mining advantage, or a post-quantum security
proof. The oracle branch grants a declared PR-box correlation axiom. Its output
is always ASSUMED-IMPOSSIBLE, including the zero-strength ablation. Committing a
receipt on a blockchain establishes integrity/inclusion, not scientific truth.

Python 3.10+; standard library only. Numeric decimal results are strings. Seeded
randomness is for reproducible simulations and must never generate wallet keys.
"""
from __future__ import annotations

import argparse
from decimal import Decimal, localcontext, ROUND_HALF_EVEN
import hashlib
import hmac
import json
import os
from pathlib import Path
import random
import re
import sys
import tempfile
from typing import Any


SCHEMA = "bitcoin-innovation-lab/chsh-v1"
DOMAIN = b"bitcoin-innovation-lab:chsh-record:v1\0"
MAX_BYTES = 128 * 1024
MAX_SHOTS = 100_000
PPM = 1_000_000
SETTINGS = ("00", "01", "10", "11")
CONTEXT = {
    "chain": "regtest",
    "lab_id": "bitcoin-innovation-lab-v1",
    "recording_sha256": "eae531e8a9f24bf46e8d7ad9f075f9cdebe273c5221d9991a1f987c8c92790a3",
    "source_url": "https://x.com/i/spaces/1evZRBJpkedoBm",
    "source_provenance": "IMPORTED",
}
LIMITATIONS = [
    "Synthetic centralized joint sampling; no physical Bell experiment or spacelike separation.",
    "The oracle branch declares post_quantum_correlation; it is not a prediction of quantum theory.",
    "PR-box correlations do not themselves provide controllable faster-than-light communication.",
    "No real observation, private-key access, mining advantage, or cryptographic security proof is provided.",
    "A digest or chain inclusion authenticates neither the truth of a claim nor a measurement source.",
    "The recording hash identifies imported source bytes; its claims are not independently verified.",
]
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
HEX_DIGEST = re.compile(r"[0-9a-f]{64}\Z")


class RecordError(ValueError):
    """Malformed, inconsistent, or mismatched experimental record."""


def _integer(value: Any, minimum: int, maximum: int, name: str) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise RecordError(f"{name} must be an integer in [{minimum}, {maximum}]")
    return value


def _keys(value: Any, keys: set[str], name: str) -> dict[str, Any]:
    if type(value) is not dict or set(value) != keys:
        raise RecordError(f"{name} has missing or unknown fields")
    return value


def _json_types(value: Any, depth: int = 0) -> None:
    if depth > 12:
        raise RecordError("Record nesting is too deep")
    if type(value) is dict:
        if len(value) > 32 or any(type(k) is not str for k in value):
            raise RecordError("Invalid object fields")
        for item in value.values():
            _json_types(item, depth + 1)
    elif type(value) is list:
        if len(value) > 32:
            raise RecordError("Record array is too large")
        for item in value:
            _json_types(item, depth + 1)
    elif type(value) is str:
        if len(value) > 1024:
            raise RecordError("Record string is too long")
    elif type(value) is int:
        if not -(2**63) <= value <= 2**63 - 1:
            raise RecordError("Record integer is out of bounds")
    else:
        raise RecordError("Only objects, lists, strings, and bounded integers are allowed")


def _decimal(value: Decimal) -> str:
    with localcontext() as ctx:
        ctx.prec = 50
        result = value.quantize(Decimal("0.000000000001"), rounding=ROUND_HALF_EVEN)
        # Normalize negative zero to one canonical representation.
        if result == 0:
            result = abs(result)
        return format(result, "f")


def _correlations(visibility_ppm: int, oracle_strength_ppm: int) -> dict[str, Decimal]:
    with localcontext() as ctx:
        ctx.prec = 50
        visibility = Decimal(visibility_ppm) / PPM
        strength = Decimal(oracle_strength_ppm) / PPM
        physical = visibility / Decimal(2).sqrt()
        return {"null": Decimal(0), "physical": physical,
                "oracle": (1 - strength) * physical + strength}


def _classification(visibility_ppm: int, oracle_strength_ppm: int) -> str:
    """Classify the analytic model using exact integer inequalities.

    With C=(P-A)V, its positive correlation magnitude is
    q=C/(P**2 sqrt(2)) + A/P. Squaring nonnegative sides avoids a
    rounded sqrt(2) misclassifying the physical maximum as post-quantum.
    """
    c = (PPM - oracle_strength_ppm) * visibility_ppm
    local_rhs = PPM**2 - 2 * oracle_strength_ppm * PPM
    if local_rhs >= 0 and 2 * c * c <= local_rhs * local_rhs:
        return "local-compatible"
    quantum_rhs = PPM**2 - c
    if 2 * (oracle_strength_ppm * PPM)**2 <= quantum_rhs * quantum_rhs:
        return "quantum-compatible"
    return "beyond-quantum-bound"


def _sampled_chsh(counts: dict[str, list[int]], shots: int) -> str:
    with localcontext() as ctx:
        ctx.prec = 50
        numerator = 0
        for setting in SETTINGS:
            n00, n01, n10, n11 = counts[setting]
            product_sum = n00 + n11 - n01 - n10
            numerator += -product_sum if setting == "11" else product_sum
        return _decimal(Decimal(numerator) / shots)


def _sample(seed: int, shots: int, q: Decimal) -> dict[str, list[int]]:
    """Sample uniform marginals with E_xy = (-1)**(x*y) q.

    All branches restart the same MT19937 seed, using common random draws for
    paired ablations. Probabilities use floor(p * 2**64); the discretization is
    smaller than 2**-64. These joint draws have access to both settings.
    """
    rng = random.Random(seed)
    counts: dict[str, list[int]] = {}
    with localcontext() as ctx:
        ctx.prec = 50
        for setting in SETTINGS:
            correlation = -q if setting == "11" else q
            threshold = int(((1 + correlation) / 2) * (2**64))
            outcome_counts = [0, 0, 0, 0]
            for _ in range(shots):
                a = rng.getrandbits(1)
                same = rng.getrandbits(64) < threshold
                b = a if same else 1 - a
                outcome_counts[2 * a + b] += 1
            counts[setting] = outcome_counts
    return counts


def _validate_scenario(scenario: Any) -> dict[str, Any]:
    scenario = _keys(scenario, {"scenario_id", "seed", "shots_per_setting", "visibility_ppm",
                               "oracle_strength_ppm", "provenance", "sampler"}, "scenario")
    if type(scenario["scenario_id"]) is not str or not IDENTIFIER.fullmatch(scenario["scenario_id"]):
        raise RecordError("scenario_id must be a bounded ASCII identifier")
    _integer(scenario["seed"], 0, 2**63 - 1, "seed")
    _integer(scenario["shots_per_setting"], 1, MAX_SHOTS, "shots_per_setting")
    _integer(scenario["visibility_ppm"], 0, PPM, "visibility_ppm")
    _integer(scenario["oracle_strength_ppm"], 0, PPM, "oracle_strength_ppm")
    if scenario["provenance"] != "SIMULATED":
        raise RecordError("Scenario parameters must remain SIMULATED")
    if scenario["sampler"] != "python-mt19937-getrandbits-v1/common-random-numbers":
        raise RecordError("Unknown sampler version")
    return scenario


def validate_record(record: Any) -> dict[str, Any]:
    _json_types(record)
    record = _keys(record, {"schema", "context", "scenario", "branches", "limitations"}, "record")
    if record["schema"] != SCHEMA:
        raise RecordError("Unknown record schema")
    if record["context"] != CONTEXT:
        raise RecordError("Unexpected chain, lab, or imported source context")
    if record["limitations"] != LIMITATIONS:
        raise RecordError("Required limitations must be preserved")
    scenario = _validate_scenario(record["scenario"])
    shots = scenario["shots_per_setting"]
    correlations = _correlations(scenario["visibility_ppm"], scenario["oracle_strength_ppm"])
    branches = _keys(record["branches"], {"null", "physical", "oracle"}, "branches")
    for name in ("null", "physical", "oracle"):
        branch = _keys(branches[name], {"provenance", "oracle_axioms", "expected_chsh",
                                      "sampled_chsh", "expected_classification", "counts"}, name)
        expected_provenance = "ASSUMED-IMPOSSIBLE" if name == "oracle" else "SIMULATED"
        if branch["provenance"] != expected_provenance:
            raise RecordError(f"{name} provenance cannot be relabeled")
        if branch["oracle_axioms"] != (["post_quantum_correlation"] if name == "oracle" else []):
            raise RecordError(f"{name} has missing or unauthorized oracle axioms")
        counts = _keys(branch["counts"], set(SETTINGS), f"{name}.counts")
        for setting, values in counts.items():
            if type(values) is not list or len(values) != 4:
                raise RecordError(f"{name}.{setting} requires four outcome counts")
            for n in values:
                _integer(n, 0, shots, "outcome count")
            if sum(values) != shots:
                raise RecordError(f"{name}.{setting} count total differs from shots")
        with localcontext() as ctx:
            ctx.prec = 50
            expected = correlations[name] * 4
        if branch["expected_chsh"] != _decimal(expected):
            raise RecordError(f"{name} expected CHSH is inconsistent")
        expected_classification = _classification(
            0 if name == "null" else scenario["visibility_ppm"],
            scenario["oracle_strength_ppm"] if name == "oracle" else 0)
        if branch["expected_classification"] != expected_classification:
            raise RecordError(f"{name} classification is inconsistent")
        if branch["sampled_chsh"] != _sampled_chsh(counts, shots):
            raise RecordError(f"{name} sampled CHSH is inconsistent with its counts")
        if counts != _sample(scenario["seed"], shots, correlations[name]):
            raise RecordError(f"{name} counts do not reproduce from the declared seed and model")
    return record


def canonical_bytes(record: dict[str, Any]) -> bytes:
    """Validate and replay the exact synthetic schema, then encode compact ASCII JSON."""
    validate_record(record)
    data = json.dumps(record, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")
    if len(data) > MAX_BYTES:
        raise RecordError("Record exceeds the 128 KiB bound")
    return data


def commitment(record: dict[str, Any]) -> str:
    """Return a domain-separated digest. A digest by itself is not authenticity."""
    return hashlib.sha256(DOMAIN + canonical_bytes(record)).hexdigest()


def verify_commitment(record: dict[str, Any], expected_commitment: str) -> str:
    if type(expected_commitment) is not str or not HEX_DIGEST.fullmatch(expected_commitment):
        raise RecordError("Expected commitment must be 64 lowercase hexadecimal characters")
    actual = commitment(record)
    if not hmac.compare_digest(actual, expected_commitment):
        raise RecordError("Record does not match the separately supplied expected commitment")
    return actual


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise RecordError(f"Duplicate JSON key: {key}")
        result[key] = value
    return result


def _reject_numeric_constant(value: str) -> None:
    raise RecordError(f"JSON decimals and nonfinite values are forbidden: {value}")


def load_record(path: Path | str) -> dict[str, Any]:
    with Path(path).open("rb") as handle:
        data = handle.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise RecordError("Record exceeds the 128 KiB bound")
    try:
        record = json.loads(data.decode("utf-8"), object_pairs_hook=_unique_object,
                            parse_float=_reject_numeric_constant,
                            parse_constant=_reject_numeric_constant)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise RecordError("Record is not valid bounded UTF-8 JSON") from exc
    return validate_record(record)


def make_record(scenario_id: str = "quantum-lab-001", seed: int = 7, shots: int = 4096,
                visibility_ppm: int = 930000, oracle_strength_ppm: int = 500000) -> dict[str, Any]:
    scenario = _validate_scenario({
        "scenario_id": scenario_id, "seed": seed, "shots_per_setting": shots,
        "visibility_ppm": visibility_ppm, "oracle_strength_ppm": oracle_strength_ppm,
        "provenance": "SIMULATED",
        "sampler": "python-mt19937-getrandbits-v1/common-random-numbers",
    })
    correlations = _correlations(visibility_ppm, oracle_strength_ppm)
    branches = {}
    for name in ("null", "physical", "oracle"):
        counts = _sample(seed, shots, correlations[name])
        with localcontext() as ctx:
            ctx.prec = 50
            expected = correlations[name] * 4
        branches[name] = {
            "provenance": "ASSUMED-IMPOSSIBLE" if name == "oracle" else "SIMULATED",
            "oracle_axioms": ["post_quantum_correlation"] if name == "oracle" else [],
            "expected_chsh": _decimal(expected),
            "sampled_chsh": _sampled_chsh(counts, shots),
            "expected_classification": _classification(
                0 if name == "null" else visibility_ppm,
                oracle_strength_ppm if name == "oracle" else 0),
            "counts": counts,
        }
    record = {"schema": SCHEMA, "context": dict(CONTEXT), "scenario": scenario,
              "branches": branches, "limitations": list(LIMITATIONS)}
    validate_record(record)
    return record


def write_record(path: Path | str, record: dict[str, Any], overwrite: bool = False) -> None:
    """Atomically publish a complete file; replacing one requires explicit opt-in."""
    destination = Path(path).absolute()
    if destination.is_symlink():
        raise RecordError("Refusing a symlinked output path")
    data = canonical_bytes(record) + b"\n"
    temporary: str | None = None
    try:
        with tempfile.NamedTemporaryFile(prefix=".oraclelab-", dir=destination.parent,
                                         delete=False) as handle:
            temporary = handle.name
            os.chmod(temporary, 0o600)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        if overwrite:
            os.replace(temporary, destination)
        else:
            # A hard-link publish is atomic and fails if the destination exists.
            os.link(temporary, destination)
    finally:
        if temporary is not None:
            Path(temporary).unlink(missing_ok=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    simulate = commands.add_parser("simulate", help="Create a synthetic experiment receipt")
    simulate.add_argument("--output", type=Path, required=True)
    simulate.add_argument("--scenario-id", default="quantum-lab-001")
    simulate.add_argument("--seed", type=int, default=7)
    simulate.add_argument("--shots", type=int, default=4096)
    simulate.add_argument("--visibility-ppm", type=int, default=930000)
    simulate.add_argument("--oracle-strength-ppm", type=int, default=500000)
    simulate.add_argument("--overwrite", action="store_true")
    verify = commands.add_parser("verify", help="Check structure and an optional external commitment")
    verify.add_argument("--input", type=Path, required=True)
    verify.add_argument("--expected-commitment")
    args = parser.parse_args(argv)
    try:
        if args.command == "simulate":
            record = make_record(args.scenario_id, args.seed, args.shots,
                                 args.visibility_ppm, args.oracle_strength_ppm)
            write_record(args.output, record, args.overwrite)
            result = {"created": str(args.output), "commitment": commitment(record),
                      "record_type": "synthetic experiment", "physical_evidence": False}
        else:
            record = load_record(args.input)
            digest = (verify_commitment(record, args.expected_commitment)
                      if args.expected_commitment is not None else commitment(record))
            result = {"valid_structure": True, "commitment": digest,
                      "external_commitment_verified": args.expected_commitment is not None,
                      "physical_evidence": False}
        print(json.dumps(result, indent=2))
        return 0
    except (RecordError, OSError, ValueError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
