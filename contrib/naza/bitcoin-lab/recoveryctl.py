#!/usr/bin/env python3
"""Verify and exercise owner-opt-in recovery using the existing private node.

No native patch is added. The inherited fee source and a separate, fixed set of
recovery/integration helpers must match their source locks before and after the
test. The test creates fresh, owned loopback regtest nodes and demo wallets only.
"""
from __future__ import annotations

import argparse
import configparser
import json
import os
from pathlib import Path
import subprocess
import sys
import uuid

import feectl
import recovery_policy
import splitctl


ROOT = Path(__file__).resolve().parent
ControlError = splitctl.SplitError
FEATURE = "integration/feature_labsplit_recovery.py"
LOCK_SCHEMA = "bitcoin-innovation-lab/recovery-source-lock/v1"
LOCKED_FILES = frozenset({
    FEATURE, "recoveryctl.py", "recovery_policy.py", "psbt_review.py",
    "psbt_advisory.py", "naza_attest.py", "naza_adapter.py", "split_manifest.py",
    "feectl.py", "psbtctl.py", "splitctl.py", "forkctl.py",
})
REQUIRED_CHECKS = frozenset({
    "policy_matches_native_descriptor", "explicit_opt_in_funding",
    "owner_v0_before_delay", "owner_v2_before_delay",
    "recovery_v0_one_signature_incomplete", "recovery_v2_one_signature_incomplete",
    "recovery_v0_two_distinct_signers", "recovery_v2_two_distinct_signers",
    "recovery_before_boundary_refused", "recovery_at_boundary_allowed",
    "recovery_wrong_version_refused", "recovery_wrong_sequence_refused",
    "recovery_wrong_domain_refused", "owner_witness_branch_selected",
    "recovery_witness_branch_selected", "owner_remains_eligible_after_recovery_maturity",
    "independent_owner_v0_review",
    "independent_owner_v2_review", "independent_recovery_v0_review",
    "independent_recovery_v2_review", "native_recovery_spends_mined",
    "reorg_evicts_immature_recovery", "funding_reconfirmation_moves_maturity",
    "reorg_before_new_boundary_refused", "reorg_at_new_boundary_allowed",
    "reindex_preserves_recovery_chain", "all_checks_passed",
})
REQUIRED_ADVISORY_CHECKS = frozenset({
    "recovery_advisory_verified_unsigned_and_signed",
    "recovery_advisory_separate_commitment_verified",
})
BINARY_ENVIRONMENT = {
    "BITCOIN_BIN": "bitcoin", "BITCOIND": "bitcoind",
    "BITCOIN_BENCH": "bench_bitcoin", "BITCOINCLI": "bitcoin-cli",
    "BITCOINUTIL": "bitcoin-util", "BITCOINTX": "bitcoin-tx",
    "BITCOINCHAINSTATE": "bitcoin-chainstate", "BITCOINWALLET": "bitcoin-wallet",
}


def read_lock(root: Path = ROOT) -> dict:
    root = splitctl._safe_path(root)
    lock = splitctl._read_json(root / "recovery.lock.json")
    if (set(lock) != {"schema", "native_stage", "native_parent", "native_patch_added", "files"}
            or lock["schema"] != LOCK_SCHEMA or lock["native_stage"] != "fee"
            or lock["native_patch_added"] is not False):
        raise ControlError("Unexpected recovery source-lock schema or native stage")
    parent = lock["native_parent"]
    if (type(parent) is not dict or set(parent) != {"path", "sha256"}
            or parent["path"] != "fee.lock.json"
            or parent["sha256"] != splitctl._sha(root / "fee.lock.json")):
        raise ControlError("Recovery source lock differs from the preserved fee parent")
    files = lock["files"]
    if type(files) is not list or len(files) != len(LOCKED_FILES):
        raise ControlError("Recovery source lock must cover the exact helper set")
    names = set()
    for entry in files:
        if type(entry) is not dict or set(entry) != {"path", "sha256"}:
            raise ControlError("Invalid recovery helper identity")
        name = entry["path"]
        splitctl._project_path(root, name)
        if (name not in LOCKED_FILES or name in names or type(entry["sha256"]) is not str
                or not splitctl.HEX64.fullmatch(entry["sha256"])):
            raise ControlError("Duplicate, missing or unexpected recovery helper identity")
        names.add(name)
    if names != LOCKED_FILES:
        raise ControlError("Recovery source lock omits required helper code")
    return lock


def verify(root: Path = ROOT) -> dict:
    root = splitctl._safe_path(root)
    lock = read_lock(root)
    for entry in lock["files"]:
        if splitctl._sha(splitctl._project_path(root, entry["path"])) != entry["sha256"]:
            raise ControlError(f"Recovery helper differs from its pinned digest: {entry['path']}")
    native = feectl.verify(root)
    if native["state"] != "fee":
        raise ControlError("Recovery testing requires the completed existing fee source")
    return {"state": "recovery_helpers_verified", "native_stage": native["state"],
            "commit": native["commit"], "source": native["source"],
            "native_patch_added": False, "helper_count": len(lock["files"]),
            "lock_sha256": splitctl._sha(root / "recovery.lock.json")}


def _read_native_config(source: Path) -> Path:
    path = splitctl._safe_path(source / "build/test/config.ini")
    if not path.is_file():
        raise ControlError("Build the inherited fee source before testing recovery")
    parser = configparser.ConfigParser(interpolation=None)
    try:
        with path.open(encoding="utf-8") as stream:
            parser.read_file(stream)
        expected = {"SRCDIR": source, "BUILDDIR": source / "build",
                    "RPCAUTH": source / "share/rpcauth/rpcauth.py"}
        for key, value in expected.items():
            if splitctl._safe_path(Path(parser["environment"][key])) != value:
                raise ControlError("Native test configuration points outside the verified source/build")
        if parser["environment"].get("EXEEXT") != "":
            raise ControlError("This native recovery controller currently requires Unix binaries")
        for component in ("ENABLE_WALLET", "ENABLE_CLI", "ENABLE_BITCOIND", "ENABLE_BITCOIN_UTIL"):
            if not parser.getboolean("components", component):
                raise ControlError(f"Required native build component is disabled: {component}")
    except (configparser.Error, KeyError, ValueError) as exc:
        raise ControlError("Invalid native test build configuration") from exc
    return path


def _binary_identities(source: Path, baseline: Path) -> list[dict]:
    identities = []
    paths = [baseline / "build/bin/bitcoind"] + [source / "build/bin" / name for name in
                                               ("bitcoind", "bitcoin-cli", "bitcoin-util")]
    for path in paths:
        path = splitctl._safe_path(path)
        if not path.is_file() or not os.access(path, os.X_OK):
            raise ControlError(f"Required built executable is unavailable: {path}")
        identities.append({"path": str(path), "bytes": path.stat().st_size,
                           "sha256": splitctl._sha(path)})
    return identities


def _test_environment(source: Path, run_parent: Path) -> dict[str, str]:
    environment = dict(os.environ)
    # The inherited test framework permits binary overrides. This controller
    # selects its verified build paths instead of inheriting those overrides.
    environment.pop("BITCOIN_CMD", None)
    for key, name in BINARY_ENVIRONMENT.items():
        environment[key] = str(source / "build/bin" / name)
    temp = run_parent / "tmp"
    temp.mkdir(mode=0o700)
    environment["TMPDIR"] = str(temp)
    return environment


def _run_stream(command: list[str], cwd: Path, environment: dict[str, str]) -> None:
    result = subprocess.run(command, cwd=cwd, env=environment, check=False)
    if result.returncode != 0:
        raise ControlError(f"Native recovery scenario failed with exit code {result.returncode}")


def validate_native_report(result: dict, baseline_binary: Path, *, naza_required: bool) -> dict:
    checks = result.get("checks")
    cleanup = result.get("cleanup")
    if (result.get("success") is not True or type(checks) is not dict
            or not REQUIRED_CHECKS.issubset(checks) or any(value is not True for value in checks.values())
            or type(cleanup) is not dict or cleanup.get("all_owned_nodes_stopped") is not True
            or result.get("baseline_binary") != str(baseline_binary)):
        raise ControlError("Native recovery report lacks required checks, expected baseline or cleanup")
    try:
        policy = recovery_policy.verify_policy(result.get("policy"), result.get("policy_digest"))
    except recovery_policy.RecoveryPolicyError as exc:
        raise ControlError("Native recovery report has an invalid public policy or digest") from exc
    reviews = result.get("recovery_reviews")
    expected = {"owner-v0": (0, "owner"), "owner-v2": (2, "owner"),
                "recovery-v0": (0, "recovery"), "recovery-v2": (2, "recovery"),
                "mature-owner-alternative-v2": (2, "owner"), "reorg-recovery-v2": (2, "recovery")}
    if type(reviews) is not list or len(reviews) != len(expected):
        raise ControlError("Native recovery report must contain six named independent proposal reviews")
    seen = set()
    recovery_intents = set()
    for entry in reviews:
        if (type(entry) is not dict or type(entry.get("label")) is not str
                or type(entry.get("psbt_version")) is not int
                or type(entry.get("requested_branch")) is not str):
            raise ControlError("Invalid native recovery review identity")
        identity = entry["psbt_version"], entry["requested_branch"]
        label = entry["label"]
        if label not in expected or expected[label] != identity or label in seen:
            raise ControlError("Missing or duplicate owner/recovery proposal version")
        seen.add(label)
        review = entry.get("review")
        if (type(review) is not dict or review.get("status") != "RECOVERY_PROPOSAL_REVIEWED"
                or review.get("approved") is not True or review.get("passes_selected_review_policy") is not True
                or type(review.get("selection")) is not dict
                or review["selection"].get("requested_branch") != identity[1]
                or review["selection"].get("expected_policy_digest") != result["policy_digest"]
                or review.get("policy") != policy
                or type(review.get("container")) is not dict
                or type(review["container"].get("psbt_version")) is not int
                or review["container"]["psbt_version"] != identity[0]
                or type(review.get("branch")) is not dict
                or review["branch"].get("requested") != identity[1]
                or review["branch"].get("executed_branch_verified") is not False
                or review["branch"].get("maturity_verified") is not False):
            raise ControlError("Native recovery report includes an incomplete proposal review")
        authority = review.get("authority")
        if (type(authority) is not dict or any(authority.get(name) is not False for name in
                ("spending_authority", "consensus_authority", "owner_authorization_supplied", "broadcast_authority"))):
            raise ControlError("Independent recovery review must confer no authority")
        intent = review.get("unsigned_intent_digest")
        if type(intent) is not str or not splitctl.HEX64.fullmatch(intent):
            raise ControlError("Independent recovery review omits the exact unsigned intent")
        if identity[1] == "recovery":
            recovery_intents.add(intent)
    maturity = result.get("maturity")
    names = ("funding_height", "delay_blocks", "earliest_inclusion_height", "observed_before_tip", "eligible_tip")
    if (type(maturity) is not dict or any(type(maturity.get(key)) is not int for key in names)
            or maturity["funding_height"] < 0 or maturity["delay_blocks"] != policy["delay_blocks"]
            or maturity["earliest_inclusion_height"] != maturity["funding_height"] + maturity["delay_blocks"]
            or maturity["observed_before_tip"] + 2 != maturity["earliest_inclusion_height"]
            or maturity["eligible_tip"] + 1 != maturity["earliest_inclusion_height"]):
        raise ControlError("Native recovery report does not establish both sides of the maturity boundary")
    if naza_required:
        if not REQUIRED_ADVISORY_CHECKS.issubset(checks):
            raise ControlError("Native recovery report omits requested advisory checks")
        advisory = result.get("recovery_advisory")
        if type(advisory) is not dict:
            raise ControlError("Native recovery report omits requested advisory evidence")
        demo, verified = advisory.get("report"), advisory.get("signed_verification")
        if (type(demo) is not dict or demo.get("success") is not True
                or demo.get("source_provenance") != "SIMULATED"
                or any(demo.get(name) is not False for name in
                       ("spending_authority", "consensus_authority", "physical_claim_verified", "private_keys_saved"))
                or demo.get("unsigned_intent_digest") not in recovery_intents
                or type(verified) is not dict or verified.get("status") != "AUTHENTICATED_INTENT_ADVISORY"
                or verified.get("unsigned_intent_digest") != demo["unsigned_intent_digest"]
                or any(verified.get(name) is not False for name in
                       ("spending_authority", "consensus_authority", "sequence_consumed"))):
            raise ControlError("Native recovery report does not establish the requested advisory binding and limits")
    return checks


def native_test(report_path: Path | None = None, naza_python: str | None = None,
                root: Path = ROOT) -> dict:
    root = splitctl._safe_path(root)
    before = verify(root)
    feectl._original_psbt(root)
    source = feectl.source_path(root)
    baseline = splitctl._baseline_verified(root)
    run_parent = splitctl._project_path(root, f".state/recovery-tests/{uuid.uuid4().hex}")
    destination = run_parent / "report.json" if report_path is None else Path(report_path)
    if not destination.is_absolute():
        destination = root / destination
    destination = splitctl._safe_path(destination)
    if not destination.is_relative_to(root) or destination.is_relative_to(root / ".work") or destination.is_relative_to(root / ".git"):
        raise ControlError("Test report must stay inside this project and outside source checkouts")
    companions = [destination] + [destination.with_name(destination.stem + suffix) for suffix in
                                 ("-vectors", "-manifest.json", "-naza", "-controller.json")]
    if any(path.exists() for path in companions):
        raise ControlError("Choose a new report path; existing reports and companion files are never overwritten")
    for path in companions:
        splitctl._safe_path(path)
    config = _read_native_config(source)
    binaries = _binary_identities(source, baseline)
    command = [sys.executable, str(splitctl._project_path(root, FEATURE)),
               f"--configfile={config}", f"--baseline-bitcoind={baseline / 'build/bin/bitcoind'}",
               f"--project-root={root}", f"--report={destination}",
               f"--tmpdir={run_parent / 'nodes'}", f"--cachedir={run_parent / 'cache'}"]
    if naza_python is not None:
        command.append(f"--naza-python={splitctl._program(naza_python)}")
    run_parent.mkdir(parents=True, exist_ok=False, mode=0o700)
    destination.parent.mkdir(parents=True, exist_ok=True)
    environment = _test_environment(source, run_parent)
    _run_stream(command, root, environment)
    result = splitctl._read_json(destination, maximum=4 * 1024 * 1024)
    checks = validate_native_report(result, baseline / "build/bin/bitcoind", naza_required=naza_python is not None)
    after = verify(root)
    feectl._original_psbt(root)
    if before != after or _binary_identities(source, baseline) != binaries:
        raise ControlError("Source or executable identities changed during the recovery scenario")
    receipt = {"schema": "bitcoin-innovation-lab/recovery-controller-run/v1", "tested": True,
               "report": str(destination), "report_sha256": splitctl._sha(destination),
               "baseline_binary": str(baseline / "build/bin/bitcoind"), "command": command,
               "source_verification": after, "binary_identities": binaries,
               "native_build_performed": False, "binary_identities_unchanged": True,
               "naza_integration_requested": naza_python is not None,
               "fixed_binary_environment": {key: environment[key] for key in BINARY_ENVIRONMENT},
               "checks": checks}
    receipt_path = destination.with_name(destination.stem + "-controller.json")
    with receipt_path.open("x", encoding="utf-8") as stream:
        json.dump(receipt, stream, indent=2)
        stream.write("\n")
    return receipt


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("verify", help="Verify recovery helpers and the unchanged native fee source")
    tester = commands.add_parser("test", help="Exercise opted-in recovery on fresh private regtest nodes")
    tester.add_argument("--report", type=Path)
    tester.add_argument("--naza-python")
    args = parser.parse_args(argv)
    try:
        result = verify() if args.command == "verify" else native_test(args.report, args.naza_python)
        print(json.dumps(result, indent=2))
        return 0
    except (ControlError, OSError, ValueError, KeyError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
