#!/usr/bin/env python3
"""Prepare, verify, build and exercise the private fee-only PSBT increment.

The preceding PSBT source, patches and lock remain separately verified. This
controller accepts five exact source stages in a new checkout and applies four
pinned patches in order. It never resets/cleans earlier source, installs build
dependencies, signs a user transaction or connects to a public network.
"""
from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import sys
import uuid

import psbtctl
import splitctl


ROOT = Path(__file__).resolve().parent
STAGES = ("upstream", "baseline", "split", "psbt", "fee")
FEATURE = "test/functional/feature_labsplit_fee.py"
PATCH = "patches/0004-private-psbt-fee-replacement.patch"
MAX_JOBS = 8
ControlError = splitctl.SplitError
REQUIRED_CHECKS = frozenset({
    "private_fee_psbt_v0",
    "private_fee_psbt_v2",
    "explicit_rate_and_change_required",
    "recipient_override_and_nonowned_change_rejected",
    "insufficient_fee_and_change_rejected",
    "exact_context_and_unsigned_proposal",
    "original_inputs_sequences_version_locktime_preserved",
    "only_designated_change_reduced_or_removed",
    "proposal_does_not_sign_or_broadcast",
    "default_all_owner_signatures_invalid_for_replacement",
    "replacement_signed_admitted_and_mined",
    "stale_and_confirmed_original_rejected",
    "wrong_context_and_inactive_context_rejected",
    "automatic_bumpfee_still_refused",
    "independent_parser_matches_native_identities",
    "independent_fee_review_passed",
    "reindex_preserves_replacement_chain",
    "all_assertions_passed",
})
REQUIRED_ADVISORY_CHECKS = frozenset({
    "old_intent_advisory_rejected_for_replacement",
    "fresh_replacement_advisory_verified_after_signing",
})


def source_path(root: Path = ROOT) -> Path:
    return splitctl._project_path(splitctl._safe_path(root), ".work/bitcoin-fee")


def read_lock(root: Path = ROOT) -> dict:
    root = splitctl._safe_path(root)
    previous = psbtctl.read_lock(root)
    lock = splitctl._read_json(root / "fee.lock.json")
    required = {"schema_version", "previous_lock_sha256", "repository", "release",
                "tag", "tag_object", "commit", "patches", "files"}
    if set(lock) != required or type(lock["schema_version"]) is not int or lock["schema_version"] != 1:
        raise ControlError("Unexpected fee source-lock schema")
    if lock["previous_lock_sha256"] != splitctl._sha(root / "psbt.lock.json"):
        raise ControlError("Previous PSBT lock differs from its pinned digest")
    for name in ("repository", "release", "tag", "tag_object", "commit"):
        if type(lock[name]) is not str or lock[name] != previous[name]:
            raise ControlError(f"Fee and previous PSBT identity disagree: {name}")
    patches = lock["patches"]
    if type(patches) is not list or len(patches) != 4 or patches[:3] != previous["patches"]:
        raise ControlError("Exactly four ordered patches preserving the previous PSBT increment are required")
    fourth = patches[3]
    if (type(fourth) is not dict or set(fourth) != {"path", "sha256"}
            or fourth["path"] != PATCH or type(fourth["sha256"]) is not str
            or not splitctl.HEX64.fullmatch(fourth["sha256"])):
        raise ControlError("Invalid fee patch identity")
    if splitctl._sha(splitctl._project_path(root, PATCH)) != fourth["sha256"]:
        raise ControlError("Fee patch differs from its pinned digest")
    files = lock["files"]
    if type(files) is not list or not 1 <= len(files) <= 512:
        raise ControlError("Invalid fee source-file manifest")
    previous_files = {entry["path"]: entry for entry in previous["files"]}
    seen = set()
    for entry in files:
        if type(entry) is not dict or set(entry) != {"path", *(stage + "_sha256" for stage in STAGES)}:
            raise ControlError("Invalid fee source-file entry")
        name = entry["path"]
        splitctl._project_path(root, name)
        if name in seen or name == ".git" or name.startswith((".git/", "build/", ".work/")):
            raise ControlError("Duplicate or reserved source-file path")
        seen.add(name)
        for stage in STAGES:
            value = entry[stage + "_sha256"]
            if value is None and stage != "fee":
                continue
            if type(value) is not str or not splitctl.HEX64.fullmatch(value):
                raise ControlError("Invalid source-file digest")
        if name in previous_files:
            for stage in STAGES[:4]:
                if entry[stage + "_sha256"] != previous_files[name][stage + "_sha256"]:
                    raise ControlError("Fee manifest alters a historical source identity")
        elif len({entry[stage + "_sha256"] for stage in STAGES[:4]}) != 1:
            raise ControlError("Newly tracked source path disagrees across historical stages")
    if not set(previous_files).issubset(seen):
        raise ControlError("Fee manifest omits a previous PSBT source path")
    if len({tuple(entry[stage + "_sha256"] for entry in files) for stage in STAGES}) != len(STAGES):
        raise ControlError("Source stages must be distinguishable")
    return lock


def verify(root: Path = ROOT) -> dict:
    root = splitctl._safe_path(root)
    lock = read_lock(root)
    source = source_path(root)
    splitctl._safe_path(source / "build")
    splitctl._verify_identity(root, source, lock)
    git = splitctl._git
    if git(source, "diff", "--cached", "--name-only", "-z"):
        raise ControlError("Staged source changes exist; refusing mutation")
    for item in str(git(source, "ls-files", "-v", "-z")).split("\0"):
        if item and not item.startswith("H "):
            raise ControlError("Nonstandard Git index flags hide source state")
    if git(source, "diff", "--summary"):
        raise ControlError("Unexpected source mode/type/rename change")
    observed = {}
    for entry in lock["files"]:
        name = entry["path"]
        path = splitctl._project_path(source, name)
        observed[name] = splitctl._sha(path) if path.exists() else None
        if entry["upstream_sha256"] is not None:
            raw = git(source, "show", f"HEAD:{name}", binary=True)
            if hashlib.sha256(raw).hexdigest() != entry["upstream_sha256"]:
                raise ControlError(f"Pinned upstream tree disagrees with source lock: {name}")
        elif git(source, "ls-tree", "HEAD", "--", name):
            raise ControlError("Source manifest incorrectly calls an existing path new")
    stages = [stage for stage in STAGES if all(observed[e["path"]] == e[stage + "_sha256"] for e in lock["files"])]
    if len(stages) != 1:
        raise ControlError("Unexpected or partially applied source edits; inspect manually")
    stage = stages[0]
    expected_tracked = {e["path"] for e in lock["files"] if e["upstream_sha256"] is not None and e[stage + "_sha256"] != e["upstream_sha256"]}
    expected_new = {e["path"] for e in lock["files"] if e["upstream_sha256"] is None and e[stage + "_sha256"] is not None}
    if splitctl._names(str(git(source, "diff", "--name-only", "--no-renames", "-z"))) != expected_tracked:
        raise ControlError("Tracked changes extend outside the exact documented patches")
    if splitctl._names(str(git(source, "ls-files", "--others", "--exclude-standard", "-z"))) != expected_new:
        raise ControlError("Unexpected untracked source files")
    git(source, "diff", "--check")
    return {"state": stage, "commit": lock["commit"], "source": str(source)}


def _original_psbt(root: Path) -> Path:
    psbtctl._original_split(root)
    result = psbtctl.verify(root)
    if result["state"] != "psbt":
        raise ControlError("Prepare the previous PSBT increment with psbtctl.py prepare first")
    return Path(result["source"])


def prepare(root: Path = ROOT) -> dict:
    root = splitctl._safe_path(root)
    lock = read_lock(root)
    _original_psbt(root)
    source = source_path(root)
    git = splitctl._git
    if source.exists() and (not source.is_dir() or any(source.iterdir())):
        report = verify(root)
    else:
        baseline = splitctl._baseline_verified(root)
        source.parent.mkdir(parents=True, exist_ok=True)
        git(root, "clone", "--no-hardlinks", "--no-checkout", "--", str(baseline), str(source), timeout=600)
        git(source, "remote", "set-url", "origin", lock["repository"])
        if git(source, "rev-parse", f"refs/tags/{lock['tag']}") != lock["tag_object"]:
            raise ControlError("Cloned release tag differs from pin")
        git(source, "checkout", "--detach", lock["commit"])
        report = verify(root)
    for index in range(STAGES.index(report["state"]), 4):
        verify(root)
        patch = splitctl._project_path(root, lock["patches"][index]["path"])
        git(source, "apply", "--check", str(patch))
        git(source, "apply", str(patch))
        report = verify(root)
        if report["state"] != STAGES[index + 1]:
            raise ControlError("Patch did not produce its pinned next source state")
    _original_psbt(root)
    return report


def build(jobs: int = 2, cmake: str = "cmake", dependency_prefix: Path | None = None,
          root: Path = ROOT) -> dict:
    if type(jobs) is not int or not 1 <= jobs <= MAX_JOBS:
        raise ControlError(f"Build jobs must be between 1 and {MAX_JOBS}")
    if verify(root)["state"] != "fee":
        raise ControlError("Run prepare before building the fee source")
    _original_psbt(root)
    source = source_path(root)
    builddir = splitctl._safe_path(source / "build")
    if builddir.exists() and not builddir.is_dir():
        raise ControlError("Build path is not a directory")
    cache = splitctl._safe_path(builddir / "CMakeCache.txt")
    if cache.exists():
        for line in cache.read_text().splitlines():
            if line.startswith("CMAKE_HOME_DIRECTORY:INTERNAL=") and line.split("=", 1)[1] != str(source):
                raise ControlError("CMake cache belongs to a different source checkout")
    executable = splitctl._program(cmake)
    command = [executable, "-S", str(source), "-B", str(builddir),
               "-DBUILD_GUI=OFF", "-DENABLE_IPC=OFF", "-DBUILD_TESTS=ON",
               "-DBUILD_DAEMON=ON", "-DBUILD_CLI=ON", "-DENABLE_WALLET=ON"]
    if dependency_prefix is not None:
        prefix = splitctl._safe_path(dependency_prefix)
        if not prefix.is_dir() or any(c in str(prefix) for c in (";", "\n", "\r")):
            raise ControlError("Dependency prefix must be one existing directory")
        command.append(f"-DCMAKE_PREFIX_PATH={prefix}")
    splitctl._run_stream(command, source)
    splitctl._run_stream([executable, "--build", str(builddir), "--parallel", str(jobs)], source)
    verify(root)
    _original_psbt(root)
    for name in ("bitcoind", "bitcoin-cli"):
        binary = splitctl._safe_path(builddir / "bin" / name)
        if not binary.is_file() or not os.access(binary, os.X_OK):
            raise ControlError(f"Build did not produce a required executable: {binary}")
    return {"built": True, "source": str(source), "binary_directory": str(builddir / "bin"), "jobs": jobs}


def validate_native_report(result: dict, baseline_binary: Path, *, naza_required: bool) -> dict:
    checks = result.get("checks")
    cleanup = result.get("cleanup")
    if (result.get("success") is not True or type(cleanup) is not dict or cleanup.get("all_owned_nodes_stopped") is not True
            or type(checks) is not dict or not REQUIRED_CHECKS.issubset(checks)
            or any(value is not True for value in checks.values())
            or result.get("baseline_binary") != str(baseline_binary)):
        raise ControlError("Native fee report lacks required checks, expected baseline, or owned-node cleanup")
    reviews = result.get("fee_reviews")
    if (type(reviews) is not list or len(reviews) != 2
            or any(type(entry) is not dict for entry in reviews)
            or any(type(entry.get("psbt_version")) is not int for entry in reviews)
            or {entry.get("psbt_version") for entry in reviews} != {0, 2}):
        raise ControlError("Native fee report omits the two independently reviewed proposal versions")
    intent_pairs = set()
    for entry in reviews:
        review = entry.get("review")
        if (type(review) is not dict or review.get("status") != "FEE_REPLACEMENT_REVIEWED"
                or review.get("approved") is not True or review.get("passes_selected_review_policy") is not True
                or type(review.get("authority")) is not dict
                or any(review["authority"].get(name) is not False for name in (
                    "spending_authority", "consensus_authority", "owner_authorization_supplied", "broadcast_authority"))):
            raise ControlError("Native fee report has an incomplete independent fee review")
        identities = [review.get(name) for name in ("original", "replacement")]
        if (any(type(item) is not dict for item in identities)
                or any(type(item.get("unsigned_intent_digest")) is not str
                       or not splitctl.HEX64.fullmatch(item["unsigned_intent_digest"]) for item in identities)
                or identities[0]["unsigned_intent_digest"] == identities[1]["unsigned_intent_digest"]):
            raise ControlError("Native fee report does not establish distinct original and replacement intents")
        intent_pairs.add(tuple(item["unsigned_intent_digest"] for item in identities))
    if naza_required:
        if not REQUIRED_ADVISORY_CHECKS.issubset(checks):
            raise ControlError("Native fee report omits requested advisory checks")
        advisory = result.get("fee_advisory")
        if (type(advisory) is not dict or advisory.get("old_advisory_rejected") is not True
                or advisory.get("old_error") != "WRONG_CONTEXT"):
            raise ControlError("Native fee report omits old-intent advisory refusal")
        previous = advisory.get("original_report")
        replacement = advisory.get("replacement_report")
        verified = advisory.get("signed_verification")
        if any(type(entry) is not dict for entry in (previous, replacement, verified)):
            raise ControlError("Native fee report omits the requested advisory evidence")
        for report in (previous, replacement):
            if (report.get("success") is not True or report.get("source_provenance") != "SIMULATED"
                    or any(report.get(name) is not False for name in ("spending_authority", "consensus_authority", "physical_claim_verified", "private_keys_saved"))
                    or type(report.get("unsigned_intent_digest")) is not str
                    or not splitctl.HEX64.fullmatch(report["unsigned_intent_digest"])):
                raise ControlError("Native fee report does not establish the requested advisory limits")
        if (previous["unsigned_intent_digest"] == replacement["unsigned_intent_digest"]
                or (previous["unsigned_intent_digest"], replacement["unsigned_intent_digest"]) not in intent_pairs
                or verified.get("status") != "AUTHENTICATED_INTENT_ADVISORY"
                or verified.get("unsigned_intent_digest") != replacement["unsigned_intent_digest"]
                or any(verified.get(name) is not False for name in ("spending_authority", "consensus_authority", "sequence_consumed"))):
            raise ControlError("Native fee report does not establish changed intent and replacement advisory binding")
    return checks


def native_test(report_path: Path | None = None, naza_python: str | None = None,
                root: Path = ROOT) -> dict:
    root = splitctl._safe_path(root)
    if verify(root)["state"] != "fee":
        raise ControlError("Native testing requires the completed fee source")
    _original_psbt(root)
    source = source_path(root)
    baseline = splitctl._baseline_verified(root)
    run_parent = splitctl._project_path(root, f".state/fee-tests/{uuid.uuid4().hex}")
    destination = run_parent / "report.json" if report_path is None else Path(report_path)
    if not destination.is_absolute():
        destination = root / destination
    destination = splitctl._safe_path(destination)
    if not destination.is_relative_to(root):
        raise ControlError("Test report must stay inside this project")
    if destination.exists():
        raise ControlError("Choose a new report path; existing reports are never overwritten")
    config = splitctl._safe_path(source / "build/test/config.ini")
    feature = splitctl._project_path(source, FEATURE)
    if not config.is_file() or not feature.is_file():
        raise ControlError("Native test configuration/script is unavailable; build first")
    baseline_binary = splitctl._safe_path(baseline / "build/bin/bitcoind")
    for binary in (baseline_binary, splitctl._safe_path(source / "build/bin/bitcoind"), splitctl._safe_path(source / "build/bin/bitcoin-cli")):
        if not binary.is_file() or not os.access(binary, os.X_OK):
            raise ControlError(f"Required built executable is unavailable: {binary}")
    command = [sys.executable, str(feature), f"--configfile={config}",
               f"--baseline-bitcoind={baseline_binary}", f"--project-root={root}",
               f"--report={destination}", f"--tmpdir={run_parent / 'nodes'}",
               f"--cachedir={run_parent / 'cache'}"]
    if naza_python is not None:
        command.append(f"--naza-python={splitctl._program(naza_python)}")
    run_parent.mkdir(parents=True, exist_ok=False, mode=0o700)
    destination.parent.mkdir(parents=True, exist_ok=True)
    splitctl._run_stream(command, source)
    result = splitctl._read_json(destination, maximum=2 * 1024 * 1024)
    checks = validate_native_report(result, baseline_binary, naza_required=naza_python is not None)
    verify(root)
    _original_psbt(root)
    return {"tested": True, "report": str(destination), "baseline_binary": str(baseline_binary),
            "naza_integration_requested": naza_python is not None, "checks": checks}


def main() -> int:
    import json
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("prepare", help="Prepare a separate checkout with all four pinned patches")
    commands.add_parser("verify", help="Verify the exact fee source identity and preserved PSBT lock")
    builder = commands.add_parser("build", help="Compile verified source using existing dependencies")
    builder.add_argument("--jobs", type=int, default=2)
    builder.add_argument("--cmake", default="cmake")
    builder.add_argument("--dependency-prefix", type=Path)
    tester = commands.add_parser("test", help="Exercise fee-only proposals and native replacement admission")
    tester.add_argument("--report", type=Path)
    tester.add_argument("--naza-python")
    args = parser.parse_args()
    try:
        if args.command == "prepare":
            result = prepare()
        elif args.command == "verify":
            result = verify()
        elif args.command == "build":
            result = build(args.jobs, args.cmake, args.dependency_prefix)
        else:
            result = native_test(args.report, args.naza_python)
        print(json.dumps(result, indent=2))
        return 0
    except (ControlError, OSError, ValueError, KeyError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
