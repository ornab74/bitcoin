#!/usr/bin/env python3
"""Prepare, verify, build and exercise the private Lab PSBT wallet increment.

The original two-patch split and its source lock remain separate. This controller
accepts four exact stages in a new checkout and applies three pinned patches in
order. It never fetches, resets or cleans an existing source tree, installs build
dependencies, or connects a node to a public network.
"""
from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import sys
import uuid

import splitctl

ROOT = Path(__file__).resolve().parent
STAGES = ("upstream", "baseline", "split", "psbt")
FEATURE = "test/functional/feature_labsplit_psbt.py"
PATCH = "patches/0003-fork-aware-psbt.patch"
MAX_JOBS = 8
ControlError = splitctl.SplitError
REQUIRED_CHECKS = frozenset({
    "historical_standard_psbt_v0_v2_preserved",
    "active_height_and_anchor_signing_policy",
    "inherited_legacy_psbt_signed_and_mined",
    "baseline_rejects_private_container_magic",
    "native_wallet_segwit-v0_fund_sign_finalize",
    "native_wallet_taproot-v2_fund_sign_finalize",
    "raw_conversion_preserves_domain_v0_v2",
    "two_wallet_multisig_v0_combine_finalize",
    "two_wallet_multisig_v2_combine_finalize",
    "wrong_height_anchor_chain_and_mixed_context_rejected",
    "context_removal_and_magic_downgrade_rejected",
    "contradictory_utxo_metadata_rejected",
    "unsigned_join_retains_context_and_refuses_signed_or_mixed",
    "invalid_final_script_cannot_extract_complete_transaction",
    "unsupported_automatic_wallet_paths_fail_explicitly",
    "all_psbt_wallet_transactions_mined",
    "reorg_across_activation_rechecks_signing_context",
    "psbt_spends_survive_reindex_and_restart",
    "independent_parser_matches_native_transaction_identities",
    "all_assertions_passed",
})
REQUIRED_ADVISORY_CHECKS = frozenset({
    "hybrid_advisory_survives_owner_signatures_without_authority",
    "separate_psbt_commits_unsigned_intent_advisory_certificate",
    "hybrid_advisory_anchor_via_native_psbt",
    "intent_advisory_anchor_verified_after_reorg_reindex",
})


def source_path(root: Path = ROOT) -> Path:
    return splitctl._project_path(splitctl._safe_path(root), ".work/bitcoin-psbt")


def read_lock(root: Path = ROOT) -> dict:
    root = splitctl._safe_path(root)
    previous = splitctl.read_lock(root)
    lock = splitctl._read_json(root / "psbt.lock.json")
    required = {"schema_version", "previous_lock_sha256", "repository", "release",
                "tag", "tag_object", "commit", "patches", "files"}
    if set(lock) != required or type(lock["schema_version"]) is not int or lock["schema_version"] != 1:
        raise ControlError("Unexpected PSBT source-lock schema")
    if lock["previous_lock_sha256"] != splitctl._sha(root / "split.lock.json"):
        raise ControlError("Previous split lock differs from its pinned digest")
    for name in ("repository", "release", "tag", "tag_object", "commit"):
        if type(lock[name]) is not str or lock[name] != previous[name]:
            raise ControlError(f"PSBT and original split identity disagree: {name}")
    patches = lock["patches"]
    if type(patches) is not list or len(patches) != 3 or patches[:2] != previous["patches"]:
        raise ControlError("Exactly three ordered patches preserving the original split are required")
    third = patches[2]
    if (type(third) is not dict or set(third) != {"path", "sha256"}
            or third["path"] != PATCH or type(third["sha256"]) is not str
            or not splitctl.HEX64.fullmatch(third["sha256"])):
        raise ControlError("Invalid PSBT patch identity")
    if splitctl._sha(splitctl._project_path(root, PATCH)) != third["sha256"]:
        raise ControlError("PSBT patch differs from its pinned digest")
    files = lock["files"]
    if type(files) is not list or not 1 <= len(files) <= 384:
        raise ControlError("Invalid PSBT source-file manifest")
    previous_files = {entry["path"]: entry for entry in previous["files"]}
    seen = set()
    for entry in files:
        if type(entry) is not dict or set(entry) != {"path", *(stage + "_sha256" for stage in STAGES)}:
            raise ControlError("Invalid PSBT source-file entry")
        name = entry["path"]
        splitctl._project_path(root, name)
        if name in seen or name == ".git" or name.startswith((".git/", "build/", ".work/")):
            raise ControlError("Duplicate or reserved source-file path")
        seen.add(name)
        for stage in STAGES:
            value = entry[stage + "_sha256"]
            if value is None and stage != "psbt":
                continue
            if type(value) is not str or not splitctl.HEX64.fullmatch(value):
                raise ControlError("Invalid source-file digest")
        if name in previous_files:
            for stage in STAGES[:3]:
                if entry[stage + "_sha256"] != previous_files[name][stage + "_sha256"]:
                    raise ControlError("PSBT manifest alters a historical source identity")
        elif len({entry[stage + "_sha256"] for stage in STAGES[:3]}) != 1:
            raise ControlError("Newly tracked source path disagrees across historical stages")
    if not set(previous_files).issubset(seen):
        raise ControlError("PSBT manifest omits an original split source path")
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


def _original_split(root: Path) -> Path:
    result = splitctl.verify(root)
    if result["state"] != "split":
        raise ControlError("Prepare the original split with splitctl.py prepare first")
    return Path(result["source"])


def prepare(root: Path = ROOT) -> dict:
    root = splitctl._safe_path(root)
    lock = read_lock(root)
    _original_split(root)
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
    for index in range(STAGES.index(report["state"]), 3):
        verify(root)
        patch = splitctl._project_path(root, lock["patches"][index]["path"])
        git(source, "apply", "--check", str(patch))
        git(source, "apply", str(patch))
        report = verify(root)
        if report["state"] != STAGES[index + 1]:
            raise ControlError("Patch did not produce its pinned next source state")
    _original_split(root)
    return report


def build(jobs: int = 2, cmake: str = "cmake", dependency_prefix: Path | None = None,
          root: Path = ROOT) -> dict:
    if type(jobs) is not int or not 1 <= jobs <= MAX_JOBS:
        raise ControlError(f"Build jobs must be between 1 and {MAX_JOBS}")
    if verify(root)["state"] != "psbt":
        raise ControlError("Run prepare before building the PSBT source")
    _original_split(root)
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
        raise ControlError("Native report lacks required successful checks, expected baseline, or owned-node cleanup")
    if naza_required:
        if not REQUIRED_ADVISORY_CHECKS.issubset(checks):
            raise ControlError("Native report omits requested advisory checks")
        intent = result.get("intent_advisory")
        if type(intent) is not dict or type(intent.get("report")) is not dict or type(intent.get("signed_verification")) is not dict:
            raise ControlError("Native report omits the requested intent advisory evidence")
        report, verified = intent["report"], intent["signed_verification"]
        if (report.get("success") is not True or report.get("source_provenance") != "SIMULATED"
                or any(report.get(name) is not False for name in ("spending_authority", "consensus_authority", "physical_claim_verified", "private_keys_saved"))
                or verified.get("status") != "AUTHENTICATED_INTENT_ADVISORY"
                or verified.get("unsigned_intent_digest") != report.get("unsigned_intent_digest")
                or type(report.get("unsigned_intent_digest")) is not str
                or not splitctl.HEX64.fullmatch(report["unsigned_intent_digest"])
                or any(verified.get(name) is not False for name in ("spending_authority", "consensus_authority", "sequence_consumed"))):
            raise ControlError("Native report does not establish the requested advisory result and limits")
    return checks


def native_test(report_path: Path | None = None, naza_python: str | None = None,
                root: Path = ROOT) -> dict:
    root = splitctl._safe_path(root)
    if verify(root)["state"] != "psbt":
        raise ControlError("Native testing requires the completed PSBT source")
    _original_split(root)
    source = source_path(root)
    baseline = splitctl._baseline_verified(root)
    run_parent = splitctl._project_path(root, f".state/psbt-tests/{uuid.uuid4().hex}")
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
    _original_split(root)
    return {"tested": True, "report": str(destination), "baseline_binary": str(baseline_binary),
            "naza_integration_requested": naza_python is not None, "checks": checks}


def main() -> int:
    import json
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("prepare", help="Prepare a separate checkout with all three pinned patches")
    commands.add_parser("verify", help="Verify exact source identities and the original split lock")
    builder = commands.add_parser("build", help="Compile verified source using existing dependencies")
    builder.add_argument("--jobs", type=int, default=2)
    builder.add_argument("--cmake", default="cmake")
    builder.add_argument("--dependency-prefix", type=Path)
    tester = commands.add_parser("test", help="Exercise the private PSBT workflow against the original baseline")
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
