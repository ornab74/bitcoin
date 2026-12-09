#!/usr/bin/env python3
"""Prepare, verify, build, and test the isolated private history-split source.

The source and patch identities come from upstream.lock.json + split.lock.json.
Fresh preparation clones the already verified local baseline; it never fetches,
resets, cleans, or modifies that baseline. Existing split source must match an
exact documented upstream, baseline, or completed-split state. CMake/native
dependencies are supplied by the operator; this tool installs nothing.

Python 3.10+ and Git are required. Native test output stays inside this project.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys
from typing import Any
import uuid

import forkctl


ROOT = Path(__file__).resolve().parent
OFFICIAL_REPOSITORY = "https://github.com/bitcoin/bitcoin.git"
MAX_LOCK_BYTES = 256 * 1024
MAX_JOBS = 8
STAGES = ("upstream", "baseline", "split")
FEATURE = "test/functional/feature_labsplit.py"
HEX40 = re.compile(r"[0-9a-f]{40}\Z")
HEX64 = re.compile(r"[0-9a-f]{64}\Z")


class SplitError(RuntimeError):
    """A source, path, identity, or native execution precondition failed."""


def _safe_path(path: Path) -> Path:
    """Reject every symlink component before using a control/workspace path."""
    path = Path(os.path.abspath(path))
    for part in [*reversed(path.parents), path]:
        if part.is_symlink():
            raise SplitError(f"Refusing a symlinked path: {part}")
    return path


def _project_path(root: Path, relative: str) -> Path:
    if not isinstance(relative, str) or not relative or "\\" in relative:
        raise SplitError("Invalid relative path in source lock")
    parsed = PurePosixPath(relative)
    if (parsed.is_absolute() or ".." in parsed.parts or "." in parsed.parts
            or str(parsed) != relative or any(ord(c) < 32 for c in relative)):
        raise SplitError("Invalid relative path in source lock")
    return _safe_path(root / relative)


def source_path(root: Path = ROOT) -> Path:
    return _project_path(_safe_path(root), ".work/bitcoin-split")


def _sha(path: Path) -> str:
    path = _safe_path(path)
    if not path.is_file():
        raise SplitError(f"Expected a regular file: {path}")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _pairs(items: list[tuple[str, Any]]) -> dict:
    out: dict[str, Any] = {}
    for key, value in items:
        if key in out:
            raise SplitError("Duplicate JSON key in source metadata")
        out[key] = value
    return out


def _read_json(path: Path, maximum: int = MAX_LOCK_BYTES) -> dict:
    path = _safe_path(path)
    with path.open("rb") as handle:
        raw = handle.read(maximum + 1)
    if not raw or len(raw) > maximum:
        raise SplitError("Source metadata is empty or exceeds its byte limit")
    try:
        value = json.loads(raw, object_pairs_hook=_pairs)
    except (ValueError, RecursionError) as exc:
        raise SplitError("Invalid source metadata JSON") from exc
    if type(value) is not dict:
        raise SplitError("Expected a metadata object")
    return value


def read_lock(root: Path = ROOT) -> dict:
    root = _safe_path(root)
    lock = _read_json(root / "split.lock.json")
    upstream = _read_json(root / "upstream.lock.json")
    if type(upstream.get("files")) is not dict:
        raise SplitError("Invalid baseline source-file manifest")
    fields = {"schema_version", "repository", "release", "tag", "tag_object", "commit", "patches", "files"}
    if set(lock) != fields or type(lock["schema_version"]) is not int or lock["schema_version"] != 1:
        raise SplitError("Unexpected split source-lock schema")
    if lock["repository"] != OFFICIAL_REPOSITORY:
        raise SplitError("Unexpected upstream repository")
    for key in ("repository", "release", "tag", "tag_object", "commit"):
        if type(lock[key]) is not str or lock[key] != upstream.get(key):
            raise SplitError(f"Split and baseline identity disagree: {key}")
    if not HEX40.fullmatch(lock["commit"]) or not HEX40.fullmatch(lock["tag_object"]):
        raise SplitError("Invalid source object identity")
    if not re.fullmatch(r"v[0-9]+(?:\.[0-9]+)+", lock["tag"]):
        raise SplitError("Invalid release tag")
    patches = lock["patches"]
    if type(patches) is not list or len(patches) != 2:
        raise SplitError("Exactly two ordered patches are required")
    if patches[0] != upstream.get("patch"):
        raise SplitError("First patch must be the exact baseline patch")
    expected_paths = ("patches/0001-private-regtest-transport.patch", "patches/0002-history-split-lab.patch")
    for patch, expected_path in zip(patches, expected_paths):
        if type(patch) is not dict or set(patch) != {"path", "sha256"} or patch["path"] != expected_path:
            raise SplitError("Unexpected ordered patch path")
        if type(patch["sha256"]) is not str or not HEX64.fullmatch(patch["sha256"]):
            raise SplitError("Invalid patch digest")
        if _sha(_project_path(root, patch["path"])) != patch["sha256"]:
            raise SplitError("Patch differs from its pinned digest")
    files = lock["files"]
    if type(files) is not list or not 1 <= len(files) <= 256:
        raise SplitError("Invalid split source-file manifest")
    paths: set[str] = set()
    by_path = {}
    for entry in files:
        if type(entry) is not dict or set(entry) != {"path", "upstream_sha256", "baseline_sha256", "split_sha256"}:
            raise SplitError("Invalid source-file manifest entry")
        name = entry["path"]
        _project_path(root, name)
        if name in paths or name == ".git" or name.startswith((".git/", "build/", ".work/")):
            raise SplitError("Duplicate or reserved source path")
        paths.add(name)
        by_path[name] = entry
        for stage in STAGES:
            value = entry[f"{stage}_sha256"]
            if value is None and stage != "split":
                continue
            if type(value) is not str or not HEX64.fullmatch(value):
                raise SplitError("Invalid source-file digest")
        if entry["upstream_sha256"] is None and entry["baseline_sha256"] is not None:
            raise SplitError("The baseline patch cannot create an undeclared source file")
    for name, baseline in upstream.get("files", {}).items():
        if name not in by_path or by_path[name]["upstream_sha256"] != baseline["upstream_sha256"] or by_path[name]["baseline_sha256"] != baseline["patched_sha256"]:
            raise SplitError("Split file manifest disagrees with baseline patch hashes")
    for entry in files:
        if entry["path"] not in upstream.get("files", {}) and entry["upstream_sha256"] != entry["baseline_sha256"]:
            raise SplitError("Undocumented baseline source change")
    vectors = [tuple(e[f"{stage}_sha256"] for e in files) for stage in STAGES]
    if len(set(vectors)) != len(STAGES):
        raise SplitError("Source-lock stages must be distinguishable")
    return lock


def _git(source: Path, *args: str, timeout: int = 120, binary: bool = False) -> str | bytes:
    command = ["git", "--no-replace-objects", "-c", "core.hooksPath=/dev/null", "-C", str(source), *args]
    try:
        result = subprocess.run(command, capture_output=True, text=not binary, check=False, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SplitError(f"Git could not complete: {exc}") from exc
    if result.returncode:
        error = result.stderr.decode(errors="replace") if binary else result.stderr
        raise SplitError(error.strip() or "Git command failed")
    return result.stdout if binary else result.stdout.strip()


def _baseline_verified(root: Path) -> Path:
    baseline = _project_path(root, ".work/bitcoin")
    _safe_path(baseline / ".git")
    upstream = _read_json(root / "upstream.lock.json")
    for name in upstream["files"]:
        _project_path(baseline, name)
    try:
        report = forkctl.verify(root)
    except (forkctl.WorkspaceError, OSError, ValueError, KeyError) as exc:
        raise SplitError(f"Baseline source is not verified: {exc}") from exc
    if report["state"] not in {"upstream", "patched"}:
        raise SplitError("Unexpected baseline source state")
    for item in str(_git(baseline, "ls-files", "-v", "-z")).split("\0"):
        if item and not item.startswith("H "):
            raise SplitError("Nonstandard baseline Git index flags hide source state")
    return baseline


def _verify_identity(root: Path, source: Path, lock: dict) -> None:
    git_marker = _safe_path(source / ".git")
    if not (git_marker.is_dir() or git_marker.is_file()):
        raise SplitError("Expected an existing Git checkout; run prepare first")
    if _git(source, "rev-parse", "--show-toplevel") != str(source):
        raise SplitError("Unexpected Git repository root")
    if git_marker.is_file():
        baseline = _baseline_verified(root)
        common = _safe_path(Path(str(_git(source, "rev-parse", "--git-common-dir"))))
        gitdir = _safe_path(Path(str(_git(source, "rev-parse", "--git-dir"))))
        if common != baseline / ".git" or not gitdir.is_relative_to(common / "worktrees"):
            raise SplitError("Unexpected linked-worktree identity")
    else:
        gitdir = Path(str(_git(source, "rev-parse", "--absolute-git-dir")))
        if _safe_path(gitdir) != git_marker:
            raise SplitError("Unexpected standalone Git directory")
    for args, expected, message in (
        (("rev-parse", "HEAD"), lock["commit"], "Source HEAD does not match pin"),
        (("rev-parse", f"refs/tags/{lock['tag']}"), lock["tag_object"], "Release tag object does not match pin"),
        (("rev-parse", f"refs/tags/{lock['tag']}^{{commit}}"), lock["commit"], "Release tag resolves to another commit"),
        (("remote", "get-url", "origin"), lock["repository"], "Unexpected origin URL"),
    ):
        if _git(source, *args) != expected:
            raise SplitError(message)


def _names(value: str) -> set[str]:
    return set(filter(None, value.split("\0")))


def verify(root: Path = ROOT) -> dict:
    root = _safe_path(root)
    lock = read_lock(root)
    source = source_path(root)
    _safe_path(source / "build")
    _verify_identity(root, source, lock)
    if _git(source, "diff", "--cached", "--name-only", "-z"):
        raise SplitError("Staged source changes exist; refusing mutation")
    for item in str(_git(source, "ls-files", "-v", "-z")).split("\0"):
        if item and not item.startswith("H "):
            raise SplitError("Nonstandard Git index flags hide source state")
    if _git(source, "diff", "--summary"):
        raise SplitError("Unexpected source mode/type/rename change")
    observed = {}
    for entry in lock["files"]:
        name = entry["path"]
        path = _project_path(source, name)
        observed[name] = _sha(path) if path.exists() else None
        # Independently compare the original locked file bytes to the pinned tree.
        upstream = entry["upstream_sha256"]
        if upstream is not None:
            raw = _git(source, "show", f"HEAD:{name}", binary=True)
            if hashlib.sha256(raw).hexdigest() != upstream:
                raise SplitError(f"Pinned tree disagrees with source lock: {name}")
        elif _git(source, "ls-tree", "HEAD", "--", name):
            raise SplitError(f"Manifest incorrectly calls an upstream path new: {name}")
    matching = [stage for stage in STAGES if all(observed[e["path"]] == e[f"{stage}_sha256"] for e in lock["files"])]
    if len(matching) != 1:
        raise SplitError("Unexpected or partially applied source edits; inspect manually")
    stage = matching[0]
    expected_tracked = {e["path"] for e in lock["files"] if e["upstream_sha256"] is not None and e[f"{stage}_sha256"] != e["upstream_sha256"]}
    expected_new = {e["path"] for e in lock["files"] if e["upstream_sha256"] is None and e[f"{stage}_sha256"] is not None}
    if _names(str(_git(source, "diff", "--name-only", "--no-renames", "-z"))) != expected_tracked:
        raise SplitError("Checkout has tracked edits outside the exact documented patches")
    if _names(str(_git(source, "ls-files", "--others", "--exclude-standard", "-z"))) != expected_new:
        raise SplitError("Checkout has unexpected untracked source files")
    _git(source, "diff", "--check")
    return {"state": stage, "commit": lock["commit"], "source": str(source)}


def prepare(root: Path = ROOT) -> dict:
    root = _safe_path(root)
    lock = read_lock(root)
    source = source_path(root)
    if source.exists() and (not source.is_dir() or any(source.iterdir())):
        report = verify(root)
    else:
        baseline = _baseline_verified(root)
        source.parent.mkdir(parents=True, exist_ok=True)
        _git(root, "clone", "--no-hardlinks", "--no-checkout", "--", str(baseline), str(source), timeout=600)
        _git(source, "remote", "set-url", "origin", lock["repository"])
        if _git(source, "rev-parse", f"refs/tags/{lock['tag']}") != lock["tag_object"]:
            raise SplitError("Cloned tag differs from pin; inspect incomplete checkout")
        _git(source, "checkout", "--detach", lock["commit"])
        report = verify(root)
    for index in range(STAGES.index(report["state"]), 2):
        # Reverify before each mutation. A failure leaves its files for inspection.
        verify(root)
        patch = _project_path(root, lock["patches"][index]["path"])
        _git(source, "apply", "--check", str(patch))
        _git(source, "apply", str(patch))
        report = verify(root)
        if report["state"] != STAGES[index + 1]:
            raise SplitError("Patch did not produce the documented next state")
    return report


def _program(value: str) -> str:
    found = shutil.which(value)
    if found is None:
        raise SplitError(f"Required executable is unavailable: {value}")
    return str(Path(found).absolute())


def _run_stream(command: list[str], cwd: Path) -> None:
    try:
        result = subprocess.run(command, cwd=cwd, check=False)
    except OSError as exc:
        raise SplitError(f"Could not start command: {exc}") from exc
    if result.returncode != 0:
        raise SplitError(f"Command exited with status {result.returncode}; inspect its output")


def build(jobs: int = 2, cmake: str = "cmake", dependency_prefix: Path | None = None, root: Path = ROOT) -> dict:
    if type(jobs) is not int or not 1 <= jobs <= MAX_JOBS:
        raise SplitError(f"Build jobs must be between 1 and {MAX_JOBS}")
    report = verify(root)
    if report["state"] != "split":
        raise SplitError("Run prepare before building the completed split source")
    source = source_path(root)
    builddir = _safe_path(source / "build")
    if builddir.exists() and not builddir.is_dir():
        raise SplitError("Build path is not a directory")
    cache = _safe_path(builddir / "CMakeCache.txt")
    if cache.exists():
        for line in cache.read_text().splitlines():
            if line.startswith("CMAKE_HOME_DIRECTORY:INTERNAL=") and line.split("=", 1)[1] != str(source):
                raise SplitError("CMake cache belongs to a different source checkout")
    executable = _program(cmake)
    command = [executable, "-S", str(source), "-B", str(builddir),
               "-DBUILD_GUI=OFF", "-DENABLE_IPC=OFF", "-DBUILD_TESTS=ON",
               "-DBUILD_DAEMON=ON", "-DBUILD_CLI=ON", "-DENABLE_WALLET=ON"]
    if dependency_prefix is not None:
        prefix = _safe_path(dependency_prefix)
        if not prefix.is_dir() or any(c in str(prefix) for c in (";", "\n", "\r")):
            raise SplitError("Dependency prefix must be one existing directory")
        command.append(f"-DCMAKE_PREFIX_PATH={prefix}")
    _run_stream(command, source)
    _run_stream([executable, "--build", str(builddir), "--parallel", str(jobs)], source)
    verify(root)
    for name in ("bitcoind", "bitcoin-cli"):
        binary = _safe_path(builddir / "bin" / name)
        if not binary.is_file() or not os.access(binary, os.X_OK):
            raise SplitError(f"Build did not produce its required executable: {binary}")
    return {"built": True, "source": str(source), "binary_directory": str(builddir / "bin"), "jobs": jobs}


def native_test(report_path: Path | None = None, naza_python: str | None = None, root: Path = ROOT) -> dict:
    root = _safe_path(root)
    report = verify(root)
    if report["state"] != "split":
        raise SplitError("Native testing requires the completed split source")
    source = source_path(root)
    baseline = _baseline_verified(root)
    run_id = uuid.uuid4().hex
    run_parent = _project_path(root, f".state/split-tests/{run_id}")
    destination = run_parent / "report.json" if report_path is None else Path(report_path)
    if not destination.is_absolute():
        destination = root / destination
    destination = _safe_path(destination)
    if not destination.is_relative_to(root):
        raise SplitError("Test report must stay inside this project")
    if destination.exists():
        raise SplitError("Choose a new report path; existing reports are never overwritten")
    config = _safe_path(source / "build/test/config.ini")
    feature = _project_path(source, FEATURE)
    if not config.is_file() or not feature.is_file():
        raise SplitError("Native test configuration/script is unavailable; build the split first")
    baseline_binary = _safe_path(baseline / "build/bin/bitcoind")
    for binary in (baseline_binary, _safe_path(source / "build/bin/bitcoind"), _safe_path(source / "build/bin/bitcoin-cli")):
        if not binary.is_file() or not os.access(binary, os.X_OK):
            raise SplitError(f"Required built executable is unavailable: {binary}")
    command = [sys.executable, str(feature), f"--configfile={config}",
               f"--baseline-bitcoind={baseline_binary}", f"--project-root={root}",
               f"--report={destination}", f"--tmpdir={run_parent / 'nodes'}"]
    if naza_python is not None:
        command.append(f"--naza-python={_program(naza_python)}")
    run_parent.mkdir(parents=True, exist_ok=False, mode=0o700)
    destination.parent.mkdir(parents=True, exist_ok=True)
    _run_stream(command, source)
    result = _read_json(destination, maximum=2 * 1024 * 1024)
    if result.get("success") is not True or result.get("cleanup", {}).get("all_owned_nodes_stopped") is not True:
        raise SplitError("Native test did not report success and confirmed owned-node cleanup")
    if result.get("baseline_binary") != str(baseline_binary) or not result.get("checks"):
        raise SplitError("Native report does not identify the expected baseline and checks")
    verify(root)
    return {"tested": True, "report": str(destination), "baseline_binary": str(baseline_binary),
            "naza_integration_requested": naza_python is not None, "checks": result["checks"]}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("prepare", help="Clone verified local baseline if needed and apply both pinned patches")
    commands.add_parser("verify", help="Verify exact identity, patch bytes, index, files and source state")
    builder = commands.add_parser("build", help="Configure and compile verified split source; install nothing")
    builder.add_argument("--jobs", type=int, default=2)
    builder.add_argument("--cmake", default="cmake")
    builder.add_argument("--dependency-prefix", type=Path)
    tester = commands.add_parser("test", help="Run the exact private feature test against the original baseline binary")
    tester.add_argument("--report", type=Path, help="New report path inside this project; default is a unique .state directory")
    tester.add_argument("--naza-python", help="Optional interpreter containing pinned advisory-signature dependencies")
    args = parser.parse_args(argv)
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
    except (SplitError, OSError, ValueError, KeyError, TypeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
