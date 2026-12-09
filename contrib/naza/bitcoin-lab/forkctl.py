#!/usr/bin/env python3
"""Pinned Bitcoin Core source workspace for a private development fork.

Only the small, documented regtest transport patch is implemented. This program
does not implement the missing recording/post concepts or launch a public chain.
Python 3.10+ and Git are required. No third-party Python packages are used.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
from typing import Any

ROOT = Path(__file__).resolve().parent


class WorkspaceError(RuntimeError):
    pass


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read_lock(root: Path = ROOT) -> dict[str, Any]:
    lock = json.loads((root / "upstream.lock.json").read_text())
    if lock["repository"] != "https://github.com/bitcoin/bitcoin.git":
        raise WorkspaceError("Unexpected upstream repository in lock file")
    for key in ("commit", "tag_object"):
        value = lock[key]
        if len(value) != 40 or any(c not in "0123456789abcdef" for c in value):
            raise WorkspaceError(f"Invalid {key} pin")
    for name in lock["files"]:
        p = Path(name)
        if p.is_absolute() or ".." in p.parts:
            raise WorkspaceError("Invalid source path in lock file")
    patch = root / lock["patch"]["path"]
    if not patch.resolve().is_relative_to(root.resolve()):
        raise WorkspaceError("Patch path escapes project")
    if sha256(patch) != lock["patch"]["sha256"]:
        raise WorkspaceError("Patch differs from the pinned patch digest")
    return lock


def source_path(root: Path = ROOT) -> Path:
    root = root.resolve()
    for p in (root / ".work", root / ".work" / "bitcoin"):
        if p.is_symlink():
            raise WorkspaceError(f"Refusing a symlinked workspace: {p}")
    return root / ".work" / "bitcoin"


def git(source: Path, *args: str, timeout: int = 120) -> str:
    try:
        result = subprocess.run(
            ["git", "--no-replace-objects", "-C", str(source), *args],
            check=False, capture_output=True, text=True, timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise WorkspaceError(f"Git could not complete: {exc}") from exc
    if result.returncode:
        raise WorkspaceError(result.stderr.strip() or "Git command failed")
    return result.stdout.strip()


def verify_identity(source: Path, lock: dict[str, Any]) -> None:
    if not (source / ".git").is_dir() or (source / ".git").is_symlink():
        raise WorkspaceError("Expected a standalone Git checkout; run fetch first")
    if git(source, "rev-parse", "--show-toplevel") != str(source.resolve()):
        raise WorkspaceError("Unexpected Git repository root")
    if git(source, "rev-parse", "HEAD") != lock["commit"]:
        raise WorkspaceError("Source HEAD does not match pinned upstream commit")
    if git(source, "rev-parse", f"refs/tags/{lock['tag']}") != lock["tag_object"]:
        raise WorkspaceError("Release tag object does not match pin")
    if git(source, "rev-parse", f"refs/tags/{lock['tag']}^{{commit}}") != lock["commit"]:
        raise WorkspaceError("Release tag resolves to unexpected commit")
    if git(source, "remote", "get-url", "origin") != lock["repository"]:
        raise WorkspaceError("Unexpected origin URL")


def verify(root: Path = ROOT) -> dict[str, Any]:
    lock = read_lock(root)
    source = source_path(root)
    verify_identity(source, lock)
    states = set()
    for name, expected in lock["files"].items():
        path = source / name
        if path.is_symlink() or not path.is_file():
            raise WorkspaceError(f"Missing or symlinked source file: {name}")
        if not path.resolve().is_relative_to(source.resolve()):
            raise WorkspaceError(f"Source file escapes checkout: {name}")
        digest = sha256(path)
        if digest == expected["upstream_sha256"]:
            states.add("upstream")
        elif digest == expected["patched_sha256"]:
            states.add("patched")
        else:
            raise WorkspaceError(f"Unexpected source edits: {name}")
    if len(states) != 1:
        raise WorkspaceError("Partially applied patch; inspect source changes manually")
    state = states.pop()
    if git(source, "diff", "--cached", "--name-only"):
        raise WorkspaceError("Staged source changes exist; refusing to overwrite them")
    changed = set(filter(None, git(source, "diff", "--name-only").splitlines()))
    expected_changes = set(lock["files"]) if state == "patched" else set()
    if changed != expected_changes:
        raise WorkspaceError("Checkout has edits outside the exact documented patch")
    if git(source, "ls-files", "--others", "--exclude-standard"):
        raise WorkspaceError("Checkout contains untracked files; inspect them manually")
    git(source, "diff", "--check")
    return {"state": state, "commit": lock["commit"], "source": str(source)}


def fetch(root: Path = ROOT) -> dict[str, Any]:
    """Create a new checkout, or verify an existing one. Never reset user work."""
    lock = read_lock(root)
    source = source_path(root)
    if source.exists() and any(source.iterdir()):
        return verify(root)
    source.mkdir(parents=True, exist_ok=True)
    git(source, "init")
    git(source, "remote", "add", "origin", lock["repository"])
    git(source, "fetch", "--depth=1", "origin",
        f"refs/tags/{lock['tag']}:refs/tags/{lock['tag']}", timeout=600)
    if git(source, "rev-parse", f"refs/tags/{lock['tag']}") != lock["tag_object"]:
        raise WorkspaceError("Downloaded tag differs from the release tag pin")
    if git(source, "rev-parse", f"refs/tags/{lock['tag']}^{{commit}}") != lock["commit"]:
        raise WorkspaceError("Downloaded release differs from the commit pin")
    git(source, "checkout", "--detach", lock["commit"])
    return verify(root)


def apply_patch(root: Path = ROOT) -> dict[str, Any]:
    report = verify(root)
    if report["state"] == "patched":
        return report
    lock = read_lock(root)
    patch = str((root / lock["patch"]["path"]).resolve())
    source = source_path(root)
    git(source, "apply", "--check", patch)
    git(source, "apply", patch)
    return verify(root)


def doctor(root: Path = ROOT) -> dict[str, Any]:
    programs = {name: shutil.which(name) for name in
                ("git", "cmake", "c++", "gpg", "bitcoind", "bitcoin-cli")}
    return {
        "python": sys.version.split()[0],
        "python_ok": sys.version_info >= (3, 10),
        "tools": programs,
        "source": str(source_path(root)),
        "build_checks_pending": ["C++20 compiler version", "Boost headers >= 1.74",
                                  "SQLite development headers", "CMake >= 3.22"],
        "mode": "private regtest development only",
    }


def stream_command(args: list[str], cwd: Path) -> None:
    try:
        result = subprocess.run(args, cwd=cwd, check=False)
    except OSError as exc:
        raise WorkspaceError(str(exc)) from exc
    if result.returncode:
        raise WorkspaceError(f"Command exited with status {result.returncode}")


def build(jobs: int, root: Path = ROOT) -> dict[str, Any]:
    report = verify(root)
    if report["state"] != "patched":
        raise WorkspaceError("Apply the optional lab patch before this fork build")
    if not shutil.which("cmake"):
        raise WorkspaceError("CMake is missing; see README build prerequisites")
    source = source_path(root)
    if (source / "build").is_symlink():
        raise WorkspaceError("Refusing a symlinked build directory")
    stream_command(["cmake", "-S", str(source), "-B", str(source / "build"),
                    "-DBUILD_GUI=OFF", "-DENABLE_IPC=OFF", "-DBUILD_TESTS=ON"], source)
    stream_command(["cmake", "--build", str(source / "build"), "--parallel", str(jobs)], source)
    return {"built": True, "binary_directory": str(source / "build" / "bin")}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("doctor", "fetch", "verify", "patch", "build"))
    parser.add_argument("--jobs", type=int, default=2)
    args = parser.parse_args()
    if not 1 <= args.jobs <= 64:
        parser.error("--jobs must be between 1 and 64")
    try:
        if args.command == "build":
            result = build(args.jobs)
        else:
            result = {"doctor": doctor, "fetch": fetch, "verify": verify,
                      "patch": apply_patch}[args.command]()
        print(json.dumps(result, indent=2))
        return 0
    except (WorkspaceError, OSError, ValueError, KeyError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
