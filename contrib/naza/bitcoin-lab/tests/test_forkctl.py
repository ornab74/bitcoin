"""Offline integrity and patch-scope checks; not Bitcoin Core integration tests."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import forkctl

ROOT = Path(__file__).resolve().parents[1]


class SourcePatchTests(unittest.TestCase):
    def setUp(self):
        self.lock = forkctl.read_lock(ROOT)

    def test_pinned_fixture_bytes_match(self):
        for name, expected in self.lock["files"].items():
            with self.subTest(path=name):
                data = (ROOT / "tests" / "fixtures" / "upstream" / name).read_bytes()
                self.assertEqual(hashlib.sha256(data).hexdigest(), expected["upstream_sha256"])
                git_header = f"blob {len(data)}\0".encode()
                self.assertEqual(hashlib.sha1(git_header + data).hexdigest(),
                                 expected["upstream_git_blob"])

    @unittest.skipUnless(shutil.which("git"), "Git required to validate the patch")
    def test_patch_applies_reverses_and_only_changes_transport(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory)
            shutil.copytree(ROOT / "tests" / "fixtures" / "upstream", source, dirs_exist_ok=True)
            subprocess.run(["git", "init", "-q", str(source)], check=True)
            patchfile = str(ROOT / self.lock["patch"]["path"])
            subprocess.run(["git", "-C", str(source), "apply", "--check", patchfile], check=True)
            subprocess.run(["git", "-C", str(source), "apply", patchfile], check=True)
            for name, expected in self.lock["files"].items():
                self.assertEqual(forkctl.sha256(source / name), expected["patched_sha256"])
            original = (ROOT / "tests" / "fixtures" / "upstream" /
                        "src/kernel/chainparams.cpp").read_text()
            actual = (source / "src/kernel/chainparams.cpp").read_text()
            # Confirm exact unchanged text before/after the regtest class.
            start = "class CRegTestParams : public CChainParams"
            end = "std::unique_ptr<const CChainParams> CChainParams::SigNet"
            self.assertEqual(original.split(start)[0], actual.split(start)[0])
            self.assertEqual(original.split(end)[1], actual.split(end)[1])
            # Recover original class by undoing only the intended identity edits.
            recovered = actual.replace(
                "        // Private Innovation Lab transport identity; consensus remains regtest.\n", "")
            for new, old in [("[0] = 0xb7", "[0] = 0xfa"),
                             ("[1] = 0xc3", "[1] = 0xbf"),
                             ("[2] = 0x1d", "[2] = 0xb5"),
                             ("[3] = 0xe4", "[3] = 0xda"),
                             ("nDefaultPort = 28444", "nDefaultPort = 18444")]:
                recovered = recovered.replace(new, old)
            self.assertEqual(recovered, original)
            fixture = json.loads((source / "test/functional/data/util/getchainparams-regtest.json").read_text())
            self.assertIn("b7c31de4", json.dumps(fixture))
            subprocess.run(["git", "-C", str(source), "apply", "--reverse", patchfile], check=True)
            for name, expected in self.lock["files"].items():
                self.assertEqual(forkctl.sha256(source / name), expected["upstream_sha256"])

    def test_modified_patch_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "patches").mkdir()
            shutil.copy(ROOT / "upstream.lock.json", root / "upstream.lock.json")
            target = root / self.lock["patch"]["path"]
            target.write_text("This is not the reviewed patch.\n")
            with self.assertRaisesRegex(forkctl.WorkspaceError, "digest"):
                forkctl.read_lock(root)

    @unittest.skipUnless(shutil.which("git"), "Git required for local workflow check")
    def test_local_checkout_workflow_and_unrelated_edit_guard(self):
        # A synthetic, local Git history exercises the orchestration without a
        # network fetch. Its temporary pins are never used by the real project.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            shutil.copytree(ROOT / "patches", root / "patches")
            source = root / ".work" / "bitcoin"
            shutil.copytree(ROOT / "tests" / "fixtures" / "upstream", source)
            (source / "other.txt").write_text("original\n")
            def local_git(*args):
                result = subprocess.run(
                    ["git", "-C", str(source), "-c", "user.name=Local fixture",
                     "-c", "user.email=fixture@example.invalid", *args],
                    check=True, capture_output=True, text=True)
                return result.stdout.strip()
            local_git("init", "-q")
            local_git("remote", "add", "origin", self.lock["repository"])
            local_git("add", ".")
            local_git("-c", "commit.gpgsign=false", "commit", "-qm", "local fixture")
            local_git("-c", "tag.gpgsign=false", "tag", "-a", "v32.1", "-m", "local fixture")
            temporary_lock = dict(self.lock)
            temporary_lock["commit"] = local_git("rev-parse", "HEAD")
            temporary_lock["tag_object"] = local_git("rev-parse", "refs/tags/v32.1")
            (root / "upstream.lock.json").write_text(json.dumps(temporary_lock))
            self.assertEqual(forkctl.verify(root)["state"], "upstream")
            self.assertEqual(forkctl.apply_patch(root)["state"], "patched")
            self.assertEqual(forkctl.apply_patch(root)["state"], "patched")
            (source / "other.txt").write_text("preserve this edit\n")
            with self.assertRaisesRegex(forkctl.WorkspaceError, "outside"):
                forkctl.apply_patch(root)
            self.assertEqual((source / "other.txt").read_text(), "preserve this edit\n")

    def test_existing_non_repository_is_not_overwritten(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            shutil.copytree(ROOT / "patches", root / "patches")
            shutil.copy(ROOT / "upstream.lock.json", root / "upstream.lock.json")
            source = forkctl.source_path(root)
            source.mkdir(parents=True)
            note = source / "valuable.txt"
            note.write_text("keep me")
            with patch.object(forkctl, "git") as git_mock:
                with self.assertRaises(forkctl.WorkspaceError):
                    forkctl.fetch(root)
                git_mock.assert_not_called()
            self.assertEqual(note.read_text(), "keep me")

    def test_symlink_workspace_is_not_followed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "elsewhere"
            target.mkdir()
            (root / ".work").symlink_to(target, target_is_directory=True)
            with self.assertRaisesRegex(forkctl.WorkspaceError, "symlink"):
                forkctl.source_path(root)

    def test_wrong_commit_stops_before_source_mutation(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory)
            (source / ".git").mkdir()
            def answer(_source, *args, **kwargs):
                if args == ("rev-parse", "--show-toplevel"):
                    return str(source.resolve())
                if args == ("rev-parse", "HEAD"):
                    return "0" * 40
                self.fail(f"Unexpected Git call after bad HEAD: {args}")
            with patch.object(forkctl, "git", side_effect=answer):
                with self.assertRaisesRegex(forkctl.WorkspaceError, "HEAD"):
                    forkctl.verify_identity(source, self.lock)


if __name__ == "__main__":
    unittest.main()
