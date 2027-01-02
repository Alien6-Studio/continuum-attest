"""What tools/release-preflight.py accepts and refuses.

Each test starts from a release that is consistent and breaks one thing. The
crate is a fixture without dependencies, so cargo answers offline.
"""

import contextlib
import importlib.util
import io
import json
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPOSITORY = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("release_preflight", REPOSITORY / "tools/release-preflight.py")
preflight = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(preflight)

SHA = "0123456789abcdef0123456789abcdef01234567"
OTHER_SHA = "f" * 40
VERSION = "1.0.2"
TAG = "refs/tags/v1.0.2"
BRANCH = "refs/heads/release/1.0.2"
OFFICIAL = "v1.0.2"
REHEARSAL = "v1.0.2-rehearsal-0123456"


def write(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content, encoding="utf-8")


def add_member(archive, name, content, mode=0o755):
    entry = tarfile.TarInfo(name)
    entry.size, entry.mode = len(content), mode
    archive.addfile(entry, io.BytesIO(content))


def executable(kind, machine):
    """The first bytes of a binary: all that `artifacts` reads of it."""
    if kind == "ELF":
        return b"\x7fELF" + bytes(14) + struct.pack("<H", machine) + bytes(64)
    return b"\xcf\xfa\xed\xfe" + struct.pack("<I", machine) + bytes(64)


class Fixture(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.root = self.directory / "repository"
        for name in preflight.REQUIRED_FILES:
            write(self.root / name, "present\n")
        write(self.root / "src/lib.rs", "")
        self.set_version(VERSION)

    def set_manifest(self, version):
        write(self.root / "Cargo.toml",
              f'[package]\nname = "continuum-attest"\nversion = "{version}"\nedition = "2021"\n')

    def set_lock(self, version):
        write(self.root / "Cargo.lock",
              f'version = 3\n\n[[package]]\nname = "continuum-attest"\nversion = "{version}"\n')

    def set_notes(self, text):
        write(self.root / preflight.NOTES, text)

    def set_version(self, version):
        self.set_manifest(version)
        self.set_lock(version)
        self.set_notes(f"# {version}\n\nInstall __VERSION__.\n")

    def run_tool(self, *arguments):
        output, errors = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            status = preflight.main(["--root", str(self.root), *map(str, arguments)])
        return status, output.getvalue(), errors.getvalue()

    def refused(self, *expected, call):
        with self.assertRaises(preflight.Inconsistent) as caught:
            call()
        for text in expected:
            self.assertIn(text, str(caught.exception))


class Plan(Fixture):
    def plan(self, ref=TAG, **options):
        return preflight.plan(self.root, ref, SHA, **options)

    def test_the_tag_of_a_stable_version_is_official(self):
        self.assertEqual(self.plan(require_tag=True, require_stable=True), {
            "version": VERSION, "mode": "official", "label": OFFICIAL,
            "prerelease": "false", "title": VERSION})

    def test_a_branch_is_a_rehearsal_named_after_the_commit(self):
        for branch in ("release/1.0.2", "a/b/c/d", "v1.0.2", "../../etc", "x;$(id)"):
            with self.subTest(branch=branch):
                result = self.plan(f"refs/heads/{branch}")
                self.assertEqual((result["mode"], result["label"]), ("rehearsal", REHEARSAL))

    def test_a_branch_cannot_publish(self):
        for ref in (BRANCH, "refs/heads/v1.0.2"):
            for option in ("require_tag", "require_stable"):
                with self.subTest(ref=ref, option=option):
                    self.refused("expected the tag v1.0.2", ref, call=lambda: self.plan(ref, **{option: True}))

    def test_other_refs_are_refused(self):
        for ref in ("refs/pull/1/merge", "v1.0.2", "release/1.0.2", "refs/heads/", ""):
            with self.subTest(ref=ref):
                self.refused("ref: expected", call=lambda: self.plan(ref))

    def test_a_tag_that_does_not_match_cargo_toml(self):
        for tag in ("v1.0.3", "1.0.2", "v1.0.2-rc.1", "v1.0.2/x"):
            with self.subTest(tag=tag):
                self.refused("tag: expected v1.0.2", f"observed {tag}",
                             call=lambda: self.plan(f"refs/tags/{tag}"))

    def test_a_lock_file_left_at_the_previous_version(self):
        self.set_lock("1.0.1")
        self.refused("Cargo.lock", "expected 1.0.2", "observed 1.0.1", call=self.plan)

    def test_a_registry_package_of_the_same_name_is_not_ours(self):
        write(self.root / "Cargo.lock",
              'version = 3\n\n[[package]]\nname = "continuum-attest"\nversion = "1.0.2"\n'
              'source = "registry+https://github.com/rust-lang/crates.io-index"\n')
        self.refused("expected 1.0.2, observed no entry", call=self.plan)

    def test_a_lock_file_that_lacks_a_dependency(self):
        write(self.root / "helper/Cargo.toml", '[package]\nname = "helper"\nversion = "0.1.0"\nedition = "2021"\n')
        write(self.root / "helper/src/lib.rs", "")
        with open(self.root / "Cargo.toml", "a", encoding="utf-8") as manifest:
            manifest.write('\n[dependencies]\nhelper = { path = "helper" }\n')
        self.refused("cargo metadata --locked failed", call=self.plan)

    def test_notes_of_an_older_version(self):
        self.set_notes("# 1.0.1 — Winter Lantern\n\nOld.\n")
        self.refused("release-notes.md title", "expected 1.0.2", "observed 1.0.1", call=self.plan)

    def test_notes_without_a_title(self):
        for text in ("", "1.0.2\n", "## 1.0.2\n", "# \n"):
            with self.subTest(text=text):
                self.set_notes(text)
                self.refused("expected a first line `# 1.0.2`", call=self.plan)

    def test_a_release_may_have_a_name(self):
        self.set_notes("# 1.0.2 — Some Name\n\nText.\n")
        self.assertEqual(self.plan()["title"], "1.0.2 — Some Name")

    def test_a_prerelease_is_a_github_release_only(self):
        self.set_version("1.1.0-rc.1")
        result = self.plan("refs/tags/v1.1.0-rc.1", require_tag=True)
        self.assertEqual((result["label"], result["prerelease"]), ("v1.1.0-rc.1", "true"))
        self.refused("expected a stable version, observed 1.1.0-rc.1",
                     call=lambda: self.plan("refs/tags/v1.1.0-rc.1", require_stable=True))

    def test_a_hyphen_in_build_metadata_is_not_a_prerelease(self):
        self.assertFalse(preflight.is_prerelease("1.0.2+build-7"))
        self.assertTrue(preflight.is_prerelease("1.0.2-rc.1+build"))

    def test_a_version_cargo_refuses(self):
        self.set_manifest("1.0")
        self.refused("cargo metadata --no-deps failed", call=self.plan)

    def test_versions_that_are_semver(self):
        for version in ("0.0.0", "1.0.2", "1.0.2-0", "1.0.2-rc.1", "1.0.2-01a.-", "1.0.2+01", "1.0.2-rc.1+a-b.007"):
            with self.subTest(version=version):
                self.assertEqual(preflight.checked_version(version), version)

    def test_receipt_names(self):
        for item, expected in (("receipt_20270101T000000Z_attest-ci_0a.yaml", True),
                               ("receipt_20270101T000000Z_attest-ci_.yaml", False),
                               ("receipt_attest-ci_0a.yaml", False),
                               ("receipt_1_attest-ci_0a.yml", False),
                               ("other_1_attest-ci_0a.yaml", False),
                               ("receipt_1_attest-ci-x_0a.yaml", False),
                               ("receipt_1 2_attest-ci_0a.yaml", False)):
            with self.subTest(item=item):
                self.assertEqual(preflight.is_receipt_of("attest-ci", item), expected)

    def test_versions_that_are_not_semver(self):
        for version in ("1.0", "01.0.2", "1.0.2-01", "1.0.2\n", "v1.0.2", "1.0.2/x", "1.0.2-",
                        "1.0.2-rc..1", "1.0.2+", "1.0.2+a+b", "1.0.2-rc_1", "1.0.\u0662", "1.0.2-\u0662", ""):
            with self.subTest(version=version):
                self.refused("version: expected", call=lambda: preflight.checked_version(version))

    def test_another_package(self):
        write(self.root / "Cargo.toml", '[package]\nname = "other"\nversion = "1.0.2"\nedition = "2021"\n')
        self.refused("expected package continuum-attest, observed other", call=self.plan)

    def test_a_missing_required_file(self):
        (self.root / "LICENSE").unlink()
        self.refused("missing LICENSE", call=self.plan)

    def test_a_commit_that_is_not_a_full_hash(self):
        self.refused("commit: expected 40", call=lambda: preflight.plan(self.root, TAG, "0123456"))

    def test_the_command_prints_outputs_and_exit_codes(self):
        status, output, errors = self.run_tool("plan", "--ref", BRANCH, "--sha", SHA)
        self.assertEqual(status, 0, errors)
        self.assertEqual(output.splitlines(), [
            "version=1.0.2", "mode=rehearsal", f"label={REHEARSAL}", "prerelease=false", "title=1.0.2"])
        status, output, errors = self.run_tool("plan", "--ref", BRANCH, "--sha", SHA, "--require-tag")
        self.assertEqual((status, output), (1, ""))
        self.assertIn("a branch publishes nothing", errors)
        with self.assertRaises(SystemExit) as usage, contextlib.redirect_stderr(io.StringIO()):
            preflight.main(["plan"])
        self.assertEqual(usage.exception.code, 2)


class Binary(Fixture):
    def binary(self, script):
        path = self.directory / "attest"
        write(path, f"#!/bin/sh\n{script}\n")
        path.chmod(0o755)
        return path

    def test_the_announced_version(self):
        path = self.binary('echo "attest 1.0.2"')
        self.assertEqual(self.run_tool("binary", "--version", VERSION, path)[0], 0)

    def test_another_version(self):
        path = self.binary('echo "attest 1.0.1"')
        status, _, errors = self.run_tool("binary", "--version", VERSION, path)
        self.assertEqual(status, 1)
        self.assertIn("expected attest 1.0.2, observed attest 1.0.1", errors)

    def test_a_binary_that_fails_or_is_missing(self):
        self.refused("expected exit code 0, observed 3",
                     call=lambda: preflight.check_binary(self.binary("exit 3"), VERSION))
        self.assertEqual(self.run_tool("binary", "--version", VERSION, self.directory / "absent")[0], 1)


class BuildInfo(Fixture):
    def host(self):
        lines = subprocess.check_output(["rustc", "-vV"], text=True).splitlines()
        triple = next(line.split(": ", 1)[1] for line in lines if line.startswith("host: "))
        for name, (target, _, _) in preflight.PLATFORMS.items():
            if target == triple:
                return name
        self.skipTest(f"{triple} is not a released platform")

    def test_what_is_written_is_what_artifacts_expects(self):
        platform, output = self.host(), self.directory / "info.json"
        for ref, recorded in ((TAG, "v1.0.2"), (BRANCH, BRANCH), ("refs/heads/v1.0.2", "refs/heads/v1.0.2")):
            with self.subTest(ref=ref):
                status, _, errors = self.run_tool(
                    "build-info", "--platform", platform, "--ref", ref, "--sha", SHA, output)
                self.assertEqual(status, 0, errors)
                self.assertEqual(json.loads(output.read_text())["source"], {"ref": recorded, "sha": SHA})
                preflight.check_build_info(
                    output, platform, ref, SHA, preflight.sha256(self.root / "Cargo.lock"))

    def test_a_runner_of_another_platform(self):
        other = next(name for name in preflight.PLATFORMS if name != self.host())
        self.refused(f"compiler host for {other}", call=lambda: preflight.write_build_info(
            self.directory / "info.json", self.root, other, TAG, SHA))


class Artifacts(Fixture):
    def setUp(self):
        super().setUp()
        self.receipts = self.directory / "receipts"
        write(self.receipts / "receipt_20270101T000000Z_attest-ci_0a.yaml", "ci\n")
        write(self.receipts / "receipt_20270101T000001Z_release-artifacts_0b.yaml", "binding\n")
        self.build(TAG)

    def build(self, ref):
        """A complete, consistent set for this ref."""
        self.ref, self.label = ref, preflight.label_for(VERSION, ref, SHA)[1]
        self.set = self.directory / "artifacts"
        shutil.rmtree(self.set, ignore_errors=True)
        for platform, (target, kind, machine) in preflight.PLATFORMS.items():
            self.write_archive(platform, executable(kind, machine))
            write(self.path(platform, ".build-info.json"), json.dumps({
                "platform": platform, "target": target, "profile": "release", "locked": True,
                "cargo_lock_sha256": preflight.sha256(self.root / "Cargo.lock"),
                "source": {"ref": preflight.recorded_ref(ref), "sha": SHA}}))
        self.write_crate()
        write(self.set / "sbom/attest-sbom.json", json.dumps({
            "bomFormat": "CycloneDX",
            "metadata": {"component": {"name": "continuum-attest", "version": VERSION}}}))

    def path(self, platform, suffix):
        return self.set / platform / f"attest-{self.label}-{platform}{suffix}"

    def write_archive(self, platform, content, name="attest", mode=0o755):
        path = self.path(platform, ".tar.gz")
        path.parent.mkdir(parents=True, exist_ok=True)
        with tarfile.open(path, "w:gz") as archive:
            add_member(archive, name, content, mode)
        write(self.path(platform, ".tar.gz.sha256"), f"{preflight.sha256(path)}  {path.name}\n")

    def write_crate(self, sha=SHA, omit=None):
        path = self.set / f"crate/continuum-attest-{VERSION}.crate"
        path.parent.mkdir(parents=True, exist_ok=True)
        with tarfile.open(path, "w:gz") as archive:
            for name in ("Cargo.toml", "Cargo.lock", "LICENSE", "README.md"):
                if name != omit:
                    add_member(archive, f"continuum-attest-{VERSION}/{name}", b"present")
            add_member(archive, f"continuum-attest-{VERSION}/.cargo_vcs_info.json",
                       json.dumps({"git": {"sha1": sha}}).encode())

    def edit_json(self, path, change):
        value = json.loads(path.read_text())
        change(value)
        write(path, json.dumps(value))

    def check(self, **changes):
        arguments = {"version": VERSION, "label": self.label, "ref": self.ref, "sha": SHA,
                     "receipts": self.receipts, **changes}
        preflight.check_artifacts(self.set, self.root, **arguments)

    def test_a_complete_set_for_a_tag_and_for_a_branch(self):
        for ref in (TAG, BRANCH):
            with self.subTest(ref=ref):
                self.build(ref)
                status, _, errors = self.run_tool(
                    "artifacts", "--version", VERSION, "--label", self.label, "--ref", ref,
                    "--sha", SHA, "--receipts", self.receipts, self.set)
                self.assertEqual(status, 0, errors)

    def test_rehearsal_files_are_not_a_release(self):
        self.build(BRANCH)
        self.refused("label: expected v1.0.2", call=lambda: self.check(ref=TAG))
        self.refused("missing", "unexpected", call=lambda: self.check(ref=TAG, label=OFFICIAL))

    def test_a_branch_cannot_use_the_official_name(self):
        self.refused(f"label: expected {REHEARSAL}", call=lambda: self.check(ref=BRANCH))

    def test_each_missing_file(self):
        for name in sorted(preflight.expected_files(VERSION, OFFICIAL)):
            with self.subTest(name=name):
                self.build(TAG)
                (self.set / name).unlink()
                self.refused(f"missing {name}", call=self.check)

    def test_an_unexpected_an_empty_and_a_linked_file(self):
        write(self.set / "extra/file", "x")
        self.refused("unexpected extra/file", call=self.check)
        self.build(TAG)
        sbom = self.set / "sbom/attest-sbom.json"
        sbom.write_text("")
        self.refused("non-empty", call=self.check)
        sbom.unlink()
        sbom.symlink_to(self.root / "LICENSE")
        self.refused("regular", call=self.check)

    def test_a_wrong_digest_and_an_altered_archive(self):
        companion = self.path("linux-x86_64", ".tar.gz.sha256")
        name = self.path("linux-x86_64", ".tar.gz").name
        write(companion, f"{'0' * 64}  {name}\n")
        self.refused(f"{name}.sha256 content", "0" * 64, call=self.check)
        self.build(TAG)
        with open(self.path("macos-aarch64", ".tar.gz"), "ab") as archive:
            archive.write(b"x")
        self.refused("macos-aarch64.tar.gz.sha256 content", call=self.check)

    def test_each_inconsistent_build_info_field(self):
        changes = {
            "platform": lambda info: info.update(platform="macos-aarch64"),
            "target": lambda info: info.update(target="aarch64-apple-darwin"),
            "profile": lambda info: info.update(profile="debug"),
            "locked": lambda info: info.update(locked=False),
            "cargo_lock_sha256": lambda info: info.update(cargo_lock_sha256="0" * 64),
            "source.ref": lambda info: info["source"].update(ref="refs/heads/v1.0.2"),
            "source.sha": lambda info: info["source"].update(sha=OTHER_SHA),
            "source.ref ": lambda info: info.pop("source"),
        }
        for field, change in changes.items():
            with self.subTest(field=field):
                self.build(TAG)
                self.edit_json(self.path("linux-x86_64", ".build-info.json"), change)
                self.refused(f"build-info.json {field.strip()}: expected", call=self.check)

    def test_invalid_json(self):
        for text, message in (("{", "invalid JSON"), ("[]", "expected a JSON object")):
            write(self.path("linux-x86_64", ".build-info.json"), text)
            self.refused(message, call=self.check)

    def test_a_binary_of_another_platform(self):
        for content in (executable("ELF", 183), executable("Mach-O", 0x01000007), b"#!/bin/sh\n", b""):
            with self.subTest(content=content[:4]):
                self.write_archive("linux-x86_64", content)
                self.refused("executable format for linux-x86_64", call=self.check)

    def test_an_archive_with_the_wrong_content(self):
        binary = executable("ELF", 62)
        self.write_archive("linux-x86_64", binary, name="../attest")
        self.refused("members", call=self.check)
        self.write_archive("linux-x86_64", binary, mode=0o644)
        self.refused("executable regular file", call=self.check)
        archive = self.path("linux-x86_64", ".tar.gz")
        write(archive, "not an archive")
        write(self.path("linux-x86_64", ".tar.gz.sha256"), f"{preflight.sha256(archive)}  {archive.name}\n")
        self.refused("unreadable archive", call=self.check)

    def test_an_archive_that_expands_past_the_limit_or_is_cut(self):
        with mock.patch.object(preflight, "MAX_UNPACKED", 1024):
            self.refused("expected at most 1024 bytes once unpacked", call=self.check)
        archive = self.path("linux-x86_64", ".tar.gz")
        whole = archive.read_bytes()
        for content in (whole[:-12], whole[:12] + b"\xff" * 40):
            write(archive, content)
            write(self.path("linux-x86_64", ".tar.gz.sha256"), f"{preflight.sha256(archive)}  {archive.name}\n")
            self.refused("unreadable archive", call=self.check)

    def test_a_crate_of_another_commit_or_incomplete(self):
        self.write_crate(sha=OTHER_SHA)
        self.refused(".crate source commit", SHA, OTHER_SHA, call=self.check)
        self.write_crate(omit="LICENSE")
        self.refused("missing continuum-attest-1.0.2/LICENSE", call=self.check)
        write(self.set / f"crate/continuum-attest-{VERSION}.crate", "not a package")
        self.refused("unreadable package", call=self.check)

    def test_an_sbom_of_another_version(self):
        self.edit_json(self.set / "sbom/attest-sbom.json",
                       lambda sbom: sbom["metadata"]["component"].update(version="1.0.1"))
        self.refused("attest-sbom.json subject", "1.0.1", call=self.check)

    def test_receipts_missing_duplicated_or_unexpected(self):
        extra = self.receipts / "receipt_20270101T000002Z_attest-ci_0c.yaml"
        write(extra, "ci\n")
        self.refused("attest-ci receipts", "expected 1, observed 2", call=self.check)
        extra.unlink()
        write(self.receipts / "notes.txt", "x")
        self.refused("files in", call=self.check)
        shutil.rmtree(self.receipts)
        self.refused("expected 1, observed 0", call=self.check)

    def test_assets_are_flat_and_listed(self):
        output = self.directory / "release"
        status, _, errors = self.run_tool("assets", "--receipts", self.receipts, self.set, output)
        self.assertEqual(status, 0, errors)
        names = {Path(name).name for name in preflight.expected_files(VERSION, OFFICIAL)}
        names |= {path.name for path in self.receipts.iterdir()}
        self.assertEqual({path.name for path in output.iterdir()}, names | {"SHA256SUMS"})
        listed = dict(reversed(line.split("  ")) for line in (output / "SHA256SUMS").read_text().splitlines())
        self.assertEqual(listed, {name: preflight.sha256(output / name)
                                  for name in names if not name.endswith(".sha256")})
        self.assertEqual(list(listed), sorted(listed))

    def test_assets_need_receipts_and_distinct_names(self):
        write(self.set / "other/attest-sbom.json", "x")
        self.refused("two release files", call=lambda: preflight.collect_assets(
            self.set, self.receipts, self.directory / "release"))
        self.refused("expected 1, observed 0", call=lambda: preflight.collect_assets(
            self.set, self.directory / "absent", self.directory / "other"))


class Notes(Fixture):
    def test_the_title_is_dropped_and_the_version_filled_in(self):
        status, output, _ = self.run_tool("notes", "--version", VERSION)
        self.assertEqual((status, output), (0, "\nInstall 1.0.2.\n"))
        self.assertEqual(self.run_tool("notes", "--version", "1.0.3")[0], 1)


@unittest.skipIf(sys.platform == "win32", "needs a POSIX shell")
class Binding(unittest.TestCase):
    """tools/release-binding.sh, with a stand-in for attest: `verify` accepts
    every receipt and `hash` digests the artifacts."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.archive = self.directory / "artifacts/macos-aarch64/attest-v1.0.2-macos-aarch64.tar.gz"
        write(self.archive, bytes(200))
        self.stub('cat artifacts/*/* | cksum | cut -d" " -f1')
        value = subprocess.check_output(
            [str(self.directory / "attest"), "hash"], cwd=self.directory, text=True).strip()
        write(self.directory / "receipt.yaml", f"  input_hash: {value}\n")

    def stub(self, digest):
        path = self.directory / "attest"
        write(path, f'#!/bin/sh\nif [ "$1" = hash ]; then {digest}; fi\n')
        path.chmod(0o755)

    def binding(self, command):
        return subprocess.run(
            ["bash", str(REPOSITORY / "tools/release-binding.sh"), command, "receipt.yaml", "store"],
            cwd=self.directory, env={"PATH": "/usr/bin:/bin", "ATTEST": str(self.directory / "attest")},
            capture_output=True, text=True, check=False)

    def test_an_altered_artifact_is_refused_then_restored(self):
        before = self.archive.read_bytes()
        result = self.binding("prove")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("refusing to publish", result.stderr)
        self.assertEqual(self.archive.read_bytes(), before)
        write(self.archive, bytes(201))
        self.assertEqual(self.binding("check").returncode, 1)

    def test_a_check_that_accepts_anything_is_caught(self):
        value = (self.directory / "receipt.yaml").read_text().split()[1]
        self.stub(f"echo {value}")
        result = self.binding("prove")
        self.assertEqual(result.returncode, 1)
        self.assertIn("a check with no teeth", result.stderr)


if __name__ == "__main__":
    unittest.main()
