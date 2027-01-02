#!/usr/bin/env python3
"""Check that a release is consistent, and name its files.

One tool answers the questions release.yml and publish-crate.yml used to ask
in scattered shell lines, so that a maintainer can ask them on a laptop too:

    plan        do the ref, Cargo.toml, Cargo.lock and the notes agree?
    binary      does a compiled binary announce the version being released?
    build-info  write the build inputs recorded next to a binary
    artifacts   is the set of built files complete, and is it this build?
    assets      collect the files to publish, with SHA256SUMS
    notes       assemble the release notes

`plan` decides between two modes from the full Git ref, never from its short
name: a branch may be called v1.0.2, and it is still not a tag.

    refs/tags/v1.0.2           official    attest-v1.0.2-<platform>.tar.gz
    refs/heads/<any branch>    rehearsal   attest-v1.0.2-rehearsal-<sha7>-<platform>.tar.gz

A ref is compared and recorded, and never becomes part of a path: names are
built from the Cargo version and the commit only.

Standard library only; `plan` needs cargo and Python 3.11. Exit codes: 0 when
everything agrees, 1 on an inconsistency, 2 on a usage error.
"""

import argparse
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import zlib
from pathlib import Path

PACKAGE = "continuum-attest"
MANIFEST = "Cargo.toml"
LOCK = "Cargo.lock"
NOTES = ".github/release-notes.md"
TAG_REF = "refs/tags/"
PLACEHOLDER = "__VERSION__"
MAX_BINARY_HEADER = 20
MAX_UNPACKED = 256 * 1024 * 1024

# What each published platform must contain. release.yml maps the same names to
# runners; `artifacts` refuses a set with one more or one less than this.
PLATFORMS = {
    "linux-x86_64": ("x86_64-unknown-linux-gnu", "ELF", 62),
    "linux-aarch64": ("aarch64-unknown-linux-gnu", "ELF", 183),
    "macos-x86_64": ("x86_64-apple-darwin", "Mach-O", 0x01000007),
    "macos-aarch64": ("aarch64-apple-darwin", "Mach-O", 0x0100000C),
}

# A release that lacks one of these fails late, after the platform builds.
REQUIRED_FILES = (
    MANIFEST, LOCK, "LICENSE", "NOTICE", "README.md", "attest.yaml", "deny.toml",
    NOTES, ".attest/trust/trust.toml", "tools/release-binding.sh", "tools/rehearse-signing.sh",
    "tools/adoption-smoke.py",
)

# The pipelines whose receipts a release publishes, one receipt each.
RECEIPTS = ("attest-ci", "release-artifacts")

IDENTIFIER = re.compile(r"[0-9A-Za-z-]+")
COMMIT = re.compile(r"[0-9a-f]{40}")


class Inconsistent(Exception):
    """The release contradicts itself; the message says where."""


def expect(what, expected, observed):
    if expected != observed:
        raise Inconsistent(f"{what}: expected {expected}, observed {observed}")


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as source:
        for block in iter(lambda: source.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def is_number(text):
    return text.isascii() and text.isdigit() and (text == "0" or text[0] != "0")


def is_semver(version):
    """Split, then matched piece by piece: one expression for the whole grammar
    takes polynomial time on a hostile input."""
    rest, plus, build = version.partition("+")
    core, hyphen, prerelease = rest.partition("-")
    numbers = core.split(".")
    identifiers = (prerelease.split(".") if hyphen else []) + (build.split(".") if plus else [])
    return (len(numbers) == 3 and all(map(is_number, numbers))
            and all(map(IDENTIFIER.fullmatch, identifiers))
            and not any(part.isdigit() and not is_number(part) for part in prerelease.split(".")))


def checked_version(version):
    if not is_semver(version):
        raise Inconsistent(f"version: expected MAJOR.MINOR.PATCH[-prerelease][+build], observed {version!r}")
    return version


def checked_commit(sha):
    if not COMMIT.fullmatch(sha):
        raise Inconsistent(f"commit: expected 40 hexadecimal digits, observed {sha!r}")
    return sha


def is_prerelease(version):
    """A hyphen after `+` is build metadata, not a prerelease."""
    return "-" in version.split("+", 1)[0]


# --- plan -----------------------------------------------------------------

def cargo(root, *arguments):
    command = ["cargo", "metadata", "--format-version", "1",
               "--manifest-path", str(root / MANIFEST), *arguments]
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    if result.returncode:
        raise Inconsistent(f"cargo metadata {' '.join(arguments)} failed:\n{result.stderr.strip()}")
    return json.loads(result.stdout)


def manifest_version(root):
    """The version as Cargo reads it, not as a pattern finds it."""
    packages = {package["name"]: package for package in cargo(root, "--no-deps")["packages"]}
    if PACKAGE not in packages:
        raise Inconsistent(f"{MANIFEST}: expected package {PACKAGE}, observed {', '.join(sorted(packages))}")
    return checked_version(packages[PACKAGE]["version"])


def check_lock(root, version):
    import tomllib  # Python 3.11; only this check needs it.

    with open(root / LOCK, "rb") as source:
        packages = tomllib.load(source).get("package", [])
    # No `source`: the workspace's own package, not one from a registry.
    own = [p["version"] for p in packages if p["name"] == PACKAGE and "source" not in p]
    expect(f"{LOCK} version of {PACKAGE}", version, ", ".join(own) or "no entry")
    # Cargo's own judgement on everything else the lock holds.
    cargo(root, "--locked")


def notes_title(root, version):
    lines = (root / NOTES).read_text(encoding="utf-8").splitlines()
    first = lines[0] if lines else ""
    if not first.startswith("# ") or not first[2:].strip():
        raise Inconsistent(f"{NOTES}: expected a first line `# {version}`, observed {first!r}")
    title = first[2:].strip()
    expect(f"{NOTES} title", version, title.split(" — ", 1)[0])
    return title


def check_files(root):
    missing = [name for name in REQUIRED_FILES if not (root / name).is_file()]
    if missing:
        raise Inconsistent(f"files required by the release: missing {', '.join(missing)}")


def label_for(version, ref, sha):
    """The mode, and the one label every file name is built from."""
    if ref.startswith(TAG_REF):
        expect("tag", f"v{version}", ref.removeprefix(TAG_REF))
        return "official", f"v{version}"
    if ref.startswith("refs/heads/") and ref != "refs/heads/":
        return "rehearsal", f"v{version}-rehearsal-{sha[:7]}"
    raise Inconsistent(f"ref: expected refs/tags/v{version} or refs/heads/<branch>, observed {ref!r}")


def plan(root, ref, sha, require_tag=False, require_stable=False):
    checked_commit(sha)
    check_files(root)
    version = manifest_version(root)
    mode, label = label_for(version, ref, sha)
    if (require_tag or require_stable) and mode != "official":
        raise Inconsistent(f"publication: expected the tag v{version}, observed {ref}; a branch publishes nothing")
    if require_stable and is_prerelease(version):
        raise Inconsistent(
            f"publication: expected a stable version, observed {version}; "
            "a prerelease is distributed through GitHub Releases only")
    check_lock(root, version)
    return {
        "version": version,
        "mode": mode,
        "label": label,
        "prerelease": str(is_prerelease(version)).lower(),
        "title": notes_title(root, version),
    }


# --- binary and build inputs ----------------------------------------------

def check_binary(binary, version):
    result = subprocess.run([str(binary), "--version"], capture_output=True, text=True, check=False)
    if result.returncode:
        raise Inconsistent(f"{binary} --version: expected exit code 0, observed {result.returncode}")
    expect(f"{binary} --version", f"attest {version}", result.stdout.strip())


def recorded_ref(ref):
    """A tag by its name, as 1.0.1 recorded it. Anything else in full, so that
    a branch called v1.0.2 cannot be read as the tag."""
    return ref.removeprefix(TAG_REF)


def write_build_info(output, root, platform, ref, sha):
    rustc = subprocess.check_output(["rustc", "-vV"], text=True)
    fields = {key: value for key, separator, value in
              (line.partition(": ") for line in rustc.splitlines()) if separator}
    info = {
        "platform": platform,
        "rustc": {"release": fields.get("release"), "commit": fields.get("commit-hash"),
                  "host": fields.get("host"), "llvm": fields.get("LLVM version")},
        "cargo": subprocess.check_output(["cargo", "-V"], text=True).strip(),
        "target": fields.get("host"),
        "profile": "release",
        "locked": True,
        "cargo_lock_sha256": sha256(root / LOCK),
        "source": {"ref": recorded_ref(ref), "sha": checked_commit(sha)},
    }
    expect(f"compiler host for {platform}", PLATFORMS[platform][0], info["target"])
    output.write_text(json.dumps(info, indent=2, sort_keys=True) + "\n", encoding="utf-8")


# --- artifacts ------------------------------------------------------------

def expected_files(version, label):
    """Every file of a release, in the layout actions/download-artifact makes."""
    names = {f"crate/{PACKAGE}-{version}.crate", "sbom/attest-sbom.json"}
    for platform in PLATFORMS:
        base = f"{platform}/attest-{label}-{platform}"
        names |= {f"{base}.tar.gz", f"{base}.tar.gz.sha256", f"{base}.build-info.json"}
    return names


def check_file_set(directory, expected):
    observed = {path.relative_to(directory).as_posix()
                for path in directory.rglob("*") if path.is_symlink() or not path.is_dir()}
    problems = [f"missing {name}" for name in sorted(expected - observed)]
    problems += [f"unexpected {name}" for name in sorted(observed - expected)]
    if problems:
        raise Inconsistent(f"{directory}: " + "; ".join(problems))
    for name in sorted(expected):
        path = directory / name
        if path.is_symlink() or not path.is_file() or path.stat().st_size == 0:
            raise Inconsistent(f"{path}: expected a regular, non-empty file")


def check_digest(archive):
    companion = archive.with_name(archive.name + ".sha256")
    expect(f"{companion.name} content", f"{sha256(archive)}  {archive.name}",
           companion.read_text(encoding="utf-8").strip())


def binary_kind(header):
    if header[:4] == b"\x7fELF":
        return "ELF", struct.unpack_from("<H", header, 18)[0]
    if header[:4] == b"\xcf\xfa\xed\xfe":
        return "Mach-O", struct.unpack_from("<I", header, 4)[0]
    return "unknown", 0


def unpacked(archive):
    """The tar inside a .tar.gz, in memory and never past MAX_UNPACKED: a small
    file can announce any size once expanded."""
    with gzip.open(archive) as source:
        content = source.read(MAX_UNPACKED + 1)
    if len(content) > MAX_UNPACKED:
        raise Inconsistent(f"{archive.name}: expected at most {MAX_UNPACKED} bytes once unpacked, observed more")
    return tarfile.TarFile(fileobj=io.BytesIO(content))


def check_archive(archive, platform):
    """One executable, called attest, compiled for the platform in the name."""
    try:
        with unpacked(archive) as content:
            members = content.getmembers()
            expect(f"{archive.name} members", ["attest"], [member.name for member in members])
            if not members[0].isfile() or not members[0].mode & 0o100:
                raise Inconsistent(f"{archive.name}: expected attest to be an executable regular file")
            header = content.extractfile(members[0]).read(MAX_BINARY_HEADER)
    except (tarfile.TarError, zlib.error, OSError, EOFError) as error:
        raise Inconsistent(f"{archive.name}: unreadable archive: {error}") from error
    _, kind, machine = PLATFORMS[platform]
    observed = binary_kind(header.ljust(MAX_BINARY_HEADER, b"\0"))
    expect(f"{archive.name} executable format for {platform}", (kind, machine), observed)


def read_json(path):
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except ValueError as error:
        raise Inconsistent(f"{path.name}: invalid JSON: {error}") from error
    if not isinstance(value, dict):
        raise Inconsistent(f"{path.name}: expected a JSON object")
    return value


def nested(value, *keys):
    for key in keys:
        value = value.get(key) if isinstance(value, dict) else None
    return value


def check_build_info(path, platform, ref, sha, lock_digest):
    info = read_json(path)
    for keys, expected in (
        (("platform",), platform),
        (("target",), PLATFORMS[platform][0]),
        (("profile",), "release"),
        (("locked",), True),
        (("cargo_lock_sha256",), lock_digest),
        (("source", "ref"), recorded_ref(ref)),
        (("source", "sha"), sha),
    ):
        expect(f"{path.name} {'.'.join(keys)}", expected, nested(info, *keys))


def check_crate(path, version, sha):
    root = f"{PACKAGE}-{version}"
    try:
        with unpacked(path) as content:
            names = set(content.getnames())
            for name in (MANIFEST, LOCK, "LICENSE", "README.md", ".cargo_vcs_info.json"):
                if f"{root}/{name}" not in names:
                    raise Inconsistent(f"{path.name}: missing {root}/{name}")
            revision = json.load(content.extractfile(f"{root}/.cargo_vcs_info.json"))
    except (tarfile.TarError, zlib.error, OSError, EOFError, ValueError) as error:
        raise Inconsistent(f"{path.name}: unreadable package: {error}") from error
    expect(f"{path.name} source commit", sha, nested(revision, "git", "sha1"))


def check_sbom(path, version):
    sbom = read_json(path)
    expect(f"{path.name} format", "CycloneDX", sbom.get("bomFormat"))
    component = [nested(sbom, "metadata", "component", key) for key in ("name", "version")]
    expect(f"{path.name} subject", [PACKAGE, version], component)


def is_receipt_of(name, item):
    """receipt_<time>_<pipeline>_<id>.yaml"""
    time, _, identifier = item.removeprefix("receipt_").removesuffix(".yaml").partition(f"_{name}_")
    return (item.startswith("receipt_") and item.endswith(".yaml")
            and all(part.replace("_", "").isalnum() for part in (time, identifier)))


def check_receipts(directory):
    observed = sorted(path.name for path in directory.iterdir()) if directory.is_dir() else []
    for name in RECEIPTS:
        matching = [item for item in observed if is_receipt_of(name, item)]
        expect(f"{name} receipts in {directory}", 1, len(matching))
    expect(f"files in {directory}", len(RECEIPTS), len(observed))


def check_artifacts(directory, root, version, label, ref, sha, receipts=None):
    checked_version(version)
    checked_commit(sha)
    # The label is recomputed: a caller cannot pass off one mode as the other.
    expect("label", label_for(version, ref, sha)[1], label)
    check_file_set(directory, expected_files(version, label))
    lock_digest = sha256(root / LOCK)
    for platform in PLATFORMS:
        base = directory / platform / f"attest-{label}-{platform}"
        archive = base.with_name(base.name + ".tar.gz")
        check_digest(archive)
        check_archive(archive, platform)
        check_build_info(base.with_name(base.name + ".build-info.json"), platform, ref, sha, lock_digest)
    check_crate(directory / "crate" / f"{PACKAGE}-{version}.crate", version, sha)
    check_sbom(directory / "sbom" / "attest-sbom.json", version)
    if receipts is not None:
        check_receipts(receipts)


# --- assets and notes -----------------------------------------------------

def collect_assets(directory, receipts, output):
    """Flat directory of everything to publish, and one SHA256SUMS over it.

    The companion `.sha256` files are published but not listed: each one
    already carries the digest of its archive.
    """
    check_receipts(receipts)
    output.mkdir(parents=True)
    for path in sorted(directory.rglob("*")) + sorted(receipts.iterdir()):
        if path.is_file():
            if (output / path.name).exists():
                raise Inconsistent(f"two release files are called {path.name}")
            shutil.copy2(path, output / path.name)
    listed = sorted(path.name for path in output.iterdir() if not path.name.endswith(".sha256"))
    lines = [f"{sha256(output / name)}  {name}\n" for name in listed]
    (output / "SHA256SUMS").write_text("".join(lines), encoding="utf-8")


def assemble_notes(root, version):
    """The reviewed notes without their title, which GitHub shows above."""
    notes_title(root, version)
    body = (root / NOTES).read_text(encoding="utf-8").split("\n", 1)[1]
    return body.replace(PLACEHOLDER, version)


# --- command line ---------------------------------------------------------

def parse(arguments):
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0], allow_abbrev=False)
    parser.add_argument("--root", type=Path, default=Path("."), help="repository root (default: .)")
    commands = parser.add_subparsers(dest="command", required=True)

    def command(name, *options, help):
        sub = commands.add_parser(name, help=help, allow_abbrev=False)
        for option in options:
            sub.add_argument(option, required=True)
        return sub

    sub = command("plan", "--ref", "--sha", help="check the sources, print key=value lines")
    sub.add_argument("--require-tag", action="store_true", help="refuse anything but the version's tag")
    sub.add_argument("--require-stable", action="store_true", help="the same, and refuse a prerelease")

    sub = command("binary", "--version", help="check the version a binary announces")
    sub.add_argument("path", type=Path)

    sub = command("build-info", "--ref", "--sha", help="write the build inputs")
    sub.add_argument("--platform", required=True, choices=PLATFORMS)
    sub.add_argument("output", type=Path)

    sub = command("artifacts", "--version", "--label", "--ref", "--sha", help="check the built set")
    sub.add_argument("--receipts", type=Path)
    sub.add_argument("directory", type=Path)

    sub = command("assets", help="collect the files to publish")
    sub.add_argument("--receipts", type=Path, required=True)
    sub.add_argument("directory", type=Path)
    sub.add_argument("output", type=Path)

    command("notes", "--version", help="print the notes to publish")
    return parser.parse_args(arguments)


def run(options):
    if options.command == "plan":
        result = plan(options.root, options.ref, options.sha, options.require_tag, options.require_stable)
        for key, value in result.items():
            print(f"{key}={value}")
        print(f"release preflight: {result['mode']} {result['label']} from {options.ref}", file=sys.stderr)
    elif options.command == "binary":
        check_binary(options.path.resolve(), options.version)
        print(f"{options.path} announces {options.version}")
    elif options.command == "build-info":
        write_build_info(options.output, options.root, options.platform, options.ref, options.sha)
    elif options.command == "artifacts":
        check_artifacts(options.directory, options.root, options.version, options.label,
                        options.ref, options.sha, options.receipts)
        print(f"{options.directory}: complete and consistent for {options.label}")
    elif options.command == "assets":
        collect_assets(options.directory, options.receipts, options.output)
        print("\n".join(sorted(os.listdir(options.output))))
    else:
        sys.stdout.write(assemble_notes(options.root, options.version))


def main(arguments=None):
    options = parse(arguments)
    try:
        run(options)
    except Inconsistent as error:
        print(f"release preflight: {error}", file=sys.stderr)
        return 1
    except (OSError, subprocess.CalledProcessError) as error:
        print(f"release preflight: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
