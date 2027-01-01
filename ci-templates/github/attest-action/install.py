#!/usr/bin/env python3
"""Install the pinned attest release, or refuse it before anything else runs.

Embedded verbatim in the GitLab component. On success the directory given as
argument holds `attest` and nothing else, so the caller can add it to PATH. On
any refusal the directory is removed and the exit code is 2.
"""

import gzip
import hashlib
import io
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import zlib


PLATFORM = "linux-x86_64"
MAX_BYTES = 256 * 1024 * 1024
CONNECT_SECONDS = 20
DOWNLOAD_SECONDS = 300
VERSION_SECONDS = 30
INVALID_ARCHIVE = "invalid archive."

NUMBER = re.compile(r"0|[1-9]\d*", re.ASCII)
IDENTIFIER = re.compile(r"[0-9A-Za-z-]+")
DIGEST = re.compile(r"[0-9a-fA-F]{64}")
# A host, an optional port and a path: no credentials, query or fragment.
RELEASE_URL = re.compile(r"https://[0-9A-Za-z.-]+(:\d+)?(/[0-9A-Za-z._~%+:@=,/-]*)?", re.ASCII)


class Refused(Exception):
    """The reason, then what to check. Never a credential, a URL or raw output."""


def is_version(text):
    """MAJOR.MINOR.PATCH[-prerelease], as release archives are named."""
    core, hyphen, prerelease = text.partition("-")
    numbers = core.split(".")
    identifiers = prerelease.split(".") if hyphen else []
    return (len(numbers) == 3 and all(map(NUMBER.fullmatch, numbers))
            and all(map(IDENTIFIER.fullmatch, identifiers))
            and not any(part.isdigit() and not NUMBER.fullmatch(part) for part in identifiers))


def check_platform():
    observed = subprocess.run(["uname", "-sm"], stdout=subprocess.PIPE, check=False).stdout
    if observed.strip() != b"Linux x86_64":
        raise Refused("unsupported platform.", "Attest CI integrations require Linux x86_64.")


def check_parameters(version, digest, base_url):
    if not is_version(version):
        raise Refused("invalid version.", "Pin an exact release such as 1.0.1, without a leading v.")
    if not DIGEST.fullmatch(digest):
        raise Refused("invalid archive digest.",
                      "Pin the 64 hexadecimal digits of the release archive SHA-256.")
    if not RELEASE_URL.fullmatch(base_url):
        raise Refused("invalid release URL.",
                      "Use an HTTPS root without credentials, query string or fragment.")


def download(url, archive):
    # -q comes first: a curlrc on the runner could disable TLS verification or
    # add credentials. Proxies and private CAs still come from the environment.
    command = ["curl", "-q", "--proto", "=https", "--proto-redir", "=https", "--tlsv1.2",
               "--location", "--max-redirs", "10", "--max-filesize", str(MAX_BYTES),
               "--connect-timeout", str(CONNECT_SECONDS), "--max-time", str(DOWNLOAD_SECONDS),
               "--fail", "--silent", "--show-error", "--output", str(archive), url]
    try:
        code = subprocess.run(command, stdin=subprocess.DEVNULL, check=False).returncode
    except FileNotFoundError:
        raise Refused("download failed.", "curl is not installed in this environment.") from None
    if code or not archive.is_file():
        raise Refused("download failed.", f"curl exit code: {code}",
                      "Check that the release exists and that the release mirror is reachable.")


def check_digest(content, digest):
    if hashlib.sha256(content).hexdigest() != digest.lower():
        raise Refused("archive SHA-256 mismatch.", "Check the pinned digest and release mirror.")


def unpacked(content):
    """The tar, never past MAX_BYTES: a small file can expand to any size."""
    with gzip.GzipFile(fileobj=io.BytesIO(content)) as source:
        tar = source.read(MAX_BYTES + 1)
    if len(tar) > MAX_BYTES:
        raise Refused(INVALID_ARCHIVE, "The archive is too large once unpacked.")
    return tarfile.TarFile(fileobj=io.BytesIO(tar))


def executable(content):
    """The bytes of the one regular file called attest."""
    try:
        with unpacked(content) as archive:
            members = [member for member in archive.getmembers()
                       if os.path.normpath(member.name) == "attest"]
            if not members:
                raise Refused("missing executable.", "The archive has no attest member.")
            if len(members) > 1:
                raise Refused(INVALID_ARCHIVE, "The archive has several attest members.")
            member = members[0]
            if member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE) or member.issparse():
                raise Refused(INVALID_ARCHIVE, "The attest member is not a regular file.")
            binary = archive.extractfile(member).read()
    except (tarfile.TarError, zlib.error, OSError, EOFError, ValueError):
        raise Refused(INVALID_ARCHIVE, "The archive is corrupt or truncated.") from None
    if len(binary) != member.size:
        raise Refused(INVALID_ARCHIVE, "The archive is corrupt or truncated.")
    if not binary:
        raise Refused(INVALID_ARCHIVE, "The attest member is empty.")
    return binary


def check_version(binary, version):
    """By its own path, without the job's environment, which holds secrets."""
    expected = f"attest {version}"
    failed = "executable version check failed."
    try:
        result = subprocess.run([str(binary), "--version"], env={"PATH": os.defpath}, check=False,
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=VERSION_SECONDS)
    except subprocess.TimeoutExpired:
        raise Refused(failed, "The executable did not answer in time.") from None
    except OSError:
        raise Refused(failed, "The executable could not be started.") from None
    if result.returncode:
        raise Refused(failed, f"Exit code: {result.returncode}")
    observed = result.stdout.decode("ascii", "replace")
    if observed.endswith("\n"):
        observed = observed[:-1]
    if observed == expected:
        return
    name, _, reported = observed.partition(" ")
    if name != "attest" or len(reported) > 64 or not is_version(reported):
        raise Refused(failed, f"Expected: {expected}", "The output is not an Attest version.")
    raise Refused("version mismatch.", f"Expected: {expected}", f"Observed: {observed}",
                  "Check the pinned version, archive digest and release mirror.")


def install(directory, version, digest, base_url):
    check_platform()
    check_parameters(version, digest, base_url)
    print(f"Installing Attest {version} for {PLATFORM}", flush=True)
    archive = directory / f"attest-v{version}-{PLATFORM}.tar.gz"
    download(f"{base_url.rstrip('/')}/v{version}/{archive.name}", archive)
    content = archive.read_bytes()
    archive.unlink()
    check_digest(content, digest)
    print("Archive SHA-256 verified", flush=True)
    binary = directory / "attest"
    binary.write_bytes(executable(content))
    binary.chmod(0o755)
    check_version(binary, version)
    print(f"Attest {version} installed and verified", flush=True)


def main(directory):
    installed = False
    try:
        install(directory, os.environ.get("ATTEST_VERSION", ""),
                os.environ.get("ATTEST_SHA256", ""), os.environ.get("ATTEST_BASE_URL", ""))
        installed = True
    except Refused as refusal:
        print("Attest installation failed: " + "\n".join(refusal.args), file=sys.stderr)
    except OSError as error:
        print(f"Attest installation failed: {error.strerror}.", file=sys.stderr)
    finally:
        if not installed:
            shutil.rmtree(directory, ignore_errors=True)
    return 0 if installed else 2


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1])))
