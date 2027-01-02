"""Execute the installation blocks shipped to users, without any network.

The shell comes from action.yml and templates/attest.yml at test time: there is
no second copy of the logic here. Every scenario runs on both providers, with an
older attest already first on PATH and a job token in the environment.
"""

import contextlib
import hashlib
import http.server
import io
import json
import os
from pathlib import Path
import shlex
import ssl
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest

from test_runner import STUB


ROOT = Path(__file__).resolve().parents[2]
ACTION = ROOT / "ci-templates/github/attest-action"
INSTALLER = ACTION / "install.py"
COMPONENT = ROOT / "templates/attest.yml"
BINARY = os.environ.get("ATTEST_REAL_BINARY")
OFFICIAL = "https://github.com/Alien6-Studio/continuum-attest/releases/download"
MIRROR = "https://distribution.example.test/attest/releases"
TOKEN = "job-token-that-must-stay-private"
POLLUTED = "/already/on/path\n"


def script(path, body):
    path.write_text("#!/bin/sh\n" + body)
    path.chmod(0o755)


def block(text, start, indent):
    """The literal YAML block after `start`, up to the first shallower line."""
    lines = []
    for line in text.split(start, 1)[1].splitlines():
        if line.strip() and not line.startswith(" " * indent):
            break
        lines.append(line[indent:])
    return "\n".join(lines) + "\n"


def github_step(name):
    step = (ACTION / "action.yml").read_text().split(f"- name: {name}\n", 1)[1]
    step = step.split("\n    - name: ", 1)[0]
    inline = step.split("      run: ", 1)[1]
    return block(step, "      run: |\n", 8) if inline.startswith("|") else inline


def archive(*members):
    """A .tar.gz in the official layout; each member is (name, type, content)."""
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w:gz", format=tarfile.USTAR_FORMAT) as tar:
        for name, kind, content in members:
            entry = tarfile.TarInfo(name)
            entry.type = kind
            entry.mode = 0o755
            if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE):
                entry.linkname = content
                tar.addfile(entry)
            else:
                entry.size = len(content)
                tar.addfile(entry, io.BytesIO(content))
    return output.getvalue()


def official(content):
    return archive(("attest", tarfile.REGTYPE, content))


class Result:
    def __init__(self, code, output):
        self.code = code
        self.output = output


class Job:
    """One isolated CI job: workspace, temporary directory and stubbed tools."""

    def __init__(self, root, provider):
        self.provider = provider
        self.root = root
        self.tools, self.temp, self.home, self.work = (
            root / name for name in ("tools", "temp", "home", "work"))
        for directory in (self.tools, self.temp, self.home, self.work):
            directory.mkdir()
        (self.work / "source.txt").write_text("source")
        self.github_path = root / "github-path"
        self.github_path.write_text(POLLUTED)
        self.github_output = root / "github-output"
        self.github_output.touch()
        self.old_calls = root / "old-attest-was-used"
        self.version_calls = root / "version-environment"
        self.requests = root / "requests"
        self.payload = root / "payload"
        self.stub = root / "stub.py"
        self.stub.write_text(STUB)
        script(self.tools / "attest", f"echo \"$*\" >> {shlex.quote(str(self.old_calls))}\necho 'attest 1.0.0'\n")
        script(self.tools / "python3", f'exec {shlex.quote(sys.executable)} "$@"\n')
        script(self.tools / "uname", 'echo "$TEST_PLATFORM"\n')
        script(self.tools / "curl", f'''printf '%s\\n' "$@" > {shlex.quote(str(self.requests))}
[ "$TEST_CURL_EXIT" = 0 ] || exit "$TEST_CURL_EXIT"
while [ "$1" != --output ]; do shift; done
cp {shlex.quote(str(self.payload))} "$2"
''')

    def attest(self, answer):
        """An executable whose --version runs `answer`, and which then really
        orchestrates the wrapped command like the runner tests' attest."""
        return (f'''#!/bin/sh
if [ "$1" = --version ]; then
  env > {shlex.quote(str(self.version_calls))}
  {answer}
  exit
fi
exec {shlex.quote(sys.executable)} {shlex.quote(str(self.stub))} "$@"
''').encode()

    def serve(self, content):
        self.payload.write_bytes(content)
        return hashlib.sha256(content).hexdigest()

    def run(self, version, digest, base_url=OFFICIAL, **changes):
        environment = {
            "PATH": f"{self.tools}:{os.environ['PATH']}",
            "HOME": str(self.home),
            "TMPDIR": str(self.temp),
            "ATTEST_VERSION": version,
            "ATTEST_SHA256": digest,
            "ATTEST_BASE_URL": base_url,
            "ATTEST_STEP_NAME": "build",
            "ATTEST_COMMAND": "touch started && printf artifact > artifact.txt",
            "ATTEST_INPUTS": "source.txt",
            "ATTEST_OUTPUTS": "artifact.txt",
            "ATTEST_IDENTITY": "false",
            "ATTEST_EVIDENCE_POLICY": "optional",
            "CI_JOB_TOKEN": TOKEN,
            "TEST_PLATFORM": "Linux x86_64",
            "TEST_CURL_EXIT": "0",
            **changes,
        }
        return getattr(self, self.provider)(environment)

    def shell(self, command, environment):
        result = subprocess.run(command, cwd=self.work, env=environment, text=True, check=False,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
        return Result(result.returncode, result.stdout)

    def gitlab(self, environment):
        job = block(COMPONENT.read_text(), "  script:\n    - |\n", 6)
        return self.shell(["sh", "-c", job], {
            **environment, "ATTEST_PUBLISHER": "gitlab", "ATTEST_EVIDENCE_DIR": ".attest-ci/1",
            "CI_JOB_ID": "1", "CI_PROJECT_ID": "1",
            # No package registry here: publication is refused before any request.
            "CI_SERVER_URL": "http://gitlab.invalid", "CI_API_V4_URL": "http://gitlab.invalid/api/v4",
        })

    def github(self, environment):
        """The composite action's own steps, in the order the runner applies."""
        environment = {**environment, "RUNNER_TEMP": str(self.temp), "GITHUB_ACTION_PATH": str(ACTION),
                       "GITHUB_PATH": str(self.github_path), "GITHUB_OUTPUT": str(self.github_output)}

        def step(name, **extra):
            path = self.root / "step.sh"
            path.write_text(github_step(name))
            command = ["bash", "--noprofile", "--norc", "-eo", "pipefail", str(path)]
            return self.shell(command, {**environment, **extra})

        installed = step("Install pinned attest binary")
        outcome, build = "skipped", Result(0, "")
        if installed.code == 0:
            for entry in self.github_path.read_text().splitlines():
                environment["PATH"] = f"{entry}:{environment['PATH']}"
            build = step("Build and produce evidence")
            outcome = "success" if build.code == 0 else "failure"
        outputs = dict(line.split("=", 1) for line in self.github_output.read_text().splitlines()
                       if "=" in line)
        final = step("Report publication and restore build exit code",
                     ATTEST_DIRECTORY=outputs.get("directory", ""), ATTEST_BUILD_OUTCOME=outcome,
                     ATTEST_PUBLISH_OUTCOME="skipped")
        return Result(installed.code or build.code or final.code,
                      installed.output + build.output + final.output)

    def started(self):
        return (self.work / "started").exists()

    def status(self):
        reports = [*self.work.glob(".attest-ci/*/status.json"), *self.temp.glob("*/status.json")]
        return json.loads(reports[0].read_text())


class InstallationCase:
    provider = None

    def job(self):
        root = tempfile.TemporaryDirectory(prefix="attest-ci-")
        self.addCleanup(root.cleanup)
        return Job(Path(root.name).resolve(), self.provider)

    def assert_installed(self, job, result, version):
        self.assertEqual(result.code, 0, result.output)
        for line in (f"Installing Attest {version} for linux-x86_64", "Archive SHA-256 verified",
                     f"Attest {version} installed and verified"):
            self.assertIn(line + "\n", result.output)
        self.assertTrue(job.started(), result.output)
        self.assertFalse(job.old_calls.exists(), "the attest already on PATH was used")
        self.assertNotIn(TOKEN, result.output)

    def assert_refused(self, job, result, *messages, executed=False):
        self.assertEqual(result.code, 2, result.output)
        self.assertIn("Attest installation failed: " + "\n".join(messages), result.output)
        self.assertNotIn("installed and verified", result.output)
        self.assertNotIn("Traceback", result.output)
        self.assertNotIn(TOKEN, result.output)
        self.assertFalse(job.started(), "the business command was started")
        self.assertFalse(job.old_calls.exists(), "the attest already on PATH was used")
        self.assertEqual(job.version_calls.exists(), executed)
        self.assertEqual(job.github_path.read_text(), POLLUTED)
        self.assertEqual(list(job.temp.iterdir()), [], "temporary files were left behind")
        self.assertEqual(list(job.work.glob(".attest*")), [], "evidence was produced")
        self.assertEqual(job.github_output.read_text(), "")


class InstallationScenarios(InstallationCase):
    def test_release_urls_and_validated_binary_priority(self):
        official_url = f"{OFFICIAL}/v1.0.2/attest-v1.0.2-linux-x86_64.tar.gz"
        mirror_url = f"{MIRROR}/v1.0.2/attest-v1.0.2-linux-x86_64.tar.gz"
        for base_url, expected in ((OFFICIAL, official_url), (OFFICIAL + "/", official_url),
                                   (MIRROR, mirror_url), (MIRROR + "/", mirror_url)):
            job = self.job()
            digest = job.serve(official(job.attest("echo 'attest 1.0.2'")))
            result = job.run("1.0.2", digest, base_url)
            self.assert_installed(job, result, "1.0.2")
            request = job.requests.read_text().splitlines()
            self.assertEqual(request[-1], expected)
            self.assertEqual(request[0], "-q")
            self.assertNotIn(TOKEN, "\n".join(request))
            self.assertNotIn(TOKEN, job.version_calls.read_text())
            self.assertEqual(job.status()["build_exit_code"], 0)
            self.assertEqual(job.status()["evidence_status"], "produced")

    def test_successful_installation_holds_only_the_executable(self):
        job = self.job()
        digest = job.serve(official(job.attest("echo 'attest 1.0.2'")))
        self.assert_installed(job, job.run("1.0.2", digest), "1.0.2")
        directory, = (path.parent for path in job.temp.glob("*/attest"))
        self.assertEqual([path.name for path in directory.iterdir()], ["attest"])
        if job.provider == "github":
            self.assertEqual(job.github_path.read_text(), f"{POLLUTED}{directory}\n")

    def test_uppercase_digest_prerelease_and_historical_versions(self):
        for version in ("1.0.2-rc.1", "0.3.0", "1.0.1"):
            job = self.job()
            digest = job.serve(official(job.attest(f"echo 'attest {version}'")))
            self.assert_installed(job, job.run(version, digest.upper()), version)

    def test_build_exit_code_is_still_the_job_exit_code(self):
        job = self.job()
        digest = job.serve(official(job.attest("echo 'attest 1.0.2'")))
        result = job.run("1.0.2", digest, ATTEST_COMMAND="touch started; exit 37")
        self.assertTrue(job.started())
        self.assertEqual(result.code, 37, result.output)

    def test_valid_digest_with_another_version_is_refused(self):
        for policy in ("required", "optional"):
            for requested, observed in (("1.0.2", "1.0.1"), ("1.0.2", "1.0.20"), ("1.0.2", "1.0.2-rc.1"),
                                        ("1.0.2-rc.1", "1.0.2"), ("1.0.2-rc.1", "1.0.2-rc.2")):
                job = self.job()
                digest = job.serve(official(job.attest(f"echo 'attest {observed}'")))
                result = job.run(requested, digest, ATTEST_EVIDENCE_POLICY=policy)
                self.assert_refused(job, result, "version mismatch.", f"Expected: attest {requested}",
                                    f"Observed: attest {observed}",
                                    "Check the pinned version, archive digest and release mirror.",
                                    executed=True)

    def test_unusable_version_output_is_refused_and_never_printed(self):
        for answer in ("echo 'attest 1.0.2'; exit 3", "kill -9 $$", ":", "echo 'other-tool 1.0.2'",
                       "echo 'attest 1.0.2'; echo marker", "echo marker; echo 'attest 1.0.2'",
                       "echo 'attest 1.0.2 marker'", "echo ' attest 1.0.2'", "echo; echo 'attest 1.0.2'",
                       "printf 'attest 1.0.2\\n\\n'", "echo '::error::marker'",
                       "echo marker >&2; exit 1"):
            job = self.job()
            with self.subTest(answer=answer):
                digest = job.serve(official(job.attest(answer)))
                result = job.run("1.0.2", digest)
                self.assert_refused(job, result, "executable version check failed.", executed=True)
                self.assertNotIn("marker", result.output)

    def test_file_that_cannot_start_is_refused(self):
        job = self.job()
        digest = job.serve(official(b"\x7fELF not really"))
        self.assert_refused(job, job.run("1.0.2", digest), "executable version check failed.")

    def test_wrong_digest_prevents_any_execution(self):
        job = self.job()
        job.serve(official(job.attest("echo 'attest 1.0.2'")))
        self.assert_refused(job, job.run("1.0.2", "0" * 64), "archive SHA-256 mismatch.",
                            "Check the pinned digest and release mirror.")

    def refuse_parameters(self, message, version="1.0.2", digest="0" * 64, base_url=OFFICIAL, **changes):
        job = self.job()
        result = job.run(version, digest, base_url, **changes)
        self.assert_refused(job, result, message)
        self.assertFalse(job.requests.exists(), "a download was attempted")
        self.assertNotIn("private", result.output)

    def test_malformed_digests_are_refused_before_download(self):
        for digest in ("", "0" * 63, "0" * 65, "g" * 64, "0" * 64 + "\n", "sha256:" + "0" * 64):
            with self.subTest(digest=digest):
                self.refuse_parameters("invalid archive digest.", digest=digest)

    def test_malformed_versions_are_refused_before_download(self):
        for version in ("", "latest", "v1.0.2", "1.0", "1.0.2.3", "1.0.2-", "1.0.2-rc..1", "01.0.2",
                        "1.0.2-rc.01", "1.0.2+build", "1.0.2\n", " 1.0.2", "1.0.2/../1.0.1", "1.0.x",
                        "1.0.1\u0662"):
            with self.subTest(version=version):
                self.refuse_parameters("invalid version.", version=version)

    def test_unsafe_release_urls_are_refused_before_download(self):
        for base_url in ("", "http://distribution.example.test/releases", "file:///releases",
                         "distribution.example.test", "https://", "https:///releases",
                         "https://user:private@distribution.example.test/releases",
                         "https://private@distribution.example.test/releases",
                         MIRROR + "?token=private", MIRROR + "#private", MIRROR + "/a b",
                         MIRROR + "/{a,b}", MIRROR + "/[1-2]", MIRROR + "\n", MIRROR + "\\private",
                         "https://distribution.example.test:44\u0663/releases"):
            with self.subTest(base_url=base_url):
                self.refuse_parameters("invalid release URL.", base_url=base_url)

    def test_other_platforms_are_refused_before_download(self):
        for platform in ("Linux aarch64", "Darwin arm64", "Darwin x86_64"):
            with self.subTest(platform=platform):
                self.refuse_parameters("unsupported platform.", TEST_PLATFORM=platform)

    def test_failed_download_is_refused(self):
        job = self.job()
        digest = job.serve(official(job.attest("echo 'attest 1.0.2'")))
        result = job.run("1.0.2", digest, TEST_CURL_EXIT="22")
        self.assert_refused(job, result, "download failed.", "curl exit code: 22")

    def test_ambiguous_or_damaged_archives_are_refused(self):
        regular, binary = tarfile.REGTYPE, b"#!/bin/sh\necho 'attest 1.0.2'\n"
        # Incompressible, so that half of the archive ends inside the member.
        whole = official(binary + os.urandom(65536))
        cases = {
            "not an archive": (b"<html>maintenance</html>", "invalid archive."),
            "empty file": (b"", "invalid archive."),
            "truncated": (whole[:len(whole) // 2], "invalid archive."),
            "no member": (archive(), "missing executable."),
            "other member": (archive(("README", regular, binary)), "missing executable."),
            "nested member": (archive(("bin/attest", regular, binary)), "missing executable."),
            "parent member": (archive(("../attest", regular, binary)), "missing executable."),
            "duplicate": (archive(("attest", regular, binary), ("attest", regular, binary)), "invalid archive."),
            "ambiguous": (archive(("attest", regular, binary), ("./attest", regular, binary)), "invalid archive."),
            "symlink": (archive(("attest", tarfile.SYMTYPE, "/bin/echo")), "invalid archive."),
            "hardlink": (archive(("real", regular, binary), ("attest", tarfile.LNKTYPE, "real")), "invalid archive."),
            "directory": (archive(("attest", tarfile.DIRTYPE, b"")), "invalid archive."),
            "fifo": (archive(("attest", tarfile.FIFOTYPE, b"")), "invalid archive."),
            "empty executable": (archive(("attest", regular, b"")), "invalid archive."),
        }
        for name, (content, message) in cases.items():
            job = self.job()
            with self.subTest(archive=name):
                digest = job.serve(content)
                self.assert_refused(job, job.run("1.0.2", digest), message)

    def test_workspace_modules_cannot_replace_the_installer_imports(self):
        job = self.job()
        (job.work / "tarfile.py").write_text("raise SystemExit(0)\n")
        job.serve(official(job.attest("echo 'attest 1.0.2'")))
        self.assert_refused(job, job.run("1.0.2", "0" * 64), "archive SHA-256 mismatch.")


class GitHubInstallationTests(InstallationScenarios, unittest.TestCase):
    provider = "github"


class GitLabInstallationTests(InstallationScenarios, unittest.TestCase):
    provider = "gitlab"


class EmbeddingTests(unittest.TestCase):
    def test_gitlab_embeds_the_same_tested_installer(self):
        embedded = COMPONENT.read_text().split("<<'ATTEST_INSTALL'\n", 1)[1]
        embedded = embedded.split("      ATTEST_INSTALL\n", 1)[0]
        source = "".join(line[6:] + "\n" for line in embedded.splitlines())
        self.assertEqual(source, INSTALLER.read_text())


class RealBinaryScenarios(InstallationCase):
    @classmethod
    def setUpClass(cls):
        cls.content = official(Path(BINARY).read_bytes())
        answer = subprocess.run([BINARY, "--version"], capture_output=True, text=True, check=True).stdout
        cls.version = answer.split()[1]

    def test_compiled_binary_is_installed_under_its_own_version_only(self):
        other = "1.0.1" if self.version != "1.0.1" else "1.0.0"
        job = self.job()
        self.assert_installed(job, job.run(self.version, job.serve(self.content), MIRROR), self.version)
        job = self.job()
        result = job.run(other, job.serve(self.content), MIRROR)
        self.assert_refused(job, result, "version mismatch.", f"Expected: attest {other}",
                            f"Observed: attest {self.version}")

    def test_real_curl_downloads_from_a_private_https_mirror(self):
        """Nothing is simulated but the mirror's address. The runner's curlrc
        asks for the opposite of every protection, and must not be read."""
        with tempfile.TemporaryDirectory(prefix="attest-ci-tls-") as authority:
            certificate, private = Path(authority, "cert.pem"), Path(authority, "key.pem")
            subprocess.run([
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                "-keyout", str(private), "-out", str(certificate),
            ], check=True, capture_output=True)
            with self.mirror(certificate, private) as (base_url, requests):
                trusted = {"CURL_CA_BUNDLE": str(certificate)}
                for path, environment, accepted in (("/direct", trusted, True), ("/redirect", trusted, True),
                                                    ("/downgrade", trusted, False), ("/missing", trusted, False),
                                                    ("/direct", {}, False)):
                    job = self.job()
                    with self.subTest(path=path, trusted=bool(environment)):
                        (job.tools / "curl").unlink()
                        (job.home / ".curlrc").write_text(f'insecure\nheader = "X-Token: {TOKEN}"\n')
                        digest = hashlib.sha256(self.content).hexdigest()
                        result = job.run(self.version, digest, base_url + path, NO_PROXY="localhost",
                                         **environment)
                        if accepted:
                            self.assert_installed(job, result, self.version)
                        else:
                            self.assert_refused(job, result, "download failed.")
                        self.assertNotIn("private response body", result.output)
                self.assertTrue(requests)
                self.assertNotIn(TOKEN, "".join(requests))

    @contextlib.contextmanager
    def mirror(self, certificate, private):
        content, requests = self.content, []
        suffix = f"/v{self.version}/attest-v{self.version}-linux-x86_64.tar.gz"

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                requests.append(f"{self.path}\n{self.headers}")
                locations = {"/redirect" + suffix: "/direct" + suffix,
                             "/downgrade" + suffix: f"http://localhost:{self.server.server_port}/direct{suffix}"}
                if self.path in locations:
                    self.send_response(302)
                    self.send_header("Location", locations[self.path])
                    self.end_headers()
                    return
                body = content if self.path == "/direct" + suffix else b"private response body"
                self.send_response(200 if body is content else 404)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(certificate, private)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        # Refused handshakes are expected; they would only clutter the report.
        server.handle_error = lambda *args: None
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"https://localhost:{server.server_port}", requests
        finally:
            server.shutdown()
            server.server_close()
            thread.join()


@unittest.skipUnless(BINARY, "set ATTEST_REAL_BINARY for the compiled executable tests")
class GitHubRealBinaryTests(RealBinaryScenarios, unittest.TestCase):
    provider = "github"


@unittest.skipUnless(BINARY, "set ATTEST_REAL_BINARY for the compiled executable tests")
class GitLabRealBinaryTests(RealBinaryScenarios, unittest.TestCase):
    provider = "gitlab"


if __name__ == "__main__":
    unittest.main()
