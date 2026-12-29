#!/usr/bin/env python3
"""Exercise a real Tessera writer and an offline recipient with fresh test keys.

The server listens only on loopback. All leaves contain synthetic test data.
The caller supplies checksum/revision-pinned binaries; this tool downloads none.
"""
import argparse
import hashlib
import http.client
import http.server
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.request


ENTRY_PREFIX = b"attest-causal-root/v1\n"
CA_KEY = "ca.key"
CA_CERTIFICATE = "ca.pem"
SERVER_KEY = "server.key"
NORMAL_ADD = "/normal/add"
LOG_TRUST = "log-trust.json"
BUILD_REPORT = "build.json"
REFERENCE_NOTE = "reference.note"
RELEASE_ARCHIVE = "release.attest.tar.zst"


def command(arguments, cwd, expected=0, env=None):
    completed = subprocess.run([str(a) for a in arguments], cwd=cwd, capture_output=True,
                               text=True, env=env, timeout=150)
    if completed.returncode != expected:
        raise RuntimeError(f"{arguments[1:3]}: expected {expected}, got {completed.returncode}\n"
                           + completed.stdout + completed.stderr)
    return completed


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n")
    path.chmod(0o600)


def free_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def certificates(control):
    config = control / "certificates.cnf"
    config.write_text("""[req]
distinguished_name=dn
prompt=no
[dn]
CN=Attest ephemeral publication qualification
[root]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
[server]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=IP:127.0.0.1
""")
    for name in ["ca", "server"]:
        command(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256",
                 "-out", control / (name + ".key")], control)
        (control / (name + ".key")).chmod(0o600)
    command(["openssl", "req", "-new", "-x509", "-sha256", "-days", "1", "-key", CA_KEY,
             "-out", CA_CERTIFICATE, "-config", config, "-extensions", "root"], control)
    command(["openssl", "req", "-new", "-key", SERVER_KEY, "-out", "server.csr", "-config", config], control)
    command(["openssl", "x509", "-req", "-sha256", "-days", "1", "-in", "server.csr",
             "-CA", CA_CERTIFICATE, "-CAkey", CA_KEY, "-CAcreateserial", "-out", "server.pem",
             "-extfile", config, "-extensions", "server"], control)


class Proxy(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        """Keep per-request access logs out of the qualification output."""

    def reply(self, status, body=b"", headers=None):
        try:
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            for key, value in (headers or {}).items():
                self.send_header(key, value)
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def forward(self, method, path, body=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.server.backend, timeout=5)
        try:
            connection.request(method, path, body=body)
            response = connection.getresponse()
            self.reply(response.status, response.read())
        finally:
            connection.close()

    def do_GET(self):
        if not self.path.startswith("/read/"):
            self.server.forbidden_reads.append(self.path)
            return self.reply(404)
        self.forward("GET", self.path.removeprefix("/read"))

    def do_POST(self):
        size = int(self.headers.get("Content-Length", "0"))
        if not 0 < size <= 1024:
            return self.reply(413)
        body = self.rfile.read(size)
        self.server.captures.append({"path": self.path, "entry": body.hex()})
        intent = json.loads(self.server.intent.read_text())
        if intent["entry"] != body.hex() or not intent["submissions"]:
            self.server.intent_failures.append(self.path)
            return self.reply(500)
        if not body.startswith(ENTRY_PREFIX) or len(body) != len(ENTRY_PREFIX) + 32:
            return self.reply(400)
        if self.path == "/refused/add":
            return self.reply(503)
        if self.path == "/unconfirmed/add":
            return self.reply(200, b"999999")
        if self.path == "/redirect/add":
            return self.reply(302, headers={"Location": self.server.base + "/forbidden"})
        if self.path == "/slow/add":
            time.sleep(3)
            return self.reply(200, b"999999")
        if self.path == "/wrong-entry/add":
            body = body[:-1] + bytes([body[-1] ^ 1])
        elif self.path != NORMAL_ADD:
            return self.reply(404)
        self.forward("POST", "/add", body)


def parse_arguments():
    parser = argparse.ArgumentParser()
    parser.add_argument("--attest", type=Path, required=True)
    parser.add_argument("--tessera", type=Path, required=True)
    parser.add_argument("--keygen", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--runner", type=Path,
                        default=Path(__file__).resolve().parents[1] / "ci-templates/github/attest-action/run.py")
    parser.add_argument("--offline-mode", choices=["auto", "none"], default="auto")
    return parser.parse_args()


def wait_for_checkpoint(backend, port, log):
    for _ in range(100):
        if backend.poll() is not None:
            raise RuntimeError("Tessera exited: " + log.read_text())
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/checkpoint", timeout=0.2).close()
            return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError("Tessera did not publish its first checkpoint")


def start_proxy(control, backend_port):
    proxy = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Proxy)
    proxy.daemon_threads = True
    proxy.backend = backend_port
    proxy.base = f"https://127.0.0.1:{proxy.server_port}"
    proxy.captures, proxy.forbidden_reads, proxy.intent_failures = [], [], []
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(control / "server.pem", control / SERVER_KEY)
    proxy.socket = context.wrap_socket(proxy.socket, server_side=True)
    threading.Thread(target=proxy.serve_forever, daemon=True).start()
    return proxy


def expected_exit(mode, policy):
    return 0 if mode == "normal" or policy == "optional" else 3


class Production:
    """The producer's side: every online scenario, against one live log."""

    def __init__(self, attest, runner, root, proxy, origin, verifier):
        self.attest = attest
        self.runner = runner
        self.control, self.producer = root / "control", root / "producer"
        self.recipient, self.audit = root / "recipient", root / "audit"
        self.proxy = proxy
        self.config = {"format": "attest-log/v1", "origin": origin, "verifier_key": verifier,
                       "read_url": proxy.base + "/read/", "submit_url": proxy.base + NORMAL_ADD,
                       "tls_ca": str(self.control / CA_CERTIFICATE)}
        self.config_file = self.control / "producer-log.json"
        self.receipt = None

    def qualify(self):
        self.build()
        first = self.confirmed_publications()
        refused_file = self.refused_publications()
        command([self.attest, "evidence", "pack", self.receipt, "--workspace", self.producer,
                 "--publication", refused_file,
                 "--output", self.recipient / "unconfirmed.attest.tar.zst"], self.producer)
        self.ci_policies()
        self.check_disclosures(first)
        self.hand_over()

    def build(self):
        write_json(self.config_file, self.config)
        write_json(self.recipient / LOG_TRUST,
                   {k: self.config[k] for k in ["format", "origin", "verifier_key"]})
        producer = self.producer
        command([self.attest, "init"], producer)
        command([self.attest, "keys", "generate", "--name", "qualification"], producer)
        (producer / "src").mkdir()
        (producer / "src/input.txt").write_text("private-input-for-publication-qualification\n")
        command([self.attest, "run", "--wrap", "--name", "build", "--input", "src/", "--output", "dist/",
                 "--sign", "--report", BUILD_REPORT, "--", "sh", "-c",
                 "mkdir -p dist && cp src/input.txt dist/artifact.txt"], producer)
        receipt = Path(json.loads((producer / BUILD_REPORT).read_text())["receipt"])
        self.receipt = receipt if receipt.is_absolute() else producer / receipt

    def publish(self, name, mode="normal", policy="required", timeout=10, expected=None):
        self.config["submit_url"] = self.proxy.base + f"/{mode}/add"
        write_json(self.config_file, self.config)
        output = self.producer / (name + ".json")
        self.proxy.intent = output
        code = expected_exit(mode, policy) if expected is None else expected
        started = time.monotonic()
        completed = command([self.attest, "causal", "publish", "--receipt", self.receipt,
                             "--log-config", self.config_file, "--output", output,
                             "--publication-policy", policy,
                             "--timeout-secs", str(timeout), "--format", "json"], self.producer, code)
        record = json.loads(output.read_text())
        summary = json.loads(completed.stdout)
        assert record["opening_nonce"] not in completed.stdout + completed.stderr
        assert record["causal_root"] not in completed.stdout + completed.stderr
        assert (output.stat().st_mode & 0o077) == 0
        assert len(record["submissions"]) <= 3
        assert time.monotonic() - started < timeout + 5
        assert summary["status"] == record["outcome"]["status"]
        return output, record

    def refuse_publication(self, output):
        """A publication that must fail before anything is submitted."""
        command([self.attest, "causal", "publish", "--receipt", self.receipt, "--log-config", self.config_file,
                 "--output", output, "--publication-policy", "required"], self.producer, 2)

    def confirmed_publications(self):
        captures, recipient = self.proxy.captures, self.recipient
        _, first = self.publish("first")
        before = len(captures)
        _, resumed = self.publish("first")
        assert resumed == first and len(captures) == before
        before = len(captures)
        self.config.pop("tls_ca")
        _, untrusted_tls = self.publish("untrusted-tls", expected=3)
        assert untrusted_tls["outcome"]["status"] == "unconfirmed" and len(captures) == before
        self.config["tls_ca"] = str(self.control / CA_CERTIFICATE)
        self.config["submit_url"] = self.proxy.base.replace("https:", "http:") + NORMAL_ADD
        write_json(self.config_file, self.config)
        unsafe = self.producer / "unsafe-transport.json"
        self.refuse_publication(unsafe)
        assert len(captures) == before and not unsafe.exists()
        second_file, second = self.publish("second")
        assert first["outcome"]["status"] == second["outcome"]["status"] == "confirmed"
        assert first["entry"] != second["entry"] and first["opening_nonce"] != second["opening_nonce"]
        (recipient / REFERENCE_NOTE).write_text(first["outcome"]["checkpoint"])
        (recipient / "publication.note").write_text(second["outcome"]["checkpoint"])
        command([self.attest, "causal", "fetch-consistency", "--first-checkpoint", recipient / REFERENCE_NOTE,
                 "--second-checkpoint", recipient / "publication.note", "--log-config", self.config_file,
                 "--output", recipient / "comparison.json"], self.producer)
        command([self.attest, "evidence", "pack", self.receipt, "--workspace", self.producer,
                 "--publication", second_file, "--log-consistency", recipient / "comparison.json",
                 "--output", recipient / RELEASE_ARCHIVE], self.producer)
        before = len(captures)
        self.refuse_publication(self.producer / "missing-parent/record.json")
        assert len(captures) == before, "a failed intent write must prevent disclosure"
        return first

    def refused_publications(self):
        refused_file = None
        for mode in ["refused", "unconfirmed", "redirect", "wrong-entry"]:
            for policy in ["required", "optional"]:
                output, record = self.publish(mode + "-" + policy, mode, policy, 3)
                assert record["outcome"]["status"] == "unconfirmed"
                if mode == "refused":
                    assert len(record["submissions"]) == 3
                    refused_file = output
        self.publish("deadline", "slow", "required", 1)
        before = len(self.proxy.captures)
        self.publish("refused-optional", "refused", "optional", 3)
        assert len(self.proxy.captures) == before, "resume exceeded its retained submission limit"
        assert not self.proxy.forbidden_reads, "the publisher followed a redirect"
        return refused_file

    def ci_environment(self, directory, policy, **overrides):
        environment = {**os.environ, "PATH": str(self.attest.parent) + os.pathsep + os.environ["PATH"],
                       "ATTEST_EVIDENCE_DIR": str(directory), "ATTEST_STEP_NAME": "build",
                       "ATTEST_COMMAND": "mkdir -p dist && rm -f dist/artifact.txt && cp src/input.txt dist/artifact.txt",
                       "ATTEST_INPUTS": "src/", "ATTEST_OUTPUTS": "dist/", "ATTEST_IDENTITY": "false",
                       "ATTEST_PUBLISHER": "none", "ATTEST_EVIDENCE_POLICY": "optional",
                       "ATTEST_LOG_CONFIG": str(self.config_file), "ATTEST_LOG_PUBLICATION_POLICY": policy,
                       "ATTEST_LOG_TIMEOUT_SECS": "3", **overrides}
        environment.pop("GITHUB_OUTPUT", None)
        return environment

    def ci_policies(self):
        self.config["submit_url"] = self.proxy.base + "/refused/add"
        write_json(self.config_file, self.config)
        for policy, code in [("required", 3), ("optional", 0)]:
            directory = self.producer / ("ci-" + policy)
            self.proxy.intent = directory / "publication.json"
            completed = command([sys.executable, self.runner], self.producer, code,
                                env=self.ci_environment(directory, policy))
            status = json.loads((directory / "status.json").read_text())
            assert status["build_exit_code"] == 0 and status["evidence_status"] == "produced"
            assert status["log_publication_status"] == "unconfirmed"
            assert status["log_publication_reason"] and status["publication_status"] == "skipped"
            intent = json.loads(self.proxy.intent.read_text())
            assert intent["opening_nonce"] not in completed.stdout + completed.stderr
        directory = self.producer / "ci-failed-build"
        before = len(self.proxy.captures)
        command([sys.executable, self.runner], self.producer, 37,
                env=self.ci_environment(directory, "required", ATTEST_COMMAND="exit 37", ATTEST_OUTPUTS=""))
        status = json.loads((directory / "status.json").read_text())
        assert status["build_exit_code"] == 37 and status["log_publication_status"] == "skipped"
        assert len(self.proxy.captures) == before

    def check_disclosures(self, first):
        assert not self.proxy.intent_failures, "disclosure preceded durable intent"
        for item in self.proxy.captures:
            entry = bytes.fromhex(item["entry"])
            assert entry.startswith(ENTRY_PREFIX) and len(entry) == len(ENTRY_PREFIX) + 32
            assert bytes.fromhex(first["causal_root"]) not in entry
            assert b"private-input-for-publication-qualification" not in entry

    def hand_over(self):
        shutil.copytree(self.producer / ".attest/trust", self.recipient / "receipt-trust")
        for record in self.producer.glob("*.json"):
            if record.name != BUILD_REPORT:
                shutil.copy2(record, self.audit / record.name)
        write_json(self.audit / "submitted-entries.json", self.proxy.captures)


def stop(proxy, backend, server_log):
    if proxy is not None:
        proxy.shutdown()
        proxy.server_close()
    backend.terminate()
    try:
        backend.wait(timeout=10)
    except subprocess.TimeoutExpired:
        backend.kill()
        backend.wait()
    server_log.close()


def isolation_prefix(mode):
    """The command that denies the recipient any network, or none when asked."""
    if mode != "auto":
        return []
    if sys.platform == "darwin":
        return ["/usr/bin/sandbox-exec", "-p", "(version 1) (allow default) (deny network*)"]
    if sys.platform.startswith("linux"):
        return ["sudo", "-n", "unshare", "--net", "--"]
    raise RuntimeError("no configured kernel network isolation for this platform")


def check_status(verdict, name):
    return next(c for c in verdict["checks"] if c["name"] == name)["status"]


def verify_offline(attest, recipient, prefix):
    environment = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LANG": "C.UTF-8"}
    common = [attest, "evidence", "verify", RELEASE_ARCHIVE, "--trust-store", "receipt-trust",
              "--log-trust", LOG_TRUST, "--log-checkpoint", REFERENCE_NOTE,
              "--require", "signature,success,artifacts,capsule,linkage,log-inclusion,log-consistency", "--format", "json"]
    verdict = json.loads(command(prefix + common, recipient, env=environment).stdout)
    assert verdict["verdict"] == "pass"
    assert all(check_status(verdict, name) == "pass" for name in ["log-inclusion", "log-consistency"])
    refused = [attest, "evidence", "verify", "unconfirmed.attest.tar.zst", "--trust-store", "receipt-trust",
               "--log-trust", LOG_TRUST, "--require", "log-inclusion", "--format", "json"]
    refusal = json.loads(command(prefix + refused, recipient, expected=1, env=environment).stdout)
    assert refusal["verdict"] == "fail"
    assert check_status(refusal, "log-inclusion") == "skipped"


def main():
    args = parse_arguments()
    attest, tessera, keygen = [path.resolve() for path in [args.attest, args.tessera, args.keygen]]
    root = args.output.resolve()
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    if any(root.iterdir()):
        raise RuntimeError("qualification output must be empty")
    root.chmod(0o700)
    control, producer, recipient, audit = [root / name for name in ["control", "producer", "recipient", "audit"]]
    for directory in [control, producer, recipient, audit]:
        directory.mkdir(mode=0o700)
    origin = "attest-publication.test/log"
    command([keygen, "-keygen", "-origin", origin, "-output", control / "log-key"], control)
    verifier = (control / "log-key.public").read_text().strip()
    certificates(control)
    backend_port = free_port()
    server_log = (control / "tessera.log").open("w")
    backend = subprocess.Popen([str(tessera), "--storage_dir", str(control / "log-store"),
                                "--listen", f"127.0.0.1:{backend_port}",
                                "--private_key", str(control / "log-key.private")],
                               stdout=server_log, stderr=server_log)
    proxy = None
    try:
        wait_for_checkpoint(backend, backend_port, control / "tessera.log")
        proxy = start_proxy(control, backend_port)
        Production(attest, args.runner.resolve(), root, proxy, origin, verifier).qualify()
    finally:
        stop(proxy, backend, server_log)

    # Remove the producer and all temporary signing keys before recipient use.
    shutil.rmtree(producer)
    for key in [control / "log-key.private", control / CA_KEY, control / SERVER_KEY]:
        key.unlink()
    prefix = isolation_prefix(args.offline_mode)
    verify_offline(attest, recipient, prefix)
    write_json(root / "qualification.json", {
        "kernel_network_isolation": bool(prefix), "producer_removed": True,
        "temporary_signing_keys_removed": True, "intact_delivery": "accepted",
        "unconfirmed_required_inclusion": "refused",
        "publication_scenarios": ["confirmed", "service-refused", "unconfirmed-index", "redirect", "wrong-entry", "deadline", "untrusted-tls", "plaintext-refused"],
        "public_entry_bytes": len(ENTRY_PREFIX) + 32, "ci_required_and_optional": "passed",
        "intent_persisted_before_disclosure": True, "confirmed_resume_without_resubmission": True,
        "attest_binary_sha256": hashlib.sha256(attest.read_bytes()).hexdigest(),
        "tessera_binary_sha256": hashlib.sha256(tessera.read_bytes()).hexdigest(),
        "source_revision": os.environ.get("GITHUB_SHA"),
        "artifact_sha256": hashlib.sha256((recipient / RELEASE_ARCHIVE).read_bytes()).hexdigest(),
    })
    print(json.dumps({"qualification": str(root / "qualification.json"), "offline": bool(prefix), "result": "passed"}))


if __name__ == "__main__":
    main()
