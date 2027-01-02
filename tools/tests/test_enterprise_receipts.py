"""What tools/enterprise-receipts.py sends, refuses and reports.

The instance is a server on the loopback interface. Only TLS is replaced: the
requests, redirects, silences and cut connections are real. No test reaches the
network, GitHub, or an Attest Enterprise instance.
"""

import contextlib
import hashlib
import http.client
import http.server
import importlib.util
import io
import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

REPOSITORY = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("enterprise_receipts", REPOSITORY / "tools/enterprise-receipts.py")
tool = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(tool)

SHA = "0123456789abcdef0123456789abcdef01234567"
TAG = "v1.0.2"
REF = f"refs/tags/{TAG}"
PAGE = f"https://github.com/Alien6-Studio/continuum-attest/releases/tag/{TAG}"
CI, ARTIFACTS = "attest-ci", "release-artifacts"
FILES = {CI: "receipt_20270101_000000_attest-ci_0a1b.yaml",
         ARTIFACTS: "receipt_20270101_000100_release-artifacts_2c3d.yaml"}
CANARY = "canary-token-value"
ORGANIZATION = "canary-organization"
# Not UTF-8, CRLF and no final newline: any conversion would show.
CONTENT = {name: f"pipeline: {name}\r\nsignature: c2ln\r\ntimestamp_token: dG9r\r\nnote: ".encode() + b"\xff\xfe"
           for name in FILES}
SECRET_BODY = b'{"error":"canary-answer"}'


RETRY = f"python3 tools/enterprise-receipts.py retry --tag {TAG}"
INVESTIGATE = "an investigation of the published files is necessary"


def commands(text):
    """The retry commands a report gives, whole lines only."""
    return [line.strip() for line in text.splitlines() if line.strip().startswith("python3 ")]


def received(duplicate=False):
    return 200, json.dumps({"id": "a" * 64, "duplicate": duplicate}).encode()


class Server(http.server.ThreadingHTTPServer):
    """Answers what the test scripted: (status, body[, headers]) or a word."""

    daemon_threads = True

    def __init__(self, answers):
        super().__init__(("127.0.0.1", 0), Handler)
        self.answers, self.requests, self.release = list(answers), [], threading.Event()


class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        self.server.requests.append((self.path, self.headers, body))
        answer = self.server.answers.pop(0) if self.server.answers else (500, b"")
        if answer == "silence":
            self.server.release.wait(10)
            return
        if answer == "cut":
            self.connection.shutdown(socket.SHUT_RDWR)
            return
        status, content, *headers = answer
        self.send_response(status)
        for key, value in headers:
            self.send_header(key, value)
        if answer[1] == b"truncated":
            self.send_header("Content-Length", "999")
        else:
            self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    do_GET = do_POST

    def log_message(self, *_):
        """Keep the test output readable."""


def names_received(server):
    """Names of the receipts the instance saw, by their exact bytes."""
    names = {content: name for name, content in CONTENT.items()}
    return [names[body] for _, _, body in server.requests]


class Fixture(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.release = self.root / "release"
        self.release.mkdir()
        for name, file in FILES.items():
            (self.release / file).write_bytes(CONTENT[name])
        self.write_sums()
        self.pauses = []
        self.replace(tool.time, "sleep", self.pauses.append)
        self.settings = {}
        self.server = None

    def replace(self, target, name, value):
        patch = mock.patch.object(target, name, value)
        patch.start()
        self.addCleanup(patch.stop)

    def write_sums(self):
        lines = [f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n"
                 for path in sorted(self.release.iterdir()) if path.name != tool.SUMS]
        (self.release / tool.SUMS).write_text("".join(lines), encoding="utf-8")

    def configure(self, **changes):
        self.settings = {tool.URL: "https://enterprise.invalid", tool.ORGANIZATION: ORGANIZATION,
                         tool.BEARER: CANARY, **changes}

    def serve(self, *answers):
        """An instance, configured, that gives these answers in order."""
        self.server = server = Server(answers)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join)
        self.addCleanup(server.shutdown)
        self.addCleanup(server.release.set)
        self.contexts = []

        def connection(_host, _port, timeout, context):
            self.contexts.append(context)
            return http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=timeout)

        self.replace(tool.http.client, "HTTPSConnection", connection)
        self.configure()

    def main(self, *arguments, actions=True):
        """Exit code, and everything the tool showed."""
        environment = {"PATH": os.environ["PATH"], **self.settings}
        summary = self.root / "summary.md"
        summary.unlink(missing_ok=True)
        if actions:
            environment |= {"GITHUB_ACTIONS": "true", "GITHUB_STEP_SUMMARY": str(summary),
                            "GITHUB_REPOSITORY": "Alien6-Studio/continuum-attest",
                            "GITHUB_RUN_ID": "4242", "GITHUB_RUN_ATTEMPT": "1"}
        output = io.StringIO()
        with mock.patch.dict(os.environ, environment, clear=True), \
                contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            try:
                code = tool.main(list(arguments))
            except SystemExit as stop:
                code = stop.code
        self.summary = summary.read_text(encoding="utf-8") if summary.exists() else ""
        self.console = output.getvalue()
        shown = self.console + self.summary
        for secret in (CANARY, ORGANIZATION, "Bearer", "canary-answer", "enterprise.invalid", "c2ln"):
            self.assertNotIn(secret, shown)
        return code, shown

    def send(self, *extra, ref=REF, url=PAGE):
        return self.main("send", "--ref", ref, "--sha", SHA, "--release-url", url, *extra, str(self.release))

    def expect_status(self, shown, status):
        self.assertIn(f"Enterprise delivery: {status}\n", shown)
        self.assertIn(f"| Enterprise delivery | {status} |", shown)


class Settings(Fixture):
    def test_nothing_configured_is_disabled_and_silent(self):
        self.serve()
        self.settings = {tool.URL: "", tool.BEARER: "  "}
        code, shown = self.send()
        self.assertEqual((code, self.server.requests), (0, []))
        self.expect_status(shown, "DISABLED")
        self.assertNotIn("::warning", shown)

    def test_a_partial_configuration_names_what_is_missing(self):
        self.serve()
        for name in tool.PARAMETERS:
            with self.subTest(name):
                self.configure(**{name: ""})
                code, shown = self.send()
                self.assertEqual((code, self.server.requests), (2, []))
                self.expect_status(shown, "INVALID_CONFIGURATION")
                self.assertIn(f"::warning title=Attest Enterprise::INVALID_CONFIGURATION: missing {name}\n", shown)

    def test_only_a_plain_https_address_is_accepted(self):
        self.serve()
        for url in ("http://enterprise.invalid", "enterprise.invalid", "https://", "https://a@enterprise.invalid",
                    "https://enterprise.invalid/?a=b", "https://enterprise.invalid/#a", "https://[enterprise.invalid",
                    "https://enterprise.invalid:99999", "https://enterprise.invalid/a b"):
            with self.subTest(url):
                self.configure(**{tool.URL: url})
                code, shown = self.send()
                self.assertEqual((code, self.server.requests), (2, []))
                self.assertIn(f"{tool.URL} must be an https:// address", shown)

    def test_a_value_that_would_break_a_header_is_not_quoted(self):
        self.serve()
        for name in (tool.BEARER, tool.ORGANIZATION):
            with self.subTest(name):
                self.configure(**{name: f"{CANARY}\r\nX-Other: 1"})
                code, shown = self.send()
                self.assertEqual((code, self.server.requests), (2, []))
                self.assertIn(f"{name} contains a character", shown)

    def test_the_configuration_does_not_print_itself(self):
        self.configure()
        shown = repr(tool.read_configuration(self.settings))
        self.assertNotIn(CANARY, shown)
        self.assertNotIn(ORGANIZATION, shown)


class Delivery(Fixture):
    def test_both_receipts_arrive_byte_for_byte_with_the_documented_request(self):
        self.serve(received(), received(duplicate=True))
        self.configure(**{tool.URL: "https://enterprise.invalid/prefix/"})
        code, shown = self.send()
        self.assertEqual((code, names_received(self.server), self.pauses), (0, [CI, ARTIFACTS], [0, 0]))
        self.expect_status(shown, "SUCCESS")
        for expected in (TAG, SHA, PAGE, "attest-ci: Accepted, received (1 attempt)",
                         "release-artifacts: Accepted, already present", "not an organization's approval"):
            self.assertIn(expected, shown)
        self.assertNotIn("::warning", shown)
        for path, headers, body in self.server.requests:
            self.assertEqual(path, "/prefix/api/v1/receipts")
            self.assertEqual(
                {key: value for key, value in headers.items() if key not in ("Host", "Accept-Encoding")},
                {"Content-Type": "application/octet-stream", "Content-Length": str(len(body)),
                 "User-Agent": "attest-enterprise-receipts", "Authorization": f"Bearer {CANARY}",
                 "X-Attest-Organization": ORGANIZATION,
                 "X-Attest-Project": "github.com/Alien6-Studio/continuum-attest", "X-Attest-Release": TAG,
                 "X-Attest-CI-Provider": "github", "X-Attest-CI-Run-ID": "4242", "X-Attest-CI-Run-Attempt": "1"})

    def test_the_server_certificate_is_verified(self):
        self.serve(received(), received())
        self.send()
        for context in self.contexts:
            self.assertTrue(context.check_hostname)
            self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)

    def test_one_refusal_does_not_stop_the_other_receipt(self):
        for answers, accepted in ((((422, SECRET_BODY), received()), ARTIFACTS),
                                  ((received(), (422, SECRET_BODY)), CI)):
            with self.subTest(accepted):
                self.serve(*answers)
                code, shown = self.send()
                refused = CI if accepted == ARTIFACTS else ARTIFACTS
                self.assertEqual((code, names_received(self.server)), (1, [CI, ARTIFACTS]))
                self.expect_status(shown, "PARTIAL")
                self.assertIn(f"  {accepted}: Accepted", shown)
                self.assertIn(f"::warning title=Attest Enterprise::{refused}: Refused, HTTP 422", shown)
                self.assertIn(f"retry --tag {TAG}", self.summary)

    def test_a_permanent_refusal_is_not_repeated(self):
        cases = {400: "invalid request", 401: "authentication refused", 403: "authorization refused",
                 409: "conflict outside the contract", 413: "invalid request", 505: "unexpected answer"}
        for status, detail in cases.items():
            with self.subTest(status):
                self.serve((status, SECRET_BODY), (status, SECRET_BODY))
                code, shown = self.send()
                self.assertEqual((code, len(self.server.requests)), (1, 2))
                self.expect_status(shown, "FAILED")
                self.assertIn(f"{CI}: Refused, HTTP {status}, {detail} (1 attempt)", shown)

    def test_a_redirect_is_not_followed(self):
        for status in (301, 302, 303, 307, 308):
            with self.subTest(status):
                self.serve()
                location = ("Location", f"http://127.0.0.1:{self.server.server_port}/elsewhere")
                self.server.answers = [(status, b"", location)] * 2
                code, shown = self.send()
                self.assertEqual(code, 1)
                self.assertEqual({path for path, _, _ in self.server.requests}, {"/api/v1/receipts"})
                self.assertEqual(len(self.server.requests), 2)
                self.assertIn(f"HTTP {status}, redirect not followed", shown)

    def test_a_busy_instance_is_asked_three_times_at_most(self):
        for status in (429, 500, 503):
            with self.subTest(status):
                self.serve(*[(status, SECRET_BODY)] * 9)
                self.pauses.clear()
                code, shown = self.send("--receipt", CI)
                self.assertEqual((code, names_received(self.server), self.pauses), (1, [CI] * 3, [0, 2, 5]))
                self.expect_status(shown, "FAILED")
                self.assertIn("retry limit reached (3 attempts)", shown)

    def test_a_temporary_failure_then_success(self):
        self.serve((503, SECRET_BODY), received(), received())
        code, shown = self.send()
        self.assertEqual((code, names_received(self.server)), (0, [CI, CI, ARTIFACTS]))
        self.assertIn(f"{CI}: Accepted, received (2 attempts)", shown)

    def test_a_lost_answer_is_uncertain_and_repeated(self):
        cases = {"cut": "connection lost before the answer", (504, b""): "HTTP 504",
                 (502, b""): "HTTP 502", (200, b"<html>"): "HTTP 200 without a receipt id",
                 (200, b"[1]"): "HTTP 200 without a receipt id", (200, b"truncated"): "HTTP 200 without"}
        for answer, detail in cases.items():
            with self.subTest(answer):
                self.serve(*[answer] * 3)
                code, shown = self.send("--receipt", CI)
                self.assertEqual((code, names_received(self.server)), (1, [CI] * 3))
                self.expect_status(shown, "UNCERTAIN")
                self.assertIn(f"{CI}: Uncertain, {detail}", shown)
                self.assertIn("the endpoint keeps one copy", self.summary)

    def test_silence_after_the_receipt_is_uncertain(self):
        real = tool.https_post
        self.replace(tool, "https_post", lambda url, headers, content, _timeout: real(url, headers, content, 0.2))
        self.serve("silence", "silence", "silence")
        code, shown = self.send("--receipt", CI)
        self.assertEqual((code, names_received(self.server)), (1, [CI] * 3))
        self.assertIn(f"{CI}: Uncertain, timeout waiting for the answer, retry limit reached", shown)

    def test_a_lost_answer_is_settled_by_the_duplicate(self):
        self.serve("cut", received(duplicate=True))
        code, shown = self.send("--receipt", CI)
        self.assertEqual(code, 0)
        self.assertIn(f"{CI}: Accepted, already present (2 attempts)", shown)

    def test_a_refusal_does_not_erase_an_earlier_doubt(self):
        self.serve("cut", (401, SECRET_BODY))
        code, shown = self.send("--receipt", CI)
        self.assertEqual((code, len(self.server.requests)), (1, 2))
        self.expect_status(shown, "UNCERTAIN")
        self.assertIn("HTTP 401, authentication refused; an earlier attempt may have arrived", shown)

    def test_an_unknown_success_is_not_called_accepted(self):
        self.serve((202, b""))
        code, shown = self.send("--receipt", CI)
        self.assertEqual((code, len(self.server.requests)), (1, 1))
        self.assertIn("HTTP 202, outside the contract", shown)

    def test_no_connection_is_a_failure_and_not_a_doubt(self):
        cases = ((ConnectionRefusedError(CANARY), 3, "network error, no connection"),
                 (TimeoutError(CANARY), 3, "connection timeout"),
                 (ssl.SSLCertVerificationError(CANARY), 1, "TLS certificate refused"))
        for error, attempts, detail in cases:
            with self.subTest(detail):
                connection = mock.Mock()
                connection.connect.side_effect = error
                self.replace(tool.http.client, "HTTPSConnection", mock.Mock(return_value=connection))
                self.configure()
                code, shown = self.send("--receipt", CI)
                self.assertEqual((code, connection.connect.call_count), (1, attempts))
                connection.request.assert_not_called()
                self.assertEqual(connection.close.call_count, attempts)
                self.expect_status(shown, "FAILED")
                self.assertIn(f"{CI}: Refused, {detail}", shown)

    def test_the_whole_delivery_is_bounded(self):
        clock = [0.0]
        self.replace(tool.time, "monotonic", lambda: clock[0])

        def slow(*_):
            clock[0] += 120
            return 503, b""

        self.replace(tool, "https_post", mock.Mock(side_effect=slow))
        self.configure()
        code, shown = self.send()
        self.assertEqual((code, tool.https_post.call_count), (1, 2))
        self.assertIn(f"{ARTIFACTS}: Not sent, no time left", shown)

        clock[0] = 0.0
        self.replace(tool, "BUDGET_SECONDS", 100)
        code, shown = self.send("--receipt", CI)
        self.assertIn("HTTP 503, service unavailable, time limit reached (1 attempt)", shown)


class Answers(Fixture):
    """Only an answer in the contract's form confirms a receipt."""

    def outcome(self, body):
        self.serve(*[(200, body)] * 3)
        code, shown = self.send("--receipt", CI)
        return code, len(self.server.requests), shown

    def test_the_contract_is_accepted(self):
        identifier = "0123456789abcdef" * 4
        for answer, detail in (({"id": identifier}, "received"),
                               ({"id": identifier, "duplicate": False}, "received"),
                               ({"id": identifier, "duplicate": True, "other": [1]}, "already present")):
            with self.subTest(answer):
                code, requests, shown = self.outcome(json.dumps(answer).encode())
                self.assertEqual((code, requests), (0, 1))
                self.assertIn(f"{CI}: Accepted, {detail} (1 attempt)", shown)

    def test_nothing_else_confirms_and_nothing_is_converted(self):
        valid = "a" * 64
        cases = {"integer id": {"id": int("1" * 64)}, "null id": {"id": None}, "missing id": {"duplicate": True},
                 "short id": {"id": valid[1:]}, "long id": {"id": valid + "a"}, "other characters": {"id": "g" * 64},
                 "capitals": {"id": "A" * 64}, "final newline": {"id": valid + "\n"}, "list id": {"id": [valid]},
                 "text duplicate": {"id": valid, "duplicate": "true"},
                 "integer duplicate": {"id": valid, "duplicate": 1},
                 "zero duplicate": {"id": valid, "duplicate": 0}, "null duplicate": {"id": valid, "duplicate": None},
                 "list": [{"id": valid}], "text": valid, "null": None, "number": 1}
        for name, answer in cases.items():
            with self.subTest(name):
                code, requests, shown = self.outcome(json.dumps(answer).encode())
                self.assertEqual((code, requests), (1, 3))
                self.expect_status(shown, "UNCERTAIN")
                self.assertIn(f"{CI}: Uncertain, HTTP 200 without a receipt id or outside the contract", shown)
                self.assertNotIn(valid[1:], shown)
                self.assertNotIn("1" * 64, shown)


class NextSteps(Fixture):
    """The console and the summary recommend the same thing, and no more."""

    def expect_commands(self, *expected):
        self.assertEqual(commands(self.console), list(expected))
        self.assertEqual(commands(self.summary), list(expected))

    def expect_text(self, text):
        self.assertIn(text, self.console)
        self.assertIn(text, self.summary)

    def deliver(self, *answers, code=1, status="PARTIAL", extra=()):
        self.serve(*answers)
        observed, shown = self.send(*extra)
        self.assertEqual(observed, code)
        self.expect_status(shown, status)

    def test_accepted_and_refused(self):
        refusal = (422, SECRET_BODY)
        for answers, name in (((refusal, received()), CI), ((received(), refusal), ARTIFACTS)):
            with self.subTest(name):
                self.deliver(*answers)
                self.expect_commands(f"{RETRY} --receipt {name}")
                self.expect_text(f"{name}: It was not accepted. The same request would be refused again")

    def test_accepted_and_unavailable(self):
        self.deliver(received(), *[(503, SECRET_BODY)] * 3)
        self.expect_commands(f"{RETRY} --receipt {ARTIFACTS}")
        self.expect_text(f"{ARTIFACTS}: It was not accepted. It can be sent again once the instance answers normally")

    def test_accepted_and_uncertain(self):
        self.deliver(received(), "cut", "cut", "cut", status="UNCERTAIN")
        self.expect_commands(f"{RETRY} --receipt {ARTIFACTS}")
        self.expect_text(f"{ARTIFACTS}: It may have arrived, without a confirmation. It can be sent again once")

    def test_uncertain_then_a_refused_token(self):
        self.deliver("cut", (401, SECRET_BODY), received(), status="UNCERTAIN")
        self.expect_commands(f"{RETRY} --receipt {CI}")
        self.expect_text(f"{CI}: It may have arrived, without a confirmation. Correct the configuration first")

    def test_accepted_and_withheld(self):
        (self.release / FILES[CI]).write_bytes(CONTENT[CI] + b"changed")
        self.deliver(received())
        self.expect_commands()
        self.expect_text(f"{CI}: It was not sent. Do not send it again: {INVESTIGATE}")

    def test_withheld_and_unavailable(self):
        (self.release / FILES[CI]).write_bytes(CONTENT[CI] + b"changed")
        self.deliver(*[(503, SECRET_BODY)] * 3, status="FAILED")
        self.expect_commands(f"{RETRY} --receipt {ARTIFACTS}")
        self.expect_text(f"{CI}: It was not sent. Do not send it again")

    def test_an_unexpected_receipt_is_never_in_a_command(self):
        (self.release / "receipt_x_other.yaml").write_bytes(b"x")
        self.write_sums()
        self.deliver(received(), received())
        self.expect_commands()
        self.expect_text(INVESTIGATE)

    def test_two_refused_for_the_same_reason_share_one_command(self):
        for status, text in ((503, "once the instance answers normally"), (401, "Correct the configuration first"),
                             (403, "Correct the configuration first"), (302, "Correct the configuration first")):
            with self.subTest(status):
                self.deliver(*[(status, SECRET_BODY)] * 6, status="FAILED")
                self.expect_commands(RETRY)
                self.expect_text(f"{CI}, {ARTIFACTS}: It was not accepted.")
                self.expect_text(text)

    def test_two_refused_for_different_reasons(self):
        self.deliver((401, SECRET_BODY), *[(503, SECRET_BODY)] * 3, status="FAILED")
        self.expect_commands(f"{RETRY} --receipt {CI}", f"{RETRY} --receipt {ARTIFACTS}")

    def test_two_accepted_need_nothing(self):
        self.deliver(received(), received(duplicate=True), code=0, status="SUCCESS")
        self.expect_commands()
        self.assertNotIn("Next steps", self.console + self.summary)

    def test_a_run_limited_to_one_receipt_stays_limited(self):
        self.deliver(*[(503, SECRET_BODY)] * 3, status="FAILED", extra=("--receipt", CI))
        self.expect_commands(f"{RETRY} --receipt {CI}")

    def test_an_invalid_configuration_is_corrected_first(self):
        for extra, command in (((), RETRY), (("--receipt", CI), f"{RETRY} --receipt {CI}")):
            with self.subTest(extra):
                self.configure(**{tool.BEARER: ""})
                self.assertEqual(self.send(*extra)[0], 2)
                self.expect_commands(command)
                self.expect_text("Nothing was sent. Correct the configuration first")

    def test_an_unverified_release_gets_no_command(self):
        self.serve()
        self.assertEqual(self.send(url="")[0], 1)
        self.expect_commands()
        self.expect_text("the published release is not verified")

    def test_nothing_configured_needs_nothing(self):
        self.assertEqual(self.send()[0], 0)
        self.assertNotIn("Next steps", self.console + self.summary)


class Integrity(Fixture):
    def withheld(self, expected, sent=(ARTIFACTS,)):
        """attest-ci stays here; the other receipt still leaves."""
        self.serve(received(), received())
        code, shown = self.send()
        self.assertEqual((code, names_received(self.server)), (1, list(sent)))
        self.assertIn("Withheld", shown)
        self.assertIn(expected, shown)
        return shown

    def test_a_missing_receipt(self):
        (self.release / FILES[CI]).unlink()
        self.withheld("expected a regular file")

    def test_a_receipt_absent_everywhere(self):
        (self.release / FILES[CI]).unlink()
        self.write_sums()
        self.withheld("attest-ci receipts in the release")

    def test_an_empty_receipt(self):
        (self.release / FILES[CI]).write_bytes(b"")
        self.write_sums()
        self.withheld("expected 1 to 1048576 bytes")

    def test_an_oversized_receipt(self):
        (self.release / FILES[CI]).write_bytes(b"a" * (tool.MAX_RECEIPT + 1))
        self.write_sums()
        self.withheld("expected 1 to 1048576 bytes")

    def test_a_modified_receipt(self):
        (self.release / FILES[CI]).write_bytes(CONTENT[CI] + b"\n")
        self.withheld(f"{FILES[CI]} SHA-256")

    def test_an_unlisted_receipt(self):
        sums = self.release / tool.SUMS
        sums.write_text("".join(line for line in sums.read_text().splitlines(True) if CI not in line))
        self.withheld(f"not listed in {tool.SUMS}")

    def test_an_ambiguous_receipt(self):
        (self.release / "receipt_20270102_000000_attest-ci_ffff.yaml").write_bytes(CONTENT[CI])
        self.write_sums()
        self.withheld("attest-ci receipts in the release")

    def test_a_symbolic_link(self):
        path = self.release / FILES[CI]
        path.rename(self.root / "elsewhere.yaml")
        path.symlink_to(self.root / "elsewhere.yaml")
        self.withheld("expected a regular file")

    def test_a_receipt_without_signature_or_timestamp(self):
        for key in ("signature", "timestamp_token"):
            for replacement in (b"other: x", f"{key}: null".encode()):
                with self.subTest(key=key, replacement=replacement):
                    lines = [replacement if line.startswith(key.encode()) else line
                             for line in CONTENT[CI].split(b"\r\n")]
                    (self.release / FILES[CI]).write_bytes(b"\n".join(lines))
                    self.write_sums()
                    self.withheld(f"expected a {key}")

    def test_an_unexpected_receipt_is_reported_and_stays(self):
        (self.release / "receipt_x_other|::error_1.yaml").write_bytes(b"x")
        self.write_sums()
        shown = self.withheld("receipt_x_other???error_1.yaml: Withheld, unexpected receipt", sent=(CI, ARTIFACTS))
        self.expect_status(shown, "PARTIAL")

    def test_checksums_that_cannot_be_read_withhold_everything(self):
        sums = self.release / tool.SUMS
        valid = sums.read_text()
        for content in ("nonsense\n", valid + valid, None):
            with self.subTest(content):
                if content is None:
                    sums.unlink()
                else:
                    sums.write_text(content)
                shown = self.withheld(tool.SUMS, sent=())
                self.expect_status(shown, "FAILED")

    def test_a_system_error_shows_its_kind_only(self):
        self.assertEqual(tool.reason(PermissionError(13, CANARY)), "unreadable file (PermissionError)")


class AfterThePublication(Fixture):
    def test_a_rehearsal_sends_nothing(self):
        self.serve()
        for ref in ("refs/heads/release/1.0.2", "refs/heads/v1.0.2", "refs/tags/1.0.2", "refs/tags/vnext", ""):
            for extra in ((), ("--dry-run",)):
                with self.subTest(ref=ref, extra=extra):
                    code, _ = self.send(*extra, ref=ref)
                    self.assertEqual((code, self.server.requests), (1, []))

    def test_no_release_no_sending(self):
        self.serve()
        draft = PAGE.replace(TAG, "untagged-0123")
        for url in ("", draft, PAGE.replace("1.0.2", "1.0.1"), "https://example.invalid/" + TAG):
            with self.subTest(url):
                code, shown = self.send(url=url)
                self.assertEqual((code, self.server.requests), (1, []))
                self.expect_status(shown, "FAILED")
                self.assertIn("no published release was announced", shown)
                self.assertIn("GitHub Release: Not checked", shown)

    def test_a_local_directory_is_never_sent(self):
        self.serve()
        code, shown = self.main("send", "--ref", REF, "--sha", SHA, "--release-url", PAGE, str(self.release),
                                actions=False)
        self.assertEqual((code, self.server.requests), (2, []))
        self.assertIn("retry --tag", shown)

    def test_a_rerun_does_not_claim_the_attempt_of_the_evidence(self):
        first = tool.release_of_run(REF, SHA, {"GITHUB_RUN_ID": "4242", "GITHUB_RUN_ATTEMPT": "1"})
        later = tool.release_of_run(REF, SHA, {"GITHUB_RUN_ID": "4242", "GITHUB_RUN_ATTEMPT": "2"})
        self.assertEqual(first.headers()["X-Attest-CI-Run-Attempt"], "1")
        self.assertEqual(later.headers()["X-Attest-CI-Run-ID"], "4242")
        self.assertNotIn("X-Attest-CI-Run-Attempt", later.headers())
        self.assertEqual(tool.release_of_run(REF, SHA, {}).run, {})

    def test_a_simulation_needs_no_setting_and_sends_nothing(self):
        self.serve()
        self.settings = {}
        code, shown = self.main("send", "--ref", REF, "--sha", SHA, "--dry-run", str(self.release), actions=False)
        self.assertEqual((code, self.server.requests), (0, []))
        self.assertIn("Enterprise delivery: SIMULATION", shown)
        for name, file in FILES.items():
            self.assertIn(f"{file}, {len(CONTENT[name])} bytes", shown)
            self.assertIn(f"{name}: Would be sent", shown)

    def test_a_simulation_reveals_a_bad_receipt(self):
        (self.release / FILES[CI]).write_bytes(b"changed")
        code, shown = self.main("send", "--ref", REF, "--sha", SHA, "--dry-run", str(self.release), actions=False)
        self.assertEqual(code, 1)
        self.assertIn(f"{CI}: Withheld", shown)


class Retry(Fixture):
    """`gh` and `cosign` are replaced; what they are asked is checked."""

    def setUp(self):
        super().setUp()
        self.view = {"tagName": TAG, "isDraft": False, "url": PAGE}
        self.fail = ""
        self.raw_view, self.commit = None, SHA + "\n"
        self.commands, self.environments = [], []
        self.replace(tool.subprocess, "run", self.execute)

    def execute(self, command, env, **_):
        self.commands.append(command)
        self.environments.append(env)
        if self.fail and self.fail in command:
            return subprocess.CompletedProcess(command, 1, "", "refused")
        output = ""
        if "view" in command:
            output = json.dumps(self.view) if self.raw_view is None else self.raw_view
        elif "api" in command:
            output = self.commit
        elif "download" in command:
            target = Path(command[command.index("--dir") + 1])
            for path in self.release.iterdir():
                (target / path.name).write_bytes(path.read_bytes())
        return subprocess.CompletedProcess(command, 0, output, "")

    def retry(self, *extra):
        return self.main("retry", "--tag", TAG, *extra, actions=False)

    def test_everything_or_one_receipt(self):
        for extra, expected in (((), [CI, ARTIFACTS]), (("--receipt", CI), [CI]),
                                (("--receipt", ARTIFACTS), [ARTIFACTS])):
            with self.subTest(extra):
                self.serve(received(), received())
                code, shown = self.retry(*extra)
                self.assertEqual((code, names_received(self.server)), (0, expected))
                self.assertIn(f"Receipts expected: {len(expected)}", shown)
                self.assertIn(f"Published: {PAGE}", shown)
                for _, headers, _ in self.server.requests:
                    self.assertEqual(headers["X-Attest-Release"], TAG)
                    self.assertFalse([key for key in headers if key.startswith("X-Attest-CI")])

    def test_checksums_are_authenticated_for_this_tag_and_commit(self):
        self.serve(received(), received())
        self.retry()
        cosign = self.commands[-1]
        self.assertEqual(cosign[:2], ("cosign", "verify-blob"))
        options = dict(zip(cosign, cosign[1:]))
        self.assertEqual(options["--certificate-identity"],
                         f"https://github.com/Alien6-Studio/continuum-attest/.github/workflows/release.yml@{REF}")
        self.assertEqual(options["--certificate-oidc-issuer"], "https://token.actions.githubusercontent.com")
        self.assertEqual(options["--certificate-github-workflow-sha"], SHA)
        self.assertEqual(Path(cosign[-1]).name, tool.SUMS)
        for environment in self.environments:
            self.assertFalse(set(tool.PARAMETERS) & environment.keys())

    def test_unauthenticated_evidence_is_never_sent(self):
        for command in ("view", "api", "download", "verify-blob"):
            with self.subTest(command):
                self.serve()
                self.fail = command
                code, shown = self.retry()
                self.assertEqual((code, self.server.requests), (1, []))
                self.assertIn("Enterprise delivery: FAILED", shown)

    def test_a_draft_is_not_a_publication(self):
        self.serve()
        self.view["isDraft"] = True
        code, shown = self.retry()
        self.assertEqual((code, self.server.requests, len(self.commands)), (1, [], 1))
        self.assertIn("published tag", shown)

    def expect_unverified(self, diagnostic, calls):
        """Readable, without a trace, and before any download."""
        for extra in ((), ("--dry-run",)):
            self.serve()
            self.commands.clear()
            code, shown = self.retry(*extra)
            self.assertEqual((code, self.server.requests, len(self.commands)), (1, [], calls))
            self.assertIn("Enterprise delivery: FAILED\n", shown)
            self.assertIn(f"Reason: {diagnostic}", shown)
            self.assertNotIn("Traceback", shown)
            self.assertEqual(commands(shown), [])

    def test_an_unreadable_release_view(self):
        for raw in ("", "\n", '{"tagName": "v1', "not JSON", "[]", json.dumps([self.view]), "null", '"text"', "1",
                    "[" * 100_000):
            with self.subTest(raw[:20]):
                self.raw_view = raw
                self.expect_unverified("gh release view: expected a JSON object", 1)

    def test_an_incomplete_or_mistyped_release_view(self):
        complete = dict(self.view)
        for name, values in (("tagName", (None, 1, [TAG])), ("isDraft", (None, 0, 1, "false", "")),
                             ("url", (None, 1, {"href": PAGE}))):
            diagnostic = f"gh release view: expected {name} to be"
            with self.subTest(name, value="missing"):
                self.view = {key: value for key, value in complete.items() if key != name}
                self.expect_unverified(diagnostic, 1)
            for value in values:
                with self.subTest(name, value=value):
                    self.view = {**complete, name: value}
                    self.expect_unverified(diagnostic, 1)
        self.view = {}
        self.expect_unverified("gh release view: expected tagName", 1)

    def test_another_release_than_the_one_asked(self):
        self.view["tagName"] = "v1.0.1"
        self.expect_unverified("published tag", 1)
        self.view.update(tagName=TAG, url=PAGE.replace("1.0.2", "1.0.1"))
        self.expect_unverified(f"GitHub Release {TAG}: no published release was announced", 2)

    def test_an_invalid_source_commit(self):
        for commit in ("", "null\n", SHA[1:], SHA.upper(), f"{SHA}\n{SHA}\n", '{"sha": ""}'):
            with self.subTest(commit):
                self.commit = commit
                self.expect_unverified("commit: expected 40 hexadecimal digits", 2)

    def test_the_report_of_a_retry_names_the_receipt_left(self):
        self.serve(received(), *[(503, SECRET_BODY)] * 3)
        self.assertEqual(self.retry()[0], 1)
        self.assertEqual(commands(self.console), [f"{RETRY} --receipt {ARTIFACTS}"])

    def test_a_simulation_checks_the_release_without_any_setting(self):
        self.serve()
        self.settings = {}
        code, shown = self.retry("--dry-run")
        self.assertEqual((code, self.server.requests, len(self.commands)), (0, [], 4))
        self.assertIn("Enterprise delivery: SIMULATION", shown)

    def test_disabled_or_invalid_stops_before_any_download(self):
        for settings, expected in (({}, 0), ({tool.BEARER: CANARY}, 2)):
            self.settings = settings
            self.assertEqual(self.retry()[0], expected)
        self.assertEqual(self.commands, [])

    def test_the_tag_and_the_receipt_are_explicit(self):
        for arguments in (("retry",), ("retry", "--tag", TAG, "--receipt", "other"), ()):
            with self.subTest(arguments):
                self.assertEqual(self.main(*arguments, actions=False)[0], 2)
        self.assertEqual(self.main("retry", "--tag", "--dry-run", actions=False)[0], 2)
        self.assertEqual(self.main("retry", "--tag", "latest", actions=False)[0], 1)
        self.assertEqual(self.commands, [])

    def test_a_missing_program_is_an_error_without_a_trace(self):
        self.replace(tool.subprocess, "run", mock.Mock(side_effect=FileNotFoundError("gh")))
        code, shown = self.retry("--dry-run")
        self.assertEqual(code, 1)
        self.assertIn("gh: could not run (FileNotFoundError)", shown)


class Programs(unittest.TestCase):
    def test_output_that_is_not_text_does_not_raise(self):
        script = "import sys; sys.stdout.buffer.write(bytes([255, 254]))"
        with self.assertRaisesRegex(tool.Inconsistent, "expected a JSON object"):
            tool.read_view(tool.tool(sys.executable, "-c", script))


if __name__ == "__main__":
    unittest.main()
