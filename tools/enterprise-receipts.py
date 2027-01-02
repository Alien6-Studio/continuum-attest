#!/usr/bin/env python3
"""Offer the receipts of a published release to an Attest Enterprise instance.

Optional, and never a condition for a release: the GitHub Release exists, and
verifies, without it. Two commands send the same bytes the same way:

    send    the last step of release.yml, from the files it just published
    retry   after an incident, from the published GitHub Release

`retry` trusts nothing local. It downloads the receipts and SHA256SUMS, and
authenticates SHA256SUMS with its Sigstore bundle against the release workflow,
the tag and the commit before it believes a digest. It needs `gh` and Cosign 3.

Configuration comes from the environment only; a token is never an argument:

    ATTEST_ENTERPRISE_URL  ATTEST_ENTERPRISE_ORGANIZATION  ATTEST_ENTERPRISE_TOKEN

Nothing set: the integration is disabled, and nothing is contacted. With
--dry-run, nothing reaches Attest Enterprise and no configuration is needed.

Neither the configuration's values nor an answer's body is ever printed.

Standard library only. Exit codes: 0 when everything asked for was accepted,
simulated, or disabled; 1 when a receipt was not confirmed; 2 on a usage error
or an invalid configuration.
"""

import argparse
import hashlib
import http.client
import importlib.util
import json
import os
import re
import ssl
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import SplitResult, unquote, urlsplit

SPEC = importlib.util.spec_from_file_location(
    "release_preflight", Path(__file__).resolve().with_name("release-preflight.py"))
preflight = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(preflight)
Inconsistent = preflight.Inconsistent

REPOSITORY = "Alien6-Studio/continuum-attest"
SERVER = "https://github.com"
ISSUER = "https://token.actions.githubusercontent.com"
SUMS = "SHA256SUMS"
BUNDLE = "SHA256SUMS.sigstore.json"

URL = "ATTEST_ENTERPRISE_URL"
ORGANIZATION = "ATTEST_ENTERPRISE_ORGANIZATION"
BEARER = "ATTEST_ENTERPRISE_TOKEN"
PARAMETERS = (URL, ORGANIZATION, BEARER)
ENDPOINT = "/api/v1/receipts"

PAUSES = (2, 5)  # seconds before the second and the third attempt
ATTEMPTS = 1 + len(PAUSES)
ATTEMPT_SECONDS = 30  # longest silence accepted from the network
BUDGET_SECONDS = 240  # no attempt starts later; release.yml bounds the whole step
TOOL_SECONDS = 120  # gh and cosign
MAX_RECEIPT = 1024 * 1024  # the endpoint's documented limit
MAX_ANSWER = 64 * 1024

# One receipt.
ACCEPTED, REFUSED, UNCERTAIN = "Accepted", "Refused", "Uncertain"
WITHHELD, PLANNED, NOT_SENT = "Withheld", "Would be sent", "Not sent"
# The whole delivery. UNCERTAIN is shared, in capitals.
DISABLED, SUCCESS, PARTIAL, FAILED = "DISABLED", "SUCCESS", "PARTIAL", "FAILED"
INVALID, UNKNOWN, SIMULATION = "INVALID_CONFIGURATION", "UNCERTAIN", "SIMULATION"

AFTER_SETTINGS = "yes, once the configuration is corrected"
SAFE_REPEAT = "yes, the endpoint keeps one copy of a file"
SAME_BYTES = "not before the cause of the refusal is corrected"
NOT_PUBLISHABLE = "no, examine the published files first"
# What a person does next, for each of the above.
NEXT_STEP = {
    SAFE_REPEAT: "It can be sent again once the instance answers normally: the endpoint keeps one copy of a file.",
    AFTER_SETTINGS: "Correct the configuration first (address, certificate, organization, token or its rights), "
                    "then send it again.",
    SAME_BYTES: "The same request would be refused again: find and correct the cause first, then send it again.",
    NOT_PUBLISHABLE: "Do not send it again: an investigation of the published files is necessary.",
}

HEADER_VALUE = re.compile(r"[\x21-\x7e]+")
DIGEST_LINE = re.compile(r"([0-9a-f]{64}) {2}([^/\\\s]+)")
RECEIPT_ID = re.compile(r"[0-9a-f]{64}")


# --- configuration --------------------------------------------------------

class InvalidConfiguration(Exception):
    """Names the parameters at fault, never their values."""


@dataclass(frozen=True)
class Configuration:
    url: SplitResult = field(repr=False)
    organization: str = field(repr=False)
    token: str = field(repr=False)


def checked_url(text):
    try:
        url = urlsplit(text)
        valid = bool(url.scheme == "https" and url.hostname and url.port != 0)
    except ValueError:
        valid = False
    if not valid or "@" in url.netloc or url.query or url.fragment or not HEADER_VALUE.fullmatch(text):
        raise InvalidConfiguration(f"{URL} must be an https:// address without credentials or query")
    return url


def read_configuration(environment):
    """None when nothing is set."""
    values = {name: environment.get(name, "").strip() for name in PARAMETERS}
    missing = [name for name in PARAMETERS if not values[name]]
    if len(missing) == len(PARAMETERS):
        return None
    if missing:
        raise InvalidConfiguration(f"missing {', '.join(missing)}")
    for name in (ORGANIZATION, BEARER):
        # http.client would quote a value it refuses in its error message.
        if not HEADER_VALUE.fullmatch(values[name]):
            raise InvalidConfiguration(f"{name} contains a character that a header cannot carry")
    return Configuration(checked_url(values[URL]), values[ORGANIZATION], values[BEARER])


# --- receipts -------------------------------------------------------------

@dataclass(frozen=True)
class Receipt:
    name: str
    file: str
    content: bytes = field(repr=False)


def printable(name):
    """A file name from outside, safe in a log, a table and an annotation."""
    return re.sub(r"[^\w.+-]", "?", name, flags=re.ASCII)[:120]


def read_sums(directory):
    path = directory / SUMS
    if path.is_symlink() or not path.is_file():
        raise Inconsistent(f"{SUMS}: expected a regular file")
    digests = {}
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        match = DIGEST_LINE.fullmatch(line)
        if not match or match[2] in digests:
            raise Inconsistent(f"{SUMS}: expected one `<sha256>  <name>` line per file")
        digests[match[2]] = match[1]
    return digests


def carries(content, key):
    """Presence only: the release workflow and the endpoint verify the value."""
    prefix = f"{key}: ".encode()
    return any(line.startswith(prefix) and line[len(prefix):].strip() not in (b"", b"null", b"~")
               for line in content.splitlines())


def read_receipt(directory, digests, name):
    """The published bytes of one receipt, read once, checked, then sent."""
    present = {path.name for path in directory.iterdir()}
    candidates = [item for item in present | digests.keys() if preflight.is_receipt_of(name, item)]
    preflight.expect(f"{name} receipts in the release", 1, len(candidates))
    file = candidates[0]
    if file not in digests:
        raise Inconsistent(f"{file}: not listed in {SUMS}")
    path = directory / file
    if path.is_symlink() or not path.is_file():
        raise Inconsistent(f"{file}: expected a regular file")
    with open(path, "rb") as source:
        content = source.read(MAX_RECEIPT + 1)
    if not 0 < len(content) <= MAX_RECEIPT:
        raise Inconsistent(f"{file}: expected 1 to {MAX_RECEIPT} bytes")
    preflight.expect(f"{file} SHA-256", digests[file], hashlib.sha256(content).hexdigest())
    for key in ("signature", "timestamp_token"):
        if not carries(content, key):
            raise Inconsistent(f"{file}: expected a {key}")
    return Receipt(name, file, content)


def unexpected_receipts(directory, digests):
    present = {path.name for path in directory.iterdir()}
    return sorted(item for item in present | digests.keys() if item.startswith("receipt_")
                  and not any(preflight.is_receipt_of(name, item) for name in preflight.RECEIPTS))


# --- transport ------------------------------------------------------------

class NotSent(Exception):
    """The connection was never established: the receipt cannot have arrived."""


class Untrusted(NotSent):
    """The server's certificate was refused; another attempt changes nothing."""


class Unanswered(Exception):
    """Something was sent and no answer came back: it may have arrived."""


def https_post(url, headers, content, timeout):
    """One POST, with TLS verification. http.client follows no redirect, so
    the token goes to the configured origin and nowhere else."""
    context = ssl.create_default_context()
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    connection = http.client.HTTPSConnection(url.hostname, url.port, timeout=timeout, context=context)
    try:
        try:
            connection.connect()
        except ssl.SSLCertVerificationError:
            raise Untrusted("TLS certificate refused") from None
        except TimeoutError:
            raise NotSent("connection timeout") from None
        except (OSError, UnicodeError):
            raise NotSent("network error, no connection") from None
        try:
            connection.request("POST", url.path.rstrip("/") + ENDPOINT, body=content, headers=headers)
            answer = connection.getresponse()
        except TimeoutError:
            raise Unanswered("timeout waiting for the answer") from None
        except (OSError, http.client.HTTPException):
            raise Unanswered("connection lost before the answer") from None
        try:
            return answer.status, answer.read(MAX_ANSWER)
        except (OSError, http.client.HTTPException):
            return answer.status, b""
    finally:
        connection.close()


# --- one attempt ----------------------------------------------------------

@dataclass(frozen=True)
class Outcome:
    state: str
    detail: str
    repeat: bool  # may another automatic attempt end differently?
    retry: str  # may a person send it again later?


STATUSES = {
    401: Outcome(REFUSED, "HTTP 401, authentication refused", False, AFTER_SETTINGS),
    403: Outcome(REFUSED, "HTTP 403, authorization refused", False, AFTER_SETTINGS),
    # The contract has no 409 here: a duplicate is a 200. Nothing says that
    # this one means "already received", so it is not read that way.
    409: Outcome(REFUSED, "HTTP 409, conflict outside the contract", False, SAFE_REPEAT),
    429: Outcome(REFUSED, "HTTP 429, too many requests", True, SAFE_REPEAT),
    500: Outcome(REFUSED, "HTTP 500, server error", True, SAFE_REPEAT),
    # A gateway answers these when it lost the server, maybe after the receipt.
    502: Outcome(UNCERTAIN, "HTTP 502, no answer from behind the gateway", True, SAFE_REPEAT),
    503: Outcome(REFUSED, "HTTP 503, service unavailable", True, SAFE_REPEAT),
    504: Outcome(UNCERTAIN, "HTTP 504, no answer from behind the gateway", True, SAFE_REPEAT),
}


def read_answer(body):
    """The contract's 200: {"id": "<64 hex>", "duplicate": <bool>, ...}

    None for anything else. Types are checked, never converted. `duplicate` is
    documented for a file sent again only, so its absence is not an error."""
    try:
        answer = json.loads(body)
    except (ValueError, RecursionError):
        return None
    if not isinstance(answer, dict) or not isinstance(answer.get("duplicate", False), bool):
        return None
    identifier = answer.get("id")
    return answer if isinstance(identifier, str) and RECEIPT_ID.fullmatch(identifier) else None


def classify(status, body):
    if status == 200:
        answer = read_answer(body)
        if answer is None:
            return Outcome(UNCERTAIN, f"HTTP 200 without a receipt id or outside the contract, check {URL}",
                           True, SAFE_REPEAT)
        detail = "already present" if answer.get("duplicate") else "received"
        return Outcome(ACCEPTED, detail, False, "not needed")
    if status in STATUSES:
        return STATUSES[status]
    if 200 <= status < 300:
        return Outcome(UNCERTAIN, f"HTTP {status}, outside the contract", False, SAFE_REPEAT)
    if 300 <= status < 400:
        return Outcome(REFUSED, f"HTTP {status}, redirect not followed", False, AFTER_SETTINGS)
    if 400 <= status < 500:
        return Outcome(REFUSED, f"HTTP {status}, invalid request", False, SAME_BYTES)
    return Outcome(REFUSED, f"HTTP {status}, unexpected answer", False, SAFE_REPEAT)


def attempt(configuration, headers, content, timeout):
    headers = {**headers, "Authorization": f"Bearer {configuration.token}",
               "X-Attest-Organization": configuration.organization}
    try:
        return classify(*https_post(configuration.url, headers, content, timeout))
    except Untrusted as error:
        return Outcome(REFUSED, str(error), False, AFTER_SETTINGS)
    except NotSent as error:
        return Outcome(REFUSED, str(error), True, SAFE_REPEAT)
    except Unanswered as error:
        return Outcome(UNCERTAIN, str(error), True, SAFE_REPEAT)


# --- delivery -------------------------------------------------------------

@dataclass(frozen=True)
class Release:
    tag: str
    commit: str
    repository: str
    url: str = ""  # empty until the publication is established
    run: dict = field(default_factory=dict)

    def headers(self):
        """Labels for the history. They are declared by the sender: no receipt
        signature covers them."""
        return {"Content-Type": "application/octet-stream",
                "User-Agent": "attest-enterprise-receipts",
                "X-Attest-Project": f"github.com/{self.repository}",
                "X-Attest-Release": self.tag, **self.run}


@dataclass(frozen=True)
class Result:
    name: str
    state: str
    detail: str
    attempts: int = 0
    retry: str = ""


def deliver(configuration, headers, receipt, deadline):
    """At most ATTEMPTS. Repeating after a lost answer is safe here because the
    API documents that the same file sent again changes nothing."""
    outcome, done, doubt = Outcome(NOT_SENT, "no time left", True, SAFE_REPEAT), 0, False
    limit = ""
    for pause in (0, *PAUSES):
        if time.monotonic() + pause >= deadline:
            limit = ", time limit reached" if done else ""
            break
        time.sleep(pause)
        timeout = max(1, min(ATTEMPT_SECONDS, deadline - time.monotonic()))
        outcome, done = attempt(configuration, headers, receipt.content, timeout), done + 1
        doubt = doubt or outcome.state == UNCERTAIN
        if not outcome.repeat:
            break
        if done == ATTEMPTS:
            limit = ", retry limit reached"
    if doubt and outcome.state == REFUSED:
        # A refusal now does not undo what an earlier attempt may have done.
        return Result(receipt.name, UNCERTAIN, f"{outcome.detail}{limit}; an earlier attempt may have arrived",
                      done, outcome.retry)
    return Result(receipt.name, outcome.state, outcome.detail + limit, done, outcome.retry)


def process(directory, names, send):
    """One result per receipt; none prevents the next."""
    try:
        digests = read_sums(directory)
    except (Inconsistent, OSError) as error:
        return [Result(name, WITHHELD, reason(error), retry=NOT_PUBLISHABLE) for name in names]
    results = []
    for name in names:
        try:
            result = send(read_receipt(directory, digests, name))
        except (Inconsistent, OSError) as error:
            result = Result(name, WITHHELD, reason(error), retry=NOT_PUBLISHABLE)
        results.append(result)
    results += [Result(printable(item), WITHHELD, "unexpected receipt", retry=NOT_PUBLISHABLE)
                for item in unexpected_receipts(directory, digests)]
    return results


def reason(error):
    return str(error) if isinstance(error, Inconsistent) else f"unreadable file ({type(error).__name__})"


def overall(results):
    states = {result.state for result in results}
    if states <= {ACCEPTED}:
        return SUCCESS
    if UNCERTAIN in states:
        return UNKNOWN
    return PARTIAL if ACCEPTED in states else FAILED


# --- the GitHub Release ---------------------------------------------------

def tag_version(tag):
    if not tag.startswith("v") or not preflight.is_semver(tag[1:]):
        raise Inconsistent(f"tag: expected v<version>, observed {printable(tag)}")
    return tag


def release_of_run(ref, sha, environment):
    """The release this workflow run publishes."""
    if not ref.startswith(preflight.TAG_REF):
        raise Inconsistent("a rehearsal sends nothing: expected the ref of a version tag")
    tag = tag_version(ref.removeprefix(preflight.TAG_REF))
    run = {}
    if environment.get("GITHUB_RUN_ID", "").isdecimal():
        run = {"X-Attest-CI-Provider": "github", "X-Attest-CI-Run-ID": environment["GITHUB_RUN_ID"]}
        # Jobs that succeeded keep their first attempt when the failed ones are
        # rerun: later on, this job's number may not be the evidence's.
        if environment.get("GITHUB_RUN_ATTEMPT") == "1":
            run["X-Attest-CI-Run-Attempt"] = "1"
    return Release(tag, preflight.checked_commit(sha), environment.get("GITHUB_REPOSITORY") or REPOSITORY, run=run)


def release_page(release):
    return f"{SERVER}/{release.repository}/releases/tag/{release.tag}"


def published(release, url):
    """`url` as GitHub returned it. A draft has another address."""
    if unquote(url) != release_page(release):
        raise Inconsistent(f"GitHub Release {release.tag}: no published release was announced")
    return Release(release.tag, release.commit, release.repository, url, release.run)


def tool(*command):
    """Runs gh or cosign, which have no use for the Enterprise settings."""
    environment = {key: value for key, value in os.environ.items() if key not in PARAMETERS}
    try:
        result = subprocess.run(command, capture_output=True, check=False, encoding="utf-8",
                                errors="replace", env=environment, timeout=TOOL_SECONDS)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise Inconsistent(f"{command[0]}: could not run ({type(error).__name__})") from None
    if result.returncode:
        raise Inconsistent(f"{' '.join(command[:3])} failed: {result.stderr.strip()[:500]}")
    return result.stdout


def read_view(text):
    """What `gh release view` answered, with the type of each field checked."""
    try:
        view = json.loads(text)
    except (ValueError, RecursionError):
        view = None
    if not isinstance(view, dict):
        raise Inconsistent("gh release view: expected a JSON object")
    for name, kind, expected in (("tagName", str, "a string"), ("isDraft", bool, "true or false"),
                                 ("url", str, "a string")):
        if not isinstance(view.get(name), kind):
            raise Inconsistent(f"gh release view: expected {name} to be {expected}")
    return view


def fetch_release(tag, directory):
    """Download the published evidence and authenticate its checksums."""
    view = read_view(tool("gh", "release", "view", tag, "--repo", REPOSITORY, "--json", "tagName,isDraft,url"))
    preflight.expect("published tag", (tag, False), (view["tagName"], view["isDraft"]))
    commit = tool("gh", "api", f"repos/{REPOSITORY}/commits/refs/tags/{tag}", "--jq", ".sha").strip()
    release = published(Release(tag, preflight.checked_commit(commit), REPOSITORY), view["url"])
    tool("gh", "release", "download", tag, "--repo", REPOSITORY, "--dir", str(directory),
         "--pattern", "receipt_*", "--pattern", SUMS, "--pattern", BUNDLE)
    tool("cosign", "verify-blob", "--bundle", str(directory / BUNDLE),
         "--certificate-identity", f"{SERVER}/{REPOSITORY}/.github/workflows/release.yml@refs/tags/{tag}",
         "--certificate-oidc-issuer", ISSUER,
         "--certificate-github-workflow-sha", commit, str(directory / SUMS))
    return release


# --- report ---------------------------------------------------------------

@dataclass
class Report:
    release: Release
    status: str
    names: list
    results: list = field(default_factory=list)
    problem: str = ""

    def count(self, state):
        return sum(result.state == state for result in self.results)

    def failed(self):
        return [result for result in self.results if result.state not in (ACCEPTED, PLANNED)]


def retry_command(report, names):
    """Names the receipts to send, unless that is all of them."""
    everything = set(names) == set(preflight.RECEIPTS)
    selection = "" if everything else "".join(f" --receipt {name}" for name in names)
    return f"python3 tools/enterprise-receipts.py retry --tag {report.release.tag}{selection}"


def situation(result):
    if result.state == UNCERTAIN:
        return "It may have arrived, without a confirmation."
    return "It was not sent." if result.state in (WITHHELD, NOT_SENT) else "It was not accepted."


def advice(report):
    """(what, command or "") for each situation. An accepted receipt is never
    in a command, and files that failed a check come without one."""
    if report.status == INVALID:
        yield ("Nothing was sent. Correct the configuration first, then send:", retry_command(report, report.names))
    elif report.problem and report.status != DISABLED:
        yield ("Nothing was sent, and the published release is not verified. Resolve the reason above first; "
               "if a check failed, an investigation of the published files is necessary.", "")
    groups = {}
    for result in report.failed():
        groups.setdefault((situation(result), result.retry), []).append(result.name)
    for (observed, retry), names in groups.items():
        command = "" if retry == NOT_PUBLISHABLE else retry_command(report, names)
        yield f"{', '.join(names)}: {observed} {NEXT_STEP[retry]}", command


CHECKOUT = "The commands run from a checkout, with the three ATTEST_ENTERPRISE_* variables set."


def facts(report):
    release = report.release
    yield "GitHub Release", f"Published: {release.url}" if release.url else "Not checked"
    yield "Source commit", release.commit
    yield "Enterprise delivery", report.status
    yield "Receipts expected", len(report.names)
    if report.status not in (DISABLED, SIMULATION):
        yield "Receipts accepted", report.count(ACCEPTED)
        yield "Receipts not confirmed", len(report.names) - report.count(ACCEPTED)
    if report.problem:
        yield "Reason", report.problem


def line(result):
    attempts = f" ({result.attempts} attempt{'s' * (result.attempts != 1)})" if result.attempts else ""
    return f"{result.name}: {result.state}, {result.detail}{attempts}"


def as_text(report):
    lines = [f"Attest Enterprise: release {report.release.tag}"]
    lines += [f"  {key}: {value}" for key, value in facts(report)]
    lines += [f"  {line(result)}" for result in report.results]
    steps = list(advice(report))
    if steps:
        lines += ["", "Next steps (the GitHub Release itself is unchanged):"]
    for text, command in steps:
        lines += [f"  {text}"] + [f"    {command}"] * bool(command)
    if any(command for _, command in steps):
        lines.append(f"  {CHECKOUT}")
    return "\n".join(lines)


def cell(value):
    return str(value).replace("|", "\\|").replace("\n", " ")


def as_markdown(report):
    lines = [f"## Attest Enterprise: release {report.release.tag}", "", "| | |", "| --- | --- |"]
    lines += [f"| {key} | {cell(value)} |" for key, value in facts(report)]
    if report.results:
        lines += ["", "| Receipt | Result | Detail | Attempts | Can be sent again |",
                  "| --- | --- | --- | --- | --- |"]
        lines += [f"| {r.name} | {r.state} | {cell(r.detail)} | {r.attempts} | {r.retry} |" for r in report.results]
    steps = list(advice(report))
    if steps:
        lines += ["", "### Next steps", "", "The GitHub Release itself is unchanged."]
    for text, command in steps:
        lines += ["", text] + ["", "```console", command, "```"] * bool(command)
    if any(command for _, command in steps):
        lines += ["", CHECKOUT.replace("ATTEST_ENTERPRISE_*", "`ATTEST_ENTERPRISE_*`")]
    lines += ["", "Accepted means that the instance received and recorded the receipt. It is",
              "not an organization's approval of this version.", ""]
    return "\n".join(lines)


def annotate(text):
    escaped = text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    print(f"::warning title=Attest Enterprise::{escaped}")


def publish_report(report, environment):
    print(as_text(report))
    if environment.get("GITHUB_ACTIONS") == "true" and report.status not in (DISABLED, SUCCESS, SIMULATION):
        if report.problem:
            annotate(f"{report.status}: {report.problem}")
        for result in report.failed():
            annotate(line(result))
    if environment.get("GITHUB_STEP_SUMMARY"):
        with open(environment["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
            summary.write(as_markdown(report))


# --- command line ---------------------------------------------------------

def parse(arguments):
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0], allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    send = commands.add_parser("send", allow_abbrev=False, help="from release.yml, the files just published")
    send.add_argument("--ref", required=True)
    send.add_argument("--sha", required=True)
    send.add_argument("--release-url", default="", help="address returned by the creation of the release")
    send.add_argument("directory", type=Path)
    retry = commands.add_parser("retry", allow_abbrev=False, help="from an existing GitHub Release")
    retry.add_argument("--tag", required=True)
    for command in (send, retry):
        command.add_argument("--receipt", action="append", choices=preflight.RECEIPTS,
                             help="only this receipt (default: all)")
        command.add_argument("--dry-run", action="store_true", help="check and show, send nothing")
    options = parser.parse_args(arguments)
    # A directory given by hand proves nothing about what was published.
    if options.command == "send" and not options.dry_run and os.environ.get("GITHUB_ACTIONS") != "true":
        parser.error("send works inside release.yml; use `retry --tag` or add --dry-run")
    return options


def simulate(release, receipt):
    print(f"POST <{URL}>{ENDPOINT}  {receipt.file}, {len(receipt.content)} bytes")
    for key, value in release.headers().items():
        print(f"  {key}: {value}")
    return Result(receipt.name, PLANNED, f"{len(receipt.content)} bytes, digest matches {SUMS}", retry="not sent")


def transmit(options, report, configuration, directory):
    """Everything after the configuration: the release, its files, the sending."""
    if options.command == "retry":
        report.release = fetch_release(options.tag, directory)
    elif options.release_url or not options.dry_run:
        report.release = published(report.release, options.release_url)
    release = report.release
    if options.dry_run:
        report.results = process(directory, report.names, lambda receipt: simulate(release, receipt))
        report.status = FAILED if report.failed() else SIMULATION
        return
    deadline = time.monotonic() + BUDGET_SECONDS
    report.results = process(directory, report.names,
                             lambda receipt: deliver(configuration, release.headers(), receipt, deadline))
    report.status = overall(report.results)


def run(options, environment):
    if options.command == "send":
        release = release_of_run(options.ref, options.sha, environment)
    else:
        release = Release(tag_version(options.tag), "not checked", REPOSITORY)
    names = [name for name in preflight.RECEIPTS if name in (options.receipt or preflight.RECEIPTS)]
    report = Report(release, FAILED, names)
    try:
        configuration = None if options.dry_run else read_configuration(environment)
        if configuration is None and not options.dry_run:
            report.status, report.problem = DISABLED, "integration not configured, nothing contacted"
        else:
            with tempfile.TemporaryDirectory() as temporary:
                directory = options.directory if options.command == "send" else Path(temporary)
                transmit(options, report, configuration, directory)
    except InvalidConfiguration as error:
        report.status, report.problem = INVALID, str(error)
    except (Inconsistent, OSError) as error:
        report.problem = reason(error)
    publish_report(report, environment)
    return {DISABLED: 0, SUCCESS: 0, SIMULATION: 0, INVALID: 2}.get(report.status, 1)


def main(arguments=None):
    options = parse(arguments)
    try:
        return run(options, os.environ)
    except Inconsistent as error:
        print(f"enterprise receipts: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
