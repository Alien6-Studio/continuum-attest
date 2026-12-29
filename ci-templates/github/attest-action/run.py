#!/usr/bin/env python3
"""Build, attest, verify and publish with independent machine-readable outcomes.

Embedded verbatim in the GitLab component. GitHub completes publication with
--finalize after upload-artifact; GitLab confirms its package upload in-process.
"""

import argparse
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request


class StageFailure(Exception):
    pass


def failure(status, stage, code, detail):
    item = {"stage": stage, "code": code, "detail": str(detail)}
    status["errors"].append(item)
    if status["error_code"] is None:
        status.update(failure_stage=stage, error_code=code, error=str(detail))


def outcome(status):
    build = status["build_exit_code"]
    if build is not None and build != 0:
        return build
    if build is None:
        return status["wrapper_exit_code"] or 2
    if (status.get("log_publication_policy") == "required"
            and status.get("log_publication_status") != "confirmed"):
        return 3
    errors = [error for error in status["errors"]
              if error["stage"] != "log_publication"
              or status.get("log_publication_policy") != "optional"]
    if status["evidence_policy"] == "required" and (
        status["evidence_status"] != "produced"
        or status["verification_status"] == "failed"
        or status["publication_status"] == "failed"
        or errors
    ):
        return 2
    return 0


def command(arguments):
    completed = subprocess.run(arguments, check=False)
    if completed.returncode:
        raise StageFailure(f"{arguments[0]} {arguments[1]} exited {completed.returncode}")


def save_status(directory, status):
    status["exit_code"] = outcome(status)
    try:
        (directory / "status.json").write_text(json.dumps(status, indent=2) + "\n")
        exported = {"ATTEST_" + key.upper(): status[key] for key in (
            "build_exit_code", "build_status", "evidence_policy", "evidence_status",
            "verification_status", "publication_status", "publication_url", "error_code", "exit_code",
            "log_publication_policy", "log_publication_status", "log_publication_reason")}
        (directory / "status.env").write_text("".join(
            f"{key}={'' if value is None else value}\n" for key, value in exported.items()))
    except OSError as error:
        failure(status, "reporting", "status_write_failed", error)
        # Reporting errors must never replace a known failed build's code.
        status["exit_code"] = status["build_exit_code"] or 2
        print(f"attest-ci: cannot write status report: {error}", file=sys.stderr)


def outputs(directory, status):
    if not os.environ.get("GITHUB_OUTPUT"):
        return True
    values = {
        "build-exit-code": status["build_exit_code"],
        "build-status": status["build_status"],
        "evidence-status": status["evidence_status"],
        "evidence-policy": status["evidence_policy"],
        "verification-status": status["verification_status"],
        "publication-status": status["publication_status"],
        "publication-url": status["publication_url"],
        "log-publication-policy": status["log_publication_policy"],
        "log-publication-status": status["log_publication_status"],
        "log-publication-reason": status["log_publication_reason"],
        "log-publication-record": status["log_publication_record"],
        "failure-stage": status["failure_stage"],
        "error-code": status["error_code"],
        "receipt": status["receipt"],
        "evidence": status["evidence"],
        "directory": str(directory),
        "exit-code": status["exit_code"],
        "status": json.dumps(status, separators=(",", ":")),
    }
    try:
        lines = []
        for key, value in values.items():
            value = "" if value is None else str(value)
            if "\n" in value or "\r" in value:
                raise ValueError("an action output contains a newline")
            lines.append(f"{key}={value}\n")
        with open(os.environ["GITHUB_OUTPUT"], "a") as output:
            output.writelines(lines)
        return True
    except (OSError, ValueError) as error:
        print(f"attest-ci: cannot write action outputs: {error}", file=sys.stderr)
        return False


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, new_url):
        # Never forward a CI job credential to a redirect destination.
        raise StageFailure(f"publication refused HTTP redirect {code}")


def publish_gitlab(archive):
    api = os.environ["CI_API_V4_URL"].rstrip("/")
    server = urllib.parse.urlsplit(os.environ["CI_SERVER_URL"])
    parsed = urllib.parse.urlsplit(api)
    if (parsed.scheme != "https" or server.scheme != "https"
            or parsed.netloc != server.netloc or parsed.username or parsed.password
            or parsed.query or parsed.fragment):
        raise StageFailure("GitLab package API must use the CI server's HTTPS origin")
    token = os.environ.get("CI_JOB_TOKEN")
    if not token:
        raise StageFailure("CI_JOB_TOKEN is required for package publication")
    components = [os.environ["CI_PROJECT_ID"], os.environ.get("ATTEST_PACKAGE_NAME", "attest-evidence"),
                  os.environ["CI_JOB_ID"], archive.name]
    encoded = [urllib.parse.quote(value, safe="") for value in components]
    url = f"{api}/projects/{encoded[0]}/packages/generic/{encoded[1]}/{encoded[2]}/{encoded[3]}"
    request = urllib.request.Request(url, data=archive.read_bytes(), method="PUT",
                                     headers={"JOB-TOKEN": token, "Content-Type": "application/octet-stream"})
    try:
        with urllib.request.build_opener(NoRedirect()).open(request, timeout=30) as response:
            if response.status != 201:
                raise StageFailure(f"GitLab package upload returned HTTP {response.status}, expected 201")
    except urllib.error.HTTPError as error:
        raise StageFailure(f"GitLab package upload returned HTTP {error.code}") from None
    except urllib.error.URLError as error:
        raise StageFailure("GitLab package upload transport failed") from error
    return url


class Settings:
    """The runner's configuration, validated before anything runs."""

    def __init__(self):
        self.policy = os.environ.get("ATTEST_EVIDENCE_POLICY", "required")
        if self.policy not in ("required", "optional"):
            raise ValueError("ATTEST_EVIDENCE_POLICY must be required or optional")
        if os.environ.get("ATTEST_IDENTITY", "false") not in ("true", "false"):
            raise ValueError("ATTEST_IDENTITY must be true or false")
        self.log_policy = os.environ.get("ATTEST_LOG_PUBLICATION_POLICY", "off")
        self.log_config = os.environ.get("ATTEST_LOG_CONFIG", "")
        if self.log_policy not in ("off", "required", "optional"):
            raise ValueError("ATTEST_LOG_PUBLICATION_POLICY must be off, required or optional")
        if bool(self.log_config) != (self.log_policy != "off"):
            raise ValueError("log publication requires both an explicit policy and a log configuration")
        self.log_timeout = int(os.environ.get("ATTEST_LOG_TIMEOUT_SECS", "30"))
        if not 1 <= self.log_timeout <= 120:
            raise ValueError("ATTEST_LOG_TIMEOUT_SECS must be between 1 and 120")
        if self.log_config and not Path(self.log_config).is_file():
            raise ValueError("log configuration file is missing")


def evidence_directory():
    configured = os.environ.get("ATTEST_EVIDENCE_DIR")
    if configured:
        directory = Path(configured).absolute()
        directory.mkdir(parents=True, exist_ok=False)
        return directory
    return Path(tempfile.mkdtemp(prefix="attest-evidence-", dir=os.environ.get("RUNNER_TEMP")))


def initial_status(settings):
    return {
        "schema_version": 1, "build_status": "not_started", "build_exit_code": None,
        "wrapper_exit_code": None, "evidence_policy": settings.policy, "evidence_status": "failed",
        "verification_status": "skipped", "publication_status": "pending",
        "publication_url": None, "receipt": None, "evidence": None,
        "log_publication_policy": settings.log_policy, "log_publication_status": "skipped",
        "log_publication_reason": None, "log_publication_record": None,
        "failure_stage": None, "error_code": None, "error": None, "errors": [],
    }


def wrap_arguments(report_path):
    """The build command line, and the extra arguments later stages need."""
    parser = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    parser.add_argument("--workspace", default=".")
    parser.add_argument("--timestamp", action="store_true")
    parser.add_argument("--tsa")
    known, extra = parser.parse_known_args(shlex.split(os.environ.get("ATTEST_EXTRA_ARGS", "")))
    args = ["attest", "run", "--wrap", "--name", os.environ["ATTEST_STEP_NAME"],
            "--workspace", known.workspace]
    for name, flag in [("ATTEST_INPUTS", "--input"), ("ATTEST_OUTPUTS", "--output")]:
        for path in os.environ.get(name, "").split():
            args.extend([flag, path])
    # Signing runs after the build, so generation/signing/timestamping errors
    # have distinct statuses. No evidence failure can hide the build result.
    if any(reserved in extra for reserved in ("--sign", "--key", "--report", "--")):
        raise ValueError("use the key input; extra-args must not override signing, report or command")
    if known.tsa and not known.timestamp:
        raise ValueError("--tsa requires --timestamp")
    args.extend(extra)
    args.extend(["--report", str(report_path), "--", "sh", "-c", os.environ["ATTEST_COMMAND"]])
    return args, known


def build_status(code):
    if code is None:
        return "not_started"
    return "succeeded" if code == 0 else "failed"


class EvidenceRun:
    """Builds, signs, packs and verifies; `stage` names what a failure is charged to."""

    def __init__(self, settings, directory, status, known):
        self.settings = settings
        self.directory = directory
        self.archive = directory / "release.attest.tar.zst"
        self.status = status
        self.known = known
        self.trust_store = os.environ.get("ATTEST_TRUST_STORE") or str(Path(known.workspace) / ".attest/trust")
        self.stage = "receipt"

    def execute(self, wrap, report_path):
        receipt = self.build(wrap, report_path)
        self.sign(receipt)
        self.timestamp(receipt)
        pack = ["attest", "evidence", "pack", str(receipt), "--output", str(self.archive),
                "--workspace", self.known.workspace]
        pack.extend(self.identity(receipt))
        # Explicit opt-in only, after signing. A failed build retains its own
        # code and diagnostic evidence without disclosing a log entry.
        if self.settings.log_policy != "off" and self.status["build_exit_code"] == 0:
            pack.extend(self.publish_to_log(receipt))
        self.stage = "packaging"
        command(pack)
        if not self.archive.is_file():
            raise StageFailure("pack reported success without an evidence archive")
        self.status.update(evidence_status="produced", evidence=str(self.archive))
        self.verify()

    def build(self, wrap, report_path):
        completed = subprocess.run(wrap, check=False)
        self.status["wrapper_exit_code"] = completed.returncode
        report = json.loads(report_path.read_text())
        code = report.get("build_exit_code")
        if code is not None and (type(code) is not int or not 0 <= code <= 255):
            raise ValueError("wrap report has an invalid build exit code")
        self.status["build_exit_code"] = code
        self.status["build_status"] = build_status(code)
        self.status["receipt"] = report.get("receipt")
        if report.get("evidence_status") != "produced" or not self.status["receipt"]:
            raise StageFailure(report.get("error") or "wrap did not produce a receipt")
        receipt = Path(self.status["receipt"])
        if not receipt.is_file():
            raise StageFailure("wrap reported a missing receipt")
        return receipt

    def sign(self, receipt):
        signing = ["attest", "sign", str(receipt), "--workspace", self.known.workspace]
        if os.environ.get("ATTEST_KEY"):
            signing.extend(["--key", os.environ["ATTEST_KEY"]])
        self.stage = "signing"
        command(signing)

    def timestamp(self, receipt):
        if not self.known.timestamp:
            return
        self.stage = "timestamping"
        timestamp = ["attest", "timestamp", str(receipt)]
        if self.known.tsa:
            timestamp.extend(["--tsa", self.known.tsa])
        command(timestamp)

    def identity(self, receipt):
        """Prove the workflow identity when asked; returns the pack arguments."""
        if os.environ.get("ATTEST_IDENTITY", "false") != "true":
            return []
        self.stage = "identity"
        bundle = self.directory / "identity.sigstore.json"
        identity = ["attest", "identity", "sign", str(receipt), "--bundle", str(bundle)]
        if os.environ.get("ATTEST_IDENTITY_TOKEN_ENV"):
            identity.extend(["--identity-token-env", os.environ["ATTEST_IDENTITY_TOKEN_ENV"]])
        command(identity)
        return ["--identity-bundle", str(bundle)]

    def publish_to_log(self, receipt):
        """Submit the causal root to the log; returns the pack arguments."""
        self.stage = "log_publication"
        publication = self.directory / "publication.json"
        publish = ["attest", "causal", "publish", "--receipt", str(receipt),
                   "--log-config", self.settings.log_config, "--output", str(publication),
                   "--publication-policy", self.settings.log_policy,
                   "--timeout-secs", str(self.settings.log_timeout),
                   "--trust-store", self.trust_store, "--format", "json"]
        published = subprocess.run(publish, capture_output=True, text=True, timeout=135)
        summary = json.loads(published.stdout)
        state = summary.get("status")
        if state not in ("confirmed", "unconfirmed", "error"):
            raise StageFailure("publisher returned an invalid status")
        self.status["log_publication_status"] = state
        reason = summary.get("reason")
        # Only fixed protocol reasons are exported; no opening or server body.
        if reason not in (None, "prepared", "request-failed", "service-refused",
                          "awaiting-inclusion", "invalid-proof", "deadline", "attempt-limit"):
            raise StageFailure("publisher returned an invalid reason")
        self.status["log_publication_reason"] = reason
        if published.returncode not in (0, 3) or not publication.is_file():
            raise StageFailure("publisher could not retain publication evidence")
        if state == "confirmed" and published.returncode != 0:
            raise StageFailure("publisher reported inconsistent confirmation")
        self.status["log_publication_record"] = str(publication)
        if state != "confirmed":
            failure(self.status, self.stage, "log_publication_unconfirmed", reason or "unconfirmed")
        return ["--publication", str(publication)]

    def verify(self):
        self.stage = "verification"
        verify = ["attest", "evidence", "verify", str(self.archive), "--trust-store", self.trust_store,
                  "--format", "json"]
        if os.environ.get("ATTEST_IDENTITY_POLICY"):
            verify.extend(["--identity-policy", os.environ["ATTEST_IDENTITY_POLICY"]])
        if self.status["log_publication_record"]:
            verify.extend(["--log-trust", self.settings.log_config])
            if self.settings.log_policy == "required":
                verify.extend(["--require", "log-inclusion"])
        checked = subprocess.run(verify, capture_output=True, text=True)
        (self.directory / "verification.json").write_text(checked.stdout)
        verdict = json.loads(checked.stdout)
        if checked.returncode or verdict.get("verdict") != "pass":
            raise StageFailure(f"evidence verification failed (exit {checked.returncode})")
        self.status["verification_status"] = "passed"

    def record_failure(self, error):
        if self.stage == "verification":
            self.status["verification_status"] = "failed"
        if self.stage == "log_publication":
            self.status["log_publication_status"] = "error"
        failure(self.status, self.stage, self.stage + "_failed", error)


def publish_evidence(publisher, archive, status):
    if not status["evidence"] or publisher == "none":
        status["publication_status"] = "skipped"
    elif publisher == "gitlab":
        try:
            status["publication_url"] = publish_gitlab(archive)
            status["publication_status"] = "published"
        except (OSError, ValueError, KeyError, StageFailure) as error:
            status["publication_status"] = "failed"
            failure(status, "publication", "publication_failed", error)
    elif publisher != "github":
        status["publication_status"] = "failed"
        failure(status, "publication", "publication_failed", "unsupported publication provider")


def report_status(directory, status):
    """Write every report; returns None, or the exit code when outputs failed."""
    save_status(directory, status)
    print("attest-ci: " + json.dumps(status))
    if not outputs(directory, status):
        return status["build_exit_code"] or 2
    return None


def run():
    settings = Settings()
    directory = evidence_directory()
    report_path = directory / "wrap.json"
    status = initial_status(settings)
    wrap, known = wrap_arguments(report_path)
    evidence = EvidenceRun(settings, directory, status, known)
    try:
        evidence.execute(wrap, report_path)
    except (OSError, ValueError, KeyError, StageFailure, subprocess.TimeoutExpired) as error:
        evidence.record_failure(error)

    publisher = os.environ.get("ATTEST_PUBLISHER", "github" if os.environ.get("GITHUB_OUTPUT") else "none")
    publish_evidence(publisher, evidence.archive, status)
    unreported = report_status(directory, status)
    if unreported is not None:
        return unreported
    return 0 if publisher == "github" else status["exit_code"]


def unreported_exit_code(build_outcome):
    """The code to finish with when the runner left no readable status."""
    code = int(os.environ.get("ATTEST_EXIT_CODE") or 0)
    if code != 0:
        return code
    return 0 if build_outcome != "success" else 2


def finalize(directory, publication_outcome, build_outcome):
    # If the runner could not report, its own failing step remains authoritative.
    if not directory:
        return 0 if build_outcome != "success" else 2
    directory = Path(directory)
    try:
        status = json.loads((directory / "status.json").read_text())
    except (OSError, ValueError):
        return unreported_exit_code(build_outcome)
    for key, value in {"log_publication_policy": "off", "log_publication_status": "skipped",
                       "log_publication_reason": None, "log_publication_record": None}.items():
        status.setdefault(key, value)
    status["publication_status"] = {"success": "published", "failure": "failed"}.get(publication_outcome, "skipped")
    status["publication_url"] = os.environ.get("ATTEST_PUBLICATION_URL") if publication_outcome == "success" else None
    if status["evidence"] and status["publication_status"] != "published":
        failure(status, "publication", "publication_failed", "CI artifact upload " + publication_outcome)
    unreported = report_status(directory, status)
    return status["exit_code"] if unreported is None else unreported


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--finalize", action="store_true")
    parser.add_argument("--directory", default="")
    parser.add_argument("--publication-outcome", default="skipped")
    parser.add_argument("--build-outcome", default="failure")
    arguments = parser.parse_args()
    try:
        sys.exit(finalize(arguments.directory, arguments.publication_outcome, arguments.build_outcome)
                 if arguments.finalize else run())
    except (OSError, ValueError, KeyError) as error:
        print(f"attest-ci: setup failed: {error}", file=sys.stderr)
        sys.exit(2)
