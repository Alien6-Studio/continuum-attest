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
import time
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


def reused(status):
    return bool(status.get("reuse")) and status["reuse"]["action"] == "skipped"


def published_file(status):
    """What the provider uploads. A missing package never becomes a bare receipt."""
    return status["delivered_receipt" if status["evidence_mode"] == "receipt-only" else "evidence"]


def outcome(status):
    build = status["build_exit_code"]
    if build is not None and build != 0:
        return build
    if build is None:
        # Nothing ran: a success only when proven evidence stood in for the step.
        if reused(status):
            return 2 if status["errors"] else 0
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


def reuse_values(status):
    """The reuse record for dotenv and action outputs: fixed words and a digest only."""
    record = status["reuse"] or {"mode": "off"}
    return {
        "reuse_mode": record["mode"], "reuse_decision": record.get("decision"),
        "reuse_reason": record.get("reason"),
        "reuse_receipt": (record.get("receipt") or {}).get("digest"),
        "reuse_comparison": record.get("comparison", {}).get("outcome"),
    }


def save_status(directory, status):
    status["exit_code"] = outcome(status)
    try:
        (directory / "status.json").write_text(json.dumps(status, indent=2) + "\n")
        exported = {"ATTEST_" + key.upper(): status[key] for key in (
            "build_exit_code", "build_status", "evidence_policy", "evidence_status",
            "verification_status", "publication_status", "publication_url", "error_code", "exit_code",
            "log_publication_policy", "log_publication_status", "log_publication_reason")}
        # GitLab limits the number of dotenv variables: add only those in use.
        if status["reuse"]:
            exported.update({"ATTEST_" + key.upper(): value for key, value in reuse_values(status).items()})
        if status["delivered_receipt"]:
            exported["ATTEST_DELIVERED_RECEIPT"] = status["delivered_receipt"]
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
        "evidence-mode": status["evidence_mode"],
        "delivered-receipt": status["delivered_receipt"],
        "upload": published_file(status),
        **{key.replace("_", "-"): value for key, value in reuse_values(status).items()},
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
        self.identity = os.environ.get("ATTEST_IDENTITY", "false") == "true"
        self.identity_policy = os.environ.get("ATTEST_IDENTITY_POLICY", "")
        self.read_evidence_mode()
        self.read_reuse()

    def read_evidence_mode(self):
        self.evidence_mode = os.environ.get("ATTEST_EVIDENCE_MODE") or "package"
        if self.evidence_mode not in ("package", "receipt-only"):
            raise ValueError("ATTEST_EVIDENCE_MODE must be package or receipt-only")
        if self.evidence_mode == "receipt-only" and (
                self.identity or self.identity_policy or self.log_policy != "off"):
            raise ValueError("receipt-only evidence cannot carry a workflow identity or a log publication; "
                             "use evidence-mode package")

    def read_reuse(self):
        self.reuse = os.environ.get("ATTEST_REUSE") or "off"
        if self.reuse not in ("off", "observe", "enforce"):
            raise ValueError("ATTEST_REUSE must be off, observe or enforce")
        self.requirements = os.environ.get("ATTEST_REQUIREMENTS", "")
        self.receipts = os.environ.get("ATTEST_REUSE_RECEIPTS", "")
        self.trust_store = os.environ.get("ATTEST_TRUST_STORE", "")
        if self.reuse != "off" and not (self.requirements and self.receipts and self.trust_store):
            raise ValueError("reuse needs explicit requirements, reuse-receipts and trust-store")

    def refuse_reviewed_sources(self, workspace):
        """A change under review must not choose what counts as proof of itself."""
        if self.reuse == "off":
            return
        roots = [os.getcwd(), workspace, os.environ.get("GITHUB_WORKSPACE"), os.environ.get("CI_PROJECT_DIR")]
        # As written and resolved: a link kept in the checkout is under review
        # even when its target is not.
        roots = {form for root in roots if root for form in located(root)}
        for name, path in (("requirements", self.requirements), ("trust-store", self.trust_store)):
            if any(form == root or root in form.parents for form in located(path) for root in roots):
                raise ValueError(f"{name} must come from a protected source outside the checkout when reuse is on")


def located(path):
    return Path(os.path.abspath(path)), Path(path).resolve()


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
        "evidence_mode": settings.evidence_mode, "delivered_receipt": None, "reuse": None,
        "log_publication_policy": settings.log_policy, "log_publication_status": "skipped",
        "log_publication_reason": None, "log_publication_record": None,
        "failure_stage": None, "error_code": None, "error": None, "errors": [],
    }


def read_definition(settings, name):
    """The step as the requirements define it, or why it cannot be read."""
    shown = subprocess.run(["attest", "step", "show", name, "--requirements", settings.requirements,
                            "--format", "json"], stdout=subprocess.PIPE, text=True)
    if shown.returncode:
        raise StageFailure(f"attest step show exited {shown.returncode}")
    definition = json.loads(shown.stdout)
    if (not isinstance(definition, dict) or definition.get("schema_version") != 1
            or definition.get("name") != name
            or any(not isinstance(definition.get(key), list)
                   or any(not isinstance(value, str) for value in definition[key])
                   for key in ("command", "inputs", "outputs"))):
        raise StageFailure("attest step show returned an unsupported definition")
    return definition


class Invocation:
    """What this job runs: the command given here, or a step the requirements define."""

    def __init__(self, settings):
        parser = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
        parser.add_argument("--workspace", default=".")
        parser.add_argument("--timestamp", action="store_true")
        parser.add_argument("--tsa")
        self.known, self.extra = parser.parse_known_args(shlex.split(os.environ.get("ATTEST_EXTRA_ARGS", "")))
        # Signing runs after the build, so generation/signing/timestamping errors
        # have distinct statuses. No evidence failure can hide the build result.
        if any(reserved in self.extra for reserved in ("--sign", "--key", "--report", "--")):
            raise ValueError("use the key input; extra-args must not override signing, report or command")
        if self.known.tsa and not self.known.timestamp:
            raise ValueError("--tsa requires --timestamp")
        self.name = os.environ["ATTEST_STEP_NAME"]
        self.inputs = os.environ.get("ATTEST_INPUTS", "").split()
        self.outputs = os.environ.get("ATTEST_OUTPUTS", "").split()
        self.requirements = settings.requirements
        shell = os.environ.get("ATTEST_COMMAND", "")
        if not shell and not settings.requirements:
            raise ValueError("give a command, or the requirements that define this step")
        self.named = bool(settings.requirements) and not shell
        if self.named:
            self.define(settings)
        else:
            self.command = ["sh", "-c", shell]
        if settings.evidence_mode == "receipt-only" and (self.outputs or any(
                argument.split("=", 1)[0] == "--output" for argument in self.extra)):
            raise ValueError("receipt-only evidence is for a step without declared outputs")

    def define(self, settings):
        if self.inputs or self.outputs or self.extra:
            raise ValueError("the requirements define this step: remove inputs, outputs and "
                             "extra wrap flags, or give a command")
        try:
            definition = read_definition(settings, self.name)
        except StageFailure as error:
            raise ValueError(error) from None
        self.command, self.inputs, self.outputs = (
            definition["command"], definition["inputs"], definition["outputs"])

    def wrap(self, report_path):
        if self.named:
            return ["attest", "step", "run", self.name, "--requirements", self.requirements,
                    "--workspace", self.known.workspace, "--report", str(report_path)]
        args = ["attest", "run", "--wrap", "--name", self.name, "--workspace", self.known.workspace]
        for paths, flag in ((self.inputs, "--input"), (self.outputs, "--output")):
            for path in paths:
                args.extend([flag, path])
        return [*args, *self.extra, "--report", str(report_path), "--", *self.command]

    def differs_from(self, definition):
        """The part that is not what the requirements define, if any."""
        if self.extra:
            return "extra-args"
        for part in ("command", "inputs", "outputs"):
            if getattr(self, part) != definition[part]:
                return part
        return None


class Reuse:
    """Asks `attest check` about this one step before it runs, and keeps the answer."""

    def __init__(self, settings, invocation, directory):
        self.settings = settings
        self.invocation = invocation
        self.candidate = directory / "candidate.yaml"
        self.record = {
            "schema_version": 1, "mode": settings.reuse, "decision": "unavailable", "reason": "checker_failed",
            "detail": None, "action": "refused", "receipt": None, "check_seconds": None,
            "execution_seconds": None, "evidence_seconds": None,
            "comparison": {"outcome": "not_applicable", "differences": [], "detail": None},
            "estimated_avoidable_seconds": None,
            # Spent outside this process, before and after it.
            "unknown_costs": ["receipt_and_artifact_staging", "ci_artifact_transfer"],
        }

    def decide(self):
        started = time.monotonic()
        try:
            self.record.update(self.evaluate())
        except (OSError, ValueError, StageFailure) as error:
            self.record["detail"] = str(error)
        self.record["check_seconds"] = elapsed(started)
        enforce = self.settings.reuse == "enforce"
        if not enforce or self.record["decision"] == "not_proven":
            self.record["action"] = "executed"
        elif self.record["decision"] == "proven":
            self.record["action"] = "skipped"
        if not enforce and self.record["decision"] == "proven":
            self.keep_candidate()
        return self.record["action"]

    def evaluate(self):
        # Always ask, so that a broken policy is reported even for a step that
        # would not be eligible anyway.
        definition = read_definition(self.settings, self.invocation.name)
        answer = self.check()
        difference = self.invocation.differs_from(definition)
        if difference:
            return {"decision": "not_proven", "reason": "invocation_mismatch", "receipt": None,
                    "detail": f"this job's {difference} is not what the requirements define"}
        missing = self.unsatisfied_guarantee()
        if answer["decision"] == "proven" and missing:
            return {"decision": "not_proven", "reason": "guarantee_unsatisfied", "receipt": None,
                    "detail": f"this job requires {missing}, which the check does not establish"}
        return answer

    def check(self):
        checked = subprocess.run(
            ["attest", "check", "--requirements", self.settings.requirements, "--step", self.invocation.name,
             "--workspace", self.invocation.known.workspace, "--receipts", self.settings.receipts,
             "--trust-store", self.settings.trust_store, "--format", "json"],
            stdout=subprocess.PIPE, text=True)
        if checked.returncode not in (0, 1):
            raise StageFailure(f"attest check exited {checked.returncode}: {checked.stdout.strip()[:500]}")
        report = json.loads(checked.stdout)
        steps = report.get("steps") if isinstance(report, dict) else None
        if (not isinstance(steps, list) or report.get("schema_version") != 1 or len(steps) != 1
                or not isinstance(steps[0], dict) or steps[0].get("name") != self.invocation.name):
            raise StageFailure("attest check returned an unsupported report")
        step = steps[0]
        receipt = step.get("receipt")
        # Every field has to tell the same story as the exit code.
        proven = (checked.returncode == 0, report.get("verdict") == "proven", step.get("decision") == "proven",
                  step.get("reason") == "evidence_matches", receipt is not None)
        if len(set(proven)) != 1 or not isinstance(step.get("reason"), str) or (
                not proven[0] and step.get("decision") != "not_proven"):
            raise StageFailure("attest check returned an inconsistent report")
        if receipt is not None:
            if (not isinstance(receipt, dict)
                    or any(not isinstance(receipt.get(key), str) for key in ("file", "digest", "key_id"))
                    or Path(receipt["file"]).name != receipt["file"]):
                raise StageFailure("attest check returned an invalid receipt identity")
            receipt = {key: receipt[key] for key in ("file", "digest", "key_id")}
        return {"decision": step["decision"], "reason": step["reason"],
                "detail": step.get("detail"), "receipt": receipt}

    def unsatisfied_guarantee(self):
        for required, name in ((self.settings.identity or self.settings.identity_policy, "a workflow identity"),
                               (self.invocation.known.timestamp, "a timestamp"),
                               (self.settings.log_policy != "off", "log publication")):
            if required:
                return name
        return None

    def keep_candidate(self):
        # Before the command runs: it can write to the receipts directory.
        try:
            self.candidate.write_bytes((Path(self.settings.receipts) / self.record["receipt"]["file"]).read_bytes())
        except OSError as error:
            self.record["comparison"].update(outcome="unavailable", detail=str(error))

    def observe(self, status, execution_seconds, evidence_seconds):
        """Record what the run that took place says about the earlier decision."""
        self.record.update(execution_seconds=execution_seconds, evidence_seconds=evidence_seconds)
        comparison = self.record["comparison"]
        if self.record["decision"] != "proven" or comparison["outcome"] == "unavailable":
            return
        try:
            comparison.update(self.compare(status))
        except (OSError, ValueError, KeyError, TypeError, AttributeError, StageFailure) as error:
            comparison.update(outcome="unavailable", detail=str(error))
        if comparison["outcome"] == "agrees" and execution_seconds is not None:
            self.record["estimated_avoidable_seconds"] = round(
                max(0.0, execution_seconds + (evidence_seconds or 0) - self.record["check_seconds"]), 3)

    def compare(self, status):
        code = status["build_exit_code"]
        if code is None or (code == 0 and not status["receipt"]):
            raise StageFailure("this run left no result to compare")
        if code != 0:
            return {"outcome": "disagrees", "differences": ["exit_code"],
                    "detail": "the step is proven and failed when it ran again"}
        compared = subprocess.run(["attest", "diff", str(self.candidate), status["receipt"], "--format", "json"],
                                  stdout=subprocess.PIPE, text=True)
        if compared.returncode not in (0, 1):
            raise StageFailure(f"attest diff exited {compared.returncode}")
        report = json.loads(compared.stdout)
        if report["schema_version"] != 1 or (report["verdict"] == "same") != (compared.returncode == 0):
            raise StageFailure("attest diff returned an unsupported report")
        if report["verdict"] == "same":
            return {"outcome": "agrees"}
        changed = [name for name, aspect in report["content"].items() if aspect["status"] == "changed"]
        if not changed:
            raise StageFailure("attest diff could not determine every aspect")
        return {"outcome": "disagrees", "differences": changed,
                "detail": "the step is proven and gave another result when it ran again"}


def elapsed(started):
    return round(time.monotonic() - started, 3)


def summary(name, record):
    def seconds(value):
        return "unknown" if value is None else f"{value:.3f} s"

    receipt = record["receipt"]
    # Only fixed words, digests and numbers, apart from the configured name.
    name = "".join(character for character in name if character.isprintable() and character not in "`|<>")
    comparison = record["comparison"]
    rows = [
        ("Step", f"`{name}`"),
        ("Mode", record["mode"]),
        ("Decision before the step", f"{record['decision']} ({record['reason']})"),
        ("Step", {"skipped": "not run, evidence reused", "executed": "run",
                  "refused": "not run, the check failed"}[record["action"]]),
        ("Original receipt", f"`{receipt['digest']}`" if receipt else "none"),
        ("Check, measured", seconds(record["check_seconds"])),
        ("Step, measured", seconds(record["execution_seconds"]) if record["action"] == "executed" else "not run"),
        ("New result compared", " ".join([comparison["outcome"].replace("_", " "), *comparison["differences"]])),
        ("Avoidable, estimated", seconds(record["estimated_avoidable_seconds"])
         if record["estimated_avoidable_seconds"] is not None else "not estimated"),
        ("Not measured", ", ".join(record["unknown_costs"]).replace("_", " ")),
    ]
    return rows


def report_reuse(name, record):
    rows = summary(name, record)
    print("\n".join(["attest-ci: evidence reuse"] + [f"  {label}: {value}" for label, value in rows]))
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not path:
        return
    try:
        with open(path, "a") as output:
            output.write("### Attest evidence reuse\n\n| | |\n| --- | --- |\n"
                         + "".join(f"| {label} | {value} |\n" for label, value in rows) + "\n")
    except OSError as error:
        # The machine-readable status stays the authority.
        print(f"attest-ci: cannot write the job summary: {error}", file=sys.stderr)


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
        self.trust_store = settings.trust_store or str(Path(known.workspace) / ".attest/trust")
        self.stage = "receipt"
        self.execution_seconds = None

    def execute(self, wrap, report_path):
        receipt = self.build(wrap, report_path)
        self.sign(receipt)
        self.timestamp(receipt)
        if self.settings.evidence_mode == "receipt-only":
            self.deliver(receipt)
            self.status["evidence_status"] = "produced"
            self.verify_receipt()
            return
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
        if self.settings.reuse != "off":
            # A later check reads receipts, not packages.
            self.deliver(receipt)
        self.verify()

    def build(self, wrap, report_path):
        started = time.monotonic()
        completed = subprocess.run(wrap, check=False)
        self.execution_seconds = elapsed(started)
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

    def deliver(self, receipt):
        """Hand over the receipt's own bytes, under its own name."""
        self.stage = "packaging"
        delivered = self.directory / receipt.name
        delivered.write_bytes(receipt.read_bytes())
        self.status["delivered_receipt"] = str(delivered)

    def verify_receipt(self):
        self.stage = "verification"
        required = "signature,success" + (",timestamp" if self.known.timestamp else "")
        self.conclude(subprocess.run(
            ["attest", "verify", self.status["delivered_receipt"], "--workspace", self.known.workspace,
             "--trust-store", self.trust_store, "--require", required, "--format", "json"],
            stdout=subprocess.PIPE, text=True))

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
        if not self.settings.identity:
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
        if self.settings.identity_policy:
            verify.extend(["--identity-policy", self.settings.identity_policy])
        if self.status["log_publication_record"]:
            verify.extend(["--log-trust", self.settings.log_config])
            if self.settings.log_policy == "required":
                verify.extend(["--require", "log-inclusion"])
        self.conclude(subprocess.run(verify, capture_output=True, text=True))

    def conclude(self, checked):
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


def publish_evidence(publisher, status):
    upload = published_file(status)
    if not upload or publisher == "none":
        status["publication_status"] = "skipped"
    elif publisher == "gitlab":
        try:
            status["publication_url"] = publish_gitlab(Path(upload))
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
    invocation = Invocation(settings)
    settings.refuse_reviewed_sources(invocation.known.workspace)
    reuse = None
    if settings.reuse != "off":
        reuse = Reuse(settings, invocation, directory)
        status["reuse"] = reuse.record
    action = reuse.decide() if reuse else "executed"
    if action == "executed":
        execute(EvidenceRun(settings, directory, status, invocation.known),
                invocation.wrap(report_path), report_path, reuse)
    elif action == "skipped":
        status["evidence_status"] = "skipped"
    else:
        failure(status, "reuse", "reuse_check_failed", reuse.record["detail"])
    if reuse:
        report_reuse(invocation.name, reuse.record)

    publisher = os.environ.get("ATTEST_PUBLISHER", "github" if os.environ.get("GITHUB_OUTPUT") else "none")
    publish_evidence(publisher, status)
    unreported = report_status(directory, status)
    if unreported is not None:
        return unreported
    return 0 if publisher == "github" else status["exit_code"]


def execute(evidence, wrap, report_path, reuse):
    started = time.monotonic()
    try:
        evidence.execute(wrap, report_path)
    except (OSError, ValueError, KeyError, StageFailure, subprocess.TimeoutExpired) as error:
        evidence.record_failure(error)
    if reuse:
        spent = evidence.execution_seconds
        reuse.observe(evidence.status, spent,
                      None if spent is None else round(max(0.0, elapsed(started) - spent), 3))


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
                       "log_publication_reason": None, "log_publication_record": None,
                       "evidence_mode": "package", "delivered_receipt": None, "reuse": None}.items():
        status.setdefault(key, value)
    status["publication_status"] = {"success": "published", "failure": "failed"}.get(publication_outcome, "skipped")
    status["publication_url"] = os.environ.get("ATTEST_PUBLICATION_URL") if publication_outcome == "success" else None
    if published_file(status) and status["publication_status"] != "published":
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
