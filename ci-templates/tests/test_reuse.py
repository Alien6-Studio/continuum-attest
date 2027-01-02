"""Evidence reuse in CI, with the real CLI, for both publication providers.

The command of every step adds a line to a file outside the workspace, so the
number of executions is counted by something attest does not control.
"""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from test_real import BINARY, RUNNER, RealCase


class ReuseCase(RealCase):
    def setUp(self):
        super().setUp()
        protected = tempfile.TemporaryDirectory(prefix="attest-ci-protected-")
        self.addCleanup(protected.cleanup)
        self.protected = Path(protected.name)
        self.trust = self.protected / "trust"
        shutil.copytree(self.root / ".attest/trust", self.trust)
        self.receipts = self.protected / "receipts"
        self.receipts.mkdir()
        self.requirements = self.protected / "requirements.json"
        self.counter = self.protected / "executions"
        self.counter.touch()
        self.build = f"echo run >> {self.counter}; cat source.txt > artifact.txt"
        self.test = f"echo run >> {self.counter}; grep -q input source.txt"
        self.require()
        self.summary = self.protected / "summary.md"
        self.env.update(ATTEST_COMMAND=self.build)
        self.reuse = {"ATTEST_REQUIREMENTS": str(self.requirements), "ATTEST_REUSE_RECEIPTS": str(self.receipts),
                      "ATTEST_TRUST_STORE": str(self.trust), "GITHUB_STEP_SUMMARY": str(self.summary)}

    def require(self, allowed=None, **changes):
        def step(name, command, outputs):
            return {"name": name, "command": ["sh", "-c", command], "inputs": ["source.txt"],
                    "outputs": outputs, "allowed_keys": allowed or [self.key], **changes}
        self.requirements.write_text(json.dumps({"schema_version": 1, "steps": [
            step("build", self.build, ["artifact.txt"]), step("test", self.test, [])]}))

    def executions(self):
        return len(self.counter.read_text().splitlines())

    def clean(self):
        """What a new job starts with: no evidence, no output, no receipt."""
        for name in (".attest-ci", ".attest/receipts"):
            if (self.root / name).exists():
                shutil.rmtree(self.root / name)
        (self.root / "artifact.txt").unlink(missing_ok=True)
        self.uploads.clear()
        self.counter.write_text("")

    def first_run(self, **changes):
        status = self.run_case(0, **changes)
        delivered = self.root / ".attest-ci/current" / Path(status["receipt"]).name
        source = delivered if delivered.is_file() else Path(self.root / status["receipt"])
        shutil.copy(source, self.receipts)
        artifact = self.root / "artifact.txt"
        content = artifact.read_bytes() if artifact.exists() else None
        self.clean()
        return content

    def decide(self, mode, expected=0, **changes):
        return self.run_case(expected, **{**self.reuse, "ATTEST_REUSE": mode, **changes})

    def refused(self, message, **changes):
        """Refused while reading the settings: nothing ran and nothing was reported."""
        result = subprocess.run([sys.executable, str(RUNNER)], cwd=self.root, capture_output=True, text=True,
                                env={**self.env, **self.reuse, "ATTEST_REUSE": "enforce", **changes})
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("attest-ci: setup failed", result.stderr)
        self.assertIn(message, result.stderr)
        self.assertEqual(self.executions(), 0)
        self.assertEqual(self.uploads, [])


def stage_build(case):
    (case.root / "artifact.txt").write_bytes(case.first_run())


TEST_STEP = {"ATTEST_STEP_NAME": "test", "ATTEST_OUTPUTS": "", "ATTEST_EVIDENCE_MODE": "receipt-only"}


@unittest.skipUnless(BINARY, "set ATTEST_REAL_BINARY for real CLI and TLS publication tests")
class EnforceTests(ReuseCase):
    def assert_reused(self, status):
        record = status["reuse"]
        self.assertEqual((record["decision"], record["reason"], record["action"]),
                         ("proven", "evidence_matches", "skipped"))
        original, = self.receipts.iterdir()
        self.assertEqual(record["receipt"]["file"], original.name)
        self.assertEqual(record["receipt"]["key_id"], self.key)
        # Nothing is made up for a step that did not run.
        self.assertEqual(status["build_status"], "not_started")
        for field in ("build_exit_code", "wrapper_exit_code", "receipt", "evidence", "delivered_receipt",
                      "publication_url"):
            self.assertIsNone(status[field], field)
        for field in ("evidence_status", "verification_status", "publication_status"):
            self.assertEqual(status[field], "skipped", field)
        self.assertEqual(status["errors"], [])
        self.assertEqual(self.executions(), 0)
        self.assertEqual(self.uploads, [])
        self.assertFalse((self.root / ".attest/receipts").exists())

    def test_proven_build_is_not_run_again(self):
        stage_build(self)
        self.assert_reused(self.decide("enforce"))
        text = self.summary.read_text()
        self.assertIn("not run, evidence reused", text)
        self.assertIn("proven (evidence_matches)", text)

    def test_github_reports_reuse_and_has_nothing_to_upload(self):
        stage_build(self)
        output = self.protected / "github-output"
        self.assert_reused(self.decide("enforce", ATTEST_PUBLISHER="github", GITHUB_OUTPUT=str(output)))
        values = dict(line.split("=", 1) for line in output.read_text().splitlines())
        self.assertEqual(values["upload"], "")
        self.assertEqual(values["reuse-decision"], "proven")
        self.assertRegex(values["reuse-receipt"], "^(blake3:)?[0-9a-f]{64}$")
        finished = subprocess.run([sys.executable, str(RUNNER), "--finalize", "--directory", values["directory"],
                                   "--publication-outcome", "skipped", "--build-outcome", "success"],
                                  cwd=self.root, env={**self.env, "GITHUB_OUTPUT": str(output)},
                                  capture_output=True, text=True)
        self.assertEqual(finished.returncode, 0, finished.stderr)

    def assert_runs_once(self, reason, expected=0, **changes):
        status = self.decide("enforce", expected, **changes)
        self.assertEqual(status["reuse"]["decision"], "not_proven")
        self.assertEqual(status["reuse"]["reason"], reason)
        self.assertEqual(status["reuse"]["action"], "executed")
        self.assertEqual(self.executions(), 1)
        return status

    def test_clean_runner_without_the_output_builds_once_and_publishes(self):
        self.first_run()
        status = self.assert_runs_once("output_missing")
        self.assertEqual(status["publication_status"], "published")
        self.assertEqual(len(self.uploads), 1)
        self.assertTrue((self.root / status["delivered_receipt"]).is_file())

    def test_changed_source_runs_once_and_keeps_its_failure(self):
        self.first_run(ATTEST_COMMAND=self.test, **TEST_STEP)
        (self.root / "source.txt").write_text("broken\n")
        status = self.assert_runs_once("input_modified", 1, ATTEST_COMMAND=self.test, **TEST_STEP)
        self.assertEqual(status["build_exit_code"], 1)

    def test_invocation_that_differs_from_the_requirements_runs_once(self):
        stage_build(self)
        (self.root / "notes.txt").touch()
        for changes in ({"ATTEST_COMMAND": self.build + " "}, {"ATTEST_INPUTS": "source.txt notes.txt"},
                        {"ATTEST_EXTRA_ARGS": "--input notes.txt"}):
            with self.subTest(changes):
                shutil.rmtree(self.root / ".attest-ci", ignore_errors=True)
                self.counter.write_text("")
                self.assert_runs_once("invocation_mismatch", **changes)

    def test_reuse_does_not_replace_a_requested_guarantee(self):
        stage_build(self)
        # No service answers: the step still runs, and the failure is its own.
        status = self.assert_runs_once("guarantee_unsatisfied", 2,
                                       ATTEST_EXTRA_ARGS="--timestamp --tsa http://127.0.0.1:9")
        self.assertEqual(status["error_code"], "timestamping_failed")
        self.assertIn("timestamp", status["reuse"]["detail"])

    def test_key_outside_the_allowed_set_runs_once(self):
        stage_build(self)
        self.require(allowed=["0" * 32])
        self.assertEqual(self.decide("enforce")["reuse"]["decision"], "not_proven")
        self.assertEqual(self.executions(), 1)

    def test_sources_controlled_by_the_change_are_refused(self):
        stage_build(self)
        shutil.copy(self.requirements, self.root / "requirements.json")
        self.refused("requirements must come from a protected source", ATTEST_REQUIREMENTS="requirements.json")
        shutil.rmtree(self.root / ".attest-ci")
        self.refused("trust-store must come from a protected source", ATTEST_TRUST_STORE=".attest/trust")
        shutil.rmtree(self.root / ".attest-ci")
        # A link in the checkout is as much under review as a file.
        (self.root / "policy").symlink_to(self.protected)
        self.refused("requirements must come", ATTEST_REQUIREMENTS="policy/requirements.json")
        shutil.rmtree(self.root / ".attest-ci")
        # The workspace may be a subdirectory of the checkout.
        self.refused("requirements must come", GITHUB_WORKSPACE=str(self.protected))

    def test_incomplete_or_unknown_settings_are_refused(self):
        for changes in ({"ATTEST_REQUIREMENTS": ""}, {"ATTEST_REUSE_RECEIPTS": ""}, {"ATTEST_TRUST_STORE": ""},
                        {"ATTEST_REUSE": "true"},
                        {"ATTEST_REUSE": "off", "ATTEST_COMMAND": "", "ATTEST_REQUIREMENTS": ""}):
            with self.subTest(changes):
                self.refused("", **changes)
                shutil.rmtree(self.root / ".attest-ci", ignore_errors=True)

    def assert_unavailable(self, **changes):
        status = self.decide("enforce", 2, **changes)
        self.assertEqual(status["reuse"]["decision"], "unavailable")
        self.assertEqual(status["reuse"]["action"], "refused")
        self.assertEqual(status["error_code"], "reuse_check_failed")
        self.assertEqual(status["build_status"], "not_started")
        self.assertEqual(self.executions(), 0)
        self.assertEqual(self.uploads, [])

    def test_unreadable_policy_or_trust_fails_before_the_step(self):
        stage_build(self)
        for changes in ({"ATTEST_TRUST_STORE": str(self.protected / "absent")},
                        {"ATTEST_REQUIREMENTS": str(self.counter)},
                        {"ATTEST_STEP_NAME": "unknown"},
                        # Optional evidence does not make an unreadable policy optional.
                        {"ATTEST_TRUST_STORE": str(self.protected / "absent"), "ATTEST_EVIDENCE_POLICY": "optional"}):
            with self.subTest(changes):
                self.assert_unavailable(**changes)
                shutil.rmtree(self.root / ".attest-ci")

    def test_malformed_checker_results_never_skip_or_run_the_step(self):
        stage_build(self)
        real = Path(BINARY).resolve()
        good = {"schema_version": 1, "verdict": "proven", "steps": [
            {"name": "build", "decision": "proven", "reason": "evidence_matches", "detail": None,
             "receipt": {"file": "a.yaml", "digest": "0" * 64, "key_id": self.key}}]}

        def answer(code=0, step=None, **changes):
            report = {**good, **changes}
            if step:
                report["steps"] = [{**good["steps"][0], **step}]
            return code, json.dumps(report)

        answers = {
            "not JSON": (0, "proven"), "no step": answer(steps=[]), "two steps": answer(steps=good["steps"] * 2),
            "other step": answer(step={"name": "other"}), "newer schema": answer(schema_version=2),
            "exit code disagrees": answer(1), "verdict disagrees": answer(verdict="not_proven"),
            "unknown decision": answer(1, verdict="not_proven", step={"decision": "maybe", "receipt": None,
                                                                     "reason": "input_modified"}),
            "no receipt": answer(step={"receipt": None}),
            "path as receipt": answer(step={"receipt": {"file": "../a.yaml", "digest": "0", "key_id": "0"}}),
            "older attest": (2, ""),
        }
        for name, (code, text) in answers.items():
            with self.subTest(name):
                binary = self.root / "bin/attest"
                binary.unlink()
                binary.write_text(f"#!/bin/sh\nif [ \"$1\" = check ]; then\ncat <<'END'\n{text}\nEND\n"
                                  f"exit {code}\nfi\nexec {real} \"$@\"\n")
                binary.chmod(0o755)
                self.assert_unavailable()
                shutil.rmtree(self.root / ".attest-ci")

    def test_named_step_runs_and_is_reused_from_its_definition(self):
        named = {"ATTEST_COMMAND": "", "ATTEST_INPUTS": "", "ATTEST_OUTPUTS": "",
                 "ATTEST_REQUIREMENTS": str(self.requirements)}
        (self.root / "artifact.txt").write_bytes(self.first_run(**named))
        self.assert_reused(self.decide("enforce", **named))
        shutil.rmtree(self.root / ".attest-ci")
        self.refused("the requirements define this step", **{**named, "ATTEST_INPUTS": "source.txt"})

    def test_reuse_off_ignores_the_evidence_and_reports_as_before(self):
        stage_build(self)
        status = self.decide("off")
        self.assertEqual(self.executions(), 1)
        self.assertIsNone(status["reuse"])
        self.assertIsNone(status["delivered_receipt"])
        self.assertEqual(status["publication_status"], "published")
        self.assertNotIn("REUSE", (self.root / ".attest-ci/current/status.env").read_text())
        self.assertFalse(self.summary.exists())


@unittest.skipUnless(BINARY, "set ATTEST_REAL_BINARY for real CLI and TLS publication tests")
class ObserveTests(ReuseCase):
    def observe(self, decision, comparison, expected=0, **changes):
        status = self.decide("observe", expected, **changes)
        record = status["reuse"]
        self.assertEqual(self.executions(), 1)
        self.assertEqual((record["decision"], record["action"], record["comparison"]["outcome"]),
                         (decision, "executed", comparison))
        self.assertIsNotNone(record["execution_seconds"])
        # Only a proven step that gave the same result again counts as avoidable.
        self.assertEqual(record["estimated_avoidable_seconds"] is not None, comparison == "agrees")
        return status

    def test_eligible_step_runs_anyway_and_agrees(self):
        stage_build(self)
        status = self.observe("proven", "agrees")
        self.assertEqual(status["evidence_status"], "produced")
        self.assertEqual(status["publication_status"], "published")
        self.assertIn("receipt_and_artifact_staging", status["reuse"]["unknown_costs"])

    def test_missing_artifact_is_a_miss_even_though_the_build_creates_it(self):
        self.first_run()
        status = self.observe("not_proven", "not_applicable")
        self.assertEqual(status["reuse"]["reason"], "output_missing")
        self.assertTrue((self.root / "artifact.txt").exists())

    def test_changed_input_is_not_proven(self):
        stage_build(self)
        (self.root / "source.txt").write_text("another input\n")
        self.observe("not_proven", "not_applicable")

    def test_eligible_step_that_now_fails_disagrees_and_keeps_its_exit_code(self):
        # Undeclared state the receipt cannot know about.
        flag = self.protected / "broken"
        self.test = f"echo run >> {self.counter}; test ! -e {flag}"
        self.require()
        step = {"ATTEST_COMMAND": self.test, **TEST_STEP}
        self.first_run(**step)
        flag.touch()
        status = self.observe("proven", "disagrees", 1, **step)
        self.assertEqual(status["build_exit_code"], 1)
        self.assertEqual(status["reuse"]["comparison"]["differences"], ["exit_code"])

    def test_eligible_build_with_another_result_disagrees(self):
        flag = self.protected / "flag"
        flag.write_text("one")
        self.build = f"echo run >> {self.counter}; cat source.txt {flag} > artifact.txt"
        self.require()
        self.env["ATTEST_COMMAND"] = self.build
        stage_build(self)
        flag.write_text("two")
        status = self.observe("proven", "disagrees")
        self.assertIn("outputs", status["reuse"]["comparison"]["differences"])

    def test_checker_error_is_an_unavailable_observation(self):
        # The same store verifies the new evidence, and that check stays mandatory.
        status = self.observe("unavailable", "not_applicable", 2,
                              ATTEST_TRUST_STORE=str(self.protected / "absent"))
        self.assertEqual(status["build_exit_code"], 0)
        self.assertEqual(status["error_code"], "verification_failed")
        shutil.rmtree(self.root / ".attest-ci")
        self.counter.write_text("")
        self.observe("unavailable", "not_applicable", ATTEST_REQUIREMENTS=str(self.counter))

    def test_missing_fresh_evidence_is_not_an_agreement(self):
        stage_build(self)
        status = self.decide("observe", 2, ATTEST_KEY="missing")
        self.assertEqual(status["error_code"], "signing_failed")
        self.assertEqual(self.executions(), 1)


@unittest.skipUnless(BINARY, "set ATTEST_REAL_BINARY for real CLI and TLS publication tests")
class ReceiptOnlyTests(ReuseCase):
    def setUp(self):
        super().setUp()
        self.env.update(ATTEST_COMMAND=self.test, **TEST_STEP)

    def test_receipt_travels_unchanged_and_proves_the_step_elsewhere(self):
        status = self.run_case(0)
        self.assertIsNone(status["evidence"])
        self.assertEqual(status["evidence_status"], "produced")
        self.assertEqual(status["verification_status"], "passed")
        self.assertEqual(status["publication_status"], "published")
        receipt = (self.root / status["receipt"]).read_bytes()
        upload, = self.uploads
        self.assertEqual(upload["payload"], receipt)
        self.assertTrue(upload["path"].endswith("/" + Path(status["receipt"]).name))
        elsewhere = self.protected / "elsewhere"
        elsewhere.mkdir()
        shutil.copy(self.root / "source.txt", elsewhere)
        delivered = self.protected / "delivered.yaml"
        delivered.write_bytes(upload["payload"])

        def verify(trust):
            return subprocess.run([BINARY, "verify", str(delivered), "--recompute", "--workspace", str(elsewhere),
                                   "--trust-store", str(trust), "--require",
                                   "signature,success,recompute"], cwd=elsewhere, capture_output=True).returncode

        self.assertEqual(verify(self.trust), 0)
        (elsewhere / "source.txt").write_text("another input\n")
        self.assertEqual(verify(self.trust), 1)
        shutil.copy(self.root / "source.txt", elsewhere)
        other = self.protected / "other"
        other.mkdir()
        subprocess.run([BINARY, "keys", "generate", "--name", "other"], cwd=other, check=True, capture_output=True)
        self.assertEqual(verify(other / ".attest/trust"), 1)

    def test_second_run_is_skipped(self):
        self.first_run()
        status = self.decide("enforce")
        self.assertEqual(status["reuse"]["action"], "skipped")
        self.assertEqual(self.executions(), 0)
        self.assertEqual(self.uploads, [])

    def test_signed_failure_is_delivered_but_never_eligible(self):
        (self.root / "source.txt").write_text("broken\n")
        status = self.run_case(1)
        self.assertEqual(status["publication_status"], "published")
        shutil.copy(self.root / status["receipt"], self.receipts)
        self.clean()
        status = self.decide("enforce", 1)
        self.assertEqual(status["reuse"]["decision"], "not_proven")
        self.assertEqual(self.executions(), 1)

    def test_github_uploads_the_receipt_and_requires_the_upload(self):
        output = self.protected / "github-output"
        github = {"ATTEST_PUBLISHER": "github", "GITHUB_OUTPUT": str(output)}
        self.run_case(0, **github)
        values = dict(line.split("=", 1) for line in output.read_text().splitlines())
        self.assertEqual(values["evidence"], "")
        self.assertEqual(values["upload"], values["delivered-receipt"])
        finished = subprocess.run([sys.executable, str(RUNNER), "--finalize", "--directory", values["directory"],
                                   "--publication-outcome", "failure", "--build-outcome", "success"],
                                  cwd=self.root, env={**self.env, **github}, capture_output=True, text=True)
        self.assertEqual(finished.returncode, 2, finished.stdout)

    def test_step_with_an_output_or_a_stronger_guarantee_is_refused_before_it_runs(self):
        for changes in ({"ATTEST_OUTPUTS": "artifact.txt"}, {"ATTEST_EXTRA_ARGS": "--output artifact.txt"},
                        {"ATTEST_EXTRA_ARGS": "--output=artifact.txt"}, {"ATTEST_IDENTITY": "true"},
                        {"ATTEST_IDENTITY_POLICY": "policy.json"}, {"ATTEST_EVIDENCE_MODE": "receipt"},
                        {"ATTEST_LOG_PUBLICATION_POLICY": "optional", "ATTEST_LOG_CONFIG": "source.txt"},
                        {"ATTEST_STEP_NAME": "build", "ATTEST_COMMAND": "", "ATTEST_INPUTS": ""}):
            with self.subTest(changes):
                self.refused("receipt-only", ATTEST_REUSE="off", **changes)
                shutil.rmtree(self.root / ".attest-ci", ignore_errors=True)

    def test_missing_package_never_becomes_a_receipt(self):
        status = self.run_case(2, ATTEST_EVIDENCE_MODE="package", ATTEST_OUTPUTS="artifact.txt")
        self.assertIsNone(status["evidence"])
        self.assertIsNone(status["delivered_receipt"])
        self.assertEqual(self.uploads, [])


if __name__ == "__main__":
    unittest.main()
