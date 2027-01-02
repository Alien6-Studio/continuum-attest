#!/usr/bin/env python3
"""Two workspaces, one build and one test: when does a step have to run again?

Usage: python3 examples/evidence-reuse/demo.py [path/to/attest] [--measure RUNS]

Everything happens in a temporary directory that is removed at the end. The
signing keys are created for this run only and protect nothing.
"""

import argparse
import json
import os
from pathlib import Path
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

ARTIFACT = "dist/report.txt"
ARCHIVE = "build.attest.tar.zst"
SOURCES = {
    "src/message.txt": "payment-service\n",
    # The amount of work is an input like any other.
    "src/rounds.txt": "1000\n",
    "build.py": '''\
import hashlib, os, pathlib, sys
with open(os.environ["DEMO_COUNTER"], "a") as counter:
    counter.write("build\\n")
value = pathlib.Path("src/message.txt").read_bytes()
for _ in range(int(pathlib.Path("src/rounds.txt").read_text())):
    value = hashlib.sha256(value).digest()
pathlib.Path("dist").mkdir(exist_ok=True)
pathlib.Path("dist/report.txt").write_text(f"{sys.argv[1]} {value.hex()}\\n")
''',
    "check.py": '''\
import os, pathlib, sys
with open(os.environ["DEMO_COUNTER"], "a") as counter:
    counter.write("test\\n")
sys.exit(0 if "payment" in pathlib.Path("src/message.txt").read_text() else 7)
''',
}
INPUTS = ["src", "build.py", "check.py", "toolchain.txt"]


class DemoFailure(Exception):
    """Something did not behave as documented; the demonstration proves nothing."""


def expect(condition, message, evidence=""):
    # Not `assert`: `python3 -O` would remove the checks and still say success.
    if not condition:
        raise DemoFailure(f"{message}\n{evidence}".rstrip())


class Demo:
    def __init__(self, attest, root):
        self.attest = attest
        self.root = root
        # Kept by whoever decides, apart from the sources under review.
        self.policy = root / "policy"
        self.trust_store = self.policy / "trusted"
        self.receipts = root / "receipts"
        # Written by the steps themselves, outside every workspace: attest has
        # no part in this count.
        self.counter = root / "executions"
        self.counter.touch()
        home = root / "home"
        for directory in (self.policy, self.receipts, home):
            directory.mkdir()
        # ATTEST_KEYS_DIR would send the demo keys to the caller's own key store.
        self.environment = {name: value for name, value in os.environ.items()
                            if not name.startswith("ATTEST_")}
        self.environment.update(HOME=str(home), DEMO_COUNTER=str(self.counter))

    def run(self, workspace, *arguments, expected=0):
        result = subprocess.run([str(self.attest), *map(str, arguments)], cwd=workspace,
                                env=self.environment, capture_output=True, text=True, timeout=300)
        expect(result.returncode == expected,
               f"attest {' '.join(map(str, arguments[:2]))} exited {result.returncode}, expected {expected}",
               result.stdout + result.stderr)
        return result.stdout.strip()

    def executions(self):
        return len(self.counter.read_text().splitlines())

    def workspace(self, name, **changes):
        """The sources and nothing else: no output, no receipt, no cache."""
        directory = self.root / name
        directory.mkdir()
        sources = {**SOURCES, "toolchain.txt": f"python {platform.python_version()}\n", **changes}
        for path, content in sources.items():
            (directory / path).parent.mkdir(exist_ok=True)
            (directory / path).write_text(content)
        return directory

    def require(self, name="requirements.json", version="1.4", allowed=None):
        def step(step_name, command, outputs):
            return {"name": step_name, "command": command, "inputs": INPUTS, "outputs": outputs,
                    "allowed_keys": [allowed or self.key]}
        path = self.policy / name
        path.write_text(json.dumps({"schema_version": 1, "steps": [
            step("build", ["python3", "-I", "build.py", version], [ARTIFACT]),
            step("test", ["python3", "-I", "check.py"], [])]}))
        return path

    def produce(self, **changes):
        """A developer's machine: run both steps, sign, hand over the evidence."""
        developer = self.workspace("developer", **changes)
        self.key = self.run(developer, "keys", "generate", "--name", "demo-developer")
        self.other_key = self.run(developer, "keys", "generate", "--name", "demo-other")
        self.requirements = self.require()
        for step in ("build", "test"):
            report = developer / f"{step}.json"
            self.run(developer, "step", "run", step, "--requirements", self.requirements,
                     "--sign", "--key", self.key, "--report", report)
            receipt = json.loads(report.read_text())["receipt"]
            shutil.copy(developer / receipt, self.receipts)
            if step == "build":
                self.run(developer, "evidence", "pack", receipt, "--output", self.root / ARCHIVE)
        shutil.copytree(developer / ".attest/trust", self.trust_store)
        self.artifact = (developer / ARTIFACT).read_bytes()
        expect(self.executions() == 2, "the developer did not run each step once")

    def check(self, workspace, step, requirements=None, trust_store=None, expected=(0, 1)):
        result = subprocess.run(
            [str(self.attest), "check", "--requirements", str(requirements or self.requirements),
             "--step", step, "--workspace", str(workspace), "--receipts", str(self.receipts),
             "--trust-store", str(trust_store or self.trust_store), "--format", "json"],
            cwd=self.root, env=self.environment, capture_output=True, text=True, timeout=60)
        expect(result.returncode in expected, f"attest check exited {result.returncode}",
               result.stdout + result.stderr)
        return result.returncode, json.loads(result.stdout)

    def reuse_or_run(self, workspace, step, requirements=None, trust_store=None):
        """The whole integration: 0 reuses, 1 runs the step, anything else stops.

        Returns the decision and the exit code of the step, None if it did not run.
        """
        code, report = self.check(workspace, step, requirements, trust_store, expected=(0, 1, 2))
        if code == 2:
            return {"decision": "error", "reason": report["error"], "receipt": None}, None
        decision = report["steps"][0]
        if code == 0:
            return decision, None
        completed = subprocess.run(
            [str(self.attest), "step", "run", step, "--requirements", str(requirements or self.requirements)],
            cwd=workspace, env=self.environment, capture_output=True, text=True, timeout=300)
        return decision, completed.returncode

    def scenario(self, title, workspace, step, reason, runs, exit_code=None, **policy):
        before = self.executions()
        decision, code = self.reuse_or_run(workspace, step, **policy)
        ran = self.executions() - before
        receipt = decision["receipt"]
        print(f"{title}\n    {step}: {decision['decision']} ({decision['reason']}), "
              f"receipt {receipt['digest'][:19] if receipt else 'none'}, "
              f"executions {ran}" + (f", exit {code}" if code is not None else ""))
        expect(decision["reason"] == reason, f"expected the reason {reason}", decision)
        expect(ran == runs, f"expected {runs} execution(s), counted {ran}", decision)
        expect(code == exit_code, f"expected the step to exit {exit_code}, got {code}", decision)
        if not runs:
            expect(not (workspace / ".attest").exists(), "deciding wrote a receipt")

    def supply(self, workspace, content=None):
        (workspace / ARTIFACT).parent.mkdir(exist_ok=True)
        (workspace / ARTIFACT).write_bytes(self.artifact if content is None else content)
        return workspace

    def scenarios(self):
        print("Same inputs, in a clean workspace")
        clean = self.workspace("clean")
        self.scenario("  a test has no output to fetch: its receipt is enough", clean, "test",
                      "evidence_matches", runs=0)
        self.scenario("  the build's artifact is not here: a receipt does not replace it", clean, "build",
                      "output_missing", runs=1, exit_code=0)
        self.scenario("  the artifact was supplied separately: its bytes are verified",
                      self.supply(self.workspace("supplied")), "build", "evidence_matches", runs=0)
        self.restored()

        print("\nSomething changed: the step runs once")
        self.scenario("  one input", self.supply(self.workspace("input", **{"src/message.txt": "payment v2\n"})),
                      "build", "input_modified", runs=1, exit_code=0)
        self.scenario("  one input, and the test now fails: its exit code is kept",
                      self.workspace("failing", **{"src/message.txt": "broken\n"}), "test",
                      "input_modified", runs=1, exit_code=7)
        self.scenario("  one argument of the command", self.supply(self.workspace("argument")), "build",
                      "command_mismatch", runs=1, exit_code=0, requirements=self.require("argument.json", "1.5"))
        self.scenario("  the environment descriptor",
                      self.supply(self.workspace("environment", **{"toolchain.txt": "python 0.0\n"})), "build",
                      "input_modified", runs=1, exit_code=0)
        self.scenario("  the artifact", self.supply(self.workspace("output"), b"another artifact\n"), "build",
                      "output_modified", runs=1, exit_code=0)
        self.scenario("  the keys allowed for this step", self.workspace("key"), "test", "key_not_allowed",
                      runs=1, exit_code=0, requirements=self.require("other-key.json", allowed=self.other_key))

        print("\nThe question cannot be asked: nothing runs")
        invalid = self.policy / "invalid.json"
        invalid.write_text('{"schema_version": 1}')
        self.scenario("  invalid requirements", self.workspace("invalid"), "test", "operational", runs=0,
                      requirements=invalid)
        self.scenario("  unreadable trust store", self.workspace("untrusted"), "test", "operational", runs=0,
                      trust_store=self.policy / "absent")

    def restored(self):
        """The artifact comes out of its evidence package, then is checked like any other."""
        workspace = self.workspace("restored")
        destination = self.root / "restored-outputs"
        self.run(self.root, "evidence", "restore", ARCHIVE, "--destination", destination,
                 "--trust-store", self.trust_store)
        shutil.copytree(destination, workspace, dirs_exist_ok=True)
        self.scenario("  the artifact was restored from its evidence package", workspace, "build",
                      "evidence_matches", runs=0)
        changed = self.workspace("restored-changed", **{"src/message.txt": "payment v2\n"})
        shutil.copytree(destination, changed, dirs_exist_ok=True)
        self.scenario("  the same restored artifact, with another source: built again", changed, "build",
                      "input_modified", runs=1, exit_code=0)

    def measure(self, runs):
        """Wall-clock time of the build step, preparing its workspace included."""
        rounds = {"src/rounds.txt": "3000000\n"}
        command = ["python3", "-I", "build.py", "1.4"]

        def ordinary(name):
            subprocess.run(command, cwd=self.workspace(name, **rounds), env=self.environment, check=True)

        def reuse(name):
            workspace = self.supply(self.workspace(name, **rounds))
            expect(self.reuse_or_run(workspace, "build")[1] is None, "the step was not reused")

        def fallback(name):
            expect(self.reuse_or_run(self.workspace(name, **rounds), "build")[1] == 0, "the step did not run")

        print(f"\nMeasured on this machine: {platform.system()} {platform.machine()}, "
              f"Python {platform.python_version()}, {runs} runs each")
        print("Workload: 3,000,000 chained SHA-256 digests, one small artifact, local files")
        print(f"  {'':<34}{'median':>9}{'min':>9}{'max':>9}  (seconds)")
        for label, action in (("ordinary: run the command", ordinary),
                              ("reuse: stage, check, skip", reuse),
                              ("fallback: check, run, receipt", fallback)):
            durations = []
            for number in range(runs):
                started = time.monotonic()
                action(f"measure-{action.__name__}-{number}")
                durations.append(time.monotonic() - started)
            print(f"  {label:<34}{statistics.median(durations):>9.3f}{min(durations):>9.3f}{max(durations):>9.3f}")
        print("Not measured: starting a runner, and downloading the receipts and the artifact.")


def positive(text):
    value = int(text)
    if value < 1:
        raise argparse.ArgumentTypeError("at least 1")
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("attest", nargs="?", default="attest",
                        help="attest binary (default: the one on PATH)")
    parser.add_argument("--measure", type=positive, metavar="RUNS",
                        help="time a longer build instead of showing the scenarios")
    arguments = parser.parse_args()
    attest = shutil.which(arguments.attest)
    if attest is None:
        parser.error(f"no executable attest at '{arguments.attest}'; build it with `cargo build --locked`")

    with tempfile.TemporaryDirectory(prefix="attest-reuse-demo-") as temporary:
        demo = Demo(Path(attest).resolve(), Path(temporary).resolve())
        if arguments.measure:
            demo.produce(**{"src/rounds.txt": "3000000\n"})
            demo.measure(arguments.measure)
            return
        print("Developer: run build and test once, sign both receipts\n")
        demo.produce()
        demo.scenarios()
    print("\nEvery decision and execution count is as documented.")


if __name__ == "__main__":
    try:
        main()
    except (DemoFailure, subprocess.SubprocessError) as failure:
        sys.exit(f"demo failed: {failure}")
