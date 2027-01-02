#!/usr/bin/env python3
"""A supplier delivers payment-service; the recipient checks it with attest.

Usage: python3 examples/supplier-delivery/demo.py [path/to/attest]

Everything happens in a temporary directory that is removed at the end. The
signing key is created for this run only and protects nothing.
"""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

ARCHIVE = "release.attest.tar.zst"
ARTIFACT = "dist/payment-service"
SOURCE = "src/payment-service.in"
BUILD = f"mkdir -p dist && sed 's/@VERSION@/1.4.2/' {SOURCE} > {ARTIFACT}"
TRUST_STORE = ".attest/trust"


class DemoFailure(Exception):
    """Something did not behave as documented; the demonstration proves nothing."""


def expect(condition, message, evidence=""):
    # Not `assert`: `python3 -O` would remove the checks and still say success.
    if not condition:
        raise DemoFailure(f"{message}\n{evidence}".rstrip())


def files_in(directory):
    return {str(path.relative_to(directory)) for path in directory.rglob("*") if path.is_file()}


class Demo:
    def __init__(self, attest, root):
        self.attest = attest
        self.supplier, self.trust_channel, self.recipient, home = (
            root / name for name in ("supplier", "trust-channel", "recipient", "home"))
        for directory in (self.supplier, self.trust_channel, self.recipient, home):
            directory.mkdir()
        # ATTEST_KEYS_DIR would send the demo key to the caller's own key store.
        self.environment = {name: value for name, value in os.environ.items()
                            if not name.startswith("ATTEST_")}
        self.environment["HOME"] = str(home)

    def run(self, workspace, *arguments, expected=0):
        result = subprocess.run([str(self.attest), *map(str, arguments)], cwd=workspace,
                                env=self.environment, capture_output=True, text=True, timeout=60)
        expect(result.returncode == expected,
               f"attest {arguments[0]} exited {result.returncode}, expected {expected}",
               result.stdout + result.stderr)
        return result.stdout.strip()

    def produce(self):
        """Build, sign, pack. Returns the key id the supplier announces."""
        source = self.supplier / SOURCE
        source.parent.mkdir()
        source.write_text("#!/bin/sh\necho 'payment-service @VERSION@'\n")
        self.run(self.supplier, "run", "--wrap", "--name", "payment-service", "--input", SOURCE,
                 "--output", ARTIFACT, "--report", "build.json", "--", "sh", "-c", BUILD)
        report = json.loads((self.supplier / "build.json").read_text())
        expect(report["build_exit_code"] == 0 and report["evidence_status"] == "produced",
               "the build did not produce a receipt", report)
        # The report names the receipt of this execution. A glob over
        # .attest/receipts could pick up another one.
        receipt = report["receipt"]
        # Generated after the build has exited, so the build never sees the key.
        key_id = self.run(self.supplier, "keys", "generate", "--name", "demo-supplier")
        self.run(self.supplier, "sign", receipt, "--key", key_id)
        self.run(self.supplier, "evidence", "pack", receipt, "--output", ARCHIVE)
        self.run(self.supplier, "keys", "export", key_id,
                 "--output", self.trust_channel / "supplier.pub")
        return key_id

    def deliver(self):
        """Hand over the archive and the separate file, then lose the supplier."""
        delivered = self.recipient / "delivery" / ARTIFACT
        delivered.parent.mkdir(parents=True)
        shutil.copyfile(self.supplier / ARCHIVE, self.recipient / ARCHIVE)
        shutil.copyfile(self.supplier / ARTIFACT, delivered)
        shutil.rmtree(self.supplier)

    def approve(self, announced_key_id):
        """The recipient's own trust decision, taken before looking at the delivery."""
        imported = self.run(self.recipient, "keys", "import", self.trust_channel / "supplier.pub",
                            "--name", "approved-supplier")
        expect(imported == announced_key_id, "the imported key is not the announced one", imported)
        expected = {ARCHIVE, f"delivery/{ARTIFACT}", f"{TRUST_STORE}/trust.toml",
                    f"{TRUST_STORE}/{announced_key_id}.pub"}
        present = files_in(self.recipient)
        expect(present == expected, "the recipient holds unexpected files", sorted(present))

    def verify(self, archive, artifact_root=None, expected=0):
        arguments = ["evidence", "verify", archive, "--trust-store", TRUST_STORE]
        if artifact_root:
            arguments += ["--artifact-root", artifact_root]
        arguments += ["--format", "json"]
        if artifact_root:
            print("  $ attest " + " ".join(arguments))
        return json.loads(self.run(self.recipient, *arguments, expected=expected))

    def accept_intact_delivery(self):
        verdict = self.verify(ARCHIVE, "delivery")
        checks = by_name(verdict)
        expect(verdict["verdict"] == "pass" and verdict["policy"]["unmet"] == []
               and {"signature", "success", "artifacts"} <= set(verdict["policy"]["required"])
               and verdict["execution"]["outcome"] == "success"
               and checks["signature"]["status"] == checks["artifacts"]["status"] == "pass",
               "the intact delivery was not accepted", verdict)
        show("0 pass", checks)
        return verdict["signed_by"]

    def refuse_altered_file(self, signer):
        shutil.copytree(self.recipient / "delivery", self.recipient / "delivery-altered")
        with (self.recipient / "delivery-altered" / ARTIFACT).open("a") as altered:
            altered.write("echo 'not what the supplier built'\n")
        verdict = self.verify(ARCHIVE, "delivery-altered", expected=1)
        checks = by_name(verdict)
        # The signature must still pass: a refusal for any other reason would
        # say nothing about the delivered file.
        unmet = [entry["requirement"] for entry in verdict["policy"]["unmet"]]
        expect(verdict["verdict"] == "fail" and unmet == ["artifacts"]
               and [name for name in checks if checks[name]["status"] == "fail"] == ["artifacts"]
               and ARTIFACT in checks["artifacts"]["detail"]
               and checks["signature"]["status"] == "pass" and verdict["signed_by"] == signer,
               "the altered file was not refused for its content", verdict)
        # Same archive without the separate file: still valid, so the altered
        # copy is the only cause of the refusal above.
        expect(self.verify(ARCHIVE)["verdict"] == "pass", "the archive itself no longer verifies")
        show("1 fail", checks)

    def report_missing_archive(self):
        absent = "absent.attest.tar.zst"
        failure = self.verify(absent, "delivery", expected=2)
        expect(failure["verdict"] == "error" and failure["error"] == "operational"
               and failure["subject"] == absent and "cannot read archive" in failure["detail"]
               and "checks" not in failure,
               "the missing archive was not reported as an operational error", failure)
        print(f"  exit 2 error: {failure['detail']}\n")


def by_name(verdict):
    return {check["name"]: check for check in verdict["checks"]}


def show(outcome, checks):
    print(f"  exit {outcome}")
    for name in ("signature", "artifacts"):
        print(f"    {name:<10} {checks[name]['status']}: {checks[name]['detail']}")
    print()


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("attest", nargs="?", default="attest",
                        help="attest binary (default: the one on PATH)")
    requested = parser.parse_args().attest
    attest = shutil.which(requested)
    if attest is None:
        parser.error(f"no executable attest at '{requested}'; build it with `cargo build --locked`")

    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="attest-supplier-demo-") as temporary:
        demo = Demo(Path(attest).resolve(), Path(temporary).resolve())
        print("Supplier: build payment-service, sign its receipt, pack the evidence")
        key_id = demo.produce()
        demo.deliver()
        print(f"Recipient: approve key {key_id}, received outside the delivery\n")
        demo.approve(key_id)
        print("1. Intact delivery: accepted")
        signer = demo.accept_intact_delivery()
        print("2. Delivered file altered, same signed evidence: refused")
        demo.refuse_altered_file(signer)
        print("3. Archive missing: nothing was verified, neither accepted nor refused")
        demo.report_missing_archive()
    print(f"All three outcomes are as documented ({time.monotonic() - started:.1f} s).")


if __name__ == "__main__":
    try:
        main()
    except (DemoFailure, subprocess.TimeoutExpired) as failure:
        sys.exit(f"demo failed: {failure}")
