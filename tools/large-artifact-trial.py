#!/usr/bin/env python3
"""Try every offline route on artifacts around and above the size limits.

    large-artifact-trial.py --attest target/release/attest [--json result.json]

Each case builds deterministic files in a throwaway supplier workspace, signs
the receipt, hands over only the evidence and the files, deletes the supplier,
then verifies from a separate recipient directory with its own trust store.
The exit code and the reason of every command are checked against what
docs/large-artifacts.md states, so the note cannot drift from the tool.

Run it by hand: it needs about 2 GiB of temporary space and is not part of CI.
Nothing is downloaded and nothing leaves the temporary directory.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import time

MIB = 1024 * 1024
FREE_SPACE_NEEDED = 4 * 1024 * MIB
EVIDENCE = "release.attest.tar.zst"
STATEMENT = "release.intoto.json"
CAUSAL = "causal.attest.tar.zst"
SUMS = "dist/SHA256SUMS"
TRUST = ".attest/trust"
SOURCE = "version.txt"
ARTIFACT = "a.bin"
VERIFY_ARTIFACTS = "evidence verify --artifact-root"
OVER_THE_LIMIT = "artifact is 67108864"


def write_payload(path, size, kind):
    """`random` does not compress, `repeated` does; both are the same every run."""
    path.parent.mkdir(parents=True, exist_ok=True)
    repeated = bytes((i * 31 + 7) % 251 for i in range(MIB))
    with path.open("wb") as out:
        for index in range((size + MIB - 1) // MIB):
            block = repeated if kind == "repeated" else hashlib.shake_128(
                f"{path.name}:{index}".encode()).digest(MIB)
            out.write(block[:min(MIB, size - index * MIB)])


def sha256(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def build(kind, sums, specs):
    """The attested build itself: this script, run by `attest run --wrap`."""
    paths = []
    for spec in specs:
        name, size = spec.split("=")
        paths.append(Path("dist") / name)
        write_payload(paths[-1], int(size), kind)
    if sums:
        Path(SUMS).write_text("".join(f"{sha256(p)}  {p}\n" for p in paths))


class Trial:
    def __init__(self, attest, root, case, repeats, rows):
        self.attest, self.case, self.repeats, self.rows = attest, case, repeats, rows
        self.supplier, self.recipient, home, self.logs = (
            root / name for name in ("supplier", "recipient", "home", "logs"))
        for directory in (self.supplier, self.recipient, home, self.logs):
            directory.mkdir()
        self.delivery = self.recipient / "delivery"
        self.delivery.mkdir()
        # ATTEST_KEYS_DIR would send the throwaway key to the caller's store.
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("ATTEST_")}
        self.env.update(HOME=str(home), NO_COLOR="1")

    def execute(self, cwd, command):
        """Exit code, output, elapsed seconds and peak resident bytes."""
        with (self.logs / "out").open("w+") as log:
            start = time.monotonic()
            child = subprocess.Popen([str(c) for c in command], cwd=cwd, env=self.env,
                                     stdout=log, stderr=subprocess.STDOUT)
            _, status, usage = os.wait4(child.pid, 0)
            elapsed = time.monotonic() - start
            child.returncode = os.waitstatus_to_exitcode(status)
            log.seek(0)
            # ru_maxrss is bytes on macOS and kilobytes on Linux.
            peak = usage.ru_maxrss * (1 if sys.platform == "darwin" else 1024)
            return child.returncode, log.read().strip(), elapsed, peak

    def quiet(self, cwd, *arguments):
        code, output, _, _ = self.execute(cwd, [self.attest, *arguments])
        if code != 0:
            sys.exit(f"{self.case}: attest {arguments[0]} exited {code}\n{output}")
        return output

    def step(self, label, cwd, command, expected, reason=None, evidence=None):
        """Run a command, hold it to its expected outcome, and record it."""
        samples = [self.execute(cwd, command) for _ in range(self.repeats)]
        code, output, _, _ = samples[-1]
        if code != expected or (reason and reason not in output):
            sys.exit(f"{self.case} / {label}: exit {code}, expected {expected} "
                     f"with {reason!r}\n{output}")
        size = evidence.stat().st_size if evidence and evidence.exists() else None
        row = {"case": self.case, "step": label, "exit": code, "reason": reason,
               "seconds": round(sorted(s[2] for s in samples)[len(samples) // 2], 3),
               "peak_bytes": max(s[3] for s in samples), "evidence_bytes": size}
        self.rows.append(row)
        print(f"{self.case:<36} {label:<34} exit {code}  {row['seconds']:>7.3f} s  "
              f"{row['peak_bytes'] / MIB:>6.0f} MiB  "
              f"{'' if size is None else f'{size / MIB:.2f} MiB evidence'}"
              f"{'  ' + reason if code and reason else ''}", flush=True)

    def produce(self, files, kind="repeated", sums=False, name="build"):
        """Build and sign. `sums` attests a digest list instead of the files."""
        (self.supplier / SOURCE).write_text("1\n")
        self.files = [f"dist/{n}" for n in files]
        outputs = [SUMS] if sums else self.files
        command = [sys.executable, Path(__file__).resolve(), "--build", kind,
                   *(["--sums"] if sums else []), *(f"{n}={s}" for n, s in files.items())]
        self.quiet(self.supplier, "run", "--wrap", "--name", name, "--input", SOURCE,
                   *(a for o in outputs for a in ("--output", o)),
                   "--report", "build.json", "--", *command)
        self.receipt = json.loads((self.supplier / "build.json").read_text())["receipt"]
        self.key = self.quiet(self.supplier, "keys", "generate", "--name", "trial")
        self.quiet(self.supplier, "sign", self.receipt, "--key", self.key)

    def pack(self, expected=0, reason=None):
        self.step("evidence pack", self.supplier,
                  [self.attest, "evidence", "pack", self.receipt, "--output", EVIDENCE],
                  expected, reason, self.supplier / EVIDENCE)

    def export(self, expected=0, reason=None):
        self.step("export in-toto", self.supplier,
                  [self.attest, "export", "--receipt", self.receipt, "--format", "in-toto",
                   "--key", self.key, "--output", STATEMENT],
                  expected, reason, self.supplier / STATEMENT)

    def hand_over(self, *evidence, extra=()):
        """Move evidence and files to the recipient, then lose the supplier."""
        self.quiet(self.supplier, "keys", "export", self.key, "--output", "trial.pub")
        self.quiet(self.recipient, "keys", "import", self.supplier / "trial.pub",
                   "--name", "approved")
        for name in evidence:
            shutil.move(self.supplier / name, self.recipient / Path(name).name)
        for name in (*self.files, *extra):
            (self.delivery / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.move(self.supplier / name, self.delivery / name)
        shutil.rmtree(self.supplier)

    def alter(self):
        """Flip one byte in the middle, keeping the size."""
        with (self.delivery / self.files[0]).open("r+b") as target:
            target.seek(target.seek(0, os.SEEK_END) // 2)
            byte = target.read(1)
            target.seek(-1, os.SEEK_CUR)
            target.write(bytes([byte[0] ^ 1]))

    def remove(self):
        (self.delivery / self.files[0]).unlink()

    def recipient_step(self, label, command, expected=0, reason=None):
        self.step(label, self.recipient, command, expected, reason)

    def evidence_command(self, separate):
        return [self.attest, "evidence", "verify", EVIDENCE, "--trust-store", TRUST,
                *(["--artifact-root", "delivery"] if separate else [])]

    def import_command(self):
        return [self.attest, "import", STATEMENT, "--format", "in-toto",
                "--trust-store", TRUST, "--artifact-root", "delivery"]

    def refusals(self, label, command, altered, missing):
        self.alter()
        self.recipient_step(f"{label}, altered file", command, 1, altered)
        self.remove()
        self.recipient_step(f"{label}, missing file", command, 1, missing)


def evidence_accepted(trial, files, kind):
    trial.produce(files, kind)
    trial.pack()
    trial.hand_over(EVIDENCE)
    trial.recipient_step("evidence verify", trial.evidence_command(False))
    trial.recipient_step(VERIFY_ARTIFACTS, trial.evidence_command(True))
    trial.refusals("--artifact-root", trial.evidence_command(True),
                   "artifact digest mismatch", "cannot read artifact")
    trial.recipient_step("evidence verify, file missing", trial.evidence_command(False))


def evidence_refused(trial, files, kind, reason):
    trial.produce(files, kind)
    trial.pack(2, reason)


def delivered_file_grew(trial):
    """The embedded copy fits; the delivered file does not."""
    trial.produce({ARTIFACT: MIB})
    trial.pack()
    trial.hand_over(EVIDENCE)
    write_payload(trial.delivery / "dist" / ARTIFACT, 64 * MIB + 1, "repeated")
    trial.recipient_step(VERIFY_ARTIFACTS, trial.evidence_command(True),
                         1, OVER_THE_LIMIT)


def intoto_accepted(trial, files, kind):
    trial.produce(files, kind)
    trial.export()
    trial.hand_over(STATEMENT)
    trial.recipient_step("import --artifact-root", trial.import_command())
    trial.refusals("import", trial.import_command(),
                   "differs from original receipt", "cannot read artifact")


def intoto_refused(trial, files, kind, reason):
    trial.produce(files, kind)
    trial.export(2, reason)


def causal_archive(trial, files, kind):
    trial.produce(files, kind)
    trial.step("causal export", trial.supplier,
               [trial.attest, "causal", "export", "--receipt", trial.receipt,
                "--output", CAUSAL], 0, None, trial.supplier / CAUSAL)
    trial.hand_over(CAUSAL)
    command = [trial.attest, "verify", "--archive", CAUSAL, "--trust-store", TRUST,
               "--require", "signature,success"]
    trial.recipient_step("verify --archive", command)
    trial.alter()
    # Not a defect: this archive never claims to cover the delivered file.
    trial.recipient_step("verify --archive, altered file", command)


def recompute(trial, files, kind):
    trial.produce(files, kind)
    trial.hand_over(trial.receipt, extra=[SOURCE])
    command = [trial.attest, "verify", Path(trial.receipt).name, "--trust-store", TRUST,
               "--recompute", "--workspace", "delivery",
               "--require", "signature,success,recompute"]
    trial.recipient_step("verify --recompute", command)
    trial.refusals("--recompute", command, "output hash mismatch", "dist/")
    write_payload(trial.delivery / trial.files[0], files[ARTIFACT], kind)
    trial.recipient_step("--recompute, file restored", command)
    (trial.delivery / SOURCE).unlink()
    trial.recipient_step("--recompute, source missing", command, 1, SOURCE)


def delivery_receipt(trial, files, kind):
    """A second receipt that declares only the file, so no source travels."""
    trial.produce(files, kind)
    trial.quiet(trial.supplier, "run", "--wrap", "--name", "deliver", "--output",
                trial.files[0], "--report", "deliver.json", "--", "true")
    trial.receipt = json.loads((trial.supplier / "deliver.json").read_text())["receipt"]
    trial.quiet(trial.supplier, "sign", trial.receipt, "--key", trial.key)
    trial.hand_over(trial.receipt)
    command = [trial.attest, "verify", Path(trial.receipt).name, "--trust-store", TRUST,
               "--recompute", "--workspace", "delivery",
               "--require", "signature,success,recompute"]
    trial.recipient_step("verify --recompute", command)
    trial.refusals("--recompute", command, "output hash mismatch", "dist/")


def digest_list(trial, files, kind):
    """The supported route: the evidence covers the list, the list the files."""
    trial.produce(files, kind, sums=True)
    trial.pack()
    trial.hand_over(EVIDENCE, extra=[SUMS])
    trial.recipient_step(VERIFY_ARTIFACTS, trial.evidence_command(True))
    check = [*(["sha256sum"] if shutil.which("sha256sum") else ["shasum", "-a", "256"]),
             "-c", SUMS]
    trial.step("sha256sum -c", trial.delivery, check, 0)
    trial.alter()
    # Both halves are needed: the evidence alone still passes here.
    trial.recipient_step("evidence verify, altered file", trial.evidence_command(True))
    trial.step("sha256sum -c, altered file", trial.delivery, check, 1, "FAILED")
    # An attacker who also rewrites the list is stopped by the evidence.
    target = trial.delivery / SUMS
    target.write_text("".join(f"{sha256(trial.delivery / f)}  {f}\n" for f in trial.files))
    trial.step("sha256sum -c, rewritten list", trial.delivery, check, 0)
    trial.recipient_step("evidence verify, rewritten list", trial.evidence_command(True),
                         1, "artifact digest mismatch")
    trial.remove()
    trial.step("sha256sum -c, missing file", trial.delivery, check, 1, "No such file")


def cases(large):
    one = lambda size: {ARTIFACT: size}
    many = lambda count, size: {f"{n}.bin": size for n in range(count)}
    return [
        ("evidence, 64 MiB repeated", evidence_accepted, one(64 * MIB), "repeated"),
        ("evidence, 63 MiB random", evidence_accepted, one(63 * MIB), "random"),
        ("evidence, 64 MiB random", evidence_refused, one(64 * MIB), "random",
         "resource limit (compressed)"),
        ("evidence, 64 MiB + 1 byte", evidence_refused, one(64 * MIB + 1), "repeated",
         OVER_THE_LIMIT),
        ("evidence, 4 x 63 MiB repeated", evidence_accepted, many(4, 63 * MIB), "repeated"),
        ("evidence, 4 x 64 MiB repeated", evidence_refused, many(4, 64 * MIB), "repeated",
         "evidence payload exceeds 256 MiB"),
        ("evidence, delivered file too large", delivered_file_grew),
        ("in-toto, 64 MiB random", intoto_accepted, one(64 * MIB), "random"),
        ("in-toto, 5 x 60 MiB random", intoto_accepted, many(5, 60 * MIB), "random"),
        ("in-toto, 64 MiB + 1 byte", intoto_refused, one(64 * MIB + 1), "random",
         OVER_THE_LIMIT),
        (f"causal archive, {large} MiB", causal_archive, one(large * MIB), "random"),
        (f"recompute, {large} MiB", recompute, one(large * MIB), "random"),
        (f"delivery receipt, {large} MiB", delivery_receipt, one(large * MIB), "random"),
        (f"digest list, {large} MiB", digest_list, one(large * MIB), "random"),
    ]


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--attest", help="attest binary to try")
    parser.add_argument("--json", help="also write the measurements to this file")
    parser.add_argument("--large-mib", type=int, default=300,
                        help="size of the file above every limit (default: 300)")
    parser.add_argument("--repeats", type=int, default=3,
                        help="runs per command; the median time is kept (default: 3)")
    parser.add_argument("--build", choices=["repeated", "random"], help=argparse.SUPPRESS)
    parser.add_argument("--sums", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("specs", nargs="*", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.build:
        return build(args.build, args.sums, args.specs)
    attest = shutil.which(args.attest or "attest")
    if attest is None:
        parser.error("no executable attest; build it and pass --attest")
    if args.large_mib <= 256 or args.repeats < 1:
        parser.error("--large-mib must exceed 256 and --repeats must be at least 1")
    if shutil.disk_usage(tempfile.gettempdir()).free < FREE_SPACE_NEEDED:
        parser.error("less than 4 GiB free in the temporary directory")
    attest = Path(attest).resolve()

    rows = []
    for name, route, *parameters in cases(args.large_mib):
        with tempfile.TemporaryDirectory(prefix="attest-large-") as temporary:
            trial = Trial(attest, Path(temporary).resolve(), name, args.repeats, rows)
            route(trial, *parameters)
    version = subprocess.run([attest, "--version"], capture_output=True, text=True,
                             check=True).stdout.strip()
    if args.json:
        report = {"tool": version, "os": platform.system(), "arch": platform.machine(),
                  "repeats": args.repeats, "results": rows}
        Path(args.json).write_text(json.dumps(report, indent=2) + "\n")
    print(f"{version}: {len(rows)} commands behaved as documented")


if __name__ == "__main__":
    main()
