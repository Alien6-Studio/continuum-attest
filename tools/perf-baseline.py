#!/usr/bin/env python3
"""Measure verification cost on workloads of known size.

Each workload is a throwaway workspace with one signed step whose declared
input is generated here from a fixed seed. The tool records elapsed time and
peak resident memory of `attest verify`, with and without --recompute, and
either writes a baseline or compares against one.

    perf-baseline.py --attest target/release/attest --write docs/performance/baseline.json
    perf-baseline.py --attest target/release/attest --compare docs/performance/baseline.json

Nothing is downloaded and nothing leaves the temporary directory.
"""
import argparse
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

WORKLOADS = {
    "small-files-1k": {"files": 1_000, "bytes": 4 * 1024},
    "small-files-20k": {"files": 20_000, "bytes": 1024},
    "one-large-file-256mib": {"files": 1, "bytes": 256 * 1024 * 1024},
}
REPEATS = 5
CHUNK = 1024 * 1024


def run(cmd, cwd, env):
    return subprocess.run([str(c) for c in cmd], cwd=cwd, env=env, check=True,
                          capture_output=True, text=True, timeout=900)


def generate(root, files, size):
    data = root / "data"
    data.mkdir()
    block = bytes((i * 31 + 7) % 251 for i in range(CHUNK))
    for n in range(files):
        with open(data / f"f{n:06}.bin", "wb") as f:
            left = size
            while left > 0:
                f.write(block[: min(left, CHUNK)])
                left -= CHUNK
    (root / "attest.yaml").write_text(
        'version: "0.1"\nname: perf\nsteps:\n  build:\n'
        '    run: "echo done > out.txt"\n    inputs: ["data"]\n    outputs: ["out.txt"]\n')


def measure(cmd, cwd, env):
    """Elapsed seconds and peak resident bytes of one child, via wait4."""
    start = time.monotonic()
    proc = subprocess.Popen([str(c) for c in cmd], cwd=cwd, env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    _, status, usage = os.wait4(proc.pid, 0)
    elapsed = time.monotonic() - start
    if os.waitstatus_to_exitcode(status) != 0:
        sys.exit(f"command failed: {' '.join(map(str, cmd))}")
    # ru_maxrss is bytes on macOS and kilobytes on Linux.
    peak = usage.ru_maxrss if sys.platform == "darwin" else usage.ru_maxrss * 1024
    return elapsed, peak


def median(values):
    ordered = sorted(values)
    return ordered[len(ordered) // 2]


def environment(attest):
    version = run([attest, "--version"], None, None).stdout.strip()
    cpu = platform.processor() or platform.machine()
    if sys.platform == "darwin":
        cpu = run(["sysctl", "-n", "machdep.cpu.brand_string"], None, None).stdout.strip()
    elif Path("/proc/cpuinfo").exists():
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                cpu = line.split(":", 1)[1].strip()
                break
    return {"tool": version, "os": platform.system(), "arch": platform.machine(),
            "cpu": cpu, "cpus": os.cpu_count(), "repeats": REPEATS}


def measure_all(attest):
    results = {}
    for name, w in WORKLOADS.items():
        with tempfile.TemporaryDirectory(prefix="attest-perf-") as tmp:
            root = Path(tmp)
            env = {**os.environ, "HOME": str(root / "home"), "NO_COLOR": "1"}
            (root / "home").mkdir()
            generate(root, w["files"], w["bytes"])
            run([attest, "init"], root, env)
            run([attest, "keys", "generate", "--name", "perf"], root, env)
            run([attest, "run", "--sign"], root, env)
            receipt = next((root / ".attest" / "receipts").glob("*.yaml"))
            # One unmeasured pass so the files are in the page cache: the
            # recorded condition is "warm", and the number says so.
            run([attest, "verify", receipt, "--recompute"], root, env)
            for label, extra in (("verify", []), ("verify-recompute", ["--recompute"])):
                samples = [measure([attest, "verify", receipt, *extra], root, env)
                           for _ in range(REPEATS)]
                results[f"{name}/{label}"] = {
                    "seconds": round(median(s[0] for s in samples), 4),
                    "peak_bytes": max(s[1] for s in samples),
                    "files": w["files"], "bytes_per_file": w["bytes"],
                    "cache": "warm"}
    return results


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--attest", required=True)
    group = ap.add_mutually_exclusive_group(required=True)
    group.add_argument("--write")
    group.add_argument("--compare")
    ap.add_argument("--time-tolerance", type=float, default=2.0,
                    help="fail when seconds exceed baseline times this factor")
    ap.add_argument("--memory-tolerance", type=float, default=1.5,
                    help="fail when peak memory exceeds baseline times this factor")
    args = ap.parse_args()
    attest = str(Path(args.attest).resolve())

    report = {"environment": environment(attest), "results": measure_all(attest)}
    if args.write:
        Path(args.write).parent.mkdir(parents=True, exist_ok=True)
        Path(args.write).write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
        print(f"wrote {args.write}")
        return

    base = json.loads(Path(args.compare).read_text())
    env_now, env_then = report["environment"], base["environment"]
    comparable = (env_now["os"], env_now["arch"]) == (env_then["os"], env_then["arch"])
    failed = False
    for key, now in report["results"].items():
        then = base["results"].get(key)
        if then is None:
            print(f"{key}: no baseline")
            continue
        t_ratio = now["seconds"] / then["seconds"] if then["seconds"] else 1.0
        m_ratio = now["peak_bytes"] / then["peak_bytes"]
        bad = t_ratio > args.time_tolerance or m_ratio > args.memory_tolerance
        print(f"{key}: {now['seconds']}s ({t_ratio:.2f}x) "
              f"{now['peak_bytes'] // (1024 * 1024)} MiB ({m_ratio:.2f}x)"
              + (" EXCEEDS" if bad else ""))
        failed |= bad
    if not comparable:
        print(f"baseline is {env_then['os']}/{env_then['arch']}, this is "
              f"{env_now['os']}/{env_now['arch']}: not comparable, not enforced")
        return
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
