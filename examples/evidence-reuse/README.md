# Reusing a step that is already proven

A developer builds and tests `payment-service` and signs both receipts. In
another workspace, which starts with nothing but the sources, each step is
skipped when those receipts prove it, and runs once when they do not.

You need Linux or macOS, Python 3 (standard library only) and `attest` 1.1 or
newer. From the repository root, after `cargo build --locked`:

```sh
python3 examples/evidence-reuse/demo.py target/debug/attest
```

With an installed `attest`, omit the argument. The script works offline in a
temporary directory, with keys made for the run, and removes everything at the
end.

## Expected results

| Situation | Decision | Step runs |
|---|---|---:|
| Test without outputs, same inputs, trusted receipt | proven | 0 |
| Build receipt, artifact absent | `output_missing` | 1 |
| Same build, artifact supplied separately or restored from its package | proven, its bytes are verified | 0 |
| An input, the environment descriptor or an argument changed | `input_modified`, `command_mismatch` | 1 |
| Artifact altered | `output_modified` | 1 |
| Signing key not allowed for the step | `key_not_allowed` | 1 |
| Invalid requirements, or unreadable trust store | operational error | 0 |

The steps count their own executions in a file outside every workspace; Attest
has no part in that count. The script compares each decision, reason, count and
exit code with the table and exits non-zero if one differs. It also checks that
a reused step leaves no new receipt: its proof is the original one, whose digest
is displayed.

## Who supplies what

| Directory | Supplied by | Why |
|---|---|---|
| The workspace | The change under review | It is what the decision is about. |
| `policy/` | Whoever owns the pipeline | Requirements and trusted keys. A change able to edit them could approve itself. |
| `receipts/` | Anyone | Receipts are signed: an altered or foreign one is not accepted. |

In CI, `policy/` comes from a protected source and the
[GitHub action or GitLab component](../../docs/ci-adoption.md#reuse-a-step-that-is-already-proven)
makes the same decision with `reuse: enforce`. Start with `reuse: observe`,
which decides but still runs the step. To restore an artifact yourself, run
`attest evidence restore` before the check: restoring proves nothing about the
current sources, the check does.

`toolchain.txt` stands for what the receipt would not see otherwise. A tool,
variable or service that no declared input describes can change without Attest
noticing. Declare a lock file, an image digest or a generated descriptor.

## Measure it

```sh
cargo build --release --locked
python3 examples/evidence-reuse/demo.py target/release/attest --measure 10
```

One run on an Apple M4 Max (macOS 27.2, arm64, Python 3.15), ten executions of
each path. The workload is 3,000,000 chained SHA-256 digests producing one small
file. Wall-clock seconds, including the creation of the workspace:

| Path | Median | Min | Max |
|---|---:|---:|---:|
| Ordinary: run the command | 0.841 | 0.799 | 0.928 |
| Reuse: stage the artifact, check, skip | 0.006 | 0.005 | 0.006 |
| Fallback: check, run, write a receipt | 0.854 | 0.835 | 0.944 |

These numbers describe this workload on this machine, not your pipeline. Files
are local and tiny. Starting a runner and downloading receipts and artifacts are
not measured, and large inputs take longer to hash. A short step can cost less
than its check. Measure your own with `reuse: observe`.

## Limits

- Everything runs on one machine, under one account, with unprotected keys that
  exist only for the run.
- A proven step means that an allowed key signed a successful execution with
  these inputs, this command and these outputs. It does not show that the
  machine that ran it was honest.
- Build production releases again, in an environment you control.
