# Support, maintenance and performance

What the project commits to keep running, for how long, and at what cost.
Written for issue #37. The kinds of version and the readability promise come
from `docs/specifications/compatibility-policy.md`; this document does not
restate them and does not contradict them.

## 1. Support matrix

| OS | Architecture | Prebuilt binary | Source build | Exercised in CI |
| --- | --- | --- | --- | --- |
| Linux | x86_64 | yes | supported | full test suite (`gates`), release gate, self-attestation |
| Linux | aarch64 | yes | supported | full test suite (`gates`), release gate |
| macOS | x86_64 | yes | supported | full test suite (`gates`), release gate, self-attestation |
| macOS | aarch64 | yes | supported | full test suite (`gates`), release gate |
| Windows | any | no | **not supported** | not exercised |
| Other Unix | any | no | best effort, no commitment | not exercised |

- **Prebuilt** means `release.yml` publishes a binary for it. The list in
  `ci.yml` and the list in `release.yml` are kept identical, so a binary that
  ships has run the suite on its own OS and architecture.
- **Supported source build** means the declared minimum Rust version
  (`rust-version` in `Cargo.toml`, currently 1.89) builds it, checked by the
  `msrv` job. Raising it is a minor release and is noted in the release notes.
- Windows is excluded on purpose: key files (mode 0600) and the connection
  directory (0700) rely on Unix permissions with no equivalent implemented.
  Adding Windows means writing that code first.
- External tools are separate requirements: Cosign 3 or later for workflow
  identity; a container runtime for capsules.

## 2. Maintenance policy

| | |
| --- | --- |
| Maintenance owner | `coopyrightdmin` |
| Security reports | `SECURITY.md`: acknowledgement within 5 working days, assessment within 15, advisory within 90 days |

### 2.1 Two different windows

A verifier release and the evidence it reads have different lifetimes.

| Question | Commitment |
| --- | --- |
| How long does a release receive fixes? | The **latest released minor version** of the current major line receives security and correctness fixes. Older minor versions do not; users upgrade within the line, which the compatibility policy makes safe. The previous major line receives security fixes for **six months** after the next major release. |
| How long can newer verifiers read older evidence? | **Indefinitely within a major line**, and across majors until retirement is announced. Every format version a published release wrote stays readable (compatibility policy section 2). Retiring the ability to read one is a major release announced one minor release ahead. |

A recipient archiving evidence for years relies on the second row, not the
first: an old receipt is verified by a current verifier, not by the release
that wrote it.

### 2.2 Notice and migration

- **Retiring a readable format:** announced in the release notes of the minor
  release before, with the final release that reads it named. The announcement
  names a way to keep the evidence verifiable (verify and keep the verdict,
  or keep a verifier release that reads it).
- **Ending support for a platform:** announced one minor release ahead in the
  release notes, with the last release that ships a binary for it. Source
  builds on it are then best effort.
- **Raising the minimum Rust version:** stated in the release notes of the
  release that does it.
- **Ending the previous major line:** six months after the next major release
  is published, announced in that release's notes.

### 2.3 Not promised

A release's fixes do not include backports of features, and security fixes to
an unsupported line are possible but not committed. No commitment is made on
response times beyond `SECURITY.md`.

## 3. Performance baselines

Measured by `tools/perf-baseline.py`, recorded in
`docs/performance/baseline.json`. Each workload is a signed, single-step
receipt whose declared input is generated from a fixed pattern.

| Workload | Content |
| --- | --- |
| `small-files-1k` | 1,000 files of 4 KiB |
| `small-files-20k` | 20,000 files of 1 KiB |
| `one-large-file-256mib` | one file of 256 MiB |

Recorded conditions: the tool version (`attest --version`), OS, architecture
and CPU model, and cache state. Every number is the **median of 5 runs**, taken
**warm**, after an unmeasured pass has put the files in the operating
system's page cache. Cold-cache numbers are not recorded; they measure the
disk, not the tool. Peak memory is the maximum resident size of the process.

Reference run, `attest 0.4.0`, Apple M4 Max (16 cores, macOS, arm64):

| Workload | `verify` | `verify --recompute` | Peak memory |
| --- | --- | --- | --- |
| `small-files-1k` | 6 ms | 24 ms | 10 MB |
| `small-files-20k` | 6 ms | 433 ms | 23 MB |
| `one-large-file-256mib` | 6 ms | 144 ms | 10 MB |

Reading it: checking a signature does not depend on the workspace. Recomputing
hashes is linear in the data and, for many small files, dominated by the
number of files. Memory stays flat for one large file, so the verifier streams
rather than loading content.

This is a laptop. Treat it as a reference for order of magnitude and for
relative change, not as a figure to expect on a CI runner.

### 3.1 Comparisons

`tools/perf-baseline.py --compare <baseline>` runs the same workloads and
fails when a result is worse than the baseline by more than:

- **time**: a factor of 2;
- **peak memory**: a factor of 1.5.

The comparison is enforced only when the baseline was recorded on the same OS
and architecture; otherwise it prints the figures and says it is not enforced.
The checked-in baseline comes from a developer machine, so **no CI job runs the
comparison yet**: runners differ from it by more than the tolerance, and a
check that fails for that reason would be noise. Wiring it needs a baseline
recorded on the runner class that will run it (same runner label, recorded by
the same script), kept beside this one. Until that exists, regressions are
caught only if the maintainer runs the script locally before a release.

Updating the baseline is a deliberate commit that explains the change in
workload, tool or hardware.
