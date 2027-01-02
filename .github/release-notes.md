# 1.1.0 — Clear Horizon

A build or test that a trusted machine already ran does not have to run again:
`attest check` decides offline whether its signed receipt still matches. The new
commands and options are opt-in. Existing verdicts, exit codes and formats do not
change, and CI jobs that do not enable reuse still run every step.

## Install

Download a signed Linux or macOS archive for x86-64 or arm64 below. The
installed command is `attest`. To build from crates.io once the crate is
available, use Rust 1.89 or later.

```console
cargo install continuum-attest --version __VERSION__ --locked
```

## Upgrade from 1.0.2

1.0.2 has no `upgrade` command: install this version by hand, once, as described
in [Upgrading attest](https://github.com/Alien6-Studio/continuum-attest/blob/v__VERSION__/docs/upgrade.md#from-102-or-earlier).
Wrapped receipts signed by 1.0.2 can be reused.

In CI, keep the version and SHA-256 pinned in the job. `attest upgrade` refuses
to replace the executable there.

## Reuse evidence

- `attest check` says, for each step you require, whether a trusted receipt
  proves it. It runs nothing and uses no network.
  [Contract](https://github.com/Alien6-Studio/continuum-attest/blob/v__VERSION__/docs/specifications/attest-check-v1.md).
- `attest step run` runs a step exactly as that file defines it, and
  `attest step show` prints the definition.
- `attest evidence restore` writes the verified outputs of a package to a new
  directory. A refused package writes nothing.
- `attest diff` shows what changed between two receipts, or since one. With
  `run --wrap --input-manifest`, it can name the changed input files.

## Continuous integration

- The GitHub action and the GitLab component accept `reuse`: `off` by default,
  `observe` to report decisions while running every step, and `enforce` to skip a
  proven step. Requirements and trusted keys must come from outside the checkout.
  [Guide](https://github.com/Alien6-Studio/continuum-attest/blob/v__VERSION__/docs/ci-adoption.md#reuse-a-step-that-is-already-proven).
- `evidence-mode: receipt-only` publishes the signed receipt of a step without
  outputs, such as a test.
- Build production releases again, in an environment you control: a receipt does
  not show that the machine that produced it was honest.

## Diagnose and update

- `attest doctor` explains what would leave evidence incomplete, unsigned or
  impossible to reuse, before the build. It is read-only and offline.
- `attest upgrade` installs a newer release after Cosign has verified who signed
  it. `attest upgrade --check` only reports whether one exists.

## Example

- [Evidence reuse](https://github.com/Alien6-Studio/continuum-attest/blob/v__VERSION__/examples/evidence-reuse/README.md):
  a build and a test are reused in a second workspace, then run again when
  something changes.

## Verify the download

For Linux x86-64, download the archive and its companion `.sha256` file.

```console
shasum -a 256 -c attest-v__VERSION__-linux-x86_64.tar.gz.sha256
gh attestation verify attest-v__VERSION__-linux-x86_64.tar.gz --repo Alien6-Studio/continuum-attest --signer-workflow Alien6-Studio/continuum-attest/.github/workflows/release.yml --source-ref refs/tags/v__VERSION__
```

Signed, timestamped receipts accompany the artifacts. Apache-2.0.
