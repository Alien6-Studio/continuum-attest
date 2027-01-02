# Continuum Attest

**Run a build. Get a signed receipt. Let anyone check it.**

[![crates.io](https://img.shields.io/crates/v/continuum-attest.svg)](https://crates.io/crates/continuum-attest)
[![CI](https://github.com/Alien6-Studio/continuum-attest/actions/workflows/ci.yml/badge.svg)](https://github.com/Alien6-Studio/continuum-attest/actions/workflows/ci.yml)
[![MSRV](https://img.shields.io/crates/msrv/continuum-attest.svg)](Cargo.toml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

`attest` runs your build, hashes its declared inputs and outputs, and signs a
receipt. Recipients verify the receipt and the delivered files offline, with
keys and a policy they choose. It is a single binary that works on a laptop or
in an existing GitHub Actions or GitLab CI job.

## Install

Linux and macOS, x86-64 and arm64. Download a signed binary from the
[releases page](https://github.com/Alien6-Studio/continuum-attest/releases), or
build from source with Rust 1.89 or later:

```console
$ cargo install continuum-attest --locked
```

The crate is `continuum-attest`; the command is `attest`.

A binary installed from an archive can later
[replace itself with a newer signed release](docs/upgrade.md): `attest upgrade`.

## Quick start

```console
$ attest init
$ attest keys generate --name release
$ attest run --sign
$ attest verify .attest/receipts/*.yaml --recompute
```

`attest init` creates an `attest.yaml` to edit. It declares each step and what it
reads and writes:

```yaml
version: "0.1"
name: my-service

steps:
  build:
    run: "cargo build --release"
    inputs: ["src/", "Cargo.toml", "Cargo.lock"]
    outputs: ["target/release/my-service"]

  test:
    run: "cargo test"
    inputs: ["src/", "tests/"]
    outputs: []
    needs: ["build"]
```

To attest a single command without a pipeline file:

```console
$ attest run --wrap --sign --name build --input src/ --output dist/ -- make all
```

## Verify

| Check | Question it answers |
|---|---|
| `schema` | Is this a well-formed receipt of a supported version? |
| `consistency` | Do its internal references hold together? |
| `signature` | Was it signed by a trusted key, before any revocation? |
| `timestamp` | Does an independent authority vouch for the time? |
| `recompute` | Do the files still match the recorded hashes? |

A check that did not run is reported as `skipped`, and does not fail the
verdict by itself. Name the checks you need to make them mandatory:

```console
$ attest verify RECEIPT --recompute --require signature,recompute
```

Exit codes are `0` pass, `1` verification failure and `2` operational error.
`--format json` emits one record per receipt, described by a
[JSON schema](schemas/verification-result-v1.schema.json).

To find out which build and test steps earlier receipts already cover, without
running anything:

```console
$ attest check --requirements requirements.yaml --receipts receipts/ --trust-store trusted/
```

You state the command, inputs, outputs and keys each step requires; see the
[`attest check` contract](docs/specifications/attest-check-v1.md).
`attest step run` runs a step exactly as that file defines it, `attest diff`
shows [what changed](docs/specifications/attest-diff-v1.md) since a receipt, and
`attest evidence restore` writes the
[verified outputs](docs/evidence-format.md#restoring-the-outputs) of a package to
a new directory.

Before a long build, ask what would leave its evidence incomplete or unsigned.
Nothing is run or changed, and no network is used:

```console
$ attest doctor --sign --require-source
```

See [what it checks](docs/specifications/attest-doctor-v1.md).

Two runnable examples: a [supplier delivery](examples/supplier-delivery/)
accepted, then refused once altered, and a build
[reused instead of run again](examples/evidence-reuse/).

## Features

- **CI adoption:** wrap an existing build command and publish its evidence. See
  the [CI guide](docs/ci-adoption.md), which also covers
  [skipping a step that is already proven](docs/ci-adoption.md#reuse-a-step-that-is-already-proven).
- **Trusted timestamps:** RFC 3161 tokens, verified offline.
- **Trust bundles:** hand over trusted and revoked keys as one signed file.
- **Capsules:** run steps in a container image pinned by digest.
- **Reproducibility check:** build twice and compare the output hashes.
- **Causal ledger:** a Merkle history of build events, exportable as an offline
  archive and, if you choose, [published to a log](docs/publication.md).
- **Interoperability:** in-toto and SLSA provenance export and import.
- **Container images:** signature, SBOM and provenance checks through cosign.

## What it does not claim

- A valid receipt does not prove that the build runner was honest.
- A signer is a public key, not a verified person.
- Without `--timestamp`, the recorded time is only the signer's word.
- A revocation reaches recipients only when they import a newer trust bundle.
- Outside a capsule, steps are not sandboxed. The receipt lists which isolation
  controls were enforced.

The [threat model](docs/threat-model.md) details each limit.

## Documentation

- [Guides and CLI reference](https://attest.continuu.ms/en/docs/)
- [Specifications](docs/specifications/) and [compatibility policy](docs/specifications/compatibility-policy.md)
- [What a verification establishes](docs/verification-guarantees.md): guarantees, limits, what to keep
- [Supported versions and platforms](docs/support.md)
- [Roadmap](ROADMAP.md)

Contributions are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md). Report
vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
Copyright 2025-2026 Alien6.
