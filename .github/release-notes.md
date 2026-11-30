# 1.0.0-rc.1 — Distant Bloom, release candidate

**The formats a 1.0 will promise to read, frozen for review.**

This is a release candidate, not 1.0.0. It freezes the receipt, trust bundle
and compatibility rules, and fixes the defects a second, independent verifier
found while reading them. 1.0.0 follows once the independent security review
has reported.

## Install

Available on Linux and macOS, for x86-64 and arm64. Download a binary below
or build from source with Rust 1.89 or later. A release candidate is not
published to crates.io.

The installed command is `attest`. Apache-2.0.

## What changed

**Verification is stricter where it was ambiguous.** A signature made at
exactly the revocation instant now fails. A revocation kept in an accepted
bundle can no longer be undone by a rolled-back trust policy. Unknown fields are refused at every depth.
Dates follow RFC 3339 strictly and are written in one canonical form.

**Manifest hashing no longer follows what it should not.** A declared path
reached through a symlinked parent directory is refused, and a FIFO, socket or
device is refused instead of blocking the hash.

**`chrono` is gone.** Public types that carried `chrono::DateTime<Utc>` now
carry `attest::utc::UtcTime`. Receipts, bundles and evidence written by 0.1.0
to 0.4.0 read unchanged.

The specifications, the support policy, the threat model and the performance
baseline are in the repository. Full notes:
[1.0.0-rc.1](https://github.com/Alien6-Studio/continuum-attest/blob/v__VERSION__/docs/releases/1.0.0-rc.1.md).

## Check this release before you run it

Check downloaded files and their origin. For the Linux x86-64 binary:

```console
shasum -a 256 -c SHA256SUMS
gh attestation verify attest-v__VERSION__-linux-x86_64.tar.gz --repo Alien6-Studio/continuum-attest --signer-workflow Alien6-Studio/continuum-attest/.github/workflows/release.yml --source-ref refs/tags/v__VERSION__
```

Release signatures and signed, timestamped receipts accompany the published
files.

Apache-2.0.
