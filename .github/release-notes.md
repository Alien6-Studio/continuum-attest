# 1.0.0-rc.1 — Distant Bloom, release candidate

**The formats a 1.0 will promise to read, frozen for review.**

This release candidate puts the receipt, trust bundle and compatibility
rules up for review. It includes fixes from a second verifier implementation.
The stable release requires both implementations to pass the shared
fixtures and an independent security review with its blocking findings
resolved.

## Install

Available on Linux and macOS, for x86-64 and arm64. Download a binary below
or build from source with Rust 1.89 or later. A release candidate is not
published to crates.io.

The installed command is `attest`. Apache-2.0.

## What changed

**Verification is stricter where it was ambiguous.** A signature made at
exactly the revocation instant now fails. A revocation kept in an accepted
bundle can no longer be undone by a rolled-back trust policy. Unknown fields
are refused at every depth. The candidate narrows the accepted receipt
timestamps and keeps the canonical UTC encoding used for signatures.

**Manifest hashing no longer follows what it should not.** A declared path
reached through a symlinked parent directory is refused, and a FIFO, socket or
device is refused instead of blocking the hash.

**`chrono` is gone.** Public types that carried `chrono::DateTime<Utc>` now
carry `attest::utc::UtcTime`. Compatibility tests verify retained receipts,
trust bundles and archives from earlier releases.

The specifications, the support policy, the threat model and the performance
baseline are in the repository. Full notes:
[1.0.0-rc.1](https://github.com/Alien6-Studio/continuum-attest/blob/v__VERSION__/docs/releases/1.0.0-rc.1.md).

## Check this release before you run it

For Linux x86-64, download the archive and its companion `.sha256` file.
Check the download and its origin.

```console
shasum -a 256 -c attest-v__VERSION__-linux-x86_64.tar.gz.sha256
gh attestation verify attest-v__VERSION__-linux-x86_64.tar.gz --repo Alien6-Studio/continuum-attest --signer-workflow Alien6-Studio/continuum-attest/.github/workflows/release.yml --source-ref refs/tags/v__VERSION__
```

Release signatures and signed, timestamped receipts accompany the published
files.

Apache-2.0.
