# 1.0.1 — Distant Bloom security fixes

Security release: upgrade from 1.0.0. It closes several ways to bypass trust
and revocation checks, and a causal export that could read files outside the
ledger.

## Install

Download a signed Linux or macOS archive for x86-64 or arm64 below. The
installed command is `attest`. To build from crates.io once the crate is
available, use Rust 1.89 or later.

```console
cargo install continuum-attest --version __VERSION__ --locked
```

## Upgrade from 1.0.0

A `--trust-store` that is missing or not a directory now fails verification.
1.0.0 could fall back to a key found in the workspace, so a mistyped path
could pass: check the paths your jobs use.

- Accepted bundles that cannot be read are an error.
- An authority revoked by an accepted bundle can neither update the store nor
  hand over to a successor.
- SLSA import honours revocations held in accepted bundles.
- Revoking a key again keeps the first date. If you revoked a key twice with
  1.0.0, check its date in `trust.toml`.
- `causal export` accepts only digests as event ids and follows no symbolic
  link. Archives exported from receipts you did not produce may hold a file
  from your machine: check them.

Formats are unchanged. See the
[Distant Bloom notes](https://github.com/Alien6-Studio/continuum-attest/blob/v__VERSION__/docs/releases/1.0.0.md)
for the 1.0 contract.

## Verify the download

For Linux x86-64, download the archive and its companion `.sha256` file.

```console
shasum -a 256 -c attest-v__VERSION__-linux-x86_64.tar.gz.sha256
gh attestation verify attest-v__VERSION__-linux-x86_64.tar.gz --repo Alien6-Studio/continuum-attest --signer-workflow Alien6-Studio/continuum-attest/.github/workflows/release.yml --source-ref refs/tags/v__VERSION__
```

Signed, timestamped receipts accompany the artifacts. Apache-2.0.
