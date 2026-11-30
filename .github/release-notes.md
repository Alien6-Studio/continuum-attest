# 1.0.0 — Distant Bloom

Distant Bloom defines the verification contract for retaining receipts and
checking release evidence offline with independently configured trust.

## Install

Download a signed Linux or macOS archive for x86-64 or arm64 below. The
installed command is `attest`. To build from crates.io once the crate is
available, use Rust 1.89 or later.

```console
cargo install continuum-attest --version __VERSION__ --locked
```

## Upgrade from 0.4.0

Receipt schema 3 keeps its signing encoding. This release tightens parsing
and revocation checks, preserves revocations from accepted bundles and
refuses unsupported formats with an explicit diagnostic. Rust code using
public `chrono::DateTime<Utc>` fields moves to `attest::utc::UtcTime`.

See the [Distant Bloom notes](https://github.com/Alien6-Studio/continuum-attest/blob/v__VERSION__/docs/releases/1.0.0.md)
for compatibility, threat model, support and performance details.

## Verify the download

For Linux x86-64, download the archive and its companion `.sha256` file.

```console
shasum -a 256 -c attest-v__VERSION__-linux-x86_64.tar.gz.sha256
gh attestation verify attest-v__VERSION__-linux-x86_64.tar.gz --repo Alien6-Studio/continuum-attest --signer-workflow Alien6-Studio/continuum-attest/.github/workflows/release.yml --source-ref refs/tags/v__VERSION__
```

Signed, timestamped receipts accompany the artifacts. Apache-2.0.
