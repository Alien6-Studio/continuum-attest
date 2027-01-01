# 1.0.2 — Quiet Harbor

Maintenance release. Commands, verdicts, exit codes and evidence formats are
those of 1.0.1, and evidence signed by 1.0.1 still verifies.

## Install

Download a signed Linux or macOS archive for x86-64 or arm64 below. The
installed command is `attest`. To build from crates.io once the crate is
available, use Rust 1.89 or later.

```console
cargo install continuum-attest --version __VERSION__ --locked
```

## Software

- `run --check-reproducibility` removes its two working copies before signing.
  A refused signature or timestamp no longer leaves them on disk.
- The command line and the pipeline runner are split into smaller steps, with
  more tests. Order, messages and outcomes do not change.
- In GitHub Actions and GitLab CI, `run` warns on stderr when Git cannot
  establish the source commit or origin, and says what to check. Receipts and
  exit codes do not change.
- The GitHub action and GitLab component check that the installed executable
  reports the requested version, not only the archive's SHA-256. A mismatch
  stops the job before the build.
- Dependencies are updated. Hashes and evidence do not change.

## Example

- [Supplier delivery](https://github.com/Alien6-Studio/continuum-attest/blob/v__VERSION__/examples/supplier-delivery/README.md):
  a supplier signs a delivery, and a recipient verifies it offline and sees an
  altered one refused.

## Documentation

- [What each verification establishes](https://github.com/Alien6-Studio/continuum-attest/blob/v__VERSION__/docs/verification-guarantees.md),
  and what it does not, with the matching commands and exit codes.
- [Large artifacts](https://github.com/Alien6-Studio/continuum-attest/blob/v__VERSION__/docs/large-artifacts.md):
  which files to attest directly, and when to attest a list of digests.
- The README is shorter, and two outdated security limits are corrected.

## Continuous integration

- Evidence published with 1.0.1 is now a test fixture: each change must still
  verify it.
- Version, lock file, notes, file names and the complete set of artifacts are
  checked before anything is signed or published.
- The whole release can be rehearsed from a branch with a temporary key. A
  rehearsal publishes nothing.
- The optional copy of the receipts to Attest Enterprise is sent after the
  GitHub Release exists, and cannot block it.

## Verify the download

For Linux x86-64, download the archive and its companion `.sha256` file.

```console
shasum -a 256 -c attest-v__VERSION__-linux-x86_64.tar.gz.sha256
gh attestation verify attest-v__VERSION__-linux-x86_64.tar.gz --repo Alien6-Studio/continuum-attest --signer-workflow Alien6-Studio/continuum-attest/.github/workflows/release.yml --source-ref refs/tags/v__VERSION__
```

Signed, timestamped receipts accompany the artifacts. Apache-2.0.
