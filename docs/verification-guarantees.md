# What a verification establishes

For the person who receives software and its evidence, and has to decide
whether to accept it. Verification runs on your machine, offline, without
access to the supplier's CI. The [threat model](threat-model.md) gives the
reasoning behind each limit.

## Four distinctions

| Do not confuse | With |
| --- | --- |
| **A signed receipt.** The signature covers the receipt, which records the digest of each declared output. | **A signed artifact.** The files carry no signature of their own. They are bound to the receipt only when their bytes are compared with those digests. |
| **A successful build.** The receipt records `execution.outcome`. | **Valid evidence.** A signed receipt of a failed build is valid and passes `attest verify`. Add `--require success` to refuse it. |
| **`pass`.** The check ran and held. | **`skipped`.** The check did not run and establishes nothing. It does not fail the verdict unless you require that property. |
| **The package is consistent.** `attest evidence verify` compares the copies inside the archive. | **The delivered software matches.** Files received beside the archive are compared only with `--artifact-root DIR`. Without it, the `artifacts` check passes even if they were altered. |

## Guarantees, assumptions, limits

| A pass establishes | Provided that | It does not establish |
| --- | --- | --- |
| The receipt is unchanged since a key you trust signed it. | You authenticated that key through another channel, and it was not stolen. | Who the signer is, or that the runner was honest. |
| The compared files are the ones the receipt declares. | You compared the files you will use. | That they are safe, or were built from the source you read. |
| The signature existed at a given time, with a timestamp token. | You trust the timestamp authority. | When the build ran. |
| The expected CI workflow signed the receipt, with an identity policy. | You trust the identity issuer and the Sigstore root in your policy. | That the workflow or its runner was not compromised. |

## Three commands, three contracts

All three exit with `0` when verification passes, `1` when it fails and `2` on
an operational error, such as an unreadable file. Treat anything but `0` as a
refusal.

| | `attest verify` | `attest evidence verify` | `attest import --format in-toto` |
| --- | --- | --- | --- |
| Reads | Receipts, or one `--archive` | An evidence package | A signed DSSE statement |
| Trust store | Optional: always name one for someone else's evidence | `--trust-store` mandatory | Always name one, as for `verify` |
| Required by default | Nothing beyond "no check failed" | Signature, success, artifacts, capsule, linkage | Nothing beyond "no check failed"; the statement's signature is always checked |
| Separate files | `--recompute`, against a workspace | `--artifact-root` | `--artifact-root` |
| JSON | `--format json` | `--format json` | `--report json`, with an extra `interop` object |
| JSON on exit `2` | An error record | An error record | None: the message is on stderr only |

An invalid command line also exits with `2`, with a message on stderr only.

`attest verify` on receipts follows the
[verification result schema](../schemas/verification-result-v1.schema.json).
The archive, evidence and import results are not covered by it.

`attest check` decides something else: whether earlier evidence lets you skip
running a step again. It exits with `1` when a step is not proven, and refuses
any revoked key, whatever the receipt's date. Its
[contract](specifications/attest-check-v1.md) is separate.

`attest diff` decides nothing: it [compares](specifications/attest-diff-v1.md)
two receipts, trusted or not. `attest evidence restore` applies the rules of
`attest evidence verify`, and writes files only when they pass.

## What you control

- **Your trust store.** Keep it apart from what the supplier sends. A key
  found in a delivery authorizes nothing.
- **Your identity policy.** A file you write, naming the issuer, repository,
  workflow and commit you expect. Without `--identity-policy`, identity is
  `skipped`. See the [policy format](ci-adoption.md#recipient-verify-without-the-producers-workspace).
- **Revocations.** They reach you only when you import a newer trust bundle or
  revoke the key yourself. After that, a receipt from the revoked key is
  refused unless a timestamp token shows it was signed earlier, or you choose
  to believe the signer's own date with `--trust-receipt-timestamp`.

## What is tested

- The full test suite runs on every [supported platform](support.md).
- [Recorded verdicts](../tests/fixtures/verdicts/README.md) fix the expected
  result of valid, altered and incomplete evidence.
- [Compatibility fixtures](../tests/fixtures/compat/README.md) check that
  evidence written by 0.1.0, 0.2.0, 0.3.0, 0.3.1, 1.0.1 and 1.0.2 is still read.

These are the project's own tests. An independent review is cited here only
with a public report stating its author, scope, revision, date and the status
of its findings. This repository links none today.

## What to keep

Keep these with your decision, so that you can repeat it:

- the evidence exactly as received, and the separate files or their digests;
- your trust store, accepted trust bundles, identity policy, and the timestamp
  and Sigstore roots you relied on;
- the full command with its `--require` options, `attest --version`, the JSON
  result, the exit code and the date.

The [compatibility policy](specifications/compatibility-policy.md#7-what-a-producer-and-a-recipient-must-keep)
explains why converted evidence never replaces the original.

## Decisions made before 1.0.1

[GHSA-qmfj-h6r6-9vqg](https://github.com/Alien6-Studio/continuum-attest/security/advisories/GHSA-qmfj-h6r6-9vqg)
affects every version before 1.0.1. The
[1.0.1 release](https://github.com/Alien6-Studio/continuum-attest/releases/tag/v1.0.1)
fixes the software. It does not revisit decisions you already made, and the
advisory does not make past deliveries invalid.

Verify again with 1.0.1 or later if, at the time:

- the `--trust-store` path may have been missing, or no store was named for a
  workspace that came from someone else;
- accepted trust bundles may have been unreadable;
- `trust.toml` was rolled back after an issuer was revoked;
- a key was revoked twice and you used `--trust-receipt-timestamp`.

If you ran `attest causal export` on a receipt you did not produce, also check
that the archive holds no file from your machine.
