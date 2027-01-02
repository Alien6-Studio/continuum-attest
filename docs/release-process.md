# Release process

For maintainers. `release.yml` builds and publishes a GitHub Release from a
`v*` tag. Dispatched from a branch, it rehearses the same release and publishes
nothing. `publish-crate.yml` publishes to crates.io afterwards.

## Names

Names come from the version in `Cargo.toml` and the commit, never from the Git
ref.

| Run | Archive |
| --- | --- |
| Tag `v1.0.2` | `attest-v1.0.2-linux-x86_64.tar.gz` |
| Any branch | `attest-v1.0.2-rehearsal-<sha7>-linux-x86_64.tar.gz` |

The `.build-info.json` file follows the same rule and records the ref: the tag
name for a tag, the full ref (`refs/heads/release/1.0.2`) for a branch.

## Before the tag

Set the version in `Cargo.toml` and `Cargo.lock`, archive the previous notes
under `docs/releases/`, and write `.github/release-notes.md` with the title
`# <version>`, optionally followed by ` — <name>`. Then check the tree:

```console
python3 tools/release-preflight.py plan --ref "$(git symbolic-ref HEAD)" --sha "$(git rev-parse HEAD)"
python3 -m unittest discover -s tools/tests
```

`plan` needs Python 3.11. It stops on the first inconsistency and prints the
expected and observed values.

## Rehearse

```console
gh workflow run release.yml --ref release/1.0.2
```

| | Branch | Tag |
| --- | --- | --- |
| Gates, four builds, crate, SBOM, unsigned evidence | yes | yes |
| Completeness and consistency of the set | yes | yes |
| Receipt signature, timestamp and binding | temporary key | release key |
| Checksums and notes | assembled | published |
| GitHub provenance, Sigstore signatures, GitHub Release | no | yes |
| Copy of the receipts to Attest Enterprise | no | if configured |

The temporary key is trusted only by a store created for the run.
`.attest/trust` refuses its receipts, and the rehearsal checks that it does.
The result is the workflow artifact `rehearsal-not-a-release`, kept seven days.

The right column is exercised by a tag only: the release key and its approval,
GitHub provenance, Sigstore signing and the GitHub Release. The rehearsal does
call the public timestamp authority and GitHub's identity provider.

`tests/release_workflow.rs` checks that no job reachable from a branch has the
`release` environment, a secret or a write permission. On GitHub, limit the
`release` environment to `v*` tags as well, so that a workflow edited on a
branch cannot ask for the key.

## Publish

1. Merge the release branch and wait for CI on `main`.
2. Create and push a signed tag on that commit:

   ```console
   git tag -s v1.0.2 -m "attest 1.0.2"
   git push origin v1.0.2
   ```

3. Approve the `release` environment when the `sign` job asks for it.
   `publish` then checks the set again and creates the GitHub Release.
4. Check crates.io publication, then run it. A release created by
   `release.yml` does not start `publish-crate.yml`, because GitHub does not
   start a workflow from an event made with `GITHUB_TOKEN`. Run it from
   the tag, which the `release` environment accepts when it is limited to tags:

   ```console
   gh workflow run publish-crate.yml --ref v1.0.2 -f tag=v1.0.2 -f dry_run=true
   gh workflow run publish-crate.yml --ref v1.0.2 -f tag=v1.0.2 -f dry_run=false
   ```

5. Install what was published:

   ```console
   cargo install continuum-attest --version 1.0.2 --locked
   attest --version
   ```

A prerelease stops after step 3: `publish-crate.yml` refuses it.

`publish` ends with the optional [copy to Attest Enterprise](#attest-enterprise-copy).
Its result changes nothing above.

A version on crates.io cannot be replaced. If a run fails before the GitHub
Release exists, fix the cause and rerun the failed jobs. If the sources must
change after publication, release a new version.

## Attest Enterprise copy

Optional. Once the GitHub Release exists, the last step of `publish` can send
its two receipts to an Attest Enterprise instance. A release neither waits for
that instance nor fails because of it, and nobody needs it to verify a receipt.

Three different things, which the report keeps apart:

- **published**: the GitHub Release exists;
- **accepted**: the instance received and recorded a receipt;
- **approved**: a decision of an organization, which this process never reports.

### Configure

| GitHub setting | Kind | Value |
| --- | --- | --- |
| `ATTEST_ENTERPRISE_URL` | variable | `https://` address of the instance |
| `ATTEST_ENTERPRISE_ORGANIZATION` | variable | organization identifier |
| `ATTEST_ENTERPRISE_TOKEN` | secret | ingestion token |

With none of them, the integration is disabled and nothing is contacted. With
only some, nothing is sent and the report names the missing ones. Neither the
values nor the content of an answer is printed.

### What is sent

The `attest-ci` and `release-artifacts` receipts, byte for byte as published.
Each file must be the only one of its kind, match `SHA256SUMS`, and carry a
signature and a timestamp. Otherwise it is withheld and reported.

Each receipt is one `POST /api/v1/receipts`, labelled with the project, the tag
and the workflow run. These labels are declared by the sender. The receipt's
signature does not cover them.

### When it fails

Each receipt has its own result, in the run's summary and in annotations.

| Answer | Behavior |
| --- | --- |
| 200 with a receipt identifier | accepted, also when it was already present |
| 401, 403, other 4xx, redirect, refused certificate | no automatic retry |
| 429, 500, 502, 503, 504, network error, timeout | three attempts at most, after 2 and 5 seconds |

No attempt starts after four minutes, and GitHub stops the step after six.

`UNCERTAIN` means that a receipt may have arrived without a confirmation, for
example when the connection is cut after sending. The API documents that sending
the same file again changes nothing, so a retry is safe. Delivery is therefore
at least once, and never promised to be exactly once.

The report ends with the next step for each receipt that was not accepted, and
with a command limited to those receipts. It gives no command when a file failed
a check, such as a wrong digest or a missing signature: investigate the published
files first. After a refused token, address or certificate, correct the
configuration before the retry.

### Simulate

Checks a published release and shows the requests, without contacting Attest
Enterprise or needing its settings:

```console
python3 tools/enterprise-receipts.py retry --tag v1.0.1 --dry-run
```

### Retry after an incident

Never run the release workflow again for this. From a checkout, with `gh`
signed in and Cosign 3 installed, export `ATTEST_ENTERPRISE_URL` and
`ATTEST_ENTERPRISE_ORGANIZATION`, then read the token without leaving it in the
shell history:

```console
read -rs ATTEST_ENTERPRISE_TOKEN && export ATTEST_ENTERPRISE_TOKEN
python3 tools/enterprise-receipts.py retry --tag v1.0.2 --receipt release-artifacts
unset ATTEST_ENTERPRISE_TOKEN
```

`--receipt` takes `attest-ci` or `release-artifacts`. Without it, both are sent.

The command downloads the receipts from the GitHub Release. It believes
`SHA256SUMS` only after Cosign has verified its Sigstore bundle against
`release.yml`, the tag and the commit. No signing key is involved, and nothing
is rebuilt or signed again. The identifier of the original run stays in the
signed receipt; the retry declares no run of its own.

Exit codes: 0 when everything was accepted or simulated, or when nothing is
configured; 1 when a receipt is not confirmed; 2 on a usage error or an invalid
configuration.
