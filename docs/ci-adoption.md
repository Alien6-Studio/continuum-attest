# Attesting an existing CI build

The GitHub action and GitLab component wrap one existing command, sign its
receipt with a local Ed25519 key, and package the declared output files with
that receipt. Set `identity: true` to also attach a Sigstore bundle identifying
the CI workflow. A recipient verifies the resulting `release.attest.tar.zst`
on another machine with its own trust configuration and no network.

The producer needs Attest 1.0.1 or newer, Linux x86_64, Python 3 and curl, plus
Bash for the GitHub action. Identity signing also needs a separately installed,
pinned Cosign 3 binary and network access to its signing services. The
integrations install Attest only after checking the archive's SHA-256 and the
version the executable reports: see
[installing and updating](#installing-and-updating-attest-in-a-pipeline).
Replace every `<...>` placeholder before using an example.
The complete-evidence contract and separate `attest timestamp` phase exist
since 0.3.1, but versions before 1.0.1 are affected by
[GHSA-qmfj-h6r6-9vqg](https://github.com/Alien6-Studio/continuum-attest/security/advisories/GHSA-qmfj-h6r6-9vqg).
Recipients need 1.0.1 or newer too. Requirements files, reuse and receipt-only
publication need Attest 1.1.

Identity signing publishes the receipt digest and signing metadata to the
configured Sigstore transparency log. It does not upload the source tree or
the packaged artifacts. This identity proof does not publish the receipt's
causal ledger root.

For the opt-in causal-root publication, available since 0.4.0, see the
[publication guide](publication.md). Its `log-publication-*` outcomes are
separate from the artifact-upload `publication-*` outcomes documented here.

## Producer trust and signing boundary

Provision the release key before the job: its private PEM is
`$ATTEST_KEYS_DIR/<key-id>.key`, while the checkout's `.attest/trust/` holds
the corresponding public PEM and a `trust.toml` entry authorizing that key.
Use `attest keys generate --name release` during your controlled setup and
`attest keys export <key-id> --output release.pub` to export only its public
half. The action/component's `key` input selects that key explicitly.

Recipients obtain `release.pub` or a signed trust bundle through their own
trusted channel. They must not automatically trust a key arriving with the
release. Sigstore trust roots and workflow policy are also supplied separately.

Wrapping a command does not sandbox it. A build running as the same OS user
can read local key files and CI credentials; moving a key outside the checkout
does not enforce isolation. Use these one-job integrations only for commands
you authorize to run in that signing environment. For a stronger boundary,
build without a key in one job, then use `attest sign`, `attest identity sign`
and `attest evidence pack` in a separate trusted job that executes no project
code. The identity then describes that signing job. None of these signatures
prove that the runner itself was uncompromised.

## GitHub Actions producer

This example assumes the dedicated runner already has Cosign 3 and the
release key provisioned, and that the checkout contains the authorized public
trust store. The workflow must grant `id-token: write` when identity is enabled.
GitHub documents this permission in its
[OIDC reference](https://docs.github.com/en/actions/reference/security/oidc).

```yaml
name: release
on:
  push:
    tags: ['v*']
permissions:
  contents: read
  id-token: write
jobs:
  release:
    runs-on: [self-hosted, Linux, X64, attest-release]
    env:
      ATTEST_KEYS_DIR: /run/attest-release-keys
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - id: attest
        uses: Alien6-Studio/continuum-attest/ci-templates/github/attest-action@<AUDITED_COMMIT_SHA>
        with:
          version: '1.0.1'
          sha256: '<PINNED_LINUX_X86_64_TARBALL_SHA256>'
          step-name: build
          inputs: 'src Cargo.toml Cargo.lock'
          outputs: 'target/release/my-service'
          command: 'cargo build --release --locked'
          key: '<RELEASE_KEY_ID>'
          identity: 'true'
      - if: ${{ always() }}
        env:
          BUILD: ${{ steps.attest.outputs.build-exit-code }}
          EVIDENCE: ${{ steps.attest.outputs.evidence-status }}
          PUBLICATION: ${{ steps.attest.outputs.publication-status }}
        run: printf 'build=%s evidence=%s publication=%s\n' "$BUILD" "$EVIDENCE" "$PUBLICATION"
```

Download the `attest-evidence-build` workflow artifact. Its archive contains
the actual declared output bytes, receipt and optional identity bundle. A
failed build still attempts to publish its report and any evidence it could
produce. A failed upload fails the action even when the build succeeded.

The `inputs` and `outputs` strings are whitespace-separated literal paths;
they do not expand globs and cannot name a path containing whitespace. Use the
CLI's repeatable `--input`/`--output` flags directly for those paths. `extra-args`
accepts shell-style quoting for additional flags but does not evaluate shell
code. `evidence-policy` is `required` by default; use `optional` to report
evidence failures without failing a successful build. `trust-store` and
`identity-policy` select independent verification policy. A `--workspace` argument is also forwarded to packaging so it reads
the same output files. The integration signs after the command exits; do not repeat `--sign`,
`--key`, `--report` or the command separator there. With `--timestamp`, the
existing signature is timestamped separately, without re-signing it.

## GitLab producer

Mirror this repository to the same GitLab instance as the consuming project.
The component is `templates/attest.yml`, named `attest`; a component reference
contains the instance, project path, component name and pinned revision, as
specified by [GitLab's component documentation](https://docs.gitlab.com/ci/components/).

The build image must include the prerequisites above, with Cosign 3 if identity
is enabled. Provision the private key and public trust store before the job,
for example through a dedicated runner and protected release configuration.
When `identity: true`, declare an ID token named `ATTEST_CI_ID_TOKEN` with
audience `sigstore` on the generated job in your project's own configuration.
GitLab's signing integration requires that local declaration; declaring the
token in external component configuration can produce unsupported identity
claims. See [GitLab's signing examples](https://docs.gitlab.com/ci/yaml/signing_examples/).
The token is passed by environment-variable name to Attest and is not copied
into the evidence bundle.

```yaml
stages: [build]

variables:
  ATTEST_KEYS_DIR: /run/attest-release-keys

include:
  - component: $CI_SERVER_FQDN/continuum-ms/continuum-attest/attest@<AUDITED_COMMIT_SHA>
    inputs:
      job-name: release-build
      stage: build
      image: '<YOUR_BUILD_IMAGE>@sha256:<PINNED_IMAGE_DIGEST>'
      version: '1.0.1'
      sha256: '<PINNED_LINUX_X86_64_TARBALL_SHA256>'
      step-name: build
      inputs: 'src Cargo.toml Cargo.lock'
      outputs: 'target/release/my-service'
      command: 'cargo build --release --locked'
      key: '<RELEASE_KEY_ID>'
      identity: true

# This local definition merges with the job generated by the component.
release-build:
  id_tokens:
    ATTEST_CI_ID_TOKEN:
      aud: sigstore
```

The component uploads `release.attest.tar.zst` to the project's Generic
Package Registry using the job's short-lived `CI_JOB_TOKEN`. The package is
`attest-evidence/<CI_JOB_ID>` by default; `package-name` changes its name.
The archive includes the actual output artifacts and their evidence together.
Publication is `published` only after the API confirms HTTP 201. Transfers
require the CI server's HTTPS origin, validate its TLS certificate, and refuse
redirects so the job token cannot be forwarded elsewhere. The project must
have the Package Registry enabled and permit this job token to upload.
[GitLab documents this upload contract](https://docs.gitlab.com/user/packages/generic_packages/).

The final `status.json` contains the package URL and actual publication result.
The job also exports scalar outcomes through `status.env` as a GitLab dotenv
report (`ATTEST_BUILD_EXIT_CODE`, `ATTEST_EVIDENCE_STATUS`,
`ATTEST_VERIFICATION_STATUS`, `ATTEST_PUBLICATION_STATUS`,
`ATTEST_EVIDENCE_POLICY`, `ATTEST_ERROR_CODE`, `ATTEST_PUBLICATION_URL`,
`ATTEST_EXIT_CODE`, `ATTEST_DELIVERED_RECEIPT`, and the `ATTEST_REUSE_*`
variables when [reuse](#reuse-a-step-that-is-already-proven) is on). Downstream jobs can use these variables without parsing
console output. The runner's later job-artifact upload retains diagnostics;
it is separate from the confirmed package publication.

Only `.attest-ci/$CI_JOB_ID/` is selected for diagnostic artifacts. GitLab
assigns a new job ID on retry, so an installation or build failure cannot
publish an earlier job's directory. Exclude `.attest-ci/` from caches. The
component embeds the same tested runner as GitHub and fetches no helper script
at runtime.

The provided identity-signing command uses Cosign's default signing services,
which support particular issuers including GitLab.com. It does not expose
private Fulcio endpoints or a custom signing configuration. For a private
GitLab instance, configure a compatible Sigstore service separately, produce
the receipt bundle with your configured Cosign invocation, and pass that
bundle to `attest evidence pack --identity-bundle`. Recipients must separately
provision the matching trust roots. The provided component does not automate
that private-service setup. A local-key-only job (`identity: false`) works on
private GitLab without Cosign or a signing-service connection; an
identity-required recipient will refuse its evidence.

## Installing and updating Attest in a pipeline

Two pins are independent:

- The commit SHA after `@` selects the integration: the action or component.
- `version` and `sha256` select the Attest release it installs. `sha256` is the
  digest of the archive `attest-v<VERSION>-linux-x86_64.tar.gz`, not of the
  executable inside it.

Before your command starts, the integration downloads that archive over HTTPS,
checks its SHA-256, extracts `attest` into a new directory and runs
`attest --version` from there. The answer must be exactly `attest <VERSION>`.
A correct digest pinned with the wrong `version` is therefore refused. An
Attest already present on the runner is never used instead.

An installation failure stops the job with exit code 2 before the build, even
with `evidence-policy: optional`.

### Obtain the digest and update

On a trusted machine, download the archive of the chosen
[release](https://github.com/Alien6-Studio/continuum-attest/releases),
authenticate it, then compute its digest:

```sh
VERSION=1.0.1
ARCHIVE="attest-v${VERSION}-linux-x86_64.tar.gz"
gh release download "v${VERSION}" --repo Alien6-Studio/continuum-attest --pattern "$ARCHIVE"
gh attestation verify "$ARCHIVE" --repo Alien6-Studio/continuum-attest \
  --signer-workflow Alien6-Studio/continuum-attest/.github/workflows/release.yml \
  --source-ref "refs/tags/v${VERSION}"
sha256sum "$ARCHIVE"
```

Change `version` and `sha256` together, in the same reviewed commit. Update the
integration's commit SHA separately, after reviewing its changes.

### Use an internal HTTPS mirror

Copy the authenticated archive, unchanged, to this path under the mirror root:

```text
<base-url>/v<VERSION>/attest-v<VERSION>-linux-x86_64.tar.gz
```

Then set `base-url`. The digest stays that of the official archive. For GitHub
Actions:

```yaml
- uses: Alien6-Studio/continuum-attest/ci-templates/github/attest-action@<AUDITED_COMMIT_SHA>
  with:
    version: '1.0.1'
    sha256: '<PINNED_LINUX_X86_64_TARBALL_SHA256>'
    base-url: 'https://downloads.example.test/attest'
    step-name: build
    outputs: 'target/release/my-service'
    command: 'cargo build --release --locked'
    key: '<RELEASE_KEY_ID>'
```

For GitLab CI:

```yaml
include:
  - component: $CI_SERVER_FQDN/continuum-ms/continuum-attest/attest@<AUDITED_COMMIT_SHA>
    inputs:
      image: '<YOUR_BUILD_IMAGE>@sha256:<PINNED_IMAGE_DIGEST>'
      version: '1.0.1'
      sha256: '<PINNED_LINUX_X86_64_TARBALL_SHA256>'
      base-url: 'https://downloads.example.test/attest'
      step-name: build
      outputs: 'target/release/my-service'
      command: 'cargo build --release --locked'
      key: '<RELEASE_KEY_ID>'
```

This mirror only serves the Attest archive. Mirroring this repository on your
GitLab instance, so that the component can be included, is a separate need:
neither replaces the other.

The mirror must answer without authentication: the integration sends it no
credential or job token. Every redirect must also use HTTPS. For a private
certificate authority, add it to the image or runner, or set `CURL_CA_BUNDLE`.
curl configuration files are ignored; proxy variables such as `HTTPS_PROXY`
are honored.

### Resolve an installation error

| Message after `Attest installation failed:` | What to check |
| --- | --- |
| `unsupported platform` | The job must run on Linux x86_64. |
| `invalid version` | Use an exact release such as `1.0.1`, without `v` or `latest`. |
| `invalid archive digest` | `sha256` must be 64 hexadecimal digits. |
| `invalid release URL` | `base-url` must use HTTPS, without credentials, query string or fragment. |
| `download failed` | The curl exit code is shown: check the release path, network, proxy and certificate authority. |
| `archive SHA-256 mismatch` | The mirror serves another file, or the pin is wrong. Authenticate the official archive again; do not copy the digest of the received file. |
| `invalid archive`, `missing executable` | The pinned file is not an official Attest archive. |
| `executable version check failed` | The program did not start, failed, or is not Attest. |
| `version mismatch` | `version` and `sha256` belong to different releases. Update them together. |

## Recipient: verify without the producer's workspace

Set up the recipient's trust before processing a release:

```sh
mkdir recipient
cd recipient
# release.pub was authenticated through your independent trusted channel.
attest keys import /trusted-channel/release.pub --name approved-release
```

Alternatively import an updated signed trust bundle with
`attest trust import`. Keep an independently authenticated Sigstore
`trusted-root.json` beside the following policy when workflow identity is required.

For a GitHub producer, `github-policy.json` is:

```json
{
  "issuer": "https://token.actions.githubusercontent.com",
  "repository": "https://github.com/example/my-service",
  "workflow": "https://github.com/example/my-service/.github/workflows/release.yml@refs/tags/v1.2.3",
  "revision": "<EXPECTED_SOURCE_COMMIT_SHA>",
  "trusted_root": "trusted-root.json"
}
```

For a GitLab producer, `gitlab-policy.json` is:

```json
{
  "issuer": "https://gitlab.com",
  "repository": "https://gitlab.com/example/my-service",
  "workflow": "https://gitlab.com/example/my-service//.gitlab-ci.yml@refs/tags/v1.2.3",
  "revision": "<EXPECTED_SOURCE_COMMIT_SHA>",
  "trusted_root": "trusted-root.json"
}
```

Use the exact certificate identity of the approved workflow, including the
ref. Reusable workflows can have a different certificate identity; explicitly
approve the actual signing workflow. The revision is an expected immutable
source commit, not a branch name. Repository and revision must agree with
the authenticated certificate extensions; the revision must also match the
receipt's source commit. The receipt's reported remote URL is not used to
establish repository identity, since a checkout can use a mirror. The root
path is resolved relative to the policy file. This JSON and its roots are
recipient configuration, never assertions to accept from inside an archive.

For the GitHub release:

```sh
attest evidence verify /delivery/github/release.attest.tar.zst \
  --trust-store .attest/trust \
  --identity-policy /trusted-channel/github-policy.json --format json
```

For the GitLab release:

```sh
attest evidence verify /delivery/gitlab/release.attest.tar.zst \
  --trust-store .attest/trust \
  --identity-policy /trusted-channel/gitlab-policy.json --format json
```

Both commands require a valid trusted receipt signature, successful execution,
matching packaged artifacts and, when requested, the exact approved workflow
identity. Cosign validates the attached bundle offline against the configured
roots; the verifier does not download new trust material. Without an identity
policy, the local-key path remains available and no workflow approval is
established.

If an artifact also travels separately from the evidence, preserve its declared
relative path under `/delivery/artifacts/`, then add
`--artifact-root /delivery/artifacts` to verify those delivered bytes too.
For the example build that means
`/delivery/artifacts/target/release/my-service`. Checking only the archive says
nothing about another file someone distributes beside it.

To demonstrate the network boundary on Linux, prepare a local verifier image
containing Attest 1.0.1 or newer and Cosign 3, then run:

```sh
docker run --rm --pull=never --network none \
  -v "$PWD/delivery:/delivery:ro" \
  -v "$PWD/recipient-trust:/trust:ro" \
  --entrypoint attest '<LOCAL_VERIFIER_IMAGE>@sha256:<PINNED_DIGEST>' \
  evidence verify /delivery/release.attest.tar.zst \
  --trust-store /trust/keys --identity-policy /trust/workflow-policy.json \
  --artifact-root /delivery/artifacts --format json
```

The archive and trust material must already be present, and the image must
already be loaded. The local test suite checks the verifier and orchestration;
it is not a claim that this repository has executed your hosted jobs or this
container experiment.

## Rejection exercises for both producers

First verify an accepted release from each producer with its matching policy.
Then perform these checks on a disposable delivery directory:

1. Replace the separately delivered executable while leaving the evidence
   untouched. Verification with `--artifact-root` must exit 1 and report an
   artifact mismatch. Changing an artifact inside the evidence archive must
   also fail its recorded digest check.
2. Use a policy naming an unapproved workflow path, or a different revision.
   Verification with that policy must exit 1. Generate another release from
   that unapproved workflow to exercise the same boundary with real issuer
   evidence; its valid certificate must not satisfy the approved workflow
   policy.
3. Remove the identity bundle or substitute one from another receipt. An
   identity-required verification must fail; it must not fall back to the
   local receipt signature alone.
4. Run a build that exits 37. The CI runner script must preserve exit 37 even
   if evidence production also fails. If outputs are missing, the diagnostic
   report explains why no receipt/archive could be produced.

For example, on the disposable artifact copy:

```sh
printf 'substituted artifact\n' > delivery/artifacts/target/release/my-service
attest evidence verify delivery/release.attest.tar.zst \
  --trust-store recipient/.attest/trust \
  --identity-policy recipient-trust/workflow-policy.json \
  --artifact-root delivery/artifacts --format json
# Expected: exit 1, artifacts check failed.
```

## Build, evidence and publication outcomes

Both integrations expose the same final JSON status. GitHub provides it as
`steps.attest.outputs.status`, with individual build/evidence/verification/
publication outputs. GitLab retains it as `.attest-ci/$CI_JOB_ID/status.json`
and exports the scalar fields as dotenv variables. Its publication URL points
to the archive whose upload was confirmed by the package API.

| Field | Meaning |
|---|---|
| `build_status`, `build_exit_code` | `not_started`, `succeeded` or `failed`, plus the original exit code |
| `evidence_policy` | `required` (default) or `optional` |
| `evidence_mode` | `package` (default) or `receipt-only` |
| `evidence_status` | `produced` means the archive, or the receipt in `receipt-only` mode, exists; `failed` means production failed; `skipped` means earlier evidence was reused |
| `verification_status` | `passed`, `failed` or `skipped`; produced evidence can fail verification |
| `publication_status` | `published`, `failed` or `skipped`; `pending` exists only before transfer completion |
| `error_code`, `failure_stage`, `errors` | Stable phase code and all failures, separate from the build result |
| `delivered_receipt` | Receipt copy published for a later check, or null |
| `reuse` | The decision made before the step and what followed; null when reuse is off |
| `receipt`, `evidence`, `publication_url` | Exact paths/URL from this invocation, never an older receipt |
| `exit_code` | Integration outcome after applying the policy below |

The phases are `reuse`, `receipt`, `signing`, `timestamping`, `identity`, `packaging`,
`verification`, `publication` and `reporting`. Failure codes use the suffix
`_failed`, for example `signing_failed` or `publication_failed`. The one
exception is `reuse_check_failed`, for the phase `reuse`.
`verification.json` retains the verifier's detailed machine-readable checks.
A missing receipt has `evidence_status: failed` and verification `skipped`;
a produced archive refused by the verifier has evidence `produced` and
verification `failed`.

| Situation | Final exit code |
|---|---:|
| Build exits N | N, even when later evidence or publication also fails |
| Build succeeds; required evidence fails in any phase | 2 |
| Build succeeds; optional evidence fails | 0, with failed status and explicit error code |
| Build and all requested evidence operations succeed | 0 |
| `reuse: enforce` and the step is proven; the build is not run | 0 |
| `reuse: enforce` and the check cannot answer; the build is not run | 2, whatever the evidence policy |
| Build never starts for another reason, or machine reporting cannot be written | Nonzero operational code |

Signing, identity, timestamps and archive verification are required when
requested under `evidence-policy: required`; disabling an operation differs
from allowing its failure. `optional` never converts a failed build into a
successful one. A failed build may publish diagnostic evidence, but its
verification cannot establish successful execution.

GitHub's artifact upload completes before its finalizer reports publication.
The archive's earlier status snapshot may say `pending`; consume the action's
final JSON output. GitLab's package upload completes inside the runner before
its final JSON/dotenv report is written. Neither provider claims successful
publication before an upload acknowledgement. Cancellation or an unavailable
reporting channel can prevent delivery of a report; the CI job's failure must
then remain visible.

## Reuse a step that is already proven

A developer's machine, or an earlier job, may have run a step with the same
command, the same inputs and a key you trust. The integrations can check that
before they run it. `reuse` is set per wrapped step:

| `reuse` | Before the step | The step |
|---|---|---|
| `off` (default) | Nothing is checked | Runs |
| `observe` | The decision is made and reported | Always runs |
| `enforce` | The decision is made and applied | Skipped when proven, otherwise runs once |

The decision is the one of [`attest check`](specifications/attest-check-v1.md):
offline, and never a guess. When the check itself cannot answer, for example
because the trust store is unreadable, `enforce` fails with exit code 2 before
anything runs, and `observe` reports it and runs the step.

It covers one step. It does not search for receipts, download or restore an
artifact, or skip a job, a pipeline or a deployment. If the step declares
outputs, they must already be in the workspace: see
[restoring the outputs](evidence-format.md#restoring-the-outputs). To try every
case on your machine, run the [evidence reuse example](../examples/evidence-reuse/).

### Who supplies what

| Input | Content | Where it comes from |
|---|---|---|
| `requirements` | The command, inputs, outputs and allowed keys of each step | A protected source, outside the checkout |
| `trust-store` | The public keys you trust | A protected source, outside the checkout |
| `reuse-receipts` | Receipts of earlier runs | Any storage: a cache or a job artifact will do |

A change under review must not choose the rules it is judged by. The
integrations refuse requirements or a trust store located inside the checkout,
even through a symbolic link. They cannot know who wrote the files you place
elsewhere, and two things remain yours to protect:

- **The CI file.** It selects the integration, the policy source and the mode. A
  change that can edit it can also remove the check. Enforce it from a place
  the change does not control: a required workflow on GitHub, a pipeline
  execution policy on GitLab, or mandatory review of that file.
- **The signing key.** A step can read the keys of its own job, so a hostile
  change could sign false receipts. Give CI its own key, list only that key and
  those of people you trust in `allowed_keys`, and sign only in jobs whose code
  you trust. A job without a key can still reuse: set `evidence-policy:
  optional`, since a step that has to run then cannot be signed.

Receipts need no protection. They are signed, and an altered or foreign one is
not accepted.

The requirements of the examples below:

```yaml
schema_version: 1
steps:
  - name: test
    command: [cargo, test, --locked]
    inputs: [src, Cargo.toml, Cargo.lock, rust-toolchain.toml]
    outputs: []
    allowed_keys: ['<CI_KEY_ID>']
```

Leave `command` empty, and the integration runs the step exactly as this file
defines it. If you give a `command`, it runs as `sh -c "<command>"`, and the
file must say so, `[sh, -c, "<command>"]`; otherwise the decision is
`invocation_mismatch` and the step runs.

Declare everything the result depends on. Here `rust-toolchain.toml` stands for
the compiler: a tool, variable or service that no input describes can change
without the check noticing.

### GitHub Actions

The policy is in another repository, `<OWNER>/<POLICY_REPOSITORY>`, which the
authors of the change cannot edit. It is checked out at a fixed commit, then
moved out of the workspace:

```yaml
name: test
on: [push]
permissions:
  contents: read
jobs:
  test:
    runs-on: [self-hosted, Linux, X64, attest-ci]
    env:
      ATTEST_KEYS_DIR: /run/attest-ci-keys
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          repository: '<OWNER>/<POLICY_REPOSITORY>'
          ref: '<AUDITED_POLICY_COMMIT_SHA>'
          token: ${{ secrets.POLICY_READ_TOKEN }} # only if it is private
          persist-credentials: false
          path: policy
      - run: |
          policy="$(mktemp -d "$RUNNER_TEMP/policy.XXXXXX")"
          mv policy "$policy/files"
          echo "POLICY=$policy/files" >> "$GITHUB_ENV"
          mkdir -p attest-receipts
      - uses: actions/cache@<AUDITED_COMMIT_SHA>
        with:
          path: attest-receipts
          key: attest-receipts-${{ github.run_id }}-${{ github.run_attempt }}
          restore-keys: attest-receipts-
      - id: attest
        uses: Alien6-Studio/continuum-attest/ci-templates/github/attest-action@<AUDITED_COMMIT_SHA>
        with:
          version: '1.1.0'
          sha256: '<PINNED_LINUX_X86_64_TARBALL_SHA256>'
          step-name: test
          requirements: ${{ env.POLICY }}/requirements.yaml
          trust-store: ${{ env.POLICY }}/trust
          reuse: observe
          reuse-receipts: attest-receipts
          evidence-mode: receipt-only
          key: '<CI_KEY_ID>'
      - if: ${{ steps.attest.outputs.delivered-receipt != '' }}
        env:
          RECEIPT: ${{ steps.attest.outputs.delivered-receipt }}
        run: cp "$RECEIPT" attest-receipts/
```

The outputs `reuse-decision`, `reuse-reason`, `reuse-receipt` and
`reuse-comparison` let later steps act on the result.

### GitLab CI

The policy is held in protected CI/CD variables of type File. GitLab gives
protected variables only to pipelines of protected branches and tags, so
elsewhere the copy fails and nothing runs:

```yaml
stages: [test]

variables:
  ATTEST_KEYS_DIR: /run/attest-ci-keys

include:
  - component: $CI_SERVER_FQDN/continuum-ms/continuum-attest/attest@<AUDITED_COMMIT_SHA>
    inputs:
      job-name: attest-test
      stage: test
      image: '<YOUR_BUILD_IMAGE>@sha256:<PINNED_IMAGE_DIGEST>'
      version: '1.1.0'
      sha256: '<PINNED_LINUX_X86_64_TARBALL_SHA256>'
      step-name: test
      requirements: /tmp/attest-policy/requirements.yaml
      trust-store: /tmp/attest-policy/trust
      reuse: observe
      reuse-receipts: attest-receipts
      evidence-mode: receipt-only
      key: '<CI_KEY_ID>'

# This local definition merges with the job generated by the component.
attest-test:
  before_script:
    - rm -rf /tmp/attest-policy
    - mkdir -p /tmp/attest-policy/trust attest-receipts
    - cp "$ATTEST_POLICY_REQUIREMENTS" /tmp/attest-policy/requirements.yaml
    - cp "$ATTEST_POLICY_TRUST" /tmp/attest-policy/trust/trust.toml
    - cp "$ATTEST_POLICY_PUBLIC_KEY" '/tmp/attest-policy/trust/<CI_KEY_ID>.pub'
  after_script:
    - receipt="$(sed -n 's/^ATTEST_DELIVERED_RECEIPT=//p' ".attest-ci/$CI_JOB_ID/status.env")"
    - if [ -n "$receipt" ]; then cp "$receipt" attest-receipts/; fi
  cache:
    key: attest-receipts
    paths: [attest-receipts/]
```

These lines assume one job at a time in its container. On a shell runner, which
shares `/tmp` between jobs, use a directory that only this job uses. Cache
`attest-receipts/` only, never `.attest-ci/`.

### Steps without outputs

A test usually leaves no file to deliver, so there is nothing to package.
`evidence-mode: receipt-only` publishes its signed receipt alone. The receipt is
unchanged and is verified before it is published, for its signature and its
successful execution. Recipients check it with `attest verify`, not
`attest evidence verify`, which expects a package.

This mode refuses declared outputs, `identity`, `identity-policy` and log
publication, which need a package.

Running `cargo test --locked` twice without a change, with the requirements
above:

| | First run | Second run, `observe` | Second run, `enforce` |
|---|---|---|---|
| Decision | `not_proven`, `no_evidence` | `proven`, `evidence_matches` | `proven`, `evidence_matches` |
| `cargo test` | runs | runs | does not run |
| New receipt | published | published | none: the original one is the proof |

A reused step reports `build_status: not_started`, names the original receipt
by its digest, and exits 0. Nothing is presented as a new execution.

### Observe before you enforce

Start on a step that is not part of a production release, with `reuse: observe`.
Nothing is skipped, and each run says what `enforce` would have done. The job log
shows it, and GitHub also puts it in the job summary:

| Attest | `test` |
|---|---|
| Mode | observe |
| Decision before the step | proven (evidence_matches) |
| Step | run |
| Original receipt | `blake3:882c0c9e0c29f16ed3f8bf475574ddc7bbbd664279d4d7fb061720efba108dde` |
| Check, measured | 0.013 s |
| Step, measured | 6.439 s |
| New result compared | agrees |
| Avoidable, estimated | 6.441 s |
| Not measured | receipt and artifact staging, ci artifact transfer |

The same facts are in `status.json`, under `reuse`:

```json
{
  "schema_version": 1,
  "mode": "observe",
  "decision": "proven",
  "reason": "evidence_matches",
  "detail": "command, declarations, inputs, outputs, signature and key match",
  "action": "executed",
  "receipt": {
    "file": "receipt_20270102T135607Z_test_89f430fc5ee7.yaml",
    "digest": "blake3:882c0c9e0c29f16ed3f8bf475574ddc7bbbd664279d4d7fb061720efba108dde",
    "key_id": "65fde8fc5465a3597191a5a76085f211"
  },
  "check_seconds": 0.013,
  "execution_seconds": 6.439,
  "evidence_seconds": 0.015,
  "comparison": {"outcome": "agrees", "differences": [], "detail": null},
  "estimated_avoidable_seconds": 6.441,
  "unknown_costs": ["receipt_and_artifact_staging", "ci_artifact_transfer"]
}
```

How to read a trial:

| What you see | What it means |
|---|---|
| `proven`, then `agrees` | The step gave the same result again. It is a candidate for `enforce`. |
| `proven`, then `disagrees` | Same command and inputs, another result. Do not enforce: an input is undeclared, or the step is not deterministic. |
| `not_proven` | The step had to run. `reason` says why, and [`attest diff`](specifications/attest-diff-v1.md) shows what changed. |
| `unavailable` | The check could not answer. Under `enforce`, this job would have failed. |

`check_seconds`, `execution_seconds` and `evidence_seconds` are measured.
`estimated_avoidable_seconds` is the execution plus its evidence, minus the
check. It is given only when the results agree. It is not a saving: starting
the runner and transferring receipts and artifacts are not measured, and
`unknown_costs` lists them. A short step can cost more to check than to run.

Switch to `enforce` yourself, step by step; no result does it for you. Each mode
is one word in the CI file, so going back is as short.

### Production releases

Build production releases again, in an environment you control, with `reuse`
off. A proven step means that an allowed key signed a successful execution with
these inputs, this command and these outputs. It does not show that the machine
that ran it was honest.

## Troubleshooting Git provenance

In GitHub Actions and GitLab CI, `attest run` prints one warning on stderr when
Git cannot establish the source commit or the origin:

```text
warning: Git provenance is incomplete: <what is missing, and what to check>
```

The warning does not change the build, the exit code, the receipt or its
signature. The receipt leaves the missing field out; CI variables such as
`GITHUB_SHA` or `CI_COMMIT_SHA` are never used in its place. `--quiet` hides the
warning.

`attest` calls Git itself, so Git and the checkout are needed where `attest`
runs, not only where the job starts:

| Situation | What to do |
|---|---|
| GitHub Actions, no repository found | Run `actions/checkout` before `attest`. In a job container without Git, that action downloads the files without `.git`: install Git in the image first. |
| GitLab CI, no repository found | Check that `GIT_STRATEGY` is not `none` or `empty` for this job. |
| Minimal build image | Install Git in it. GitLab clones from a separate helper image, so a successful checkout does not prove that the build image has Git. |
| Container given only the sources | Run `attest` outside it, around the container command, or mount the whole checkout including `.git`. |
| Custom `--workspace` | Point it to the checkout or a directory inside it. The caller's directory is not used. |
| Git fails for an undetermined reason | Run `git rev-parse HEAD` in the workspace as the same user. If Git rejects the ownership of the directory, run `attest` as the user who owns the checkout; keep that protection enabled. |

`attest doctor --require-source` answers the same questions before the build,
each with a next step, and exits 1 if the receipt would lack its commit or its
repository. It is read-only and uses no network; see
[what it checks](specifications/attest-doctor-v1.md).

On GitHub, the action leaves `attest` on the `PATH`, so a later step can explain
a failed job:

```yaml
      - if: ${{ failure() }}
        run: attest doctor --require-source
```

On GitLab, the component keeps its executable in a temporary directory of its
own job. Use a build image that also contains `attest`, and run the diagnosis in
that same image, since it is the one that may lack Git:

```yaml
attest-doctor:
  stage: .pre
  image: '<YOUR_BUILD_IMAGE>@sha256:<PINNED_IMAGE_DIGEST>'
  script:
    - attest doctor --require-source
```

Without Git in the image, the job stops there and says:

```text
BLOCKING     git.available: git is not installed or is not available on PATH
             -> Install Git in the CI runner or build image before running attest.
```

Without `attest`, these commands show what Git can read without printing the origin URL, which
can contain a job token:

```sh
git --version
git rev-parse --is-inside-work-tree
git rev-parse HEAD
git config --get remote.origin.url >/dev/null && echo "origin is configured"
```

The commit and the origin are separate facts. Without an origin, or with one
that is not an HTTP(S) or SSH URL, the receipt still records the commit but not
the repository. Without a commit, it records no source at all, and a
verification with `--identity-policy` refuses it because that policy compares
the receipt's commit with the certified revision. A missing origin does not
cause that refusal.

A detached HEAD is normal in CI. A shallow clone is enough as long as HEAD is
present, so a full history is not needed here. Never copy Git credentials into a
build image to silence this warning.

## Executable acceptance and refusal examples

[CI adoption contract](../.github/workflows/ci-adoption.yml) runs the actual
GitHub composite action and upload service for acceptance, a failed build,
missing receipt, required/optional signing failures and required/optional
publication failures. The publication refusal uses an invalid artifact name;
it asserts the real upload failure, the final JSON reason and exit code.
This includes a successful build whose required signature cannot be completed.

The same workflow tests the current native binary against a local HTTPS
implementation of GitLab's package-upload contract: successful transfer,
HTTP failure, redirect refusal, invalid TLS, optional failures, receipt
failure, signing failure and verification failure. The fixture does not claim
to be a hosted GitLab identity test. Complete-evidence tests and the recipient
for fresh GitHub OIDC evidence run in network namespaces with no network.
The unauthorized-workflow case retains valid signatures and artifact bytes;
only recipient authorization changes, and the identity-specific refusal is
asserted alongside a passing receipt signature.

For the GitLab identity example, copy
[`ci-templates/gitlab/acceptance.yml`](../ci-templates/gitlab/acceptance.yml)
to `.gitlab-ci.yml` in a GitLab.com checkout of this repository. It declares
its ID token locally, obtains a fresh native workflow-bound receipt, removes
the producer, and runs the identical offline recipient assertions. It needs a
Linux x86_64 runner that permits network namespaces. An inability to disconnect
fails the job; it never retries verification online. A private GitLab issuer
also needs a compatible private Sigstore service and independently supplied
trust roots; merely having a private GitLab server does not provide that
signing service.

The [0.3.1 qualification record](https://github.com/Alien6-Studio/continuum-attest/issues/25)
covers that version only. It includes a real self-managed GitLab pipeline:
fresh provider-issued identity, transferred evidence, offline acceptance, and the specific artifact
and workflow refusals with exit-code assertions. The same delivered evidence
was checked on a second machine without network access. That qualification
used temporary test signing infrastructure; production deployments still need
their own services and independently provisioned recipient trust. Local upload
contract tests remain distinct from this provider acceptance evidence.

To recompute a wrapped receipt's command identity and declared input/output
hashes without `attest.yaml`, see [Wrapped recomputation](wrapped-recomputation.md).
Deliver the input source files as well as the archive's output artifacts.

To find out which steps earlier receipts already cover without a template, call
[`attest check`](specifications/attest-check-v1.md) yourself.

## Equivalent commands without a CI template

This is also the path for disconnected local producers; omit identity signing
when no OIDC/signing service is available:

```sh
attest run --wrap --name build --sign --key '<RELEASE_KEY_ID>' \
  --input src --input Cargo.toml --input Cargo.lock \
  --output target/release/my-service --report wrap.json \
  -- cargo build --release --locked
receipt=$(python3 -c 'import json; print(json.load(open("wrap.json"))["receipt"])')
attest identity sign "$receipt" --bundle identity.sigstore.json
attest evidence pack "$receipt" --output release.attest.tar.zst \
  --identity-bundle identity.sigstore.json
```

Use `--identity-token-env ATTEST_CI_ID_TOKEN` on the identity command for a
GitLab token. For the local-only path, omit that command and `--identity-bundle`.
Packing includes the declared outputs from the current workspace, so preserve
those bytes until the archive has been produced.

## Evidence format and resource bounds

The `attest-evidence/v2` package is a deterministic tar.zst containing the
receipt, declared artifact payloads, referenced capsule manifests and causal
events, and optional workflow bundle. With a publication record it is written
as `attest-evidence/v3`. See the normative
[evidence format and completeness rules](evidence-format.md). Verification
reads entries without extracting them onto the filesystem. Symlink artifacts
store the UTF-8 bytes of the link target path; those bytes establish the recorded link, not
the contents of an undeclared file it might point to. The receipt remains the
signed authority for artifact paths, kinds and digests.

Archive entries use mode 0644; original executable permissions are not part
of this package format. Distribute executable files in your native release
package and check them using `--artifact-root` when those permissions matter.

The reader caps compressed archives and individual entries at 64 MiB,
decompressed archives at 512 MiB and entry count at 10,000. Packing caps total
artifact payloads at 256 MiB. A resource-limit refusal is an operational error,
not a passing or failing assessment of the build. One case differs: a file
read through `--artifact-root` that exceeds 64 MiB fails the `artifacts` check
and exits 1. For larger distributions, see
[large files delivered beside their evidence](large-artifacts.md).
