# Diagnosing a job before it runs, version 1

Status: normative for `attest doctor`, new in 1.1.0. Written from
`src/doctor.rs`; held to it by `tests/doctor_cli.rs` and
`tests/security_invariants.rs`.

`attest doctor` says what would leave the evidence incomplete, unsigned or
impossible to reuse, and what to do about it, before you wait for a build.

## 1. Quick start

Without options, it looks at the current directory and its `attest.yaml`:

```sh
attest doctor
```

Describe the job you are about to run to get the checks that matter for it:

```sh
attest doctor --requirements ../policy/requirements.yaml --step test \
  --receipts ../receipts --trust-store ../policy/trust \
  --sign --key "$key" --require-source
```

An extract of its answer in a repository without an origin:

```text
ok           git.revision: HEAD is commit 7ebb628088c27f88ea97f50fa1a29a42dcedff38
BLOCKING     git.origin: the source commit is recorded but remote.origin.url is missing
             -> Configure the origin remote if repository identification is required.
ok           git.branch: a branch is checked out and will be recorded
blocked: 1 blocking, 0 warning(s), 0 not checked
```

## 2. Statuses

| `status` | Meaning |
| --- | --- |
| `ok` | The check passed. |
| `warning` | Something is missing, and the operation you described does not need it. |
| `blocking` | The operation you described would fail or lack what you asked for. |
| `not_checked` | It cannot be established here. It is never counted as passed. |

What you ask for decides between `warning` and `blocking`:

| Option | Becomes required |
| --- | --- |
| `--require-source` | A source commit and a repository origin |
| `--sign`, with `--key` if needed | The selected signing key, readable and trusted |
| `--identity` | Cosign 3 or later |
| `--receipts`, `--trust-store` | What `attest check` needs to decide on reuse |

`--config` names a pipeline file and `--requirements` a step requirements file;
they exclude each other. `--step` limits the second to one step.

## 3. Checks

| `id` | Question |
| --- | --- |
| `git.available`, `git.worktree` | Is Git installed, and is the workspace in a checkout? |
| `git.revision`, `git.origin` | Can the receipt name its commit and its repository? |
| `git.branch` | Is a branch checked out? A detached checkout is valid. |
| `ci.context` | Is this a GitHub Actions or GitLab CI job? |
| `workspace.storage` | Can receipts be written? |
| `config.pipeline`, `config.requirements` | Is the file readable and valid? |
| `step.program` | Is the program of the step installed? |
| `step.inputs` | Does each declared input exist? |
| `step.outputs` | Can each output be written? One that does not exist yet is normal. |
| `signing.key`, `signing.allowed` | Is there a key to sign with, and do the requirements accept it? |
| `reuse.receipts`, `reuse.trust_store` | Can they be read? |
| `reuse.policy`, `reuse.allowed_keys` | Are the policy files outside the receipts directory, and is an allowed key trusted? |
| `reuse.decision` | Always `not_checked`: only [`attest check`](attest-check-v1.md) decides. |
| `cosign.available` | Is Cosign installed, in a supported version? |
| `identity.service` | Always `not_checked`: it would need the network. |

Identifiers are stable. A check about steps or inputs appears once per step or
problem, and one that does not apply is absent. Some limits are deliberate:

- CI variables only tell which provider runs the job. They never stand in for a
  commit or an origin that Git cannot read.
- The programs used inside a shell command line are `not_checked`.
- Without a managed key, `signing.key` is a `warning` even with `--sign`:
  signing would still work, with a key generated in the workspace that nobody
  else trusts.
- Only the program of a step is looked up, not whether its command works.

## 4. Result

`--format json` prints one object on one line, described by a
[JSON schema](../../schemas/doctor-result-v1.schema.json). Formatted:

```json
{
  "schema_version": 1,
  "verdict": "blocked",
  "checks": [
    {
      "id": "git.origin",
      "step": null,
      "status": "blocking",
      "reason": "the source commit is recorded but remote.origin.url is missing",
      "remediation": "Configure the origin remote if repository identification is required."
    }
  ]
}
```

Branch on `verdict`, `id` and `status`; `reason` and `remediation` are for
people.

| Exit code | Meaning |
| --- | --- |
| `0` | `ready`: nothing blocks. Warnings and unchecked items may remain. |
| `1` | `blocked`: at least one check is `blocking`. |
| `2` | No diagnosis: an invalid option, or a workspace that cannot be read. |

`ready` describes the moment it was asked. It does not predict that the build
succeeds, and it proves nothing to a recipient.

## 5. What it never does

It uses no network, runs no project command, creates no key, signs nothing and
writes no file. Git and Cosign are only asked for facts about the checkout and
for a version. It prints no private key, environment variable, command or
argument, and an origin appears without its user name, password or token. An
invalid file is reported without quoting it, because a parser's message can
repeat its content.
