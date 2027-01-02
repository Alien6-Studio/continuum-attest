# Checking reusable evidence, version 1

Status: normative for `attest check`, new in 1.1.0. Written from `src/check.rs`;
held to it by `tests/check_cli.rs` and `tests/security_invariants.rs`.

`attest check` answers one question, offline: which of these build and test
steps are already covered by signed evidence that still matches this
workspace? It decides and reports. It runs no command, writes no file, uses no
network, restores no artifact and skips nothing by itself.

```sh
attest check --requirements requirements.yaml --workspace . \
  --receipts ./receipts --trust-store ./trusted --format json
```

`--workspace` defaults to the current directory and `--format` to `text`.
`--step NAME` checks that step only; the whole file must still be valid.

## 1. Requirements

A YAML file written by whoever relies on the evidence, described by a
[JSON schema](../../schemas/step-requirements-v1.schema.json).

```yaml
schema_version: 1
steps:
  - name: build
    command: [cargo, build, --release, --locked]
    inputs: [src, Cargo.toml, Cargo.lock, toolchain.txt]
    outputs: [target/release/my-service]
    allowed_keys: [0123456789abcdef0123456789abcdef]
  - name: test
    command: [cargo, test, --locked]
    inputs: [src, tests, Cargo.toml, Cargo.lock, toolchain.txt]
    outputs: []
    allowed_keys: [0123456789abcdef0123456789abcdef]
```

Every field is required.

| Field | Meaning |
| --- | --- |
| `name` | The name given to `attest run --wrap --name`. Unique in the file. |
| `command` | The exact argument vector, as given after `--`. It is compared element by element and never passed to a shell. |
| `inputs` | Everything the result depends on, as given to `--input`. At least one. |
| `outputs` | Everything the step produces, as given to `--output`. An empty list states that there is none. |
| `allowed_keys` | Ids of the keys allowed to vouch for this step, as `attest keys list` prints them. |

`inputs` and `outputs` are compared with the receipt's declarations exactly,
order and spelling included. A path is relative to the workspace, separated by
`/`, and has one spelling: `src`, not `src/`, `./src` or `a/../src`. Declare
the paths to `attest run --wrap` in that same form.

A file is refused, with exit code `2`, when its `schema_version` is not `1`,
when a field is unknown, missing or written twice, when two steps have the same
name, when two paths of a step overlap, or when two steps declare the same
output or one under the other.

### Run a step as it is defined

Typing the same command and declarations twice, once in the requirements and
once for `attest run --wrap`, invites a mismatch. Run the definition instead:

```sh
attest step run test --requirements requirements.yaml --sign --key "$key"
```

It is `attest run --wrap` with the step's `name`, `command`, `inputs` and
`outputs`, and gives the same receipt. It runs the one step you name, from the
requirements file you name, and nothing is looked up elsewhere. There is no
option to change part of a definition. `command` is executed directly: a step
that needs a shell says so, `[sh, -c, "make && make test"]`, and that is a
different command from `[make, test]`. `attest check` never executes anything.

`attest step show test --requirements requirements.yaml --format json` prints
the definition without running it: `schema_version`, `name`, `command`,
`inputs` and `outputs`. Both commands refuse an unknown step with exit code `2`.

Whoever can change the requirements can change the command: `attest step run`
deserves the care you give to any script of the project.

### Build context

A receipt says nothing about what was not declared. The compiler, the base
image, a feature flag or the target platform matter to a result and are not
recorded. Write them to a file and declare it as an input:

```sh
{ rustc --version --verbose; uname -sm; } > toolchain.txt
attest run --wrap --name build --input src --input toolchain.txt ...
```

The runner that checks writes its own `toolchain.txt` the same way. A
different toolchain is then a modified input, and a missing file is a missing
input; neither is proven.

## 2. Decision

A step is `proven` only when one receipt satisfies all of these:

1. It is a wrapped receipt of one step, and its command and declarations agree
   with the hashes it records.
2. Its argument vector, inputs and outputs are the required ones.
3. Its signature verifies, with the engine `attest verify` uses. A timestamp
   is optional, and refused if present and invalid.
4. The signing key is in the trust store, is not revoked, and is one of the
   step's `allowed_keys`.
5. The execution succeeded.
6. The declared inputs, hashed now, give the recorded hash.
7. The declared outputs are all in the workspace and, hashed now, give the
   recorded hash.

A check that was skipped or could not finish counts as not satisfied.

**Revocation is stricter than in `attest verify`.** There, a receipt
timestamped before a revocation stays valid as history. Here, a key that is
revoked now vouches for nothing, whatever the receipt's date.

**Several receipts.** Identical copies count once. Among acceptable receipts
for the same command and current inputs, all must agree: two different outputs,
or a success and a failure, make the step `ambiguous_evidence` even if one of
them matches the workspace. A receipt that would be refused anyway cannot make
a step ambiguous. When several agree, the one with the lowest digest is
reported, so neither file names nor directory order change the result.

**The requirements and the trust store are the verifier's.** Neither may be
inside the receipts directory. Do not take them from the same place as the
receipts.

## 3. Result

`--format json` prints one object on one line, described by a
[JSON schema](../../schemas/check-result-v1.schema.json). Formatted here:

```json
{
  "schema_version": 1,
  "verdict": "not_proven",
  "steps": [
    {
      "name": "build",
      "decision": "not_proven",
      "reason": "output_missing",
      "detail": "step 'build': declared output not found: app.txt",
      "candidates": 1,
      "receipt": null
    },
    {
      "name": "test",
      "decision": "proven",
      "reason": "evidence_matches",
      "detail": "command, declarations, inputs, outputs, signature and key match",
      "candidates": 1,
      "receipt": {
        "file": "receipt_20270102T124945Z_test_97c53e7c90a1.yaml",
        "digest": "blake3:97c53e7c90a1eb8cc33eaeb3913607e036cd17c90444e52f72ddcc04621ba316",
        "key_id": "6d475ae974c68ab9d6d9b2b8c85ce8db"
      }
    }
  ],
  "ignored_files": []
}
```

Steps are in requirements order and all are evaluated. `candidates` counts the
distinct receipts that name the step. `receipt` is null unless the step is
proven. `conflicting_receipts` is present only for `ambiguous_evidence`.
`ignored_files` lists the `.yaml` and `.yml` files that are no receipt. The
bytes depend only on what was checked: there is no time and no duration.
Branch on `decision` and `reason`; `detail` is for people and may change.

| `reason` | Meaning |
| --- | --- |
| `evidence_matches` | The only one that goes with `proven`. |
| `no_evidence` | No receipt names the step. |
| `unusable_receipt` | Receipts name it; none is a complete, consistent wrapped receipt. |
| `command_mismatch` | Another argument vector was run. |
| `declaration_mismatch` | Other inputs or outputs were declared. |
| `signature_invalid` | Unsigned, or altered since it was signed. |
| `key_unknown` | The key is not in the trust store. |
| `key_revoked` | The key is revoked. |
| `key_not_allowed` | The key is trusted, and not for this step. |
| `execution_failed` | The recorded execution failed. |
| `input_missing`, `input_modified` | A declared input is absent, or the inputs changed. |
| `output_missing`, `output_modified` | A declared output is absent, or the outputs changed. |
| `recomputation_incomplete` | A declared path exists and could not be hashed. |
| `ambiguous_evidence` | Acceptable receipts disagree. |

When no receipt fits, the reason is that of the one that came closest.

| Exit code | Meaning |
| --- | --- |
| `0` | Every step is proven. |
| `1` | At least one step is not. An empty receipts directory is this case. |
| `2` | The question could not be asked: invalid requirements, an unknown `--step`, an unreadable trust store, or a workspace or receipts directory that does not exist. |

On exit `2`, `--format json` prints an error record instead of a report:

```json
{"detail":"cannot read nowhere: No such file or directory (os error 2)","error":"operational","subject":"requirements.yaml","verdict":"error"}
```

An invalid command line exits with `2` and a message on stderr only. Only
`0` allows all the steps to be reused. To decide step by step on exit `1`, read
`decision` in the report; never do so on exit `2`.

To see what changed since a receipt, file by file, use
[`attest diff`](attest-diff-v1.md). When the artifact is missing, and an
evidence package holds it, [restore it](../evidence-format.md#restoring-the-outputs)
and check again.

## 4. Limits

- A proven step says that the recorded execution matches the requirements. It
  does not say that the runner was honest, nor that the command gives the same
  result again. Allow only keys held where you would trust the build itself.
- An input that is not declared is invisible: an environment variable, a
  network dependency, an unpinned tool, the clock. A test that depends on one
  must not be reused.
- The workspace must not change during the check, nor between the check and the
  use of its result.
- `output_missing` is a fact about the workspace. Nothing says that the
  artifact can be rebuilt or fetched.
- An empty directory in a declared path adds nothing to its hash.
- Only files directly in the receipts directory are read. Receipts of a native
  pipeline are not reusable evidence.

## 5. Cost

Receipts are read once and compared with the requirements before any
signature is verified. One signature is verified per distinct claim, unless it
is refused. A workspace file is read once per check, however many steps and
receipts declare it. Nothing is kept between two checks.

`cargo bench --bench check_evidence` measures selection, verification and
recomputation for 1 to 1,000 receipts. `tests/check_cost.rs` fixes the number
of signatures verified and files read, without depending on a duration.

## 6. Try it

Two workspaces, one key, and nothing but `attest` and a shell:

```sh
cd "$(mktemp -d)" && mkdir -p one/src receipts
echo hello > one/src/message.txt
key=$(cd one && attest keys generate --name demo)
cp -R one/.attest/trust trusted && cp -R one/src two-src

(cd one && attest run --wrap --name build --input src --output app.txt \
  --sign --key "$key" -- cp src/message.txt app.txt)
(cd one && attest run --wrap --name test --input src \
  --sign --key "$key" -- grep -q hello src/message.txt)
cp one/.attest/receipts/*.yaml receipts/

cat > requirements.yaml <<EOF
schema_version: 1
steps:
  - name: build
    command: [cp, src/message.txt, app.txt]
    inputs: [src]
    outputs: [app.txt]
    allowed_keys: [$key]
  - name: test
    command: [grep, -q, hello, src/message.txt]
    inputs: [src]
    outputs: []
    allowed_keys: [$key]
EOF
check() {
  attest check --requirements requirements.yaml --workspace "$1" \
    --receipts receipts --trust-store trusted; echo "exit $?"
}

check one                              # both proven, exit 0
mkdir two && mv two-src two/src
check two                              # build: output_missing; test proven; exit 1
echo changed > two/src/message.txt
check two                              # both input_modified, exit 1
```
