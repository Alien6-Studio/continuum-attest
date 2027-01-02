# Comparing receipts, version 1

Status: normative for `attest diff`, new in 1.1.0. Written from `src/diff.rs`;
held to it by `tests/diff_cli.rs` and `tests/security_invariants.rs`.

`attest check` says that a step is not proven and gives one reason.
`attest diff` shows what changed: between two wrapped receipts, or between one
and the workspace. It runs no command, writes no file and uses no network.

```sh
attest diff base.yaml other.yaml --trust-store trusted/   # two executions
attest diff base.yaml --workspace .                       # since an execution
```

**A comparison never authorizes reuse.** Two receipts can be identical and
both unacceptable. Only [`attest check`](attest-check-v1.md) decides.

## 1. What is compared

| Aspect | `reason`, as in `attest check` |
| --- | --- |
| Step name | none |
| Command, argument by argument | `command_mismatch` |
| Declared inputs, declared outputs | `declaration_mismatch` |
| Input bytes | `input_modified`, `input_missing` |
| Output bytes | `output_modified`, `output_missing` |
| Exit code | `execution_failed` |

Each has a `status`:

- `same` or `changed`;
- `undetermined`: the evidence does not say, for example because a declared
  file cannot be read. It is never counted as the same;
- `not_compared`: a workspace has no exit code.

The verdict is `same` only when nothing is `changed` or `undetermined`.

The signer and the recorded source, host and time are listed under
`provenance`. Two honest executions of one step differ there, so these
differences do not change the verdict or the exit code.

`--trust-store` adds whether each receipt verifies and its key is trusted now:
`trusted`, `not_trusted`, or `not_evaluated` without the option. This does not
change the verdict either.

Arguments may hold secrets. Only their number and the positions that differ
are shown, the program being position 0. `--show-arguments` prints them.

## 2. Naming the input files that changed

A receipt records one digest for all its inputs: it proves that something
changed, not which file. To be able to name the files later, keep the input
manifest when the step runs:

```sh
attest run --wrap --name test --input src --input Cargo.lock \
  --input-manifest test.inputs --sign --key "$key" -- cargo test --locked
```

The manifest lists one digest and path per input file. It is written beside
the receipt, and the signed receipt is the same with or without it. Keep it
with the receipt, then pass it back; repeat the option to name one per receipt:

```sh
attest diff base.yaml other.yaml \
  --input-manifest base.inputs --input-manifest other.inputs
```

A manifest is believed only if it hashes to the digest a compared receipt
records. One that matches neither is refused with exit code `2`. Without the
manifests the comparison still works, `files` is null and `detail` says why.
Output files need none: a receipt records each of them.

The manifest holds file names. Treat it like the receipt, which holds the
command, and not as public by default.

## 3. Result

`--format json` prints one object on one line, described by a
[JSON schema](../../schemas/diff-result-v1.schema.json). One compared aspect,
formatted:

```json
"inputs": {
  "status": "changed",
  "reason": "input_modified",
  "base_digest": "35366e3ab3b58e094ba5c653385504890f904c03545d7529d0f1c63cccdbd4a4",
  "other_digest": "7fc83b1494e8e822e476753b985d832a12b147b3e0fdebc938a70d17ea956066",
  "files": [{"path": "src/app.txt", "change": "modified"}],
  "detail": null
}
```

Branch on `verdict`, `status` and `reason`; `detail` is for people.

| Exit code | Meaning |
| --- | --- |
| `0` | `same`. |
| `1` | `different`, including when something could not be determined. |
| `2` | No comparison: an unreadable file, not a wrapped receipt, an unrelated manifest. |

Only receipts of `attest run --wrap` are compared. Receipts of a native
pipeline are refused.
