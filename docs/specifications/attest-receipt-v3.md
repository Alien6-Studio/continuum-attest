# attest receipt, schema version 3

Status: normative for attest 0.1.0 and later, until a receipt schema version 4
is published.

This document specifies what a receipt is, which bytes a signature covers, how
a timestamp token and a workflow identity proof attach to it, and how step
hashes are computed. It is written from the implementation
(`src/storage/receipt_format.rs`, `src/hashing.rs`, `src/crypto/`,
`src/identity.rs`) and is held to it by the fixtures under `tests/fixtures/`.
The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

## 1. Scope

A receipt is the record a run leaves of what it did. A verifier that holds a
receipt, the producer's public key and, optionally, the workspace the run used
can decide whether the receipt was altered, who signed it, when, and whether
the run's outputs can be reproduced.

A receipt makes claims. It is not proof that the runner was honest: fields
under `provenance` and `isolation` are signed observations by the runner, not
independent evidence of runner integrity.

## 2. Encoding

A receipt is stored as a YAML document. A reader MUST accept a receipt of at
most 16 MiB and MUST refuse a larger one. A reader MUST refuse a field this
specification does not define, in the receipt and in every object below. A
field added later is therefore not silently ignored by an older reader; see
section 9. This includes the objects under `provenance`, such as
`provenance.execution`, whose `mode` variants accept no other field.

A document that cannot be read as a receipt under these rules (a syntax
error, a missing required field, a field of the wrong type, an unknown field)
fails the `schema` check, the remaining checks are skipped, and the verdict is
`fail`.

The signed bytes are not the YAML text. They are defined in section 4, so that
reformatting a stored receipt does not invalidate its signature.

## 3. Fields

| Field | Type | Meaning |
| --- | --- | --- |
| `schema_version` | integer | Receipt schema. Written as 3 by attest 0.1.0 and later. A reader of version 3 refuses a receipt where it is absent or below 3 (section 9). |
| `pipeline_hash` | string | Hash identifying the pipeline definition the run executed. |
| `steps` | array of step results | One entry per executed step. |
| `timestamp` | RFC 3339 UTC date-time | When the receipt was produced. Inside the signed bytes. |
| `total_duration_secs` | integer | Wall time of the run. |
| `signature` | string or null | Hex Ed25519 signature, 64 bytes. |
| `signer_public_key` | string or null | Hex of the raw 32-byte Ed25519 public key of the signer. |
| `attest_version` | string | Version of attest that wrote the receipt. |
| `causal_events` | array of strings | Identifiers of the causal events recorded during the run. |
| `causal_chain_hash` | string or null | Root hash of the causal chain for the run. |
| `reproducibility` | object, optional | Result of a double-build check: `verified`, `runs`, `method`. Absent means not checked. |
| `provenance` | object, optional | Execution provenance, section 3.2. |
| `timestamp_token` | string, optional | RFC 3161 token, base64 DER, section 5. Outside the signed bytes. |
| `isolation` | object, optional | Which isolation controls were in force, control by control. Absent says nothing about isolation. Fields in section 3.3. |

An optional field that is absent MUST be omitted when the receipt is written,
not written as null, so that receipts written before the field existed keep
their bytes and their signatures. `signature`, `signer_public_key`,
`causal_chain_hash` are always present, as null when unset.

### 3.1 Step result

`name`, `input_hash`, `output_hash`, `duration_secs`, `exit_code`,
`cache_hit`, `stdout`, `stderr`, and optionally `capsule_hash`.

`input_hash` and `output_hash` are manifest hashes, section 6. `capsule_hash`
is present only for a step that ran in a capsule; it is the BLAKE3 digest, in
lowercase hex, of the capsule manifest's canonical serialization
(`attest-capsule/v1`).

### 3.2 Provenance

`provenance` records `invocation_id`, `started_at`, `pipeline_name`, `source`
(`repository`, `commit`, `branch`, `tracked_dirty`), `runner_os`,
`runner_arch`, `ci` (`provider`, `run_id`, `job_id`), `steps` (`name`,
`needs`, `command_hash`, `inputs`, `outputs`), `artifacts` (`step`, `path`,
`kind`, `digest`, `algorithm`) and `execution`.

`execution` is `{"mode": "native"}` or `{"mode": "wrapped", "command": [...]}`.
Its absence MUST NOT be read as native or as wrapped. A wrapped command keeps
argument boundaries so that a verifier can recompute its identity without the
producer's pipeline file.

### 3.3 Isolation report

`isolation` records `mode`, `platform`, `controls` and, when any step ran in
a capsule, `capsule_steps`.

- `mode` is `none`, `process`, `container` or `strict-container`.
- `platform` is the OS the controls were applied on.
- `controls` lists one entry per control, each with `name`, `status` and
  `detail`. A name is one of `network`, `filesystem`, `capabilities`,
  `environment`, `memory`, `open-files`, `cpu`, `timeout`. `status` is
  `enforced`, `not-enforced` (the control exists but was not applied) or
  `not-available` (the platform cannot apply it); no other value is read,
  and an unknown one is refused. `detail` says what enforced the control, or
  why nothing did.
- `capsule_steps` names the steps that ran in a capsule. For those steps the
  capsule's own controls apply (no network, read-only root, declared
  environment only), not the rows in `controls`. Omitted when empty.

The name of a mode is not a guarantee; each row is. A verifier reports the
rows and does not infer a control from the mode.

## 4. The signed bytes

The signature covers exactly the output of this procedure.

1. Take the receipt as an object.
2. Set `signature`, `signer_public_key` and `timestamp_token` to null (they
   are then omitted or written as null as their field rules require; the
   reference implementation clears them before serializing, so the first two
   serialize as `null` and the token is omitted).
3. Sort `steps` by `name`, byte-wise.
4. Sort `causal_events` byte-wise.
5. Serialize as compact JSON (no insignificant whitespace), with object fields
   in the order of the table in section 3, and the fields of nested objects in
   the order this specification lists them, optional absent fields omitted.
6. The signed message is the UTF-8 bytes of that string.

Timestamps inside the signed bytes (`timestamp`, and every other date-time the
receipt carries) are written in one canonical form: UTC with the suffix `Z`,
and 0, 3, 6 or 9 fractional digits, whichever is the shortest that loses no
precision. A writer MUST emit that form. A reader accepts any RFC 3339
date-time with a numeric offset or `Z`, converts it to UTC, and re-emits the
canonical form when it recomputes the signed bytes. A leap second (`:60`), a
year outside 0000-9999 and any spelling that is not RFC 3339 are refused.

`signature` is the Ed25519 signature (RFC 8032) over that message, hex-encoded.
`signer_public_key` is the signer's raw public key, hex-encoded.

The three cleared fields exist only once signing has happened. Clearing them
is what lets a receipt be signed, then timestamped, and still verify.

Everything else the receipt says is signed, including `timestamp`,
`provenance`, `isolation` and `reproducibility`. Changing any of them after
signing MUST make signature verification fail.

A verifier MUST NOT accept a receipt as signed on the strength of a signature
that verifies against the key the receipt itself names. Whether that key is
trusted is decided by the recipient's trust material (see
`attest-trust-bundle-v1.md`), not by the receipt.

### 4.1 Key identity

A key's identifier is the first 16 bytes of the BLAKE3 digest of its raw
32-byte public key, in lowercase hex (32 characters).

## 5. Timestamp token

A receipt MAY carry `timestamp_token`: an RFC 3161 token, base64 DER, issued by
a timestamp authority.

The token's message imprint is the SHA-256 digest of the **signature bytes**
(the decoded 64 bytes, not their hex form, and not the receipt body). Signing
binds the body; timestamping binds the signature; together they place a
specific signature by a specific key at a time the signer did not choose.

The token is outside the signed bytes because it is issued after the signature
exists. Its integrity comes from the authority's own signature.

A verifier reading a token has two separate questions: whether the token
covers this signature, and whether the authority really issued it. The first
needs only the token. The second needs the authority's certificate to be
pinned by the recipient; a verifier MUST NOT treat a token as proof of time
without it.

## 6. Manifest hashing

`input_hash` and `output_hash` are `blake3(manifest_bytes)` in lowercase hex,
where the manifest is a UTF-8 text document (`attest-manifest/v1`):

```text
attest-manifest/v1\n
run:<blake3-hex-of-step.run-utf8-bytes>\n          (input manifests only)
f:<blake3-hex-of-file-content> <normalized-relative-path>\n
l:<blake3-hex-of-symlink-target-string> <normalized-relative-path>\n
```

- Entries are sorted by the byte-wise order of the normalized path.
- The `run:` line, present only in input manifests, binds the step's command;
  it is domain-separated from file contents by its prefix.
- Symlinks are never followed. A symlink whose target lies outside every
  declared path is an error (`SymlinkUndeclared`), and so is one that escapes
  the workspace root.
- A parent directory of a declared path that is a symlink is an error, so a
  declared path cannot reach outside the workspace through its parents. A
  symlinked directory found inside a declared directory is recorded as a
  symlink and not entered.
- Anything that is not a regular file, a directory or a symlink (a FIFO, a
  socket, a device) is an error, and is refused before it is opened.
- A declared path that does not exist is an error, never a silent skip.
- Directories contribute no line; empty directories are invisible.

The manifest header is the format identifier. A manifest of another header
MUST NOT be interpreted as this one.

## 7. Workflow identity evidence

A receipt MAY be accompanied by a keyless signature over its exact bytes,
made by a CI workflow and recorded in the Sigstore transparency log. It is
carried as a Sigstore bundle (media type
`application/vnd.dev.sigstore.bundle.v0.3+json`) beside the receipt, not
inside it. It answers a different question from section 4: which workflow
produced this receipt, not which key.

- The signed message is the **receipt file's bytes** as stored, not the signed
  bytes of section 4. Reformatting the receipt file therefore breaks this
  proof while leaving the key signature valid.
- The bundle MUST hold a blob signature (`messageSignature`) and exactly one
  leaf certificate; a DSSE envelope, a bare public key or a certificate chain
  is refused. A bundle is at most 4 MiB.
- The recipient supplies a policy: `issuer`, `repository`, `workflow`
  (the full certificate subject, including its `@ref` suffix), `revision` (a
  full lowercase SHA-1 or SHA-256 commit id) and a local Sigstore trusted
  root. Values are exact matches, never patterns. `issuer`, `repository` and
  `workflow` MUST be HTTPS URLs without credentials.
- The trusted root MUST come from the recipient, never from the evidence being
  checked, and the policy and root MUST arrive independently of it.
- Verification runs without network access. It checks the signature, the
  certificate chain, the transparency log proof and the signed certificate
  timestamp, then that the certificate's source repository
  (OID 1.3.6.1.4.1.57264.1.12) and source revision (1.3.6.1.4.1.57264.1.13)
  equal the policy. The receipt's own `provenance.source.commit` MUST also
  equal the policy revision; the receipt is the runner's claim, the
  certificate is the provider's.
- Verification requires Cosign 3 or later.

A verified workflow identity authorizes the receipt's workflow. It does not
show that the same principal signed any artifact.

## 8. Verification outcome

A verifier reports five checks, in this order: `schema`, `consistency`,
`signature`, `timestamp`, `recompute`, each `pass`, `fail` or `skipped`.

`consistency` is a structural check of the receipt alone: `attest_version` is
not empty; `pipeline_hash` is 64 lowercase hex characters; there is at least
one step; and every step's `input_hash` and `output_hash` is 64 lowercase hex
characters. It reads no workspace and no key.

A recipient's policy then lists requirements. The set is closed, 14 names:
`signature`, `timestamp`, `recompute`, `linkage`, `trust`, `success`, `sbom`,
`provenance`, `revision`, `identity`, `artifacts`, `capsule`, `log-inclusion`,
`log-consistency`. A policy that names anything else is an error, not an
ignored line. A requirement whose check was skipped is unmet. The overall
verdict is `fail` if any check failed or any requirement is unmet.

A trust store that cannot be loaded (damaged, unreadable) fails the
`signature` check with the reason; it is reported as a failed check, not as an
operational error, and the process exits with the verdict's code.

`tests/fixtures/verdicts/` records the expected outcome case by case; it is
the executable form of this section.

## 9. Versioning

`schema_version` is the version of the receipt format.

- A verifier MUST fail the `schema` check for a receipt whose version is
  greater than the one it reads, with a message that tells the reader to
  upgrade, and MUST skip the remaining checks: it cannot know what they
  mean for fields it has not seen.
- A verifier MUST fail the `schema` check, and skip the remaining checks, for
  a receipt whose `schema_version` is absent or lower than the one it reads.
  Such a receipt names no released version, and reading it by the rules of
  another version would be a guess.
- A verifier SHOULD accept every version it has ever documented as released.
  Versions 1 and 2 were never released; version 3 is the only version a
  published attest has written.
- A change that alters the signed bytes of an existing receipt, removes a
  field, changes the meaning of a field, or adds a required field is a new
  schema version.
- An optional field that is omitted when absent leaves existing receipts and
  their signatures byte-identical, and is the only kind of addition made
  within a version. A reader that predates it refuses a receipt that carries
  it (section 2); that is a consequence the compatibility policy accounts
  for, not a silent acceptance.
