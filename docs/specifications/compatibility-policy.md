# Compatibility policy

Status: normative since 1.0.0. Section 5 names the refusals not yet covered by
a test.

Evidence outlives the software that wrote it. A receipt signed today may be
verified in years by a release that does not exist yet, by someone who was not
there. This policy says what that person can rely on. MUST, SHOULD and MAY are
used as in RFC 2119.

## 1. Three kinds of version

They move independently and MUST NOT be confused.

| Kind | Examples | What it names |
| --- | --- | --- |
| Release version | `0.4.0`, `1.0.0` | The attest software. Semantic versioning: the CLI, the library and their documented behavior. |
| Format version | receipt `schema_version` 3; `attest-archive/v1`; `attest-evidence/v2`; trust bundle schema 1; `attest-publication/v1`; `attest-log/v1`; `attest-capsule/v1`; `attest-manifest/v1` | The shape and meaning of one kind of evidence on disk. |
| Output version | The machine-readable results a command prints (verdicts, reports) | The shape of what a tool reads from attest. |

A release writes a fixed set of format versions (listed for 0.1.0 to 0.3.1, 1.0.1 and 1.0.2 in
`tests/fixtures/compat/README.md`). A new release version
does not by itself change any format version, and a format version changes
only for the reasons in section 3.

The NDJSON record emitted by `attest verify --format json RECEIPT` has the
[verification result v1 schema](../../schemas/verification-result-v1.schema.json),
identified by `urn:continuum-attest:verification-result:v1`. The identifier
belongs to the published schema. Instances retain their existing fields.
`attest check` has its own [contract](attest-check-v1.md), with a schema for
the requirements it reads and one for the report it prints.
So have [`attest diff`](attest-diff-v1.md) and
[`attest doctor`](attest-doctor-v1.md) for their reports.
Archive and interoperability results have separate contracts. A breaking
change to a versioned output requires a new output schema and a major CLI
release under section 4, independently of any evidence format change.

## 2. What a recipient can rely on

From 1.0, for every format version a published release has written:

1. A later release MUST verify evidence of that version, or refuse it with a
   diagnostic that says why (section 5). It MUST NOT verify it differently:
   the verdict a recipient obtains for the same evidence, trust material and
   instant is the same.
2. The executable form of this promise is `tests/compat_fixtures.rs` and
   `tests/verdict_fixtures.rs`. A fixture written by a published release is
   never regenerated and never edited. A change that makes one fail is either
   a regression or a withdrawal of support, and a withdrawal is a decision
   made and recorded, not a side effect (section 6).
3. A format version stays readable after it stops being written. Retiring the
   ability to read one is a major release and is announced one minor release
   ahead.

## 3. What changes a format version

A new format version is required for any change that

- alters the bytes a signature, hash or digest covers for existing evidence;
- removes a field, or changes what a field means;
- adds a field a reader is required to understand;
- adds a field and the earlier reader refuses unknown fields. Within a version
  the only permitted addition is an optional field omitted when absent, which
  leaves every existing receipt byte-identical; an older reader still refuses
  a receipt that carries it, so such an addition MUST be documented in the
  release notes of the release that makes it;
- changes how a verdict is derived from the same evidence.

The refusal that protects the reader is part of the format: a verifier MUST
refuse a version greater than the ones it knows, and MUST NOT guess at its
fields. The diagnostics are listed in section 5.

## 4. What may change within a release line

Within a format version, and from 1.0 within a major release version:

| Surface | May change | May not change |
| --- | --- | --- |
| Formats | Nothing that section 3 lists. | Anything section 3 lists. |
| Verification verdicts | Wording of details and warnings. | Which checks run, their order, their status for given evidence, the overall verdict, which requirements are unmet. |
| CLI | New commands, new options with defaults that preserve behavior, new output fields. | Removing or renaming a command or option, changing a default, changing what an option means. |
| Exit codes | Nothing already assigned. | The meaning of an exit code, in particular 0 for success and the nonzero code for a failed verdict. A wrapped build's own exit code is preserved. |
| Machine-readable results | Adding a field. | Removing or renaming a field, changing its type or meaning. Consumers MUST ignore fields they do not know. |
| Library API | Additions. | Removing or changing a public item, in a minor release. |

The verdict fixtures state the first two rows case by case. Wording is not
part of a verdict because wording may improve without changing what the
verdict means.

## 5. Unsupported versus malformed

A verifier distinguishes two failures and says which.

- **Unsupported**: well formed, but of a version this release does not read. The
  diagnostic names the version found and the ones read, and where it helps
  says to upgrade. It is never reported as corruption. Receipt: the `schema`
  check fails with "upgrade attest" and the other checks are skipped. Bundle:
  "unsupported bundle schema N; this verifier reads 1". Archive, evidence,
  capsule and log configuration: "unsupported ... format 'X'" with the
  expected one.
- **Malformed**: not parseable as the version it declares, or failing its own
  integrity rules (unknown fields, a hash that does not match, a signature that
  does not verify). The diagnostic says what is wrong.

Each refusal listed above is exercised by a test that starts from a real
fixture with only its declared version changed. The publication record,
checkpoint comparison and original-evidence formats also refuse an unknown
version in the implementation; their refusal is not yet exercised by a test.

## 6. Changing an expectation

A fixture or recorded verdict is changed only by an explicit versioning
decision, in review, stating which of the following it is:

- a regression: the code is fixed, the fixture stays;
- a new behavior for a new format version: the old case stays as the record of
  the previous contract and a new case is added;
- a withdrawal of support for something a release wrote: a major release, an
  entry in the release notes, and the old fixture kept with the test that
  asserts the refusal.

`tests/fixtures/CHECKSUMS` makes a change to a fixture visible in review as a
change to a recorded digest, and the tests have no mode that rewrites a
fixture.

The default evidence policy requires chain linkage for every format it reads.
Archives written as `attest-evidence/v1` by 0.3.0 contain no causal events,
so the verifier reports linkage as unmet under the default policy. A
recipient who accepts the guarantees provided by v1 can verify those archives
with `attest evidence verify --require signature,success,artifacts` and the
independently configured trust store. This policy verifies the existing
archive without transforming its evidence.

## 7. What a producer and a recipient must keep

For evidence to be verifiable later, someone has to keep:

- the **original signed bytes**: the receipt file exactly as written, and any
  workflow identity bundle beside it, since that signs the file's bytes
  (`attest-receipt-v3.md`, section 7). Re-serializing a receipt can break a
  proof that the signature check does not catch;
- the **verification material**: the producer's public keys, the timestamp
  authority's certificate when a token is relied on, and the Sigstore trusted
  root when workflow identity is;
- the **recipient's trust configuration**: the issuer key id pinned out of
  band and every trust bundle accepted, since revocation is judged from them;
- the **policy** the verdict was judged against and the instant it was judged
  at, to reproduce the verdict.

Migration is the recipient's act, never silent: a tool that converts evidence
to a newer format produces new evidence and MUST NOT replace the original.

## 8. Scope

Covered: the formats named in section 1, the verification verdict, the exit
codes, the machine-readable results of the verification and trust commands, and
the library surface documented as public.

Not covered: the wording of messages, the layout of human-readable output,
internal modules, the on-disk layout of a workspace outside the formats above,
and the documentation site, which describes attest and is not normative. The
normative documents are this directory and the fixtures.
