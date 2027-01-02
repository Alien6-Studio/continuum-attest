# Pre-1.0 security review

Process and record for issue #36. The report itself is a separate deliverable
and is added under `docs/reviews/` when delivered.

**Status: no report is published in this repository.** The closed issue is not
one. A review is cited as evidence only once a public report states its author,
scope, reviewed revision, date and the status of its findings.

## 1. Reviewer

| | |
| --- | --- |
| Reviewer | `coopyrightdmin`, maintainer of the project |
| Independence | **Not independent.** The reviewer decided the design questions this review examines. |
| Delivery date | none recorded |
| Reviewed revision | none recorded; the report states it |

What this review cannot bring: a view free of the project's own assumptions.
The report states which findings a reader outside the project would be best
placed to challenge. An independent review can be added later; it uses this
document unchanged, and 1.0.0 is not described as externally reviewed until
one is recorded here.

## 2. Scope

In scope, with the reviewer given `docs/threat-model.md` and
`docs/specifications/`:

- **Signing**: receipt signed bytes, key identity, timestamp token binding,
  workflow identity checks.
- **Trust updates**: bundle examination, import and pinning rules, revocation
  semantics, replay and rollback.
- **Verification**: the five checks, requirements, how skipped is treated,
  reproducibility of verdicts.
- **Archive and evidence handling**: extraction paths, links, size limits,
  duplicate entries, version refusal.

Out of scope, as the threat model section 3.6 excludes them: a compromised
verifier or recipient host, the recipient's pinned roots, side channels,
coercion, absolute time. The report records every exclusion it adds.

The reviewer states whether the implementation matches the specifications and
the threat model, and lists each place it does not.

## 3. Classification

A finding is **release-blocking** when any of these holds:

1. A verdict of pass can be produced for evidence that a recipient following
   the specifications would reject.
2. A requirement can be satisfied without the property it names.
3. Evidence or trust material can make the verifier read, write or execute
   outside what the specification permits.
4. Trust material can be rolled back, replayed or substituted against the
   rules of the trust bundle specification.
5. The documentation claims a guarantee the implementation does not give.

Anything else is **non-blocking**: recorded, scheduled, not a condition of
release. A finding the reviewer cannot classify by these criteria is a defect
in the criteria and is resolved by amending them, not case by case.

## 4. Handling findings

- Each code-level security fix includes a regression test that fails on the
  code before the fix, referenced from the finding.
- A finding that cannot be tested automatically names its validation method.
- The reviewer rechecks every blocking fix and records the result.
- A change to a reviewed security property after the reviewed revision gets a
  documented follow-up assessment before release.
- No blocking finding remains unresolved at release.

## 5. Residual risk register

An accepted risk has an owner and a rationale. Empty until the review reports.

| Finding | Why accepted | Owner | Revisit |
| --- | --- | --- | --- |
