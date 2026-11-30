# Verdict fixtures

Each file in `cases/` states what a correct verdict is for one situation a
recipient can be in. `tests/verdict_fixtures.rs` verifies every case as a
recipient would and compares; it runs with `cargo test`, so in CI.

## What a case states

| Field | Meaning |
| --- | --- |
| `description` | What the case establishes. |
| `evidence.receipt` | The receipt being verified. |
| `evidence.workspace`, `evidence.artifacts` | The workspace recomputation reads, and every file it holds. `null` and empty when the case does not recompute. |
| `trust_anchors` | The recipient's trust store: accepted keys and their status. |
| `retained_state` | The trust bundles accepted into that store, relative to it. |
| `policy` | The requirements the recipient places on the verdict. |
| `clock` | The instant the verdict is judged at. |
| `options` | The verifier switches: `check_signatures`, `recompute`, `trust_receipt_timestamp`. |
| `expected.checks` | The status of each check, in the order the verdict reports them. |
| `expected.trust_material` | The state of the trust material the verdict relied on; `absent` when the verdict carries none. |
| `expected.unmet` | The requirements the verdict reports as unmet. |
| `expected.verdict` | `pass` or `fail`. |

Paths are relative to this directory. Unknown fields are refused, and the
files a case lists under `retained_state` and `artifacts` must be exactly the
files present, so a case cannot be judged against state it does not name.

Check details and warnings are not part of a case: they are wording, and
wording may improve without changing what a verdict means.

## Changing a case

Cases are not edited to match new behavior, and the test has no mode that
rewrites them. When a change to the verifier makes a case fail, either the
change is a regression, or it alters verification semantics and needs an
explicit versioning decision. In the second situation the existing case stays
as the record of the previous contract and the decision says what happens to
it; the new behavior gets a new case.

A case remains here after the format it uses stops being produced.

## Material

`material/` was produced on 2026-11-30 with attest 0.4.0 from a throwaway
workspace. Two keys exist: `builder` (`d5f63d844b47a7b149bab8333f9d0900`)
signed the receipts, and `release` (`227cd966280fb14b79bfbbd99bab5eab`) issued
the trust bundles. The private keys were not kept. The material therefore
cannot be re-signed, and a case can only be satisfied by verifying these
bytes.

- `receipts/signed.yaml`: schema version 3, signed by `builder`, no timestamp
  token.
- `receipts/tampered.yaml`: `signed.yaml` with the first character of the
  step's `output_hash` changed.
- `receipts/newer-schema.yaml`: `signed.yaml` with `schema_version: 4`.
- `receipts/unsigned.yaml`: a separate run of the same pipeline, not signed.
- `trust/current/`: both keys trusted; bundle valid from
  2026-11-30T08:05:45Z to 2026-12-30T08:05:45Z.
- `trust/revoked/`: `builder` revoked at 2026-11-30T08:05:47Z, three seconds
  after `signed.yaml` was written; bundle valid over the same month.
- `trust/none/`: a store that holds no key.
- `workspace/`: the pipeline, input and output `signed.yaml` attests.
- `workspace-altered/`: the same with `out.txt` replaced.

The test copies a workspace to a temporary directory before verifying, so
nothing here is written to.
