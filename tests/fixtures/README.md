# Fixtures

Every file under `tests/fixtures/` (and the normative example in
`docs/specifications/`) states something attest must keep doing. They are
evidence, not build output.

| Directory | States |
| --- | --- |
| `compat/` | What earlier releases wrote, and that this release still reads it. |
| `verdicts/` | What a correct verdict is, case by case. |
| `receipts/`, `interop/` | A receipt held to its signature; the DSSE projection and its golden envelope. |

## Checksums

`CHECKSUMS` lists the BLAKE3 digest of every fixture file except Markdown.
`tests/fixture_checksums.rs` fails when a file differs from its line, when a
file has none, and when a line has no file. A changed fixture therefore shows
as two changes in review, the file and its line, and cannot happen by
accident or by a tool that rewrote a file while doing something else.

The test prints the lines the current files would have. Replace the stale
ones only when the change to the fixture is intended, and say why in the
commit.

## Regenerators

Two `#[ignore]` tests in `tests/interop_cli.rs` rewrite fixtures. They refuse
to run unless `ATTEST_REGENERATE_FIXTURES=interop` is set, because
`--ignored` alone does not say that replacing committed evidence is meant.
`compat/` and `verdicts/material/` have no regenerator: they were produced
once by the tools named in their READMEs and cannot be rewritten by the
current code.
