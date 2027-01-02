# Compatibility fixtures

Each `v<release>/` directory holds what that release wrote, byte for byte.
`tests/compat_fixtures.rs` reads it with the current code; it runs with
`cargo test`, so in CI.

## What each release wrote

| Release | Receipt schema | Archive | Trust bundle | Evidence |
| --- | --- | --- | --- | --- |
| 0.1.0 | 3 | `attest-archive/v1` | not available | not available |
| 0.2.0 | 3 | `attest-archive/v1` | schema 1 | not available |
| 0.3.0 | 3 | `attest-archive/v1` | schema 1 | `attest-evidence/v1` |
| 0.3.1 | 3 | `attest-archive/v1` | schema 1 | `attest-evidence/v2` |
| 1.0.1 | 3 | `attest-archive/v1` | schema 1 | `attest-evidence/v2` |

0.4.0 and 1.0.0 have no fixtures. 1.0.2 has one of its own kind, below.

Receipt schemas 1 and 2 predate the first release and were never published,
so no release wrote one.

In each directory:

- `receipt.yaml`: a signed receipt of the pipeline in `workspace/`, without a
  timestamp token.
- `archive.attest.tar.zst`: `attest causal export` of that receipt.
- `trust/`: the producer's trust store, public keys only.
- `workspace/`: the pipeline, its input and its output.
- `bundle.json`: `attest trust bundle --valid-for 30`. Up to 0.3.1 it is
  valid from 2026-11-30T10:43Z to 2026-12-30T10:43Z and judged at
  2026-12-10T00:00:00Z; for 1.0.1, from 2026-12-30T09:15Z to
  2027-01-29T09:15Z and judged at 2027-01-10T00:00:00Z.
- `evidence.tar.zst`: `attest evidence pack` of that receipt.

## What the test holds the current code to

- Every receipt verifies against its release's trust store and recomputes
  from its workspace.
- Every archive verifies, chain linkage included.
- Every bundle is accepted by a recipient who knows only the issuer's key id,
  and the receipt then verifies against the store that import produced.
- Both evidence formats are read. `attest-evidence/v1` did not carry the
  causal events a receipt names, so it cannot meet the chain-linkage
  requirement that became part of the default in 0.3.1: it passes for a
  recipient who requires signature, success and artifacts, and fails the
  default with linkage reported as unmet.
- A version this release does not read is refused with a message that says
  so: archive, evidence, trust bundle, capsule manifest, log configuration.
  Each refusal starts from a fixture here with only its declared version
  changed. A receipt with a newer schema is covered by
  `tests/fixtures/verdicts/`, a pipeline with a newer one by
  `tests/cli_run.rs` and `tests/verify_cli.rs`.

## Provenance

Produced on macOS aarch64, on 2026-11-30 up to 0.3.1 and on 2026-12-30 for
1.0.1. For each release, the tag was built
with `cargo build --release` and that binary ran, in a throwaway workspace:

```
attest init
attest keys generate --name builder
attest run --sign
attest causal export --receipt <receipt> --output archive.attest.tar.zst
attest trust bundle --output bundle.json --valid-for 30      # 0.2.0 and later
attest evidence pack --output evidence.tar.zst <receipt>     # 0.3.0 and later
```

Each release then verified its own archive and evidence before anything was
copied here. Every release has its own `builder` key. The private keys were
not kept.

## Changing a fixture

These files are not regenerated and not edited: the current code cannot write
what an old release wrote. When a change makes one stop verifying, either the
change is a regression, or it withdraws support for something a release
produced, which is a compatibility decision to make and document explicitly.
A new release adds a directory; it does not replace one.

## Wrapped receipts of 1.0.2

`v1.0.2/wrapped/` holds what `attest run --wrap --sign` of the published
1.0.2 binary wrote for two steps: `build`, which declares an output, and
`test`, which declares none. `trust/` holds the public key only.
`requirements.yaml` was written by hand, for `attest check`. The
`tests/check_cli.rs` test named `wrapped_receipts_of_1_0_2_are_reusable`
reads it.
