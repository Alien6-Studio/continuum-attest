# attest trust bundle, schema version 1

Status: normative for attest 0.2.0 and later, until a bundle schema version 2
is published.

A trust bundle is a producer's trust store in a form that can be handed to a
recipient and judged on arrival. Written from `src/trust.rs`; held to it by
`tests/trust_cli.rs`, `tests/compat_fixtures.rs` and the verdict fixtures. MUST,
SHOULD and MAY are used as in RFC 2119.

## 1. What a bundle says, and what it does not

A bundle states which keys an issuer vouches for, which it has revoked and
when, who the issuer is, over what period it should be believed, and carries
the issuer's signature over all of it. A recipient can tell who issued it,
over what period, and whether anything was altered, before trusting a single
key from it.

A bundle does not say whether the recipient should believe the issuer. That is
pinning: a separate act by the recipient (section 5). Examination (section 4)
judges a bundle on its own terms only.

## 2. Fields

A bundle is a JSON document of at most 1 MiB. A reader MUST refuse any field
not listed here.

| Field | Type | Meaning |
| --- | --- | --- |
| `schema_version` | integer | 1. |
| `issuer` | object | `key_id` and `public_key` (hex of the raw 32-byte Ed25519 key). |
| `issued_at` | RFC 3339 UTC | When the bundle was issued. |
| `valid_until` | RFC 3339 UTC | When the bundle stops being current. |
| `sequence` | integer | Orders bundles from one issuer. Unix time of `issued_at` in nanoseconds. Recipients compare it; they do not read it as a clock. |
| `keys` | array | The keys the issuer makes a statement about, below. |
| `successor` | object, optional | An issuer (`key_id`, `public_key`) this authority hands over to. |
| `signature` | string, optional | Hex Ed25519 signature by the issuer over the signed bytes. |

A key entry has `id`, `name`, `public_key` (hex, raw 32 bytes), `status`
(`trusted` or `revoked`; the set is closed, so a value outside it fails to
parse and is never read as trusted) and, on every revoked key, `revoked_at`.

A key's id is the first 16 bytes of the BLAKE3 digest of its raw public key,
in lowercase hex.

## 3. The signed bytes

1. Take the bundle with `signature` removed.
2. Sort `keys` by `id`, byte-wise, so that order is not content.
3. Serialize as compact JSON, fields in the order of the table in section 2
   (and `issuer`, key entries and `successor` in the order listed), optional
   absent fields omitted.
4. The signed message is those bytes. `signature` is Ed25519 (RFC 8032) over
   them, hex-encoded.

## 4. Examination

Examination takes the bundle and the instant it is judged at. The instant is
supplied by the caller; a verdict is a function of its inputs, so the same
bundle judged at the same instant gives the same result. The checks:

- `schema`: `schema_version` is the one the verifier reads. A different value
  fails with the message "unsupported bundle schema N; this verifier reads 1".
  A verifier MUST refuse a version it does not know rather than guess at its
  fields. When the document is a bundle of a later schema, the failure says
  it declares schema N and that attest must be upgraded to read it; it is
  reported as a newer format, not as a damaged file.
- `issuer`: the claimed `key_id` equals the id derived from the issuer's
  public key. An issuer cannot claim another key's name. The issuer's key is
  found among `keys` by its public key, not by its id.
- `signature`: present, 64 bytes of hex, and valid under the issuer key over
  the signed bytes.
- `keys`: at least one key; each entry's id matches its public key; no id
  listed twice; every revoked key carries `revoked_at`; the issuer's own key is
  among the keys and is trusted, not revoked by the bundle it signed.
- `successor`: when present, differs from the issuer, its id matches its
  public key, and it is listed among the bundle's keys as trusted under that
  same public key.
- `validity`: `valid_until` is not before `issued_at`, and the judged instant
  lies within `issued_at` and `valid_until`, both ends inclusive.

A bundle fails examination if any check fails. The state reported for the
trust material a verdict relied on is derived from this (for example
`current`).

## 5. Import and pinning

Import adds an examined bundle to a recipient's store (`<workspace>/.attest/
trust`). It MUST apply these rules, in order:

1. A bundle that fails examination is refused.
2. A bundle issued by a key the store has revoked is refused: a revoked
   authority cannot update the store, however well formed its bundle.
3. If the recipient named an expected issuer, a bundle from another issuer is
   refused whatever it contains.
4. The first bundle from an issuer needs one of two grounds: the recipient
   named the issuer, obtained from the producer through a channel other than
   the bundle; or an already accepted bundle named that issuer as `successor`
   with the same public key. Anything else is a stranger and is refused.
5. A later bundle from a known issuer MUST have a `sequence` not lower than
   the accepted one. Two different bundles with the same `sequence` from one
   issuer are refused. Re-importing the identical bundle changes nothing.
6. On acceptance the issuer's keys and revocations are applied to the store.
   A key the store has revoked stays revoked even if a bundle lists it as
   trusted. When both record a revocation, the earlier moment wins: an issuer
   may move a revocation back, never forward, so a later date never reopens a
   window.

A revocation is kept for as long as its bundle stays accepted. When a
verifier resolves the status of a key, it reads the store's trust policy
(`trust.toml`, the managed key files, legacy loose key files) and also every
accepted bundle retained in the store. If any retained bundle lists that public
key as revoked, the key is revoked, whatever the policy says; when several
records give a date, the earliest `revoked_at` wins, and a revocation with no
date counts as revoked from the beginning of time. A rolled-back `trust.toml`
therefore cannot reinstate a key an accepted bundle revoked. A missing
`trust.toml` is an empty policy, not an error; a store that cannot be loaded
at all is reported as in `attest-receipt-v3.md`, section 8.

Revocation is judged against the time of the signature, not the time of
verification: only a signature made strictly before `revoked_at` can still be
judged on its own merits. A signature made at exactly `revoked_at` or later
fails. The timestamp token (`attest-receipt-v3.md`, section 5) is how
a recipient establishes that time.

## 6. Versioning

`schema_version` changes only when the signed shape changes incompatibly. A
bundle of a newer version is refused with the message in section 4; it is
never partially read. Bundles written by every release that wrote one (0.2.0,
0.3.0, 0.3.1) are kept as fixtures under `tests/fixtures/compat/`.
