# Threat model

What a verdict from attest means, against whom, and what it does not mean.
Written for issue #35 from the code and the specifications in
`docs/specifications/`. Where a statement rests on a mechanism the code does
not check, it says so. MUST and SHOULD are used as in RFC 2119.

## 1. Three kinds of statement

Every property in this document is one of three kinds, and a verdict is only
as strong as the weakest kind it rests on.

| Kind | Who vouches | Example |
| --- | --- | --- |
| **Claim** | The producer, inside a signed receipt | `provenance.source.commit`, `runner_os`, `isolation`, `reproducibility` |
| **Control** | The mechanism, during execution | A capsule's `--network none` and read-only root; the permission guard on wrapped inputs |
| **Verifiable property** | The recipient, from evidence plus material the recipient supplied | A signature by a key in the recipient's trust store; recomputed hashes; a checkpoint signed by a log the recipient trusts |

A signature makes a claim attributable and unalterable. It does not make it
true. A signed receipt says the key holder said so.

## 2. What must be assumed for a verdict to mean anything

The recipient is assumed to hold:

1. a **verifier binary they trust**: attest itself is outside this model's
   adversary, see section 3.6;
2. **trust material obtained independently** of the evidence: the issuer key id
   pinned through another channel, the timestamp authority's certificate, the
   Sigstore trusted root, the log's verifier key and identity policy. Evidence
   never supplies its own trust;
3. a **correct clock**, or an instant they chose and recorded. The verifier
   takes the instant as input and does not consult one for a stored verdict;
4. a **workspace they delivered or fetched themselves** when they recompute.

If any of these is missing, the corresponding check is `skipped` or `fail`,
and a requirement that names it is reported as unmet. Nothing is inferred.

## 3. The adversary

### 3.1 Control of the build or the runner

*Capabilities:* runs arbitrary code in the job, writes any output, forges any
claim in a receipt it is about to sign, may sign with a key the job can reach.

*What attest does:* **detects some tampering after the fact; it does not
prevent a malicious runner from producing a false receipt.** Signing, recompute
and workflow identity each narrow what that runner can get away with
(section 4). None establishes that the runner executed what it says.

*What the verifier reports:* `provenance` and `isolation` are signed claims by
the runner and are reported as such, never as independent evidence of runner
integrity. A recomputed hash matching shows the delivered inputs and outputs
are the ones the receipt names; it does not show the command produced those
outputs from those inputs.

*Not covered:* a runner that signs a receipt about outputs it substituted,
before hashing, with a key the recipient trusts.

### 3.2 Compromise of a signing key

*Capabilities:* signs any receipt as that key, with any `timestamp` field.

*What attest does:* **detects after revocation, bounded by time.** A key
revoked at T invalidates signatures made at or after T. A signature made
earlier is judged on its own merits, which needs the time of signing to be
established by something other than the signer: an RFC 3161 token over the
signature from a pinned authority. Without a token, a receipt signed with a
revoked key cannot be shown to predate the revocation, and the verdict says so.

*Assumptions:* the recipient has the revocation (section 3.4) and the key was
revoked with an honest `revoked_at`. A compromise discovered late can move the
revocation earlier; a later date never reopens a window.

*Not covered:* receipts signed during the undetected compromise window, before
anyone revokes. Nothing in the receipt distinguishes them.

### 3.3 Malicious evidence packages

*Capabilities:* any bytes in a receipt, archive, evidence package, bundle,
log configuration or publication record; crafted paths, sizes, entries.

*What attest does:* **prevents** the parsing-level attacks it has tests for
and **refuses** rather than guesses: unknown fields in every format, formats
and versions it does not read, oversized inputs (receipt 16 MiB, bundle 1 MiB,
workflow bundle 4 MiB, publication record 512 KiB, comparison 1 MiB, note 128
KiB), duplicate tar entries, symlinks that escape the workspace, a missing
declared path, a bundle whose issuer id does not derive from its key.
Verification never executes the receipt's command, never fetches missing
material, and never takes trust from the package.

*What the verifier reports:* unsupported and malformed inputs are distinct
diagnostics (`docs/specifications/compatibility-policy.md`, section 5). A
malformed or non-binding inclusion proof is refused even under a valid log
signature.

*Not covered:* denial of service beyond the stated limits; vulnerabilities in
third-party parsers the verifier depends on, which are tracked through
`cargo deny` and not claimed absent.

### 3.4 Stale trust material

*Capabilities:* replays an old trust bundle, withholds a newer one, presents a
key as trusted that has since been revoked.

*What attest does:* **detects within what the recipient retains.** A bundle has
a validity window judged at the verifier's instant. Bundles from one issuer
carry a strictly increasing `sequence`; an older one is refused, and two
different bundles cannot share a sequence. A key the store revoked stays
revoked whatever a later bundle says. A revoked issuer cannot update the
store.

*Assumptions:* the recipient actually imports newer bundles. A recipient whose
store is never updated verifies against whatever it last held; the verdict
reports the state of that material (`current`, or otherwise), and a recipient
who requires `trust` gets an unmet requirement when no bundle on record
covers the instant.

*Not covered:* an issuer whose key was compromised before it was revoked and
who issued bundles in that window.

### 3.5 Equivocation by a transparency log

*Capabilities:* shows different histories to different observers, omits an
entry, serves a valid inclusion proof against a checkpoint nobody else sees.

*What attest does:* **detects only between two checkpoints the recipient
compares.** Inclusion shows an entry is under one signed checkpoint. A
consistency check shows two authenticated checkpoints of the same log, ordered
by size, are on one history; equal sizes with different roots show a conflict.
The reference checkpoint MUST be supplied by the recipient or an independent
observer; one that travels with the evidence establishes nothing.

*What the verifier reports:* missing comparison evidence is `not established`,
not a conflict, and `log-consistency` cannot pass in either case. A passing
comparison covers those two checkpoints and says nothing about other views.
(`docs/specifications/attest-publication-v1.md`, sections 5 and 6.)

*Not covered:* split views no one compares. This is inherent to a log and is
why independent observers are part of the model.

### 3.6 Excluded threats, and why

| Excluded | Why |
| --- | --- |
| A compromised verifier binary or recipient machine | A verifier cannot attest to itself. The release process signs and publishes digests; the recipient chooses how far to trust that channel. |
| Compromise of the recipient's pinned material (issuer key id, TSA certificate, log key) | These are the roots. Their integrity is the recipient's, obtained out of band by design. |
| Side channels on the producer's or recipient's host | Out of scope for a file-based evidence format. |
| Coercion of a signer or an operator | Not distinguishable from legitimate use by anything in the evidence. |
| Confidentiality of build content | Receipts record command lines and paths; publication discloses a commitment, not content, but its reach is described in `attest-publication-v1.md` section 1. Secrets do not belong in command lines. |
| Time as an absolute truth | A token places a signature after a time an authority states. It does not make the authority's clock correct. |

## 4. Mechanism by mechanism

For each: what it establishes, whether it **prevents** or **detects**, what it
assumes, what the verifier reports when the assumption cannot be established,
and what it does **not** establish.

### 4.1 Receipt signature

- **Establishes:** the receipt bytes (section 4 of `attest-receipt-v3.md`) were
  signed by the holder of a key. **Detects** alteration after signing.
- **Assumes:** the recipient trusts that key through their own store.
- **Cannot be established:** `signature` fails or is `skipped`; a `signature`
  requirement is unmet. A key the receipt names is never trusted for that
  reason.
- **Does not establish:** who the key holder is, that the claims are true, when
  signing happened.

### 4.2 Timestamp token

- **Establishes:** the signature existed at a time an authority stated.
  **Detects** backdating relative to a revocation.
- **Assumes:** the authority's certificate is pinned by the recipient.
- **Cannot be established:** a token that covers the signature but whose
  authority is not pinned is not proof of time; `timestamp` does not pass.
- **Does not establish:** that the build ran then, or that the authority's
  clock was right.

### 4.3 Workflow identity

- **Establishes:** a named workflow, at a named revision of a named
  repository, under a named issuer, signed these exact receipt bytes, in a
  public transparency log, with provider-authenticated claims.
  **Detects** a receipt not produced by the authorized workflow.
- **Assumes:** the Sigstore trusted root and the policy come from the
  recipient. The receipt's runner-supplied `source.commit` MUST equal the
  certified revision.
- **Cannot be established:** identity is `fail`; an `identity` requirement is
  unmet. It needs Cosign 3 and no network.
- **Does not establish:** runner integrity, that the same principal signed any
  artifact, or that the workflow is trustworthy; the policy chooses which.

### 4.4 Command wrapping

- **Establishes:** the exact argument vector, declared inputs and outputs, and
  their hashes, signed. **Detects** a changed command, input or output when the
  recipient recomputes from a delivered workspace.
- **Controls during execution:** a permission guard removes write bits on
  declared inputs and re-hashes them after the run; a changed input stops the
  receipt from being produced.
- **Assumes:** the delivered workspace holds every declared path. Undeclared
  inputs are not attested.
- **Cannot be established:** missing declarations or unreadable files give
  `recompute: fail`; an old receipt without an execution descriptor and
  without a matching pipeline gives `skipped`, and `--require recompute`
  refuses both.
- **Does not establish:** that the process was isolated: the `isolation`
  report records controls as `not-enforced`, because permission bits are not a
  sandbox. The same user, or root, can alter and restore an input. It does not
  resolve `PATH` or record the environment.

#### Reusing a wrapped execution

`attest check` decides whether such a receipt covers a step again.

- **Establishes:** an allowed, currently trusted key signed a successful run
  of the required command, and the workspace holds the inputs and outputs of
  that run. **Detects** acceptable receipts that contradict each other.
- **Assumes:** the requirements and the trust store come from the verifier, and
  every input that matters is declared, toolchain included.
- **Does not establish:** that the runner was honest. An allowed key on a
  compromised runner can cover a build that should not be reused; allow as few
  keys as the step needs.

#### Restoring packaged outputs

`attest evidence restore` writes the outputs of an accepted package to disk.

- **Establishes:** the files written are the bytes the signed receipt records,
  in a directory that did not exist. **Detects** an untrusted signer, altered
  bytes, paths that collide on this file system, links, and paths named
  `.attest` or `.git`, which could plant keys or hooks.
- **Assumes:** nobody else writes in the parent directory during the restore,
  and the trust store comes from the recipient.
- **Does not establish:** that the outputs are safe to run, nor that they
  still match the current sources. Run `attest check` for the latter.

### 4.5 Capsule

- **Establishes:** the step is bound to a digest-pinned OCI image and a manifest
  whose hash is in the signed receipt (`capsule_hash`). The verifier recomputes
  the manifest hash from the workspace and compares.
- **Controls during execution:** no network, a read-only root, an environment
  that is exactly the declared one plus a normalization set, one read-write
  workspace mount. These are enforced by the container runtime attest invoked.
- **Assumes:** the container runtime enforced what it was asked to, and the
  runner is the one that ran the capsule.
- **Cannot be established:** a mismatched or missing manifest gives a failed
  `recompute`/`capsule` check; a `capsule` requirement is unmet.
- **Does not establish:** that the step actually ran in that container. A
  verifier checks the *declaration* the receipt commits to, not the execution.
  A malicious runner can sign a receipt that names a capsule it did not use.

### 4.6 Reproducibility check

- **Establishes:** on the runner, two builds of the same pipeline produced the
  same output hashes (`method: double-build/v1`, `runs: 2`). **Detects**
  nondeterminism between those two runs.
- **Assumes:** the two runs are independent of each other and of the
  environment.
- **What the verifier reports:** it is a signed claim in the receipt. The
  verifier does not re-run the builds and there is no requirement that
  enforces it.
- **Does not establish:** that anyone else can reproduce the output, that the
  runner is honest, or reproducibility across machines. Agreement of two runs
  on one host is not agreement of independent builders.

### 4.7 Publication to a log

See `attest-publication-v1.md`. It establishes that a commitment to the causal
root was included under a checkpoint a trusted log signed. It does not
establish who submitted it, when the build ran, or that execution was correct,
and it does not show every observer sees one history (section 3.5).

## 5. Combining mechanisms

Combining mechanisms adds only the guarantees stated here. In particular:

| Combination | Adds | Does not add |
| --- | --- | --- |
| Signature + timestamp | The signing time is bounded by an authority, so revocation can be judged | That the build time is that time |
| Signature + workflow identity | The workflow that produced the file is authorized, independent of the key | That the workflow's runner was honest |
| Wrapping + recompute | The delivered files are the declared ones | Isolation, or that the command made them |
| Capsule + signature | A declared hermetic environment is committed to | That it was used |
| Reproducibility + anything | Nothing a verifier checks | Independent reproduction |
| Publication + signature | The root was publicly committed under a checkpoint | A single view of the log |

A verdict that passes `signature, success, artifacts` says only that a trusted
key signed a receipt describing successful steps whose artifact bytes match the
signed inventory. Requirements are the recipient's to raise; a producer cannot
lower them by choosing optional mechanisms.

## 6. What a verdict never says

A passing verdict does not say the software is free of vulnerabilities, that
the source is what a human reviewed, that a build is reproducible by others, or
that the signer should be trusted. It says which stated properties were
established against the trust material the recipient supplied, and lists the
ones that were not.
