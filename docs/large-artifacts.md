# Large files delivered beside their evidence

How a recipient can check a large file offline, what the size limits really
cover, and what would have to change to go further. The figures come from
[`tools/large-artifact-trial.py`](../tools/large-artifact-trial.py); version
1.0.1 and the current code gave the same outcome for all its 51 commands.

**In short:** files up to 64 MiB can use an existing format directly. Larger
files are already covered by attesting a digest list. No new evidence format is
needed today.

## What `--artifact-root` does

`attest evidence verify --artifact-root DIR` reads each declared artifact under
`DIR` and compares it with the digest in the signed receipt. It is an
*additional* check. The copy inside the package is still required and still
verified, so this option does not make the package smaller or lift a limit.
Without it, a missing or altered delivered file goes unnoticed, because only
the embedded copy is checked.

`attest import --format in-toto` has an option of the same name. There it is
the only check on the bytes, since the statement embeds none.

## The existing routes

| Route | Embeds the file | Needs sources | Checks delivered bytes | Workflow identity | Capsule and linkage | Largest file |
| --- | --- | --- | --- | --- | --- | --- |
| `evidence verify --artifact-root` | Yes | No | Yes | Yes | Yes | 64 MiB |
| `import --format in-toto --artifact-root` | No | No | Yes | Yes | No | 64 MiB |
| `verify --archive` (causal export) | No | No | **No** | No | Partly | Not covered |
| `verify --recompute` on the build receipt | No | Declared inputs | Yes | No | No | No fixed limit |
| `verify --recompute` on a delivery receipt | No | No | Yes | No | No | No fixed limit |
| Evidence for a digest list, then `sha256sum -c` | The list only | No | Yes, in two commands | Yes | Yes | No fixed limit |

A delivery receipt is a second wrapped receipt that declares only the file as
output. It gives one Attest verdict, but proves what was signed at delivery,
not which build made it.

The signed receipt already holds the path, kind and digest of every artifact.
An authenticated inventory therefore exists without the bytes. It does not
hold sizes.

## Which limit applies where

| Limit | Value | Applies to | Adjustable |
| --- | --- | --- | --- |
| One file read | 64 MiB | `evidence pack`, `export`, and both `--artifact-root` options | No |
| Total payload when packing, receipt included | 256 MiB | `evidence pack` | No |
| Compressed archive | 64 MiB | `evidence pack`, `evidence verify`, `verify --archive` | Only for `verify --archive` |
| Decompressed archive | 512 MiB | Same | Same |
| One archive entry | 64 MiB | Same | Same |
| Entry count | 10,000 | Same | Same |
| in-toto statement | 16 MiB | `import` | No |
| Files hashed by `run` and `verify --recompute` | None | Hashed in a stream | n/a |

The archive limits protect the reader from a hostile package. The 64 MiB limit
on a separately delivered file has another cause: the file is loaded whole into
memory before it is hashed.

Two consequences are easy to miss:

- An incompressible 64 MiB file fits the entry limit but not the compressed
  one, because the package adds its own bytes. Compressible files go further.
- When a *delivered* file exceeds 64 MiB, `--artifact-root` reports a failed
  `artifacts` check and exits 1. Other limits exit 2. The file is refused
  either way.

## Measurements

Apple M4 Max, macOS, release build, warm cache, median of three runs, peak
resident memory. Compare the rows with each other, not with another machine.
Each case builds and signs in a supplier directory, moves only the evidence and
files to a recipient directory, then deletes the supplier.

| Case | Evidence size | Produce | Verify | Memory, produce / verify |
| --- | --- | --- | --- | --- |
| Evidence, 64 MiB compressible | 0.01 MiB | 0.062 s | 0.079 s | 205 / 139 MiB |
| Evidence, 63 MiB incompressible | 63.00 MiB | 0.082 s | 0.081 s | 264 / 137 MiB |
| Evidence, 4 x 63 MiB compressible | 0.03 MiB | 0.221 s | 0.279 s | 772 / 332 MiB |
| Evidence, 64 MiB incompressible | Refused, exit 2 | | | |
| Evidence, 64 MiB + 1 byte | Refused, exit 2 | | | |
| Evidence, 4 x 64 MiB | Refused, exit 2 | | | |
| in-toto, 64 MiB | 0.01 MiB | 0.043 s | 0.043 s | 70 / 70 MiB |
| in-toto, 5 x 60 MiB | 0.01 MiB | 0.165 s | 0.164 s | 66 / 66 MiB |
| in-toto, 64 MiB + 1 byte | Refused, exit 2 | | | |
| Recompute, 300 MiB | Receipt only | n/a | 0.165 s | n/a / 6 MiB |
| Delivery receipt, 300 MiB | Receipt only | n/a | 0.162 s | n/a / 6 MiB |
| Digest list, 300 MiB | < 0.01 MiB | 0.006 s | 0.005 s + 0.153 s | 6 / 6 MiB |

Every route that checks delivered bytes rejected an altered and a missing file.
The trial is not part of CI. Run it by hand, with 4 GiB free:

```sh
cargo build --release --locked
python3 tools/large-artifact-trial.py --attest target/release/attest
```

## Recommendation

1. **Every file under 64 MiB, package within the archive limits:** use
   evidence and `--artifact-root`.
2. **Every file up to 64 MiB, but too much for one package:** use the in-toto
   export and import. Capsule and linkage are not assessed.
3. **Any file over 64 MiB:** attest a digest list, as below.

### Digest list example

The build writes the large file and its list. Only the list is declared as an
output, so only the list is embedded.

```sh
# Producer, in the trusted job. build.sh writes dist/image.bin.
attest run --wrap --name build --input build.sh --output dist/SHA256SUMS \
  --report build.json -- \
  sh -c 'sh build.sh && sha256sum dist/image.bin > dist/SHA256SUMS'
attest sign "$RECEIPT" --key "$KEY"
attest evidence pack "$RECEIPT" --output release.attest.tar.zst
```

Deliver the package, `dist/SHA256SUMS` and `dist/image.bin`, keeping their
paths. The recipient obtains the trusted key separately:

```sh
attest evidence verify release.attest.tar.zst --trust-store recipient-trust \
  --artifact-root delivery &&
  (cd delivery && sha256sum -c dist/SHA256SUMS)
```

**Both commands must succeed.** The first proves the list is the signed one but
says nothing about the large file. The second checks the file against that
list. Without `--artifact-root`, a rewritten list would go unnoticed. On macOS,
use `shasum -a 256 -c` where `sha256sum` is missing.

This route has limits of its own:

- Attest's JSON result covers the list only. Automation must require both exit
  codes.
- A delivered file that is not in the list is not reported. Use only files the
  list names.
- The digest is SHA-256 computed by the build, not Attest's own BLAKE3 digest.
- Nothing may modify the files between the check and their use.

## If this proves insufficient

Neither step below is implemented or scheduled. The first should be tried
before the second is considered.

### Step 1: hash delivered files in a stream

Keep every format and raise only the limit that comes from loading a delivered
file into memory. `artifact_bytes` in `src/evidence.rs` would serve embedded
payloads only. Separately delivered files would go through the streaming hash
that `run` and `--recompute` already use, with the same path, symlink and file
kind checks. This covers in-toto export and import, and
`evidence verify --artifact-root`.

- **Effect:** in-toto import would accept one file of any size with a single
  Attest verdict. Evidence packages would still embed every artifact, so their
  limits would not move.
- **Compatibility:** no change to receipts, statements, evidence formats or
  JSON fields. Some deliveries refused today would be accepted. Version 1.0.1
  would keep refusing them.
- **Bounds:** archive limits, algorithms and trust checks stay as they are.

Accept it when:

- files of 64 MiB, 64 MiB + 1 byte and 300 MiB pass, with peak memory that does
  not grow with file size;
- altered, truncated, extended and missing files, symlinked parents, changed
  file kinds and path escapes are each refused by a test;
- the 1.0.1 compatibility fixtures pass unchanged;
- the security invariant has its mutation test, as `CONTRIBUTING.md` requires.

### Step 2: an explicit detached evidence format

Consider this only if someone needs capsule, linkage and identity checks *and*
a single verdict on files over 64 MiB.

- **Link:** the signed receipt stays the only inventory. Each delivered file is
  hashed in a stream and compared with its signed digest.
- **Explicit on both sides:** the producer asks for a detached package and the
  recipient must pass `--artifact-root`. Without it, `artifacts` is not
  established and the default policy fails.
- **Visible difference:** the package names its detached artifacts, and the
  JSON result says whether each was embedded or detached. This adds fields.
- **Missing file:** a failed check that names the path. The verifier never
  downloads anything.
- **Existing readers:** a new format identifier is required. Version 1.0.1
  refuses unknown formats, so it cannot mistake a detached package for a
  complete one. Default packages keep their current format.

## Open questions

- Should a delivered file over the limit exit 2, like the other limits, rather
  than 1? Changing it alters a public exit code.
- With streaming, should recipients be able to set a maximum file size? A huge
  file would cost time rather than memory.
- Is a two-command check acceptable to real recipients? Their answer decides
  whether step 1 is worth doing.
- The trial ran on macOS arm64 only. Linux, Windows, slow disks and files of
  several GiB have not been measured.
