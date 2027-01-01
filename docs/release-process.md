# Release process

For maintainers. `release.yml` builds and publishes a GitHub Release from a
`v*` tag. Dispatched from a branch, it rehearses the same release and publishes
nothing. `publish-crate.yml` publishes to crates.io afterwards.

## Names

Names come from the version in `Cargo.toml` and the commit, never from the Git
ref.

| Run | Archive |
| --- | --- |
| Tag `v1.0.2` | `attest-v1.0.2-linux-x86_64.tar.gz` |
| Any branch | `attest-v1.0.2-rehearsal-<sha7>-linux-x86_64.tar.gz` |

The `.build-info.json` file follows the same rule and records the ref: the tag
name for a tag, the full ref (`refs/heads/release/1.0.2`) for a branch.

## Before the tag

Set the version in `Cargo.toml` and `Cargo.lock`, archive the previous notes
under `docs/releases/`, and write `.github/release-notes.md` with the title
`# <version>`, optionally followed by ` — <name>`. Then check the tree:

```console
python3 tools/release-preflight.py plan --ref "$(git symbolic-ref HEAD)" --sha "$(git rev-parse HEAD)"
python3 -m unittest discover -s tools/tests
```

`plan` needs Python 3.11. It stops on the first inconsistency and prints the
expected and observed values.

## Rehearse

```console
gh workflow run release.yml --ref release/1.0.2
```

| | Branch | Tag |
| --- | --- | --- |
| Gates, four builds, crate, SBOM, unsigned evidence | yes | yes |
| Completeness and consistency of the set | yes | yes |
| Receipt signature, timestamp and binding | temporary key | release key |
| Checksums and notes | assembled | published |
| GitHub provenance, Sigstore signatures, GitHub Release | no | yes |
| Copy of the receipts to Attest Enterprise | no | yes |

The temporary key is trusted only by a store created for the run.
`.attest/trust` refuses its receipts, and the rehearsal checks that it does.
The result is the workflow artifact `rehearsal-not-a-release`, kept seven days.

The right column is exercised by a tag only: the release key and its approval,
GitHub provenance, Sigstore signing and the GitHub Release. The rehearsal does
call the public timestamp authority and GitHub's identity provider.

`tests/release_workflow.rs` checks that no job reachable from a branch has the
`release` environment, a secret or a write permission. On GitHub, limit the
`release` environment to `v*` tags as well, so that a workflow edited on a
branch cannot ask for the key.

## Publish

1. Merge the release branch and wait for CI on `main`.
2. Create and push a signed tag on that commit:

   ```console
   git tag -s v1.0.2 -m "attest 1.0.2"
   git push origin v1.0.2
   ```

3. Approve the `release` environment when the `sign` job asks for it.
   `publish` then checks the set again and creates the GitHub Release.
4. Check crates.io publication, then run it. A release created by
   `release.yml` does not start `publish-crate.yml`, because GitHub does not
   start a workflow from an event made with `GITHUB_TOKEN`. Run it from
   the tag, which the `release` environment accepts when it is limited to tags:

   ```console
   gh workflow run publish-crate.yml --ref v1.0.2 -f tag=v1.0.2 -f dry_run=true
   gh workflow run publish-crate.yml --ref v1.0.2 -f tag=v1.0.2 -f dry_run=false
   ```

5. Install what was published:

   ```console
   cargo install continuum-attest --version 1.0.2 --locked
   attest --version
   ```

A prerelease stops after step 3: `publish-crate.yml` refuses it.

A version on crates.io cannot be replaced. If a run fails before the GitHub
Release exists, fix the cause and rerun the failed jobs. If the sources must
change after publication, release a new version.
