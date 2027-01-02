# Upgrading attest

`attest upgrade` replaces the executable it runs from with another published
release of this repository, after checking that the release workflow signed it.
It only acts when you run it: no other command looks for updates.

## Check for an update

```console
$ attest upgrade --check
installed: 1.1.0
latest stable: 1.1.1
update available: yes
```

| Exit code | Meaning |
|---|---|
| 0 | The installed version is the latest stable one, or newer |
| 1 | A newer stable release is available |
| 2 | The answer could not be established |

The check reads the release list and nothing else. It downloads no executable,
changes no file, and may run in CI. Drafts, prereleases and tags without a
release are ignored, and versions compare as SemVer: 1.0.10 is newer than 1.0.2.

## Upgrade

Install [Cosign](https://docs.sigstore.dev/cosign/system_config/installation/)
3 or later first. Without it, nothing is installed.

```console
$ attest upgrade                                     # latest stable release
$ attest upgrade --version 1.1.0                     # exactly this release
$ attest upgrade --version 1.1.0 --allow-downgrade   # even if it is older
```

The command exits with 0 when the executable was replaced or was already
current, and with 2 in every other case.

Before anything is installed, the command:

1. resolves the release tag to its commit;
2. has Cosign verify the signature of `SHA256SUMS`, which must come from this
   repository's `release.yml` workflow, for that tag and that commit, with a
   certificate issued to GitHub Actions;
3. compares the archive with its only entry in `SHA256SUMS`;
4. extracts the single `attest` file the archive must contain;
5. runs the new executable once, to confirm the version it reports.

A failure at any step stops the upgrade. No option or environment variable
skips one. Cosign runs without the `COSIGN_*`, `SIGSTORE_*` and `TUF_*`
variables of your shell, since they can change what it trusts.

The release list itself is not signed. Someone able to alter GitHub's answers
could hide a newer release from you, but not make another file installable.

## When it refuses

- **In CI.** A job must not change its tools by itself. Keep the version or
  digest pinned in the job's configuration, under review.
- **Installed by Cargo.** It prints the matching command and changes nothing,
  for example `cargo install continuum-attest --version 1.1.0 --locked`.
- **Installed by something else, or not clear.** System directories, Homebrew,
  Nix, version managers, build outputs and hard-linked files are left alone.
  Use the tool that installed it, or the manual steps below.
- **Other platforms.** Releases exist for Linux and macOS, on x86-64 and arm64.

## From 1.0.2 or earlier

These versions have no `upgrade` command, so the first upgrade is manual.
Set the version and platform (`linux` or `macos`, `x86_64` or `aarch64`), and
work in an empty directory:

```console
$ VERSION=1.1.0 PLATFORM=linux-x86_64
$ BASE=https://github.com/Alien6-Studio/continuum-attest
$ for f in SHA256SUMS SHA256SUMS.sigstore.json "attest-v$VERSION-$PLATFORM.tar.gz"; do
    curl -fLO "$BASE/releases/download/v$VERSION/$f"; done
$ COMMIT=$(curl -fsS -H 'Accept: application/vnd.github.sha' \
    "https://api.github.com/repos/Alien6-Studio/continuum-attest/commits/refs/tags/v$VERSION")
$ cosign verify-blob --bundle SHA256SUMS.sigstore.json \
    --certificate-identity "$BASE/.github/workflows/release.yml@refs/tags/v$VERSION" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    --certificate-github-workflow-sha "$COMMIT" SHA256SUMS
$ grep "  attest-v$VERSION-$PLATFORM.tar.gz\$" SHA256SUMS | shasum -a 256 -c -
$ tar -xzf "attest-v$VERSION-$PLATFORM.tar.gz" attest
$ ./attest --version
```

Continue only if each command succeeds, then move `attest` over the old
executable. With Cargo, run
`cargo install continuum-attest --version 1.1.0 --locked` instead.

## Recovery

The new executable is written next to the installed one and takes its place in
one atomic rename. Until that rename, the installed executable is untouched, so
after an error, a full disk or an interruption it still works: run the command
again.

- A process that was killed can leave a file named `.attest-upgrade-*` in the
  directory of the executable. It is never used again and can be deleted.
- If the directory is not writable, run the command as a user who can write
  there.
- To return to the previous release, use `--version` with `--allow-downgrade`.
  Versions before 1.1.0 have no `upgrade` command, so coming back from one of
  them is the manual procedure above.
