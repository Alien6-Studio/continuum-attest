#!/usr/bin/env bash
#
# Bind a release to the exact bytes it publishes, and check that binding
# before anything is published.
#
# A release carries several kinds of evidence -- checksums, an SBOM, GitHub's
# build provenance, attest's own receipt -- and nothing forced them to
# describe the same bytes: the receipt attested a build of its own, on its own
# runner, not the tarballs a recipient downloads. This script closes that gap
# with one wrapped step whose declared input is the directory of everything
# the release will publish. The receipt's input manifest then covers every
# published file byte for byte, and the publish job recomputes that manifest
# over what it is about to publish and refuses on any difference.
#
#   tools/release-binding.sh attest                     in the evidence job
#   tools/release-binding.sh sign <key id> [<store>]    in the signing job
#   tools/release-binding.sh prove <receipt> [<store>]  in the signing job
#   tools/release-binding.sh check <receipt> [<store>]  in the publish job
#
# All run from the repository root with the artifacts under ./artifacts, in
# the layout actions/download-artifact produces. `attest` writes an unsigned
# receipt: the job that produces evidence holds no key, and `attest sign`
# signs it in the job that does. `check` needs the receipt to be signed by a
# key in the trust store and to carry a timestamp token, and it needs ATTEST to
# point at a binary it can run. `prove` is `check`, then the demonstration that
# it refuses a replaced artifact.
#
# The trust store is .attest/trust. Only a rehearsal names another one, which
# holds its temporary key; the requirements are the same for both.
set -euo pipefail

ATTEST=${ATTEST:-./target/release/attest}
NAME=release-artifacts
# The wrapped command. What the receipt binds is this command's JSON argv,
# so `check` hands `attest hash` the same string; the two must not drift.
RUN='find artifacts -type f | sort | xargs sha256sum'
RUN_ARGV='["sh","-c","find artifacts -type f | sort | xargs sha256sum"]'

# The receipt itself first: signed by a trusted key, timestamped by a pinned
# authority, every requirement established. Then the artifacts.
check() {
  local receipt=$1 store=$2 expected actual
  [ -d artifacts ] || { echo "no ./artifacts to check" >&2; exit 2; }
  "$ATTEST" verify "$receipt" --trust-store "$store" \
    --require signature,timestamp --format text || return 1
  expected=$(grep -m1 '^ *input_hash:' "$receipt" | awk '{print $2}')
  [ -n "$expected" ] || { echo "$receipt carries no input_hash" >&2; exit 2; }
  actual=$("$ATTEST" hash --input artifacts --name "$NAME" --run "$RUN_ARGV") || return 1
  if [ "$expected" != "$actual" ]; then
    echo "refusing to publish: the artifacts about to be published do not match the attested set" >&2
    echo "  attested manifest  $expected" >&2
    echo "  published manifest $actual" >&2
    return 1
  fi
  echo "release artifacts match the attested manifest $actual"
}

case "${1:-}" in
  attest)
    [ -d artifacts ] || { echo "no ./artifacts to attest" >&2; exit 2; }
    "$ATTEST" run --wrap --name "$NAME" --input artifacts -- sh -c "$RUN"
    ;;
  sign)
    key=${2:?signing key id}
    store=${3:-.attest/trust}
    # `sign` refuses a key its workspace does not trust, and finds the trust
    # store at <workspace>/.attest/trust.
    workspace=$(cd "$store/../.." && pwd)
    # Sectigo asks scripted signers to leave at least 15 seconds between
    # timestamp requests. The first receipt needs no delay.
    delay=0
    for receipt in .attest/receipts/*.yaml; do
      sleep "$delay"
      "$ATTEST" sign "$receipt" --key "$key" --timestamp --workspace "$workspace"
      delay=${TIMESTAMP_DELAY:-15}
    done
    "$ATTEST" verify .attest/receipts/*.yaml \
      --trust-store "$store" --require signature,timestamp --format text
    ;;
  check)
    check "${2:?receipt path}" "${3:-.attest/trust}"
    ;;
  prove)
    receipt=${2:?receipt path}
    store=${3:-.attest/trust}
    check "$receipt" "$store"
    # Change one byte of one artifact and require a refusal, because a check
    # that cannot be made to fail is decoration. The byte is put back.
    target=$(find artifacts -name 'attest-*-macos-aarch64.tar.gz' | sort | head -1)
    [ -n "$target" ] || { echo "no macos-aarch64 archive to alter" >&2; exit 2; }
    original=$(mktemp)
    cp "$target" "$original"
    printf 'x' | dd of="$target" bs=1 seek=100 conv=notrunc status=none
    if cmp -s "$target" "$original"; then
      printf 'y' | dd of="$target" bs=1 seek=100 conv=notrunc status=none
    fi
    if check "$receipt" "$store"; then
      echo "the binding accepted a replaced artifact; a check with no teeth guards nothing" >&2
      exit 1
    fi
    cat "$original" > "$target"
    rm -f "$original"
    check "$receipt" "$store"
    ;;
  *)
    echo "usage: $0 attest | sign <key id> [<store>] | check <receipt> [<store>] | prove <receipt> [<store>]" >&2
    exit 2
    ;;
esac
