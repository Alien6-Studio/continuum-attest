#!/usr/bin/env bash
#
# Sign the release evidence the way a release does, with a key that is worth
# nothing. A rehearsal has to show that signing, timestamping and the artifact
# binding work, and must not be able to produce evidence anyone would accept as
# a release's.
#
#   tools/rehearse-signing.sh
#
# Runs from the repository root, with the unsigned receipts in .attest/receipts
# and the artifacts in ./artifacts. The key and the store that trusts it live in
# a temporary directory removed on exit; .attest/trust is read, never written.
# The store pins the same timestamp authorities as the official one, so the
# receipts meet the same requirements: signature and timestamp.
#
# It reads no secret. ATTEST points at the binary under test.
set -euo pipefail

ATTEST=${ATTEST:-./target/release/attest}
ATTEST=$(cd "$(dirname "$ATTEST")" && pwd)/$(basename "$ATTEST")
export ATTEST

isolated=$(mktemp -d)
trap 'rm -rf "$isolated"' EXIT
export ATTEST_KEYS_DIR="$isolated/keys"
store="$isolated/workspace/.attest/trust"
mkdir -p "$store"
mkdir -m 700 "$ATTEST_KEYS_DIR"
cp -R .attest/trust/tsa "$store/tsa"

key=$(cd "$isolated/workspace" && "$ATTEST" keys generate --name release-rehearsal | tail -1)
if [ -f ".attest/trust/$key.pub" ]; then
  echo "the rehearsal key $key is in .attest/trust; a rehearsal must not use a release key" >&2
  exit 1
fi

tools/release-binding.sh sign "$key" "$store"

# The isolation itself: whoever applies the project's trust store refuses these
# receipts. Exit code 1 is a refusal; 2 would mean nothing was verified.
for receipt in .attest/receipts/*.yaml; do
  status=0
  "$ATTEST" verify "$receipt" --trust-store .attest/trust \
    --require signature --format text > /dev/null 2>&1 || status=$?
  if [ "$status" -ne 1 ]; then
    echo "$receipt: expected the official trust store to refuse it (exit 1), observed exit $status" >&2
    exit 1
  fi
done
echo "the official trust store refuses the rehearsal receipts, as it must"

for receipt in .attest/receipts/receipt_*_release-artifacts_*.yaml; do
  tools/release-binding.sh prove "$receipt" "$store"
done
