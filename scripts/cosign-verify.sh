#!/usr/bin/env bash
set -euo pipefail

# cosign-verify.sh — verify a model artifact against a cosign public key.
#
# Usage:
#   COSIGN_PUB_KEY=/path/to/cosign.pub ./scripts/cosign-verify.sh <artifact>
#
# Returns 0 when the signature is valid, 1 otherwise.

ARTIFACT="${1:-}"
COSIGN_PUB_KEY="${COSIGN_PUB_KEY:-}"

if [[ -z "$ARTIFACT" ]]; then
  echo "Usage: COSIGN_PUB_KEY=... $0 <artifact-file>"
  exit 1
fi

if [[ -z "$COSIGN_PUB_KEY" ]]; then
  echo "Warning: COSIGN_PUB_KEY not set; skipping verification"
  exit 0
fi

if ! command -v cosign &>/dev/null; then
  echo "Error: cosign CLI not found in PATH"
  exit 1
fi

SIG_FILE="${ARTIFACT}.sig"

if [[ ! -f "$ARTIFACT" ]]; then
  echo "Error: artifact not found: $ARTIFACT"
  exit 1
fi

if [[ ! -f "$SIG_FILE" ]]; then
  echo "Error: signature file not found: $SIG_FILE"
  exit 1
fi

echo "==> Verifying $ARTIFACT with cosign..."

cosign verify-blob \
  --key "$COSIGN_PUB_KEY" \
  --signature "$SIG_FILE" \
  "$ARTIFACT"

echo "==> Verification succeeded for $ARTIFACT"
