#!/usr/bin/env bash
set -euo pipefail

# cosign-sign.sh — sign a model artifact and push to an OCI registry.
#
# Usage:
#   COSIGN_PRIVATE_KEY=/path/to/cosign.key ./scripts/cosign-sign.sh <artifact> <oci-repo>
#
# Example:
#   COSIGN_PRIVATE_KEY=cosign.key ./scripts/cosign-sign.sh model.onnx \
#     ghcr.io/sentinel-ai/models/tier1:latest

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

ARTIFACT="${1:-}"
OCI_REPO="${2:-}"
COSIGN_PRIVATE_KEY="${COSIGN_PRIVATE_KEY:-}"

if [[ -z "$ARTIFACT" || -z "$OCI_REPO" ]]; then
  echo "Usage: COSIGN_PRIVATE_KEY=... $0 <artifact-file> <oci-repo>"
  exit 1
fi

if [[ -z "$COSIGN_PRIVATE_KEY" ]]; then
  echo "Error: COSIGN_PRIVATE_KEY env var is required"
  exit 1
fi

if ! command -v cosign &>/dev/null; then
  echo "Error: cosign CLI not found in PATH"
  exit 1
fi

if [[ ! -f "$ARTIFACT" ]]; then
  echo "Error: artifact not found: $ARTIFACT"
  exit 1
fi

echo "==> Signing $ARTIFACT with cosign..."

SIG_FILE="${ARTIFACT}.sig"
CERT_FILE="${ARTIFACT}.cert"

# Sign the blob.  This writes the signature to stdout; redirect to file.
cosign sign-blob \
  --key "$COSIGN_PRIVATE_KEY" \
  --output-signature "$SIG_FILE" \
  --output-certificate "$CERT_FILE" \
  "$ARTIFACT"

echo "==> Signature written to $SIG_FILE"
echo "==> Certificate written to $CERT_FILE"

# Push artifact + signature to OCI registry.
# cosign attach blob pushes the artifact itself; the signature is uploaded
# automatically when using `cosign sign` against an OCI image.  For a raw
# blob we attach explicitly then sign the resulting image digest.
echo "==> Attaching blob to $OCI_REPO..."
cosign upload blob \
  --artifact "$ARTIFACT" \
  "$OCI_REPO"

echo "==> Signing OCI image $OCI_REPO..."
cosign sign \
  --key "$COSIGN_PRIVATE_KEY" \
  "$OCI_REPO"

echo "==> Done. Artifact signed and pushed to $OCI_REPO"
