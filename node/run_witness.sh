#!/usr/bin/env bash
# ProofCam 1-Click Lightweight Witness Node Launcher (`node/run_witness.sh`).
# Uses versioned public trust manifest (`node/trust/staging.json`) by default — zero photos stored!
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
PYTHON="${ROOT_DIR}/.venv/bin/python"
if [[ ! -x "$PYTHON" ]]; then
  PYTHON="python3"
fi

ENV_NAME="${PROOFCAM_NODE_ENV:-staging}"
PORT="${PROOFCAM_WITNESS_PORT:-7440}"
DATA_DIR="${PROOFCAM_WITNESS_DATA_DIR:-$HOME/.proofcam-witness}"

EXTRA_ARGS=()
if [[ -n "${PROOFCAM_PINNED_LOG_PUBKEY_HEX:-}" ]]; then
  EXTRA_ARGS+=(--pinned-log-pubkey-hex "$PROOFCAM_PINNED_LOG_PUBKEY_HEX")
  if [[ -n "${PROOFCAM_LOG_URL:-}" ]]; then
    EXTRA_ARGS+=(--log-url "$PROOFCAM_LOG_URL")
  fi
else
  EXTRA_ARGS+=(--env "$ENV_NAME")
  if [[ -n "${PROOFCAM_LOG_URL:-}" ]]; then
    EXTRA_ARGS+=(--log-url "$PROOFCAM_LOG_URL")
  fi
fi

exec "$PYTHON" "${ROOT_DIR}/node/proofcam_node.py" \
  --data-dir "$DATA_DIR" \
  --host 127.0.0.1 \
  --port "$PORT" \
  "${EXTRA_ARGS[@]}" \
  "$@"
