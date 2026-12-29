#!/usr/bin/env bash
# ProofCam Node 60-Second Quickstart (`node/quickstart.sh`)
#
# Help keep ProofCam independent — zero photos stored, zero port forwarding, loopback-only by default.
# Idempotent: preserves existing witness identity keys and SQLite history across restarts/upgrades.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
NODE_DIR="${ROOT_DIR}/node"

MODE=""
ENV_NAME="${PROOFCAM_NODE_ENV:-staging}"
RUNTIME="${PROOFCAM_NODE_RUNTIME:-auto}"
WITNESS_PORT="${PROOFCAM_WITNESS_PORT:-7440}"
MIRROR_PORT="${PROOFCAM_MIRROR_PORT:-7445}"
WITNESS_DATA_DIR="${PROOFCAM_WITNESS_DATA_DIR:-$HOME/.proofcam-witness}"
MIRROR_DATA_DIR="${PROOFCAM_MIRROR_DATA_DIR:-$HOME/.proofcam-mirror}"
AUTO_YES=0
DRY_RUN=0

usage() {
  cat <<'EOF'
ProofCam Node — Help keep ProofCam independent

Usage:
  ./node/quickstart.sh [options]

Options:
  --mode witness|mirror|both   Role to run (default: interactive prompt, recommending 'witness')
  --env staging|production     Versioned public trust manifest (default: staging; production fails closed until provisioned)
  --runtime auto|docker|python Runtime to use (default: auto — prefers local Python venv, falls back to Docker)
  --witness-port PORT          Loopback port for Observatory dashboard (default: 7440)
  --mirror-port PORT           Loopback port for opt-in Blind Mirror (default: 7445)
  --yes                        Skip interactive confirmation prompts
  --dry-run                    Validate trust manifest and print planned actions without starting services
  -h, --help                   Show this help message

Privacy Roles:
  * Witness (Recommended): Independently checks signed checkpoints and append-only history.
    Stores ZERO photos, ZERO videos, and ZERO creator receipts.
  * Availability Mirror (Opt-In): Preserves selected signed verification bundles locally.
    Stores ZERO photos or videos, but stores signed creator attribution metadata for cached records.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --mode) MODE="${2:-}"; shift 2 ;;
    --env) ENV_NAME="${2:-}"; shift 2 ;;
    --runtime) RUNTIME="${2:-}"; shift 2 ;;
    --witness-port) WITNESS_PORT="${2:-}"; shift 2 ;;
    --mirror-port) MIRROR_PORT="${2:-}"; shift 2 ;;
    --yes) AUTO_YES=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ "$ENV_NAME" != "staging" && "$ENV_NAME" != "production" ]]; then
  echo "ERROR: --env must be 'staging' or 'production' (got '$ENV_NAME')." >&2
  exit 2
fi

PYTHON="${ROOT_DIR}/.venv/bin/python"
if [[ ! -x "$PYTHON" ]]; then
  PYTHON="$(command -v python3 || true)"
fi

# Always validate the versioned trust manifest FIRST (fail closed if production root not provisioned!)
if [[ -n "$PYTHON" ]]; then
  "$PYTHON" -c "
import sys
sys.path.insert(0, '${ROOT_DIR}')
from node.trust_manifest import load_trust_manifest, TrustManifestError
try:
    m = load_trust_manifest('${ENV_NAME}')
    print(f\"✓ Trust manifest validated ({m['environment']}): {m['primary_root']['label']} [{m['primary_root']['kid_hex'][:12]}...]\")
except TrustManifestError as e:
    print(f'ERROR (fail-closed trust manifest): {e}', file=sys.stderr)
    sys.exit(2)
"
fi

if [[ -z "$MODE" ]]; then
  if [[ "$AUTO_YES" -eq 1 || ! -t 0 ]]; then
    MODE="witness"
  else
    cat <<'EOF'

           ProofCam Node
  Help protect the public verification record.

Choose how you'd like to contribute:
  1) Witness (Recommended)
     Independently check the public log. Zero photos, zero creator receipts.
  2) Availability Mirror (Opt-In)
     Preserve selected signed verification records locally (zero photos).
  3) Witness + Mirror (Opt-In)
     Participate in both roles with unified Observatory dashboard.

EOF
    read -r -p "Select [1-3] (default 1): " choice
    case "${choice:-1}" in
      1) MODE="witness" ;;
      2) MODE="mirror" ;;
      3) MODE="both" ;;
      *) echo "Invalid choice." >&2; exit 2 ;;
    esac
  fi
fi

if [[ "$MODE" != "witness" && "$MODE" != "mirror" && "$MODE" != "both" ]]; then
  echo "ERROR: --mode must be witness, mirror, or both (got '$MODE')." >&2
  exit 2
fi

if [[ "$RUNTIME" == "auto" ]]; then
  if [[ -x "${ROOT_DIR}/.venv/bin/python" ]]; then
    RUNTIME="python"
  elif command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
    RUNTIME="docker"
  elif [[ -n "$PYTHON" ]]; then
    RUNTIME="python"
  else
    echo "ERROR: Neither Python 3 nor Docker Compose was found." >&2
    exit 1
  fi
fi

echo ""
echo "Plan:"
echo "  Role:          $MODE"
echo "  Environment:   $ENV_NAME (pinned trust manifest)"
echo "  Runtime:       $RUNTIME"
echo "  Photos stored: 0 (never stored)"
if [[ "$MODE" == "witness" || "$MODE" == "both" ]]; then
  echo "  Observatory:   http://127.0.0.1:${WITNESS_PORT} (loopback only)"
  echo "  Witness data:  ${WITNESS_DATA_DIR} (preserved across restarts)"
fi
if [[ "$MODE" == "mirror" || "$MODE" == "both" ]]; then
  echo "  Local mirror:  http://127.0.0.1:${MIRROR_PORT} (loopback only, ingestion disabled by default)"
  echo "  Mirror data:   ${MIRROR_DATA_DIR} (preserved across restarts)"
fi

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo ""
  echo "Dry-run complete — no services started."
  exit 0
fi

if [[ "$AUTO_YES" -eq 0 && -t 0 ]]; then
  echo ""
  read -r -p "Start ProofCam Node with these settings? [Y/n]: " confirm
  if [[ "${confirm:-Y}" =~ ^[Nn]$ ]]; then
    echo "Cancelled."
    exit 0
  fi
fi

wait_for_readyz() {
  local url="$1"
  local label="$2"
  local max_tries="${3:-30}"
  for _ in $(seq 1 "$max_tries"); do
    if command -v curl >/dev/null 2>&1; then
      if curl -sf --max-time 2 "$url" >/dev/null 2>&1; then
        return 0
      fi
    elif [[ -n "$PYTHON" ]]; then
      if "$PYTHON" -c "import urllib.request; urllib.request.urlopen('$url', timeout=2)" >/dev/null 2>&1; then
        return 0
      fi
    fi
    sleep 0.4
  done
  echo "ERROR: Timed out waiting for ${label} readiness at ${url}" >&2
  return 1
}

if [[ "$RUNTIME" == "docker" ]]; then
  export PROOFCAM_NODE_ENV="$ENV_NAME"
  export PROOFCAM_WITNESS_PORT="$WITNESS_PORT"
  export PROOFCAM_MIRROR_PORT="$MIRROR_PORT"
  # Validate trust manifest inside container when host Python wasn't available
  if [[ -z "$PYTHON" ]]; then
    docker compose -f "${NODE_DIR}/docker-compose.yml" build witness >/dev/null
    docker compose -f "${NODE_DIR}/docker-compose.yml" run --rm --no-deps --entrypoint python witness \
      -c "from node.trust_manifest import load_trust_manifest; m = load_trust_manifest('${ENV_NAME}'); print('✓ Trust manifest validated inside container:', m['primary_root']['label'])"
  fi
  if [[ "$MODE" == "witness" ]]; then
    docker compose -f "${NODE_DIR}/docker-compose.yml" up -d --build witness
    wait_for_readyz "http://127.0.0.1:${WITNESS_PORT}/readyz" "Witness Observatory" 45
    echo "✅ Witness Observatory ready at http://127.0.0.1:${WITNESS_PORT}"
  elif [[ "$MODE" == "mirror" ]]; then
    docker compose -f "${NODE_DIR}/docker-compose.yml" --profile mirror up -d --build mirror
    wait_for_readyz "http://127.0.0.1:${MIRROR_PORT}/readyz" "Blind Availability Mirror" 45
    echo "✅ Blind Availability Mirror ready at http://127.0.0.1:${MIRROR_PORT}"
  else
    export PROOFCAM_INTERNAL_MIRROR_URL="http://mirror:7445"
    export PROOFCAM_DISPLAY_MIRROR_URL="http://127.0.0.1:${MIRROR_PORT}"
    docker compose -f "${NODE_DIR}/docker-compose.yml" --profile mirror up -d --build
    wait_for_readyz "http://127.0.0.1:${MIRROR_PORT}/readyz" "Blind Availability Mirror" 45
    wait_for_readyz "http://127.0.0.1:${WITNESS_PORT}/readyz" "Witness Observatory" 45
    echo "✅ Witness Observatory ready at http://127.0.0.1:${WITNESS_PORT} (linked to http://127.0.0.1:${MIRROR_PORT})"
  fi
  exit 0
fi

# Local Python runtime
if [[ "$MODE" == "witness" ]]; then
  exec "$PYTHON" "${NODE_DIR}/proofcam_node.py" \
    --env "$ENV_NAME" \
    --data-dir "$WITNESS_DATA_DIR" \
    --host 127.0.0.1 \
    --port "$WITNESS_PORT"
elif [[ "$MODE" == "mirror" ]]; then
  exec "$PYTHON" "${NODE_DIR}/proofcam_mirror.py" \
    --env "$ENV_NAME" \
    --data-dir "$MIRROR_DATA_DIR" \
    --host 127.0.0.1 \
    --port "$MIRROR_PORT"
else
  "$PYTHON" "${NODE_DIR}/proofcam_mirror.py" \
    --env "$ENV_NAME" \
    --data-dir "$MIRROR_DATA_DIR" \
    --host 127.0.0.1 \
    --port "$MIRROR_PORT" &
  MIRROR_PID=$!
  trap 'kill "$MIRROR_PID" 2>/dev/null || true' EXIT INT TERM
  wait_for_readyz "http://127.0.0.1:${MIRROR_PORT}/readyz" "Blind Availability Mirror" 30
  "$PYTHON" "${NODE_DIR}/proofcam_node.py" \
    --env "$ENV_NAME" \
    --data-dir "$WITNESS_DATA_DIR" \
    --host 127.0.0.1 \
    --port "$WITNESS_PORT" \
    --mirror-url "http://127.0.0.1:${MIRROR_PORT}" \
    --mirror-display-url "http://127.0.0.1:${MIRROR_PORT}"
fi
