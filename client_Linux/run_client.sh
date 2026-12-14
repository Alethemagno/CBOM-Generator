#!/usr/bin/env bash
# Linux CBOM client pipeline. Run from anywhere; paths resolve from this file.
set -Eeuo pipefail
IFS=$'\n\t'

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
HOST="$(hostname)"
PYTHON="${PYTHON:-python3}"
TLS_TIMEOUT="${TLS_TIMEOUT:-3}"
DATA="${OUTPUT_ROOT:-$ROOT}"
SEARCH_PATHS="${SEARCH_PATHS:-}"

usage() {
  echo "Usage: $0 [--timeout SECONDS] [--path DIRECTORY]... [--output-dir DIRECTORY] [--python EXECUTABLE]"
  echo "Additional --path values extend the built-in Linux Discovery roots."
}

SEARCH_PATH_ARRAY=()
if [[ -n "$SEARCH_PATHS" ]]; then
  local_ifs="$IFS"
  IFS=' '
  read -r -a SEARCH_PATH_ARRAY <<< "$SEARCH_PATHS"
  IFS="$local_ifs"
fi

while (($#)); do
  case "$1" in
    --timeout)
      [[ $# -ge 2 ]] || { echo "Missing value for --timeout"; exit 2; }
      TLS_TIMEOUT="$2"; shift 2 ;;
    --path)
      [[ $# -ge 2 ]] || { echo "Missing value for --path"; exit 2; }
      SEARCH_PATH_ARRAY+=("$2"); shift 2 ;;
    --output-dir)
      [[ $# -ge 2 ]] || { echo "Missing value for --output-dir"; exit 2; }
      DATA="$2"; shift 2 ;;
    --python)
      [[ $# -ge 2 ]] || { echo "Missing value for --python"; exit 2; }
      PYTHON="$2"; shift 2 ;;
    --help|-h) usage; exit 0 ;;
    *) echo "Unknown argument: $1"; usage; exit 2 ;;
  esac
done

DATA="$(mkdir -p -- "$DATA" && cd -- "$DATA" && pwd)"
OBS_DIR="$DATA/observations"
DISC_DIR="$DATA/discoveries"
EXPORT="$DATA/transfer-$HOST"
LOG_DIR="$DATA/logs"
TRANSFER_OBS_DIR="$EXPORT/observations"
TRANSFER_DISC_DIR="$EXPORT/discoveries"
mkdir -p "$OBS_DIR" "$DISC_DIR" "$TRANSFER_OBS_DIR" "$TRANSFER_DISC_DIR" "$LOG_DIR"
LOG="$LOG_DIR/client_$(date +%Y%m%d_%H%M%S).log"
exec > >(tee -a "$LOG") 2>&1
trap 'rc=$?; echo "[ERROR] Failed at line $LINENO (exit $rc). Log: $LOG"; exit "$rc"' ERR

OBS_SCRIPT="${OBS_SCRIPT:-$ROOT/source/client_Linux/observation.py}"
DISC_SCRIPT="${DISC_SCRIPT:-$ROOT/source/client_Linux/discovery.py}"
for f in "$OBS_SCRIPT" "$DISC_SCRIPT"; do
  [[ -f "$f" ]] || { echo "Missing required script: $f"; exit 2; }
done
command -v "$PYTHON" >/dev/null || { echo "Python not found: $PYTHON"; exit 2; }

# Reject invalid timeout values before starting collection.
if ! "$PYTHON" -c 'import sys; value=float(sys.argv[1]); raise SystemExit(0 if value > 0 else 1)' "$TLS_TIMEOUT"; then
  echo "TLS timeout must be a positive number: $TLS_TIMEOUT"
  exit 2
fi

echo "=== CBOM Linux collection pipeline ==="
echo "Project root: $ROOT"
echo "Output root: $DATA"
echo "Host: $HOST"
echo "TLS timeout: ${TLS_TIMEOUT}s"
if ((${#SEARCH_PATH_ARRAY[@]})); then echo "Additional search roots: ${SEARCH_PATH_ARRAY[*]}"; else echo "Discovery search roots: built-in defaults"; fi
echo "Log: $LOG"

OBS_JSON="$OBS_DIR/observation_$HOST.json"
DISC_JSON="$DISC_DIR/discovery_$HOST.json"
# Remove previous same-host outputs to prevent stale results being transferred.
rm -f -- "$OBS_JSON" "$DISC_JSON"

echo "[1/2] Running Observation..."
if (( EUID == 0 )); then
  CBOM_OUTPUT_DIR="$DATA" "$PYTHON" "$OBS_SCRIPT" --timeout "$TLS_TIMEOUT"
elif command -v sudo >/dev/null 2>&1; then
  sudo env CBOM_OUTPUT_DIR="$DATA" "$PYTHON" "$OBS_SCRIPT" --timeout "$TLS_TIMEOUT"
else
  echo "Observation needs elevated privileges for process metadata. Run as root or install sudo."
  exit 2
fi
[[ -s "$OBS_JSON" ]] || { echo "Observation did not produce a fresh JSON file: $OBS_JSON"; exit 1; }

echo "[2/2] Running certificate Discovery and correlating observation evidence..."
DISC_ARGS=()
for path in "${SEARCH_PATH_ARRAY[@]}"; do DISC_ARGS+=(--path "$path"); done
CBOM_OUTPUT_DIR="$DATA" "$PYTHON" "$DISC_SCRIPT" "${DISC_ARGS[@]}"
[[ -s "$DISC_JSON" ]] || { echo "Discovery did not produce a fresh JSON file: $DISC_JSON"; exit 1; }

cp -- "$OBS_JSON" "$TRANSFER_OBS_DIR/"
cp -- "$DISC_JSON" "$TRANSFER_DISC_DIR/"
echo "Client pipeline completed."
echo "Transfer directory: $EXPORT"
echo "  Observations:     $TRANSFER_OBS_DIR"
echo "  Discoveries:      $TRANSFER_DISC_DIR"
