#!/usr/bin/env bash

# CBOM Generator background worker.
# Checks for pending client transfers and runs the existing pipeline hourly.

set -uo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd -- "$ROOT/../.." && pwd)"

INCOMING_DIR="$PROJECT_ROOT/incoming"
LOG_DIR="$PROJECT_ROOT/logs"
WORKER_LOG="$LOG_DIR/worker.log"

mkdir -p "$INCOMING_DIR" "$LOG_DIR"

log() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*" | tee -a "$WORKER_LOG"
}

has_pending_transfers() {
    local candidate

    shopt -s nullglob

    for candidate in "$INCOMING_DIR"/transfer-*; do
        [[ -d "$candidate" ]] || continue

        if [[ -d "$candidate/observations" &&
              -d "$candidate/discoveries" ]] &&
           find "$candidate/discoveries" \
                -maxdepth 1 \
                -type f \
                -name 'discovery_*.json' \
                -print -quit | grep -q .; then
            shopt -u nullglob
            return 0
        fi
    done

    shopt -u nullglob
    return 1
}

log "CBOM worker started."
log "Monitoring: $INCOMING_DIR"

while true; do
    if has_pending_transfers; then
        log "Pending transfers detected. Starting pipeline..."

        if bash "$ROOT/run_server.sh" "$INCOMING_DIR"; then
            log "Pipeline completed successfully."
        else
            log "Pipeline failed. Transfers will remain available for investigation."
        fi
    else
        log "No pending transfers. Nothing to process."
    fi

    log "Next check in one hour."
    sleep 20
done
