#!/usr/bin/env bash
# Company-wide CBOM server pipeline.
# Collects per-machine transfer directories, consolidates JSON artifacts,
# generates one company CBOM, assesses it, then then archives successfully processed source transfer dirs.
set -Eeuo pipefail
IFS=$'\n\t'

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd -- "$ROOT/../.." && pwd)"
PYTHON="${PYTHON:-python3}"

# Input root: where per-machine transfer-MACHINE directories are collected.
INPUT_ROOT="$(cd -- "${1:-$PROJECT_ROOT}" && pwd)"

# All consolidated data and generated outputs live in the project root.
OBS_DIR="$PROJECT_ROOT/observations"
DISC_DIR="$PROJECT_ROOT/discoveries"
CBOM_DIR="$PROJECT_ROOT/cboms"
QUANTUM_DIR="$PROJECT_ROOT/quantum-assessments"
LOG_DIR="$PROJECT_ROOT/logs"

mkdir -p "$OBS_DIR" "$DISC_DIR" "$CBOM_DIR" "$QUANTUM_DIR" "$LOG_DIR"
LOG="$LOG_DIR/server_$(date +%Y%m%d_%H%M%S).log"
exec > >(tee -a "$LOG") 2>&1
trap 'rc=$?; echo "[ERROR] Failed at line $LINENO (exit $rc). Source transfer directories have been retained. Log: $LOG"; exit "$rc"' ERR

# Override these if the processing scripts use different filenames/locations.
GENERATOR_SCRIPT="${GENERATOR_SCRIPT:-$ROOT/generate_cbom.py}"
ASSESS_SCRIPT="${ASSESS_SCRIPT:-$ROOT/assess_cboms.py}"
VALIDATE_SCRIPT="${VALIDATE_SCRIPT:-$ROOT/validate_cbom.py}"
SCHEMA_FILE="${SCHEMA_FILE:-$ROOT/../bom-1.7.schema.json}"

[[ -d "$INPUT_ROOT" ]] || { echo "Input directory does not exist: $INPUT_ROOT"; exit 2; }
command -v "$PYTHON" >/dev/null || { echo "Python not found: $PYTHON"; exit 2; }
for f in "$GENERATOR_SCRIPT" "$ASSESS_SCRIPT" "$VALIDATE_SCRIPT"; do
  [[ -f "$f" ]] || { echo "Missing required script: $f (set GENERATOR_SCRIPT or ASSESS_SCRIPT to override)"; exit 2; }
done

# Find only direct child directories named transfer-MACHINE. Do not recurse into
# application/source trees, and only accept directories with the expected client
# artifact layout and at least one discovery JSON. This avoids accidentally
# consuming unrelated directories that happen to contain the word "transfer".
TRANSFER_DIRS=()
shopt -s nullglob
for candidate in "$INPUT_ROOT"/transfer-*; do
  [[ -d "$candidate" ]] || continue
  if [[ -d "$candidate/observations" && \
        -d "$candidate/discoveries" ]] && \
     find "$candidate/discoveries" -maxdepth 1 -type f -name 'discovery_*.json' -print -quit | grep -q .; then
    TRANSFER_DIRS+=("$candidate")
  else
    echo "Ignoring non-client or incomplete directory: $candidate"
  fi
done
shopt -u nullglob

if ((${#TRANSFER_DIRS[@]} == 0)); then
  echo "No valid per-machine directories named 'transfer-MACHINE' found directly beneath: $INPUT_ROOT"
  echo "Expected structure: INPUT_ROOT/transfer-MACHINE/{observations,discoveries}/"
  exit 1
fi

HOST="$(hostname)"
echo "=== CBOM Server pipeline ==="
echo "Input root: $INPUT_ROOT"
echo "Server host: $HOST"
echo "Transfer directories found: ${#TRANSFER_DIRS[@]}"
echo "Log: $LOG"

# Copy JSON files to a shared category directory. Never silently overwrite a
# different file: identical files are skipped; conflicting names get a suffix.
copy_category() {
  local source_dir="$1" target_dir="$2" source_tag="$3" category="$4"
  local file target candidate stem suffix n
  [[ -d "$source_dir" ]] || { echo "  - $category: no source directory at $source_dir"; return 0; }
  while IFS= read -r -d '' file; do
    target="$target_dir/$(basename "$file")"
    if [[ -e "$target" ]]; then
      if cmp -s -- "$file" "$target"; then
        echo "  = Identical file already consolidated: $target"
        continue
      fi
      # A repeated upload from the same host replaces that host's previous
      # snapshot. Otherwise the company inventory would retain stale records.
      stem="$(basename "${file%.json}")"
      if [[ "$stem" == "discovery_${source_tag}" || "$stem" == "observation_${source_tag}" ]]; then
        cp -- "$file" "$target"
        echo "  ~ Replaced previous $category snapshot for $source_tag: $target"
        continue
      fi
      suffix="${source_tag//[^A-Za-z0-9._-]/_}"
      candidate="$target_dir/${stem}__${suffix}.json"
      n=2
      while [[ -e "$candidate" ]]; do
        if cmp -s -- "$file" "$candidate"; then
          candidate=""
          break
        fi
        candidate="$target_dir/${stem}__${suffix}_${n}.json"
        ((n+=1))
      done
      [[ -n "$candidate" ]] || { echo "  = Identical file already consolidated for $file"; continue; }
      target="$candidate"
    fi
    # Validate JSON before admitting it to the consolidated workspace.
    "$PYTHON" -m json.tool "$file" >/dev/null
    cp -- "$file" "$target"
    echo "  + $file -> $target"
  done < <(find "$source_dir" -maxdepth 1 -type f -name '*.json' -print0 | sort -z)
}

for transfer_dir in "${TRANSFER_DIRS[@]}"; do
  machine_dir="$(basename "$transfer_dir")"
  # Strip the transfer- prefix to get the machine identifier.
  machine_id="${machine_dir#transfer-}"
  echo "[1/4] Consolidating artifacts from $transfer_dir (machine: $machine_id)"
  copy_category "$transfer_dir/observations" "$OBS_DIR" "$machine_id" observations
  copy_category "$transfer_dir/discoveries" "$DISC_DIR" "$machine_id" discoveries
done

# Require at least one valid discovery JSON before generation.
mapfile -d '' DISCOVERY_FILES < <(find "$DISC_DIR" -maxdepth 1 -type f -name 'discovery_*.json' -print0 | sort -z)
if ((${#DISCOVERY_FILES[@]} == 0)); then
  echo "No discovery_*.json files available in $DISC_DIR; source transfer directories retained."
  exit 1
fi

# [2/4] Generate the company-wide CBOM from the complete consolidated directory.
echo "[2/4] Generating company-wide CBOM..."
"$PYTHON" "$GENERATOR_SCRIPT" "$DISC_DIR" --output "$CBOM_DIR"
CBOM_FILE="$CBOM_DIR/cbom_company.json"
[[ -s "$CBOM_FILE" ]] || { echo "CBOM generator did not create $CBOM_FILE"; exit 1; }
"$PYTHON" -m json.tool "$CBOM_FILE" >/dev/null
if [[ -s "$SCHEMA_FILE" ]]; then
  echo "Validating generated CBOM against local CycloneDX schema..."
  "$PYTHON" "$VALIDATE_SCRIPT" "$CBOM_FILE" --schema-file "$SCHEMA_FILE"
else
  echo "ERROR: local CycloneDX schema not found: $SCHEMA_FILE; source transfer directories retained."
  exit 1
fi

# [3/4] Assess the generated company CBOM.
echo "[3/4] Assessing company-wide CBOM..."
"$PYTHON" "$ASSESS_SCRIPT" "$CBOM_FILE" \
  --output "$QUANTUM_DIR" \
  --machine-settings "$PROJECT_ROOT/machine-risk-settings.json"
ASSESSMENT_FILE="$QUANTUM_DIR/cbom_company_quantum_risk.json"
[[ -s "$ASSESSMENT_FILE" ]] || { echo "CBOM assessor did not create $ASSESSMENT_FILE"; exit 1; }
"$PYTHON" -m json.tool "$ASSESSMENT_FILE" >/dev/null

# [4/4] Archive original transfer directories only after successful processing.
echo "[4/4] Archiving processed source transfer directories..."

PROCESSED_DIR="$PROJECT_ROOT/processed"
mkdir -p "$PROCESSED_DIR"

for transfer_dir in "${TRANSFER_DIRS[@]}"; do
  transfer_name="$(basename "$transfer_dir")"
  destination="$PROCESSED_DIR/$transfer_name"
  n=2

  # Never overwrite an earlier archived transfer.
  while [[ -e "$destination" ]]; do
    destination="$PROCESSED_DIR/${transfer_name}_${n}"
    ((n+=1))
  done

  mv -- "$transfer_dir" "$destination"
  echo "  - Archived: $destination"
done

echo "Server pipeline completed successfully."
echo "Consolidated observations: $OBS_DIR"
echo "Consolidated discoveries: $DISC_DIR"
echo "Company CBOM: $CBOM_FILE"
echo "Quantum assessment: $ASSESSMENT_FILE"
echo "Log: $LOG"
