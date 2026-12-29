#!/usr/bin/env bash
# Checks the model by simulation and replaces the traces in tests/traces/quint.
set -euo pipefail

MAX_STEPS="${MAX_STEPS:-60}"
MAX_SAMPLES="${MAX_SAMPLES:-5000}"
TRACES="${TRACES:-200}"
QUINT="${QUINT:-quint}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SPEC="${SCRIPT_DIR}/cip_cluster.qnt"

if ! command -v "${QUINT}" >/dev/null 2>&1; then
  echo "error: quint is not installed or not on PATH (npm i -g @informalsystems/quint)" >&2
  exit 1
fi

"${QUINT}" typecheck "${SPEC}"
for step in step guidedStep; do
  "${QUINT}" run "${SPEC}" --step="${step}" --invariant=allSafetyInvariants \
    --max-samples="${MAX_SAMPLES}" --max-steps="${MAX_STEPS}" --verbosity=1
done

TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT
(cd "${TMP}" && "${QUINT}" run "${SPEC}" --step=guidedStep --max-steps="${MAX_STEPS}" --verbosity=1 \
  --max-samples="${TRACES}" --n-traces="${TRACES}" --out-itf='{seq}.itf.json')
node "${SCRIPT_DIR}/pick_traces.mjs" "${TMP}" "${SCRIPT_DIR}/../tests/traces/quint"
