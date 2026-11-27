#!/usr/bin/env bash
# Score a GGUF on both 2025 validation slices (never the test set): used to choose between training runs.
#   scripts/run_valid_eval.sh <gguf> <prefix>
set -euo pipefail
cd "$(dirname "$0")/.."
GGUF="${1:?gguf}"; PREFIX="${2:?name prefix}"
for slice in cwe nocwe; do
  .venv/bin/python -m scoregap.evaluation.run_llm --gguf "$GGUF" --records "data/processed/run3/valid_${slice}_records.jsonl" \
      --name "${PREFIX}_valid_${slice}" --parallel 8 --out-dir results/predictions_valid
done
echo VALID_DONE
