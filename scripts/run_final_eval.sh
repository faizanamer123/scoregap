#!/usr/bin/env bash
# Final report on the frozen 2026 test set: every system on the same 2,000 rows, with paired bootstrap
# comparisons in "baseline:ScoreGap" order (evaluate.py prints second minus first).
# The same-rows TF-IDF baseline (tfidf_r3_new80k) is included when its predictions exist.
set -euo pipefail
cd "$(dirname "$0")/.."
SYSTEMS=(majority tfidf_train12k tfidf_train20k base_zeroshot base_fewshot base_retrieval base4b_zeroshot base4b_fewshot
         tuned tuned_grammar tuned_r3a tuned_r3a_grammar vendor_cna)
COMPARE=(tuned:tuned_r3a tfidf_train20k:tuned_r3a base_zeroshot:tuned_r3a base_retrieval:tuned_r3a base4b_fewshot:tuned_r3a tuned_r3a:tuned_r3a_grammar)
if [ -f results/predictions/tfidf_r3_new80k.jsonl ]; then
  SYSTEMS=(tfidf_r3_new80k "${SYSTEMS[@]}")
  COMPARE=(tfidf_r3_new80k:tuned_r3a tfidf_train20k:tuned "${COMPARE[@]}")
else
  echo "note: tfidf_r3_new80k predictions missing; report runs without the same-rows baseline" >&2
fi
.venv/bin/python -m scoregap.evaluation.evaluate --systems "${SYSTEMS[@]}" --compare "${COMPARE[@]}" \
  --json results/final_results.json --md results/final_report.md
