#!/usr/bin/env bash
# D-14/D-15 step 5: score the selected run-3 model (R3-A) on the frozen 2026 test set, once.
# Same prompt and decoding as every other LLM condition; the grammar variant is the app's own decoding path.
set -euo pipefail
cd "$(dirname "$0")/.."
PY=.venv/bin/python
TEST=data/processed/test_2026.jsonl
GGUF=models/gguf/scoregap-1.7b-r3a-q4_k_m.gguf
echo "== tuned_r3a ($(date +%H:%M))"
$PY -m scoregap.evaluation.run_llm --gguf $GGUF --records $TEST --name tuned_r3a --parallel 8
echo "== tuned_r3a_grammar ($(date +%H:%M))"
$PY -m scoregap.evaluation.run_llm --gguf $GGUF --records $TEST --name tuned_r3a_grammar --parallel 8 --grammar
echo "TEST_DONE ($(date +%H:%M))"
