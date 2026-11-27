#!/usr/bin/env bash
# Score the fine-tuned GGUF on the frozen 2026 test set (same prompt/decoding as the base conditions),
# then finish the base retrieval few-shot baseline. Sequential on purpose: one llama-server at a time.
set -euo pipefail
cd "$(dirname "$0")/.."
PY=.venv/bin/python
TEST=data/processed/test_2026.jsonl
TUNED=models/gguf/scoregap-1.7b-run2-q4_k_m.gguf   # run 2, renamed on 2026-11-27 (D-16)
BASE=models/gguf/base-1.7b-q4_k_m.gguf
$PY -m scoregap.evaluation.run_llm --gguf $TUNED --records $TEST --name tuned --parallel 8
$PY -m scoregap.evaluation.run_llm --gguf $TUNED --records $TEST --name tuned_grammar --parallel 8 --grammar
$PY -m scoregap.evaluation.run_llm --gguf $BASE  --records $TEST --name base_retrieval --parallel 8 --retrieval-k 8
echo ALL_DONE
