#!/usr/bin/env bash
# Base Qwen3-4B (un-tuned) on the frozen 2026 test set: zero-shot and the static 4-shot prompt that won the
# few-shot selection for the 1.7B base (results/fewshot/selection/selection.json). Same prompt, decoding, parser.
# Resumable: re-running skips ids already predicted.
set -euo pipefail
cd "$(dirname "$0")/.."
GGUF=models/gguf/base-4b-q4_k_m.gguf
TEST=data/processed/test_2026.jsonl
.venv/bin/python -m scoregap.evaluation.run_llm --gguf $GGUF --records $TEST --name base4b_zeroshot --parallel 8
.venv/bin/python -m scoregap.evaluation.run_llm --gguf $GGUF --records $TEST --name base4b_fewshot --parallel 8 \
    --few-shot-file results/fewshot/static_k4.json
echo BASE4B_DONE
