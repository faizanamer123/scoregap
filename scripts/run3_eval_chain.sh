#!/usr/bin/env bash
# Run 3: merge both adapters into their pinned bf16 bases, convert to Q4_K_M with the same llama.cpp build, and
# score each on the 2025 validation slices (never the test set). One step at a time: the 4B merge needs ~9 GB RAM.
set -euo pipefail
cd "$(dirname "$0")/.."
echo "== export R3-A ($(date +%H:%M))"
scripts/export_gguf.sh --peft models/adapters/r3a_1p7b_16bit_new80k scoregap-1.7b-r3a 2>&1 | grep -vE "^\[|^INFO:hf-to-gguf:(blk|output|token_embd)" | tail -6
echo "== export R3-B ($(date +%H:%M))"
BASE=models/hf/Qwen3-4B scripts/export_gguf.sh --peft models/adapters/r3b_4b_qlora_new30k scoregap-4b-r3b 2>&1 | grep -vE "^\[|^INFO:hf-to-gguf:(blk|output|token_embd)" | tail -6
rm -rf models/merged/scoregap-4b-r3b    # 8 GB bf16 copy, re-creatable from the adapter
echo "== validation R3-A ($(date +%H:%M))"
scripts/run_valid_eval.sh models/gguf/scoregap-1.7b-r3a-q4_k_m.gguf r3a
echo "== validation R3-B ($(date +%H:%M))"
scripts/run_valid_eval.sh models/gguf/scoregap-4b-r3b-q4_k_m.gguf r3b
.venv/bin/python scripts/score_valid.py run2 r3a r3b
echo "CHAIN_DONE ($(date +%H:%M))"
