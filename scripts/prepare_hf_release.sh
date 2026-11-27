#!/usr/bin/env bash
# Assemble the Hugging Face model repository for the shipped model in release/hf/ (git-ignored).
#
#   scripts/prepare_hf_release.sh
#   .venv/bin/hf auth login                     # once, with a write token from huggingface.co/settings/tokens
#   .venv/bin/hf upload faizanamir/scoregap-qwen3-1.7b-cvss release/hf . --commit-message "ScoreGap R3-A"
#
# Contents: model card (MODEL_CARD.md -> README.md), the Q4_K_M GGUF, the LoRA adapter (with its run record),
# evaluation summaries, LICENSE, NOTICE and SHA256SUMS. Read release/hf/README.md before uploading.
# INCLUDE_BASE=1 also adds the un-tuned base GGUF (baseline/base-1.7b-q4_k_m.gguf, 1.3 GB) used for the before/after
# comparisons, so others can reproduce them; it is optional because it doubles the upload.
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=release/hf
GGUF=models/gguf/scoregap-1.7b-r3a-q4_k_m.gguf
ADAPTER=models/adapters/r3a_1p7b_16bit_new80k
rm -rf "$OUT"
mkdir -p "$OUT/adapter" "$OUT/evaluation"
cp MODEL_CARD.md "$OUT/README.md"
cp LICENSE NOTICE "$OUT/"
ln "$GGUF" "$OUT/scoregap-1.7b-q4_k_m.gguf"          # hard link: no second 1.1 GB copy on disk
for f in adapter_config.json adapter_model.safetensors added_tokens.json chat_template.jinja merges.txt \
         special_tokens_map.json tokenizer.json tokenizer_config.json vocab.json run.json; do
  cp "$ADAPTER/$f" "$OUT/adapter/"
done
cp results/final_results.json results/final_report.md results/valid_scores.json "$OUT/evaluation/"
for f in results/calibration/r3a.md results/benchmarks/r3a_q4km.json; do [ -f "$f" ] && cp "$f" "$OUT/evaluation/"; done
SUMS="scoregap-1.7b-q4_k_m.gguf adapter/adapter_model.safetensors"
if [ "${INCLUDE_BASE:-0}" = 1 ]; then
  mkdir -p "$OUT/baseline" && ln models/gguf/base-1.7b-q4_k_m.gguf "$OUT/baseline/base-1.7b-q4_k_m.gguf"
  SUMS="$SUMS baseline/base-1.7b-q4_k_m.gguf"
fi
(cd "$OUT" && shasum -a 256 $SUMS > SHA256SUMS)
find "$OUT" -type f | sort | xargs ls -la
cat "$OUT/SHA256SUMS"
