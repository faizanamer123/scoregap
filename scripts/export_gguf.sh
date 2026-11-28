#!/usr/bin/env bash
# Produce a Q4_K_M GGUF for llama.cpp / Ollama from a fine-tuned model.
#
#   scripts/export_gguf.sh <mlx_adapter_dir> <name>          # MLX adapter (Apple Silicon run)
#   scripts/export_gguf.sh --peft <peft_adapter_dir> <name>  # PEFT/Unsloth adapter (Colab run)
#
# Both paths merge the adapter into the full-precision base (models/hf/Qwen3-1.7B, pinned revision),
# reuse the base tokenizer files (non-thinking chat template), and convert with the same llama.cpp
# build (b12359) used for the base-model control, so the two GGUF files differ only in their weights
# (plus the tied-embedding layout of merged PEFT models: lm_head is tied to the input embeddings).
set -euo pipefail
cd "$(dirname "$0")/.."

MODE=mlx
if [ "${1:-}" = "--peft" ]; then MODE=peft; shift; fi
ADAPTER="${1:?adapter dir}"
NAME="${2:?output name, e.g. scoregap-1.7b}"
BASE="${BASE:-models/hf/Qwen3-1.7B}"
LLAMA_CPP="${LLAMA_CPP:-/Volumes/Projects/Hackathon/llama.cpp}"
MERGED="models/merged/$NAME"
OUT="models/gguf"
mkdir -p "$OUT" models/merged

if [ "$MODE" = "mlx" ]; then
  echo "1/3 fuse MLX adapter $ADAPTER into $BASE (full precision)"
  .venv-mlx/bin/mlx_lm.fuse --model "$BASE" --adapter-path "$ADAPTER" --save-path "$MERGED"
  for f in tokenizer.json tokenizer_config.json vocab.json merges.txt generation_config.json; do cp "$BASE/$f" "$MERGED/$f"; done
  rm -f "$MERGED/chat_template.jinja"
else
  echo "1/3 merge PEFT adapter $ADAPTER into $BASE (bf16)"
  .venv-convert/bin/python scripts/merge_peft_adapter.py "$ADAPTER" "$MERGED" --base "$BASE"
fi

echo "2/3 convert to GGUF F16"
.venv-convert/bin/python "$LLAMA_CPP/convert_hf_to_gguf.py" "$MERGED" --outfile "$OUT/$NAME-f16.gguf" --outtype f16

echo "3/3 quantize to Q4_K_M"
llama-quantize "$OUT/$NAME-f16.gguf" "$OUT/$NAME-q4_k_m.gguf" Q4_K_M
rm -f "$OUT/$NAME-f16.gguf"
ls -l "$OUT/$NAME-q4_k_m.gguf"
shasum -a 256 "$OUT/$NAME-q4_k_m.gguf"
