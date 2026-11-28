"""Merge a PEFT/Unsloth LoRA adapter (e.g. from the Colab notebook) into the full-precision base.

    .venv-convert/bin/python scripts/merge_peft_adapter.py <adapter_dir> <out_dir> [--base models/hf/Qwen3-1.7B]

The merged model is saved in bf16 safetensors with the *base* tokenizer files (which carry the
non-thinking chat template). The one layout difference from the base export is the tied lm_head.
Normally called by scripts/export_gguf.sh --peft <adapter_dir> <name>.
"""

from __future__ import annotations

import argparse
import json
import shutil
from pathlib import Path

import torch
from peft import PeftModel
from transformers import AutoModelForCausalLM

TOKENIZER_FILES = ("tokenizer.json", "tokenizer_config.json", "vocab.json", "merges.txt", "generation_config.json")


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("adapter", type=Path)
    p.add_argument("out", type=Path)
    p.add_argument("--base", type=Path, default=Path("models/hf/Qwen3-1.7B"))
    a = p.parse_args()

    cfg = json.loads((a.adapter / "adapter_config.json").read_text())
    print("adapter base_model_name_or_path:", cfg.get("base_model_name_or_path"), "| r:", cfg.get("r"),
          "| alpha:", cfg.get("lora_alpha"), "| targets:", cfg.get("target_modules"))
    model = AutoModelForCausalLM.from_pretrained(a.base, torch_dtype=torch.bfloat16)
    model = PeftModel.from_pretrained(model, a.adapter)
    merged = model.merge_and_unload()
    a.out.mkdir(parents=True, exist_ok=True)
    merged.save_pretrained(a.out, safe_serialization=True)
    for name in TOKENIZER_FILES:
        shutil.copy(a.base / name, a.out / name)
    (a.out / "chat_template.jinja").unlink(missing_ok=True)
    print("merged model written to", a.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
