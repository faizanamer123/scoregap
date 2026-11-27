"""ScoreGap LoRA fine-tune with Unsloth on one GPU (Kaggle / Colab). One config per process.

    CUDA_VISIBLE_DEVICES=0 python train_unsloth.py --config '{"name": "r3_1p7b", ...}'

Config keys (defaults in DEFAULTS):
  name, model_id, revision, load_in_4bit, rank, alpha, lr, epochs, batch, accum, max_seq, warmup_ratio,
  train_file, sources (subset of A/B/C/D, see scoregap.data.build_run3), prefer_sources (taken first when max_rows
  caps the data), newest_first (when max_rows caps the data, keep the most recent publication years),
  max_rows, valid_files, valid_rows_each,
  eval_steps, save_steps, time_budget_hours, seed, out_root.

Safety rails for unattended runs:
  * the loss is computed on the JSON answer only (asserted on a real example before training);
  * a wall-clock budget stops training cleanly (cosine schedule is truncated, adapter still saved);
  * the adapter is also exported at every checkpoint, so a crash leaves a usable adapter behind.
The frozen 2026 test set is never read here.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
import os
import platform
import random
import shutil
import sys
import time
from pathlib import Path

DEFAULTS = dict(
    name="run", model_id="Qwen/Qwen3-1.7B", revision="70d244cc86ccca08cf5af4e1e306ecf908b1ad5e",
    load_in_4bit=True, rank=16, alpha=32, dropout=0.0, lr=2e-4, epochs=1, batch=8, accum=1, max_seq=1024,
    warmup_ratio=0.03, weight_decay=0.0, train_file="train_all.jsonl", sources=["A", "B", "C", "D"], max_rows=None,
    prefer_sources=None, newest_first=False,
    valid_files=["valid.jsonl", "valid_nocwe.jsonl"], valid_rows_each=250, eval_steps=1000, save_steps=1000,
    time_budget_hours=10.0, seed=42, out_root="/kaggle/working", data_dir="/kaggle/working/data",
)
RESPONSE_PART = "<|im_start|>assistant\n<think>\n\n</think>\n\n"
TARGETS = ["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"]


def log(*a):
    print(time.strftime("%H:%M:%S"), *a, flush=True)


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--config", required=True, help="JSON string or path to a JSON file")
    a = p.parse_args()
    raw = Path(a.config).read_text() if os.path.exists(a.config) else a.config
    cfg = {**DEFAULTS, **json.loads(raw)}
    t_start = time.monotonic()
    out = Path(cfg["out_root"]) / cfg["name"]
    out.mkdir(parents=True, exist_ok=True)
    data_dir = Path(cfg["data_dir"])
    log("config", json.dumps(cfg))

    # ---- data -------------------------------------------------------------------------------------
    rows = [json.loads(l) for l in open(data_dir / cfg["train_file"], encoding="utf-8")]
    rows = [r for r in rows if r.get("src", "A") in set(cfg["sources"])]
    if cfg["prefer_sources"]:                     # capped runs: take every row of these sources first
        pref = set(cfg["prefer_sources"])
        rows = [r for r in rows if r.get("src") in pref] + [r for r in rows if r.get("src") not in pref]
    if cfg["newest_first"]:                       # recency beat uniform sampling on forward validation (E-14)
        rows = sorted(rows, key=lambda r: -r.get("year", 0))   # stable: shuffled order kept within a year
    if cfg["max_rows"]:
        rows = rows[: cfg["max_rows"]]           # train_all.jsonl is already shuffled (seed 42)
    if cfg["prefer_sources"] or cfg["newest_first"]:
        random.Random(cfg["seed"]).shuffle(rows)   # mix again for the training order
    src_counts = {s: sum(r.get("src") == s for r in rows) for s in cfg["sources"]}
    year_counts = {y: sum(r.get("year") == y for r in rows) for y in sorted({r.get("year") for r in rows})}
    train_rows = [{"messages": r["messages"]} for r in rows]
    valid_rows = []
    for f in cfg["valid_files"]:
        vr = [json.loads(l) for l in open(data_dir / f, encoding="utf-8")]
        random.Random(cfg["seed"]).shuffle(vr)
        valid_rows += [{"messages": r["messages"]} for r in vr[: cfg["valid_rows_each"]]]
    log(f"train rows {len(train_rows)} by source {src_counts} by year {year_counts}; eval rows {len(valid_rows)}")

    # ---- model ------------------------------------------------------------------------------------
    from unsloth import FastLanguageModel, is_bfloat16_supported  # noqa: E402  (must precede transformers)
    import torch
    from datasets import Dataset
    from transformers import TrainerCallback
    from trl import SFTConfig, SFTTrainer
    from unsloth.chat_templates import train_on_responses_only

    model, tokenizer = FastLanguageModel.from_pretrained(
        model_name=cfg["model_id"], revision=cfg["revision"], use_exact_model_name=True,
        max_seq_length=cfg["max_seq"], dtype=None, load_in_4bit=cfg["load_in_4bit"])
    model = FastLanguageModel.get_peft_model(
        model, r=cfg["rank"], lora_alpha=cfg["alpha"], lora_dropout=cfg["dropout"], bias="none",
        target_modules=TARGETS, use_gradient_checkpointing="unsloth", random_state=cfg["seed"])
    prefix = "{% set enable_thinking = false %}\n"
    if not tokenizer.chat_template.startswith(prefix):
        tokenizer.chat_template = prefix + tokenizer.chat_template
    model.print_trainable_parameters()

    def render(ex):
        return {"text": tokenizer.apply_chat_template(ex["messages"], tokenize=False, enable_thinking=False)}

    train_ds = Dataset.from_list(train_rows).map(render, remove_columns=["messages"])
    valid_ds = Dataset.from_list(valid_rows).map(render, remove_columns=["messages"])

    # ---- callbacks ----------------------------------------------------------------------------------
    budget_s = cfg["time_budget_hours"] * 3600
    state = {"stopped_by_budget": False}

    class TimeBudget(TrainerCallback):
        def on_step_end(self, args, st, control, **kw):
            if time.monotonic() - t_start > budget_s:
                state["stopped_by_budget"] = True
                control.should_training_stop = True
                control.should_save = True
                log(f"time budget reached at step {st.global_step}/{st.max_steps}; stopping cleanly")
            return control

    class ExportAdapter(TrainerCallback):
        def on_save(self, args, st, control, model=None, **kw):
            dst = out / "adapter_latest"
            model.save_pretrained(str(dst))
            (dst / "step.txt").write_text(f"{st.global_step}/{st.max_steps}\n")
            log(f"exported adapter at step {st.global_step}")
            return control

    class Progress(TrainerCallback):
        def on_log(self, args, st, control, logs=None, **kw):
            if logs:
                el = time.monotonic() - t_start
                rate = st.global_step / max(el, 1)
                eta = (st.max_steps - st.global_step) / max(rate, 1e-9)
                keep = {k: round(v, 4) for k, v in logs.items() if isinstance(v, (int, float)) and k in ("loss", "eval_loss", "learning_rate", "grad_norm")}
                log(f"step {st.global_step}/{st.max_steps} {keep} elapsed {el/3600:.2f}h eta {eta/3600:.2f}h")

    trainer = SFTTrainer(
        model=model, processing_class=tokenizer, train_dataset=train_ds, eval_dataset=valid_ds,
        args=SFTConfig(
            output_dir=str(out / "checkpoints"), dataset_text_field="text", max_length=cfg["max_seq"],
            per_device_train_batch_size=cfg["batch"], gradient_accumulation_steps=cfg["accum"],
            learning_rate=cfg["lr"], num_train_epochs=cfg["epochs"], warmup_ratio=cfg["warmup_ratio"],
            weight_decay=cfg["weight_decay"], lr_scheduler_type="cosine", optim="adamw_8bit",
            fp16=not is_bfloat16_supported(), bf16=is_bfloat16_supported(), per_device_eval_batch_size=8,
            eval_strategy="steps", eval_steps=cfg["eval_steps"], save_strategy="steps", save_steps=cfg["save_steps"],
            save_total_limit=1, logging_steps=50, seed=cfg["seed"], report_to="none", packing=False, disable_tqdm=True),
        callbacks=[TimeBudget(), ExportAdapter(), Progress()])
    trainer = train_on_responses_only(trainer, instruction_part="<|im_start|>user\n", response_part=RESPONSE_PART)
    ex = trainer.train_dataset[0]
    answer = tokenizer.decode([t for t, l in zip(ex["input_ids"], ex["labels"]) if l != -100])
    log("trained tokens in example 0:", repr(answer))
    assert answer.lstrip().startswith('{"vector": "CVSS:3.1/'), "response masking is wrong - stopping before training"
    log(f"{len(trainer.train_dataset)} train rows after tokenisation, {len(valid_ds)} eval rows")

    # ---- train --------------------------------------------------------------------------------------
    torch.cuda.reset_peak_memory_stats()
    t0 = time.monotonic()
    result = trainer.train()
    train_seconds = time.monotonic() - t0
    final_eval = trainer.evaluate()
    log("training seconds", round(train_seconds), "| final eval", final_eval)

    # ---- save ---------------------------------------------------------------------------------------
    adapter = out / "adapter"
    model.save_pretrained(str(adapter))
    tokenizer.save_pretrained(str(adapter))
    record = {
        "name": cfg["name"], "config": cfg, "gpu": torch.cuda.get_device_name(0),
        "training_seconds": train_seconds, "train_metrics": result.metrics, "final_eval": final_eval,
        "stopped_by_budget": state["stopped_by_budget"], "global_step": trainer.state.global_step,
        "max_steps": trainer.state.max_steps, "log_history": trainer.state.log_history,
        "peak_vram_bytes": torch.cuda.max_memory_allocated(), "python": platform.python_version(),
        "n_train_rows_selected": len(train_rows), "n_train_rows_used": len(trainer.train_dataset),
        "train_rows_by_source": src_counts, "train_rows_by_year": year_counts,
        "versions": {k: importlib.metadata.version(k) for k in ("unsloth", "torch", "transformers", "trl", "peft")},
        "data_sha256": {f: hashlib.sha256((data_dir / f).read_bytes()).hexdigest()
                        for f in [cfg["train_file"], *cfg["valid_files"]]},
    }
    (adapter / "run.json").write_text(json.dumps(record, indent=2, default=str))
    shutil.rmtree(out / "checkpoints", ignore_errors=True)
    shutil.make_archive(str(Path(cfg["out_root"]) / f"{cfg['name']}_adapter"), "zip", adapter)
    log("DONE", cfg["name"], "stopped_by_budget" if state["stopped_by_budget"] else "completed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
