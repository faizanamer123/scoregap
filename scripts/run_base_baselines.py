"""Run every base-model (un-tuned) condition, choosing the few-shot setting on validation first.

    python scripts/run_base_baselines.py                                  # Qwen3-1.7B base (names base_*)
    python scripts/run_base_baselines.py --gguf models/gguf/base-4b-q4_k_m.gguf --prefix base4b_

1. On the 300 validation CVEs (published 2025), run static few-shot k=4/8/12 and
   retrieval few-shot k=8; pick the static k with the best mean per-metric accuracy.
2. On the frozen 2026 test set run: zero-shot, the chosen static few-shot, retrieval few-shot.
All conditions use the same GGUF, system prompt, decoding and parser as the fine-tuned model.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PY = str(ROOT / ".venv" / "bin" / "python")
GGUF = ROOT / "models" / "gguf" / "base-1.7b-q4_k_m.gguf"
VALID = ROOT / "data" / "processed" / "valid_gen_records.jsonl"
TEST = ROOT / "data" / "processed" / "test_2026.jsonl"
FEWSHOT = ROOT / "results" / "fewshot"
SELECT_DIR = ROOT / "results" / "fewshot" / "selection"
PARALLEL = "8"


def run(name: str, records: Path, out_dir: Path, extra: list[str]) -> None:
    cmd = [PY, "-m", "scoregap.evaluation.run_llm", "--gguf", str(GGUF), "--records", str(records),
           "--name", name, "--out-dir", str(out_dir), "--parallel", PARALLEL, *extra]
    print(">>", " ".join(cmd[3:]), flush=True)
    subprocess.run(cmd, check=True, cwd=ROOT)


def score(records: Path, preds: Path) -> dict:
    from scoregap.evaluation.metrics import per_row, summarize
    rows = [json.loads(l) for l in records.read_text().splitlines() if l.strip()]
    p = [json.loads(l) for l in preds.read_text().splitlines() if l.strip()]
    s = summarize(per_row(rows, p))
    return {k: s[k] for k in ("mean_metric_accuracy", "exact_vector_accuracy", "severity_accuracy", "valid_vector_rate")}


def main() -> int:
    global GGUF, SELECT_DIR, PARALLEL
    ap = argparse.ArgumentParser()
    ap.add_argument("--gguf", type=Path, default=GGUF)
    ap.add_argument("--prefix", default="base_", help="prediction name prefix, e.g. base4b_")
    ap.add_argument("--parallel", default=PARALLEL)
    ap.add_argument("--skip-retrieval", action="store_true")
    a = ap.parse_args()
    GGUF, PARALLEL = a.gguf.resolve(), str(a.parallel)
    if a.prefix != "base_":
        SELECT_DIR = ROOT / "results" / "fewshot" / f"selection_{a.prefix.rstrip('_')}"
    sys.path.insert(0, str(ROOT / "src"))
    SELECT_DIR.mkdir(parents=True, exist_ok=True)
    conditions = {f"static_k{k}": ["--few-shot-file", str(FEWSHOT / f"static_k{k}.json")] for k in (4, 8, 12)}
    conditions["retrieval_k8"] = ["--retrieval-k", "8"]
    selection = {}
    for name, extra in conditions.items():
        if a.skip_retrieval and name.startswith("retrieval"):
            continue
        run(f"valid_{name}", VALID, SELECT_DIR, extra)
        selection[name] = score(VALID, SELECT_DIR / f"valid_{name}.jsonl")
        print(name, selection[name], flush=True)
    best_static = max((n for n in selection if n.startswith("static")), key=lambda n: selection[n]["mean_metric_accuracy"])
    (SELECT_DIR / "selection.json").write_text(json.dumps({"gguf": str(GGUF), "validation_rows": 300, "results": selection,
                                                           "chosen_static": best_static}, indent=2) + "\n")
    print("chosen static few-shot:", best_static, flush=True)

    run(f"{a.prefix}zeroshot", TEST, ROOT / "results" / "predictions", [])
    run(f"{a.prefix}fewshot", TEST, ROOT / "results" / "predictions", conditions[best_static])
    if not a.skip_retrieval:
        run(f"{a.prefix}retrieval", TEST, ROOT / "results" / "predictions", conditions["retrieval_k8"])
    print("all base-model conditions done", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
