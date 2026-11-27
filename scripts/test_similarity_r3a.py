"""How close is each frozen 2026 test CVE to the shipped model's (R3-A's) training rows?

    .venv/bin/python scripts/test_similarity_r3a.py

Same method as scoregap.data.splits (TF-IDF word 1-2 grams over normalised text, cosine, nearest training text),
but against the exact 80,000 rows R3-A trained on (train_all.jsonl, newest year first), not the run-1 12k sample
that results/test_similarity.jsonl describes. Writes results/test_similarity_r3a.jsonl and prints summary statistics
plus exact-vector / severity accuracy by similarity band for ScoreGap and the same-rows TF-IDF baseline.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from scoregap.data.deduplicate import fit_vectorizer, max_similarity  # noqa: E402
from scoregap.evaluation.evaluate import load_predictions, read_jsonl  # noqa: E402
from scoregap.evaluation.metrics import per_row  # noqa: E402

rows = [json.loads(l) for l in open(ROOT / "data/processed/run3/train_all.jsonl", encoding="utf-8")]
rows = sorted(rows, key=lambda r: -r["year"])[:80000]
train = [r["messages"][-2]["content"].split("\n", 1)[1] for r in rows]
test = read_jsonl(ROOT / "data/processed/test_2026.jsonl")
vec = fit_vectorizer(train + [r["description"] for r in test])
sim, nearest = max_similarity(vec, [r["description"] for r in test], train, chunk=250)
with open(ROOT / "results/test_similarity_r3a.jsonl", "w") as fh:
    for t, s in zip(test, sim):
        fh.write(json.dumps({"id": t["id"], "max_sim_r3a_train": round(float(s), 4)}) + "\n")
print(f"test vs R3-A training rows: median {np.median(sim):.3f}, p90 {np.percentile(sim, 90):.3f}, "
      f"p99 {np.percentile(sim, 99):.3f}, max {sim.max():.3f}; >=0.9: {(sim >= 0.9).sum()}")
by_id = {t["id"]: float(s) for t, s in zip(test, sim)}
bands = {"< 0.2": lambda x: x < 0.2, "0.2-0.5": lambda x: 0.2 <= x < 0.5, ">= 0.5": lambda x: x >= 0.5}
for name in ("tuned_r3a", "tfidf_r3_new80k", "tuned"):
    scored = per_row(test, load_predictions(name, test))
    out = []
    for b, f in bands.items():
        sub = [r for r in scored if f(by_id[r["id"]])]
        out.append(f"{b}: n={len(sub)} exact {100*np.mean([r['exact'] for r in sub]):.1f} "
                   f"sev {100*np.mean([r['severity_ok'] for r in sub]):.1f}")
    print(name, " | ".join(out))
