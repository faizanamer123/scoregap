"""Non-LLM baselines: majority guess and TF-IDF + logistic regression.

    python -m scoregap.baselines.classical

Writes results/predictions/{majority,tfidf_train12k,tfidf_pool}.jsonl.

* majority        : the most common value of each metric (and the most common CWE) in the 12k training set.
* tfidf_train12k  : one logistic-regression classifier per metric + one for CWE, trained on the
                    same 12,000 examples the language model is fine-tuned on.
* tfidf_pool      : the same model trained on the whole de-duplicated 2019-2024 pool (~89k examples),
                    i.e. the strongest cheap baseline we can build.
Regularisation C is chosen per classifier on the 2025 validation set.
"""

from __future__ import annotations

import gzip
import json
import sys
import time
from collections import Counter
from pathlib import Path

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression

from scoregap.data.splits import target_cwe
from scoregap.inference.cvss_calculator import METRICS, build_vector, parse_vector

ROOT = Path(__file__).resolve().parents[3]
PROC = ROOT / "data" / "processed"
PRED = ROOT / "results" / "predictions"
C_GRID = (1.0, 4.0, 16.0)
MIN_CWE_EXAMPLES = 5          # 12k sample
MIN_CWE_EXAMPLES_POOL = 20    # 89k pool: keeps the multi-class CWE model tractable on a laptop
N_JOBS = 4


def load(path: Path) -> list[dict]:
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt", encoding="utf-8") as fh:
        return [json.loads(l) for l in fh if l.strip()]


def valid_records() -> list[dict]:
    rows = []
    for ex in load(PROC / "valid.jsonl"):
        msgs = ex["messages"]
        ans = json.loads(msgs[-1]["content"])
        rows.append({"description": msgs[-2]["content"].split("\n", 1)[1], "nist_vector": ans["vector"],
                     "nist_cwes": [ans["cwe"]]})
    return rows


def labels(rows: list[dict]) -> dict[str, list[str]]:
    out = {m: [] for m in METRICS}
    out["CWE"] = []
    for r in rows:
        metrics = parse_vector(r["nist_vector"])
        for m in METRICS:
            out[m].append(metrics[m])
        out["CWE"].append(target_cwe(r["nist_cwes"]))
    return out


def write_preds(name: str, test: list[dict], vectors: list[str], cwes: list[str]) -> None:
    PRED.mkdir(parents=True, exist_ok=True)
    with open(PRED / f"{name}.jsonl", "w") as fh:
        for row, v, c in zip(test, vectors, cwes):
            fh.write(json.dumps({"id": row["id"], "vector": v, "cwe": c, "strict_json": True}) + "\n")


def run3_rows(max_rows: int) -> list[dict]:
    """Exactly the rows a run-3 candidate trained on: train_all.jsonl, newest publication year first
    (stable over its seed-42 shuffle), capped at max_rows, with the same targets (NIST vector; NIST
    CWE, else the CNA's), as in scripts/train_unsloth.py with newest_first=True."""
    rows = [json.loads(l) for l in open(PROC / "run3" / "train_all.jsonl", encoding="utf-8")]
    rows = sorted(rows, key=lambda r: -r["year"])[:max_rows]
    out = []
    for r in rows:
        ans = json.loads(r["messages"][-1]["content"])
        out.append({"description": r["messages"][-2]["content"].split("\n", 1)[1], "nist_vector": ans["vector"],
                    "nist_cwes": [ans["cwe"]]})
    return out


RUN3_VARIANTS = {"tfidf_r3_new80k": 80000, "tfidf_r3_new50k": 50000, "tfidf_r3_new40k": 40000}


def majority(train: list[dict], test: list[dict]) -> dict:
    y = labels(train)
    choice = {m: Counter(y[m]).most_common(1)[0][0] for m in METRICS}
    cwe = Counter(y["CWE"]).most_common(1)[0][0]
    vector = build_vector(choice)
    write_preds("majority", test, [vector] * len(test), [cwe] * len(test))
    return {"vector": vector, "cwe": cwe}


def _fit(target, c, x_train, y, x_valid, y_valid, max_iter, solver="lbfgs"):
    t0 = time.time()
    clf = LogisticRegression(C=c, max_iter=max_iter, solver=solver)
    clf.fit(x_train, y)
    acc = float(np.mean(clf.predict(x_valid) == np.array(y_valid)))
    print(f"    fit {target} C={c} {solver}: valid acc {acc:.3f}, {int(np.max(clf.n_iter_))} iter, "
          f"{time.time() - t0:.0f}s", flush=True)
    return target, c, acc, clf


def tfidf(name: str, train: list[dict], valid: list[dict], test: list[dict], min_cwe: int = MIN_CWE_EXAMPLES,
          max_iter: int = 2000, cwe_solver: str = "lbfgs") -> dict:
    """cwe_solver="saga" fits the same logistic-regression objective for the many-class CWE head with a
    low-memory solver, one C at a time: L-BFGS keeps ~20 copies of the 204 x 300k weight matrix (~10 GB per fit
    at 80k rows), which is what froze the first two run-3 attempts. The eight CVSS heads are unchanged."""
    t0 = time.time()
    vec = TfidfVectorizer(ngram_range=(1, 2), min_df=2, max_features=300_000, sublinear_tf=True, dtype=np.float32)
    x_train = vec.fit_transform([r["description"] for r in train])
    x_valid = vec.transform([r["description"] for r in valid])
    x_test = vec.transform([r["description"] for r in test])
    y_train, y_valid = labels(train), labels(valid)

    # Rare CWEs are folded into one bucket so the classifier stays tractable.
    counts = Counter(y_train["CWE"])
    common_cwe = Counter({c: n for c, n in counts.items() if n >= min_cwe}).most_common(1)[0][0]
    y_train["CWE"] = [c if counts[c] >= min_cwe else "__rare__" for c in y_train["CWE"]]

    from joblib import Parallel, delayed
    targets = list(METRICS) + ["CWE"]
    if cwe_solver == "lbfgs":
        fits = Parallel(n_jobs=N_JOBS)(delayed(_fit)(t, c, x_train, y_train[t], x_valid, y_valid[t], max_iter)
                                       for t in targets for c in C_GRID)
    else:
        fits = Parallel(n_jobs=N_JOBS)(delayed(_fit)(t, c, x_train, y_train[t], x_valid, y_valid[t], max_iter)
                                       for t in METRICS for c in C_GRID)
        fits += [_fit("CWE", c, x_train, y_train["CWE"], x_valid, y_valid["CWE"], max_iter, cwe_solver) for c in C_GRID]
    chosen, predictions = {}, {}
    for target in targets:
        _, c, acc, clf = max((f for f in fits if f[0] == target), key=lambda f: f[2])
        chosen[target] = {"C": c, "valid_accuracy": round(acc, 4)}
        pred = clf.predict(x_test).tolist()
        if target == "CWE":
            pred = [common_cwe if p == "__rare__" else p for p in pred]
        predictions[target] = pred
        print(f"  {name} {target}: C={c} valid acc={acc:.3f}", flush=True)
    vectors = [build_vector({m: predictions[m][i] for m in METRICS}) for i in range(len(test))]
    write_preds(name, test, vectors, predictions["CWE"])
    return {"n_train": len(train), "features": x_train.shape[1], "min_cwe": min_cwe, "cwe_solver": cwe_solver,
            "max_iter": max_iter, "chosen": chosen, "seconds": round(time.time() - t0, 1)}


def main() -> int:
    import argparse
    p = argparse.ArgumentParser()
    p.add_argument("--variants", nargs="+", default=["majority", "tfidf_train12k", "tfidf_pool"],
                   help="also: tfidf_train20k (run 2's 20k rows), tfidf_r3_new80k / new50k / new40k (run-3 candidates' rows)")
    p.add_argument("--jobs", type=int, default=N_JOBS, help="parallel classifier fits (1 = lowest RAM)")
    a = p.parse_args()
    globals()["N_JOBS"] = a.jobs
    test = load(PROC / "test_2026.jsonl")
    train = load(PROC / "train_records.jsonl.gz")
    valid = valid_records()
    meta_path = PRED / "classical.meta.json"
    info = json.loads(meta_path.read_text()) if meta_path.exists() else {}
    if "majority" in a.variants:
        info["majority"] = majority(train, test)
        print("majority:", info["majority"])
    if "tfidf_train12k" in a.variants:
        info["tfidf_train12k"] = tfidf("tfidf_train12k", train, valid, test)
    if "tfidf_train20k" in a.variants:
        train20k = load(PROC / "train20k_records.jsonl.gz")
        info["tfidf_train20k"] = tfidf("tfidf_train20k", train20k, valid, test)
    for variant, n_rows in RUN3_VARIANTS.items():
        if variant in a.variants:
            info[variant] = tfidf(variant, run3_rows(n_rows), valid, test, max_iter=500, cwe_solver="saga")
    if "tfidf_pool" in a.variants:
        pool = load(PROC / "train_pool_records.jsonl.gz")
        info["tfidf_pool"] = tfidf("tfidf_pool", pool, valid, test, min_cwe=MIN_CWE_EXAMPLES_POOL, max_iter=500)
    meta_path.write_text(json.dumps(info, indent=2) + "\n")
    print(json.dumps({k: {kk: vv for kk, vv in v.items() if kk != "chosen"} for k, v in info.items()}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
