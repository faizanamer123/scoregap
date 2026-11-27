"""Does ScoreGap's per-metric confidence mean what it says? (2025 validation data only, never the test set)

    .venv/bin/python scripts/calibration.py --gguf models/gguf/scoregap-1.7b-run2-q4_k_m.gguf --name run2

Runs the app's exact path, ScoreGap.predict(constrained=True, confidence=True), on valid_cwe + valid_nocwe, then reports
  * reliability: for each metric, confidence bins against observed accuracy, plus expected calibration error (ECE);
  * selective use: if a draft is auto-accepted only when its LOWEST metric confidence is >= t, what share of CVEs is
    covered and how often the whole vector (and the severity band) is exactly right, per slice and test-mix weighted
    (0.27 x cwe + 0.73 x nocwe, the 2026 test population mix).
Predictions are cached in results/calibration/<name>_preds.jsonl (re-running resumes); reports go to
results/calibration/<name>.json and .md.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from scoregap.inference.cvss_calculator import parse_vector, score_vector  # noqa: E402
from scoregap.inference.predict import ScoreGap  # noqa: E402

METRICS = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
SLICES = {"cwe": 0.27, "nocwe": 0.73}
BINS = [0.0, 0.5, 0.7, 0.8, 0.9, 0.95, 0.99, 1.0001]
THRESHOLDS = [0.0, 0.5, 0.7, 0.8, 0.9, 0.95, 0.99]


def load(path: Path) -> list[dict]:
    return [json.loads(l) for l in path.read_text().splitlines() if l.strip()] if path.exists() else []


def predict_all(gguf: Path, cache: Path) -> list[dict]:
    done = {r["id"] for r in load(cache)}
    todo = []
    for sl in SLICES:
        for r in load(ROOT / "data/processed/run3" / f"valid_{sl}_records.jsonl"):
            if r["id"] not in done:
                todo.append((sl, r))
    print(f"{len(done)} cached, {len(todo)} to run", flush=True)
    if todo:
        t0 = time.time()
        with ScoreGap(gguf=gguf) as sg, open(cache, "a", encoding="utf-8") as out:
            for start in range(0, len(todo), 40):
                chunk = todo[start:start + 40]
                results = sg.predict_many([r["description"] for _, r in chunk], workers=2,
                                          constrained=True, confidence=True)
                for (sl, r), res in zip(chunk, results):
                    out.write(json.dumps({
                        "id": r["id"], "slice": sl, "truth": r["nist_vector"], "ok": res.get("ok"),
                        "vector": res.get("vector"), "severity": res.get("severity"),
                        "values": {m: (res.get("metrics") or {}).get(m, {}).get("value") for m in METRICS},
                        "conf": {m: (res.get("metrics") or {}).get(m, {}).get("confidence") for m in METRICS},
                    }) + "\n")
                out.flush()
                n = start + len(chunk)
                print(f"  {n}/{len(todo)}  {n / (time.time() - t0):.2f} rows/s", flush=True)
    return load(cache)


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--gguf", type=Path, required=True)
    p.add_argument("--name", required=True)
    a = p.parse_args()
    out_dir = ROOT / "results" / "calibration"
    out_dir.mkdir(parents=True, exist_ok=True)
    rows = predict_all(a.gguf, out_dir / f"{a.name}_preds.jsonl")

    # ---- reliability per metric and pooled ------------------------------------------------------
    pairs = {m: [] for m in METRICS}
    for r in rows:
        truth = parse_vector(r["truth"])
        for m in METRICS:
            c, v = r["conf"].get(m), r["values"].get(m)
            if c is not None and v is not None:
                pairs[m].append((c, v == truth[m]))
    pairs["all"] = [x for m in METRICS for x in pairs[m]]

    def reliability(items):
        table, ece, n = [], 0.0, len(items)
        for lo, hi in zip(BINS, BINS[1:]):
            b = [(c, ok) for c, ok in items if lo <= c < hi]
            if b:
                conf = sum(c for c, _ in b) / len(b)
                acc = sum(ok for _, ok in b) / len(b)
                ece += len(b) / n * abs(acc - conf)
                table.append({"bin": f"{lo:.2f}-{min(hi, 1):.2f}", "n": len(b), "mean_conf": round(conf, 4), "accuracy": round(acc, 4)})
        return {"n": n, "ece": round(ece, 4), "bins": table}

    rel = {m: reliability(pairs[m]) for m in (*METRICS, "all")}

    # ---- selective use: accept only when the weakest metric is confident --------------------------
    def min_conf(r):
        cs = [r["conf"].get(m) for m in METRICS]
        return min(c if c is not None else 0.0 for c in cs)

    selective = []
    for t in THRESHOLDS:
        row = {"threshold": t}
        for sl in SLICES:
            rs = [r for r in rows if r["slice"] == sl]
            kept = [r for r in rs if r["ok"] and min_conf(r) >= t]
            exact = sum(r["vector"] == r["truth"] for r in kept)
            sev = sum(r["severity"] == score_vector(r["truth"])["severity"] for r in kept)
            row[sl] = {"coverage": round(len(kept) / len(rs), 4), "n": len(kept),
                       "exact": round(exact / len(kept), 4) if kept else None,
                       "severity": round(sev / len(kept), 4) if kept else None}
        if all(row[sl]["exact"] is not None for sl in SLICES):
            row["test_mix"] = {k: round(sum(w * row[sl][k] for sl, w in SLICES.items()), 4) for k in ("coverage", "exact", "severity")}
        selective.append(row)

    report = {"name": a.name, "gguf": str(a.gguf), "rows": len(rows), "reliability": rel, "selective": selective}
    (out_dir / f"{a.name}.json").write_text(json.dumps(report, indent=2) + "\n")

    lines = [f"# Confidence calibration: {a.name} (2025 validation, n={len(rows)})", "",
             "Expected calibration error (lower is better): " + ", ".join(f"{m} {rel[m]['ece']:.3f}" for m in (*METRICS, "all")), "",
             "## Pooled reliability (all 8 metrics)", "", "| Confidence | n | Mean confidence | Accuracy |", "| --- | --- | --- | --- |"]
    lines += [f"| {b['bin']} | {b['n']} | {b['mean_conf']:.3f} | {b['accuracy']:.3f} |" for b in rel["all"]["bins"]]
    lines += ["", "## Auto-accept only when every metric's confidence is at least t", "",
              "| t | Coverage (mix) | Exact vector (mix) | Severity (mix) | cwe slice: coverage / exact | nocwe slice: coverage / exact |",
              "| --- | --- | --- | --- | --- | --- |"]
    for row in selective:
        mix = row.get("test_mix")
        if not mix:
            continue
        lines.append(f"| {row['threshold']:.2f} | {100*mix['coverage']:.1f}% | {100*mix['exact']:.1f}% | {100*mix['severity']:.1f}% | "
                     f"{100*row['cwe']['coverage']:.1f}% / {100*row['cwe']['exact']:.1f}% | {100*row['nocwe']['coverage']:.1f}% / {100*row['nocwe']['exact']:.1f}% |")
    (out_dir / f"{a.name}.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())
