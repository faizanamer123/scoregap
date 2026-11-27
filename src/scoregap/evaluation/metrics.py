"""Scoring predictions against NIST's labels.

A "prediction" is a dict {"id", "vector", "cwe", "strict_json"} where vector/cwe are
canonical strings or None (unparseable output). Unparseable output counts as wrong
for every metric, so invalid output is never silently dropped.

The same function scores every system - majority guess, TF-IDF, base model,
fine-tuned model, and even the vendor's (CNA's) own vector - so all numbers in the
report are directly comparable.
"""

from __future__ import annotations

import random
from collections import Counter, defaultdict
from typing import Callable, Iterable

from scoregap.inference.cvss_calculator import METRICS, base_score, parse_vector, severity

SEVERITY_ORDER = ("NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL")


def _metrics_of(vector: str | None) -> dict | None:
    if not vector:
        return None
    try:
        return parse_vector(vector)
    except ValueError:
        return None


def per_row(rows: list[dict], preds: list[dict]) -> list[dict]:
    """One scored record per test row; the building block for every aggregate."""
    by_id = {p["id"]: p for p in preds}
    scored = []
    for row in rows:
        pred = by_id.get(row["id"], {})
        truth = parse_vector(row["nist_vector"])
        got = _metrics_of(pred.get("vector"))
        item = {"id": row["id"], "valid": got is not None, "strict_json": bool(pred.get("strict_json"))}
        for m in METRICS:
            item[m] = got is not None and got[m] == truth[m]
        item["exact"] = got is not None and all(got[m] == truth[m] for m in METRICS)
        item["true_severity"] = row["nist_severity"]
        if got is not None:
            score = base_score(got)
            item["pred_score"] = score
            item["pred_severity"] = severity(score)
            item["abs_err"] = abs(score - row["nist_score"])
            item["severity_ok"] = item["pred_severity"] == row["nist_severity"]
            item["severity_off_by"] = SEVERITY_ORDER.index(item["pred_severity"]) - SEVERITY_ORDER.index(row["nist_severity"])
        else:
            item.update(pred_score=None, pred_severity=None, abs_err=None, severity_ok=False, severity_off_by=None)
        cwes = row.get("nist_cwes") or []
        item["has_cwe_label"] = bool(cwes)
        item["cwe_any"] = bool(cwes) and pred.get("cwe") in cwes
        item["cwe_first"] = bool(cwes) and pred.get("cwe") == _first_real(cwes)
        item["cwe_valid"] = pred.get("cwe") is not None
        item["truth"] = truth
        item["pred"] = got
        scored.append(item)
    return scored


def _first_real(cwes: list[str]) -> str:
    real = [c for c in cwes if c.startswith("CWE-")]
    return real[0] if real else cwes[0]


def _mean(values: Iterable[float]) -> float | None:
    values = list(values)
    return sum(values) / len(values) if values else None


def summarize(scored: list[dict]) -> dict:
    n = len(scored)
    if n == 0:
        return {"n": 0}
    out = {
        "n": n,
        "valid_vector_rate": _mean(s["valid"] for s in scored),
        "strict_json_rate": _mean(s["strict_json"] for s in scored),
        "per_metric_accuracy": {m: _mean(s[m] for s in scored) for m in METRICS},
        "exact_vector_accuracy": _mean(s["exact"] for s in scored),
        "severity_accuracy": _mean(s["severity_ok"] for s in scored),
        "severity_within_one_band": _mean(s["severity_off_by"] is not None and abs(s["severity_off_by"]) <= 1 for s in scored),
        "score_mae_valid_only": _mean(s["abs_err"] for s in scored if s["abs_err"] is not None),
        "score_within_1_point": _mean(s["abs_err"] is not None and s["abs_err"] <= 1.0 for s in scored),
        "severity_bias": {  # how often the prediction is above / below NIST's band
            "higher": _mean(s["severity_off_by"] is not None and s["severity_off_by"] > 0 for s in scored),
            "lower": _mean(s["severity_off_by"] is not None and s["severity_off_by"] < 0 for s in scored),
        },
    }
    out["mean_metric_accuracy"] = _mean(out["per_metric_accuracy"].values())
    labelled = [s for s in scored if s["has_cwe_label"]]
    out["cwe"] = {
        "n_with_nist_cwe": len(labelled),
        "accuracy_any_nist_cwe": _mean(s["cwe_any"] for s in labelled),
        "accuracy_first_nist_cwe": _mean(s["cwe_first"] for s in labelled),
        "valid_rate": _mean(s["cwe_valid"] for s in scored),
    }
    return out


def confusion(scored: list[dict]) -> dict:
    """confusion[metric][true_value][pred_value] = count ('INVALID' when unparseable)."""
    table: dict = {m: defaultdict(Counter) for m in METRICS}
    for s in scored:
        for m in METRICS:
            pred_value = s["pred"][m] if s["pred"] else "INVALID"
            table[m][s["truth"][m]][pred_value] += 1
    return {m: {t: dict(c) for t, c in rows.items()} for m, rows in table.items()}


def bootstrap_ci(scored: list[dict], stat: Callable[[list[dict]], float], n_boot: int = 1000,
                 seed: int = 0) -> tuple[float, float]:
    rng = random.Random(seed)
    values = []
    for _ in range(n_boot):
        sample = [scored[rng.randrange(len(scored))] for _ in scored]
        values.append(stat(sample))
    values.sort()
    return values[int(0.025 * n_boot)], values[int(0.975 * n_boot) - 1]


def paired_difference_ci(scored_a: list[dict], scored_b: list[dict], stat: Callable[[list[dict]], float],
                         n_boot: int = 1000, seed: int = 0) -> dict:
    """95% CI of stat(B) - stat(A) on the same rows (paired bootstrap)."""
    assert [s["id"] for s in scored_a] == [s["id"] for s in scored_b], "systems must be scored on the same rows"
    rng = random.Random(seed)
    n = len(scored_a)
    diffs = []
    for _ in range(n_boot):
        idx = [rng.randrange(n) for _ in range(n)]
        diffs.append(stat([scored_b[i] for i in idx]) - stat([scored_a[i] for i in idx]))
    diffs.sort()
    point = stat(scored_b) - stat(scored_a)
    return {"difference": point, "ci95": (diffs[int(0.025 * n_boot)], diffs[int(0.975 * n_boot) - 1])}


STATS = {
    "mean_metric_accuracy": lambda s: sum(sum(x[m] for m in METRICS) / len(METRICS) for x in s) / len(s),
    "exact_vector_accuracy": lambda s: sum(x["exact"] for x in s) / len(s),
    "severity_accuracy": lambda s: sum(x["severity_ok"] for x in s) / len(s),
}


def full_report(rows: list[dict], preds: list[dict], with_ci: bool = True) -> dict:
    scored = per_row(rows, preds)
    report = summarize(scored)
    if with_ci:
        report["ci95"] = {name: bootstrap_ci(scored, fn) for name, fn in STATS.items()}
    report["confusion"] = confusion(scored)
    return report
