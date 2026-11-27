"""Score saved predictions on the frozen 2026 test set and write a report.

    python -m scoregap.evaluation.evaluate --systems majority tfidf_train12k base_zeroshot ... \
        --json results/baseline_results.json --md results/baseline_report.md

Every system is scored on exactly the same rows. The vendor's own score (the CNA's
CVSS vector, when it published one) is scored like any other system on the rows
where it exists - it is a reference point, not ground truth.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from scoregap.evaluation.metrics import METRICS, STATS, paired_difference_ci, per_row, summarize, full_report

ROOT = Path(__file__).resolve().parents[3]
PROC = ROOT / "data" / "processed"
PRED = ROOT / "results" / "predictions"


def read_jsonl(path: Path) -> list[dict]:
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]


def load_predictions(name: str, test: list[dict]) -> list[dict]:
    if name == "vendor_cna":
        return [{"id": r["id"], "vector": r["cna_vector"], "cwe": (r["cna_cwes"] or [None])[0], "strict_json": True}
                for r in test if r["cna_vector"]]
    preds = read_jsonl(PRED / f"{name}.jsonl")
    ids = {r["id"] for r in test}
    missing = ids - {p["id"] for p in preds}
    if missing:
        raise SystemExit(f"{name}: {len(missing)} test rows have no prediction (run it to completion first)")
    return preds


def strata(test: list[dict]) -> dict[str, set[str]]:
    sims = {r["id"]: r["max_sim_train"] for r in read_jsonl(PROC / "test_similarity.jsonl")}
    train_cwes = set()
    import gzip
    with gzip.open(PROC / "train_records.jsonl.gz", "rt") as fh:
        for line in fh:
            train_cwes.update(json.loads(line)["nist_cwes"])
    groups = {
        "all": {r["id"] for r in test},
        "vendor_also_scored": {r["id"] for r in test if r["cna_vector"]},
        "short_description_lt_150_chars": {r["id"] for r in test if len(r["description"]) < 150},
        "long_description_gt_1000_chars": {r["id"] for r in test if len(r["description"]) > 1000},
        "least_similar_to_training_lt_0.2": {r["id"] for r in test if sims[r["id"]] < 0.2},
        "most_similar_to_training_ge_0.5": {r["id"] for r in test if sims[r["id"]] >= 0.5},
        "cwe_never_seen_in_training": {r["id"] for r in test if r["nist_cwes"] and not set(r["nist_cwes"]) & train_cwes},
        "linux_kernel": {r["id"] for r in test if r["description"].startswith("In the Linux kernel")},
        "not_linux_kernel": {r["id"] for r in test if not r["description"].startswith("In the Linux kernel")},
        "wordpress": {r["id"] for r in test if r["is_wordpress"]},
        # NIST switched to risk-based enrichment on 2026-04-15.
        "published_before_2026-04-15": {r["id"] for r in test if r["published"] < "2026-04-15"},
        "published_from_2026-04-15": {r["id"] for r in test if r["published"] >= "2026-04-15"},
    }
    return groups


def pct(x: float | None) -> str:
    return "–" if x is None else f"{100 * x:.1f}%"


def markdown(results: dict, systems: list[str]) -> str:
    lines = ["# Results on the frozen 2026 test set", "",
             f"Test rows: {results['n_test']} CVEs published in 2026, labels = NIST's own CVSS v3.1 vector (and CWE where NIST gave one).",
             "Invalid or unparseable output counts as wrong. 95% bootstrap intervals in brackets.", "",
             "## Headline", "",
             "| System | Valid output | Mean per-metric acc. | Exact vector | Severity band | Score MAE (valid only) | CWE acc. (n={}) |".format(
                 results["systems"][systems[0]]["all"]["cwe"]["n_with_nist_cwe"]),
             "| --- | --- | --- | --- | --- | --- | --- |"]
    for s in systems:
        r = results["systems"][s]["all"]
        ci = r.get("ci95", {})
        def with_ci(key):
            lo_hi = ci.get(key)
            return pct(r[key]) + (f" [{pct(lo_hi[0])}–{pct(lo_hi[1])}]" if lo_hi else "")
        mae = r["score_mae_valid_only"]
        lines.append(f"| {s} | {pct(r['valid_vector_rate'])} | {with_ci('mean_metric_accuracy')} | {with_ci('exact_vector_accuracy')} | "
                     f"{with_ci('severity_accuracy')} | {'–' if mae is None else f'{mae:.2f}'} | {pct(r['cwe']['accuracy_any_nist_cwe'])} |")
    lines += ["", "## Per-metric accuracy", "", "| System | " + " | ".join(METRICS) + " |", "| --- |" + " --- |" * len(METRICS)]
    for s in systems:
        r = results["systems"][s]["all"]["per_metric_accuracy"]
        lines.append(f"| {s} | " + " | ".join(pct(r[m]) for m in METRICS) + " |")
    if "vendor_comparison" in results:
        vc = results["vendor_comparison"]
        lines += ["", f"## Against the vendor's own score (n={vc['n']} test CVEs where the vendor also published a vector)", "",
                  "| System | Severity band matches NIST | Exact vector | Mean per-metric acc. |", "| --- | --- | --- | --- |"]
        for s, r in vc["systems"].items():
            lines.append(f"| {s} | {pct(r['severity_accuracy'])} | {pct(r['exact_vector_accuracy'])} | {pct(r['mean_metric_accuracy'])} |")
    lines += ["", "## By subgroup (severity-band accuracy / mean per-metric accuracy)", "",
              "| Subgroup | n | " + " | ".join(systems) + " |", "| --- | --- |" + " --- |" * len(systems)]
    for g, n in results["strata_sizes"].items():
        if g == "all" or n == 0:
            continue
        cells = []
        for s in systems:
            r = results["systems"][s].get(g)
            cells.append("–" if not r or not r.get("n") else f"{pct(r['severity_accuracy'])} / {pct(r['mean_metric_accuracy'])}")
        lines.append(f"| {g} | {n} | " + " | ".join(cells) + " |")
    if results.get("paired"):
        lines += ["", "## Paired differences (second minus first, 95% bootstrap CI)", "", "| Comparison | Statistic | Difference | 95% CI |",
                  "| --- | --- | --- | --- |"]
        for item in results["paired"]:
            lo, hi = item["ci95"]
            lines.append(f"| {item['a']} → {item['b']} | {item['stat']} | {100 * item['difference']:+.1f} pts | "
                         f"{100 * lo:+.1f} to {100 * hi:+.1f} |")
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--systems", nargs="+", required=True)
    p.add_argument("--compare", nargs="*", default=[], help="pairs a:b for paired bootstrap differences")
    p.add_argument("--json", type=Path, required=True)
    p.add_argument("--md", type=Path, required=True)
    a = p.parse_args(argv)

    test = read_jsonl(PROC / "test_2026.jsonl")
    groups = strata(test)
    results = {"n_test": len(test), "strata_sizes": {g: len(ids) for g, ids in groups.items()}, "systems": {}}
    scored_all = {}
    for name in a.systems:
        preds = load_predictions(name, test)
        rows = [r for r in test if r["id"] in {p["id"] for p in preds}] if name == "vendor_cna" else test
        results["systems"][name] = {"all": full_report(rows, preds)}
        scored = per_row(rows, preds)
        scored_all[name] = scored
        for g, ids in groups.items():
            if g != "all":
                results["systems"][name][g] = summarize([s for s in scored if s["id"] in ids])
        print(f"{name:>22}: severity {pct(results['systems'][name]['all']['severity_accuracy'])}, "
              f"mean metric {pct(results['systems'][name]['all']['mean_metric_accuracy'])}, "
              f"exact {pct(results['systems'][name]['all']['exact_vector_accuracy'])}, "
              f"valid {pct(results['systems'][name]['all']['valid_vector_rate'])}")

    # Same-rows comparison with the vendor's own vector.
    vendor_ids = groups["vendor_also_scored"]
    results["vendor_comparison"] = {"n": len(vendor_ids), "systems": {}}
    for name, scored in scored_all.items():
        subset = [s for s in scored if s["id"] in vendor_ids]
        results["vendor_comparison"]["systems"][name] = summarize(subset)

    results["paired"] = []
    for pair in a.compare:
        first, second = pair.split(":")
        for stat in ("severity_accuracy", "mean_metric_accuracy", "exact_vector_accuracy"):
            if first == "vendor_cna" or second == "vendor_cna":
                ids = sorted(vendor_ids)
                sa = sorted([s for s in scored_all[first] if s["id"] in vendor_ids], key=lambda s: s["id"])
                sb = sorted([s for s in scored_all[second] if s["id"] in vendor_ids], key=lambda s: s["id"])
            else:
                sa, sb = scored_all[first], scored_all[second]
            diff = paired_difference_ci(sa, sb, STATS[stat])
            results["paired"].append({"a": first, "b": second, "stat": stat, **diff})

    a.json.parent.mkdir(parents=True, exist_ok=True)
    a.json.write_text(json.dumps(results, indent=1, default=list) + "\n")
    a.md.write_text(markdown(results, a.systems))
    print("wrote", a.json, "and", a.md)
    return 0


if __name__ == "__main__":
    sys.exit(main())
