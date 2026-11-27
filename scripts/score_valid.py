"""Score saved predictions on the 2025 validation slices (used to choose between training runs).

    .venv/bin/python scripts/score_valid.py run2 [run3_a run3_b ...]

Reads results/predictions_valid/<prefix>_valid_{cwe,nocwe}.jsonl. Reports each slice and the
test-mix weighting (0.27 x cwe + 0.73 x nocwe: in the 2026 test population 27% of NIST-scored
CVEs also have a NIST CWE). Writes results/valid_scores.json (merged across calls).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from scoregap.evaluation.metrics import per_row, summarize  # noqa: E402

KEYS = ("exact_vector_accuracy", "severity_accuracy", "mean_metric_accuracy", "valid_vector_rate")
W = {"cwe": 0.27, "nocwe": 0.73}


def load(path: Path) -> list[dict]:
    return [json.loads(l) for l in path.read_text().splitlines() if l.strip()]


def main() -> int:
    out_path = ROOT / "results" / "valid_scores.json"
    scores = json.loads(out_path.read_text()) if out_path.exists() else {}
    print(f"{'run':24}{'slice':8}{'n':>6}{'exact':>8}{'sev':>8}{'mean/m':>8}{'valid':>8}")
    for prefix in sys.argv[1:]:
        res = {}
        for sl in W:
            rows = load(ROOT / "data/processed/run3" / f"valid_{sl}_records.jsonl")
            preds = load(ROOT / "results/predictions_valid" / f"{prefix}_valid_{sl}.jsonl")
            s = summarize(per_row(rows, preds))
            res[sl] = {k: s[k] for k in KEYS} | {"n": len(rows)}
            print(f"{prefix:24}{sl:8}{len(rows):>6}" + "".join(f"{100*s[k]:>8.1f}" for k in KEYS[:3]) + f"{100*s[KEYS[3]]:>8.1f}")
        res["test_mix"] = {k: sum(W[sl] * res[sl][k] for sl in W) for k in KEYS}
        print(f"{prefix:24}{'mix':8}{'':>6}" + "".join(f"{100*res['test_mix'][k]:>8.1f}" for k in KEYS[:3]))
        scores[prefix] = res
    out_path.write_text(json.dumps(scores, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
