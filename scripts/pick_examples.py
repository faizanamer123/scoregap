"""Before/after examples for the write-up, drawn at random so they are not cherry-picked.

    .venv/bin/python scripts/pick_examples.py --tuned tuned_r3a --base base_zeroshot --n 5 --seed 0

Pool: frozen 2026 test CVEs whose description is 150-500 characters and not a Linux kernel commit message
(readable on a slide). Draws n of them with the given seed and prints, for each, the prompt the models saw,
the base model's raw output, the fine-tuned model's raw output and NIST's answer, with each output's score.
Writes results/examples_<tuned>.md and .json.
"""

from __future__ import annotations

import argparse
import json
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from scoregap.inference.cvss_calculator import METRICS, parse_vector, score_vector  # noqa: E402
from scoregap.prompts import user_message  # noqa: E402


def load(path: Path) -> list[dict]:
    return [json.loads(l) for l in path.read_text().splitlines() if l.strip()]


def describe(vector: str | None, truth: dict) -> str:
    if not vector:
        return "no valid vector"
    try:
        got = parse_vector(vector)
        s = score_vector(vector)
    except Exception:
        return "invalid vector"
    right = sum(got[m] == truth[m] for m in METRICS)
    return f"{s['score']} {s['severity']}, {right}/8 metrics match NIST"


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--tuned", default="tuned_r3a")
    p.add_argument("--base", default="base_zeroshot")
    p.add_argument("--n", type=int, default=5)
    p.add_argument("--seed", type=int, default=0)
    a = p.parse_args()
    test = load(ROOT / "data/processed/test_2026.jsonl")
    preds = {name: {r["id"]: r for r in load(ROOT / "results/predictions" / f"{name}.jsonl")} for name in (a.base, a.tuned)}
    pool = [r for r in test if 150 <= len(r["description"]) <= 500 and "linux kernel" not in r["description"].lower()]
    picked = sorted(random.Random(a.seed).sample(pool, a.n), key=lambda r: r["id"])
    out, lines = [], [f"# Before/after examples: {a.base} vs {a.tuned}", "",
                      f"{a.n} of {len(pool)} frozen 2026 test CVEs with 150-500-character, non-kernel descriptions, "
                      f"drawn with random seed {a.seed} (not chosen by hand). Raw model output, same prompt and decoding.", ""]
    for r in picked:
        truth = parse_vector(r["nist_vector"])
        b, t = preds[a.base][r["id"]], preds[a.tuned][r["id"]]
        item = {"id": r["id"], "prompt": user_message(r["description"]), "nist_vector": r["nist_vector"],
                "nist_score": r["nist_score"], "nist_severity": r["nist_severity"], "nist_cwes": r["nist_cwes"],
                "base_raw": b["raw"], "base_summary": describe(b.get("vector"), truth),
                "tuned_raw": t["raw"], "tuned_summary": describe(t.get("vector"), truth),
                "tuned_exact": t.get("vector") == r["nist_vector"]}
        out.append(item)
        lines += [f"## {r['id']} (published {r['published']})", "", "```text", item["prompt"], "```", "",
                  f"- **NIST:** `{r['nist_vector']}` = {r['nist_score']} {r['nist_severity']}; CWE {', '.join(r['nist_cwes']) or 'none'}",
                  f"- **Base Qwen3-1.7B:** `{' '.join(b['raw'].split())}` ({item['base_summary']})",
                  f"- **ScoreGap:** `{' '.join(t['raw'].split())}` ({item['tuned_summary']})", ""]
    (ROOT / "results" / f"examples_{a.tuned}.json").write_text(json.dumps(out, indent=2) + "\n")
    (ROOT / "results" / f"examples_{a.tuned}.md").write_text("\n".join(lines))
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())
