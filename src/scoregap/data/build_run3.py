"""Build the run-3 training data: every NIST-scored CVE we are allowed to train on.

    python -m scoregap.data.build_run3

Runs 1-2 trained only on CVEs where NIST gave *both* a CVSS v3.1 vector and a CWE. Since 2023
NIST often scores a CVE but leaves the CWE to the CNA, so that rule dropped ~27k NIST-scored
CVEs, most of them recent, and 73% of the 2026 test population looks like those dropped rows.
Run 3 adds them back. The vector label is always NIST's own; the CWE target for those rows
is the CNA's CWE when it gave one (what NVD displays), else "NVD-CWE-noinfo".

Sources (published date decides the split, exactly as in scoregap.data.splits):
  A  2019-2024, NIST vector + NIST CWE   (the existing de-duplicated, purged pool; runs 1-2 used its first 20k)
  B  2019-2024, NIST vector, no NIST CWE (new)
  C  2025,      NIST vector + NIST CWE, minus the 1,300 validation CVEs (new)
  D  2025,      NIST vector, no NIST CWE, minus the new valid_nocwe slice (new)

Leakage controls for B/C/D (A already had them):
1. No CVE id from the frozen test set or any validation slice.
2. Exact duplicates (normalised text) of any test/validation description, of A, or of each other are dropped.
3. TF-IDF cosine >= 0.90 to any test OR validation description -> dropped (validation is purged too,
   so validation scores stay an honest proxy for the 2026 test).

New validation slice: valid_nocwe = 1,000 CVEs published in 2025 with a NIST vector but no NIST CWE
(seed 42), to mirror the 73% of the test population without a NIST CWE.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import random
import sys
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

from scoregap.data.deduplicate import fit_vectorizer, max_similarity, normalize
from scoregap.data.splits import PURGE_THRESHOLD, PSEUDO_CWES, SEED, slim, target_cwe, write_jsonl
from scoregap.prompts import training_example

ROOT = Path(__file__).resolve().parents[3]
PROC = ROOT / "data" / "processed"
OUT = PROC / "run3"
N_VALID_NOCWE = 1000


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def cwe_target(r: dict) -> tuple[str, str]:
    if r["nist_cwes"]:
        return target_cwe(r["nist_cwes"]), "nist"
    cna = r.get("cna_cwes") or []
    real = [c for c in cna if c.startswith("CWE-")]
    if real:
        return real[0], "cna"
    pseudo = [c for c in cna if c in PSEUDO_CWES]
    return (pseudo[0] if pseudo else "NVD-CWE-noinfo"), "none"


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    rng = random.Random(SEED)
    test = [json.loads(l) for l in open(PROC / "test_2026.jsonl", encoding="utf-8")]
    test_ids = {r["id"] for r in test}
    valid_gen = [json.loads(l) for l in open(PROC / "valid_gen_records.jsonl", encoding="utf-8")]
    valid_chat = [json.loads(l) for l in open(PROC / "valid.jsonl", encoding="utf-8")]
    valid_desc = {normalize(ex["messages"][-2]["content"].split("\n", 1)[1]) for ex in valid_chat}

    pool_b, y2025_cwe, y2025_nocwe = [], [], []
    for line in gzip.open(PROC / "nvd_records.jsonl.gz", "rt", encoding="utf-8"):
        r = json.loads(line)
        if not r["nist_v31"] or not r["description"]:
            continue
        pub = r["published"]
        if "2019-01-01" <= pub < "2025-01-01" and not r["nist_cwes"]:
            pool_b.append(slim(r))
        elif "2025-01-01" <= pub < "2026-01-01":
            (y2025_cwe if r["nist_cwes"] else y2025_nocwe).append(slim(r))
    print(f"read: B {len(pool_b)}, 2025 with NIST CWE {len(y2025_cwe)}, 2025 without {len(y2025_nocwe)}", flush=True)

    # The 1,000 'valid' rows are stored without ids: recover them by description (ambiguous matches all count as validation).
    valid_cwe_rows = [r for r in y2025_cwe if normalize(r["description"]) in valid_desc]
    valid_gen_ids = {r["id"] for r in valid_gen}
    print(f"valid (NIST CWE) rows matched by description: {len(valid_cwe_rows)} for {len(valid_chat)} chat rows", flush=True)

    # New validation slice, drawn before any training row is chosen.
    y2025_nocwe.sort(key=lambda r: r["id"])
    valid_nocwe = sorted(rng.sample(y2025_nocwe, N_VALID_NOCWE), key=lambda r: r["id"])
    valid_nocwe_ids = {r["id"] for r in valid_nocwe}
    held_ids = test_ids | valid_gen_ids | valid_nocwe_ids | {r["id"] for r in valid_cwe_rows}
    held_desc = ({normalize(r["description"]) for r in test} | valid_desc
                 | {normalize(r["description"]) for r in valid_gen} | {normalize(r["description"]) for r in valid_nocwe})

    pool_a = [json.loads(l) for l in gzip.open(PROC / "train_pool_records.jsonl.gz", "rt", encoding="utf-8")]
    a_before = len(pool_a)
    pool_a = [r for r in pool_a if r["id"] not in held_ids and normalize(r["description"]) not in held_desc]
    seen = {normalize(r["description"]) for r in pool_a}

    def exact_filter(rows):
        rows = sorted(rows, key=lambda r: (r["published"], r["id"]))
        kept, dropped = [], 0
        for r in rows:
            key = normalize(r["description"])
            if r["id"] in held_ids or key in held_desc or key in seen:
                dropped += 1
                continue
            seen.add(key)
            kept.append(r)
        return kept, dropped

    sources = {"B": pool_b,
               "C": [r for r in y2025_cwe if r["id"] not in held_ids],
               "D": [r for r in y2025_nocwe if r["id"] not in held_ids]}
    stats = {"A": {"existing_pool": a_before, "after_validation_exclusion": len(pool_a)}}
    for k in sources:
        before = len(sources[k])
        sources[k], dropped = exact_filter(sources[k])
        stats[k] = {"candidates": before, "exact_duplicates_dropped": dropped}

    new_rows = sources["B"] + sources["C"] + sources["D"]
    held_texts = ([r["description"] for r in test] + [ex["messages"][-2]["content"].split("\n", 1)[1] for ex in valid_chat]
                  + [r["description"] for r in valid_gen] + [r["description"] for r in valid_nocwe])
    vec = fit_vectorizer([r["description"] for r in pool_a] + [r["description"] for r in new_rows] + held_texts)
    sim, _ = max_similarity(vec, [r["description"] for r in new_rows], held_texts)
    keep = sim < PURGE_THRESHOLD
    purged_ids = [new_rows[i]["id"] for i in np.where(~keep)[0]]
    purged = set(purged_ids)
    for k in sources:
        n0 = len(sources[k])
        sources[k] = [r for r in sources[k] if r["id"] not in purged]
        stats[k]["near_duplicates_purged"] = n0 - len(sources[k])
        stats[k]["final"] = len(sources[k])
    stats["A"]["final"] = len(pool_a)
    print("stats:", json.dumps(stats), flush=True)

    rows = []
    for src, items in (("A", pool_a), ("B", sources["B"]), ("C", sources["C"]), ("D", sources["D"])):
        for r in items:
            cwe, cwe_src = cwe_target(r)
            ex = training_example(r["description"], r["nist_vector"], cwe)
            rows.append({**ex, "id": r["id"], "src": src, "year": int(r["published"][:4]), "cwe_source": cwe_src})
    rng.shuffle(rows)
    write_jsonl(OUT / "train_all.jsonl", rows)

    def chat_eval(records):
        out = []
        for r in records:
            cwe, _ = cwe_target(r)
            out.append(training_example(r["description"], r["nist_vector"], cwe))
        return out
    write_jsonl(OUT / "valid_nocwe_records.jsonl", valid_nocwe)
    write_jsonl(OUT / "valid_cwe_records.jsonl", sorted(valid_cwe_rows, key=lambda r: r["id"]))
    write_jsonl(OUT / "valid_nocwe.jsonl", chat_eval(valid_nocwe))
    (OUT / "valid.jsonl").write_bytes((PROC / "valid.jsonl").read_bytes())
    (OUT / "purged_ids.txt").write_text("\n".join(purged_ids) + "\n")

    counts = {}
    for r in rows:
        counts.setdefault(r["src"], {}).setdefault(str(r["year"]), 0)
        counts[r["src"]][str(r["year"])] += 1
    manifest = {
        "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"), "seed": SEED,
        "purge_threshold_cosine": PURGE_THRESHOLD, "stats": stats, "rows_by_source_and_year": counts,
        "train_rows": len(rows), "cwe_source_counts": {s: sum(r["cwe_source"] == s for r in rows) for s in ("nist", "cna", "none")},
        "valid_nocwe": len(valid_nocwe), "valid_cwe_records": len(valid_cwe_rows),
        "files": {p.name: sha256(p) for p in sorted(OUT.glob("*.jsonl"))},
    }
    (OUT / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(json.dumps({k: manifest[k] for k in ("train_rows", "cwe_source_counts", "rows_by_source_and_year", "valid_nocwe", "valid_cwe_records")}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
