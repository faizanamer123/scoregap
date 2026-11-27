"""Build the chronological train / validation / test splits.

    train  : published 2019-01-01 .. 2024-12-31, NIST v3.1 vector AND NIST CWE
    valid  : published 2025-01-01 .. 2025-12-31, NIST v3.1 vector AND NIST CWE
    test   : published 2026-01-01 onwards,        NIST v3.1 vector (CWE scored where NIST gave one)

Leakage controls, in order:
1. Dates never overlap, and a CVE id can only be in one split.
2. Exact duplicates (after normalising case/digits/punctuation) are collapsed in the training pool.
3. Any training-pool description whose TF-IDF cosine similarity to ANY frozen test
   description is >= PURGE_THRESHOLD is removed before sampling (conservative: it can
   only make the test harder).

The test sample is drawn first and frozen (sorted, hashed) before any training data
is chosen, so training choices cannot influence which CVEs are tested.

Usage:
    python -m scoregap.data.splits [--n-train 12000]
"""

from __future__ import annotations

import argparse
import collections
import gzip
import hashlib
import json
import random
import sys
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

from scoregap.data.deduplicate import fit_vectorizer, max_similarity, normalize
from scoregap.prompts import SYSTEM_PROMPT, training_example

ROOT = Path(__file__).resolve().parents[3]
PROC = ROOT / "data" / "processed"
SEED = 42
N_TEST = 2000
N_VALID = 1000
N_VALID_GEN = 300
PURGE_THRESHOLD = 0.90
PSEUDO_CWES = ("NVD-CWE-noinfo", "NVD-CWE-Other")


def target_cwe(cwes: list[str]) -> str:
    """First real CWE NIST listed; fall back to the pseudo-value."""
    real = [c for c in cwes if c.startswith("CWE-")]
    return real[0] if real else cwes[0]


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def slim(r: dict) -> dict:
    """Fields kept in split files (descriptions are already cleaned)."""
    return {
        "id": r["id"], "published": r["published"], "cna": r["cna"], "status": r["status"],
        "description": r["description"], "desc_had_cvss": r["desc_had_cvss"],
        "desc_truncated": r["desc_truncated"], "is_wordpress": r["is_wordpress"],
        "nist_vector": r["nist_v31"]["vector"], "nist_score": r["nist_v31"]["score"],
        "nist_severity": r["nist_v31"]["severity"], "nist_cwes": r["nist_cwes"],
        "cna_vector": r["cna_v31"]["vector"] if r["cna_v31"] else None,
        "cna_score": r["cna_v31"]["score"] if r["cna_v31"] else None,
        "cna_severity": r["cna_v31"]["severity"] if r["cna_v31"] else None,
        "cna_source": r["cna_v31"]["source"] if r["cna_v31"] else None,
        "cna_cwes": r["cna_cwes"],
        "adp_vector": r["adp_v31"]["vector"] if r["adp_v31"] else None,
    }


def write_jsonl(path: Path, rows: list[dict]) -> None:
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "wt", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--n-train", type=int, default=12000)
    args = parser.parse_args(argv)
    rng = random.Random(SEED)

    train_pool, valid_pool, test_pool = [], [], []
    for line in gzip.open(PROC / "nvd_records.jsonl.gz", "rt", encoding="utf-8"):
        r = json.loads(line)
        if not r["nist_v31"] or not r["description"]:
            continue
        pub = r["published"]
        if "2019-01-01" <= pub < "2025-01-01" and r["nist_cwes"]:
            train_pool.append(r)
        elif "2025-01-01" <= pub < "2026-01-01" and r["nist_cwes"]:
            valid_pool.append(r)
        elif pub >= "2026-01-01":
            test_pool.append(r)
    print(f"pools: train {len(train_pool)}, valid {len(valid_pool)}, test {len(test_pool)}")

    # 1. Freeze the test sample first.
    test_pool.sort(key=lambda r: r["id"])
    test = sorted(rng.sample(test_pool, N_TEST), key=lambda r: r["id"])
    test_rows = [slim(r) for r in test]
    test_path = PROC / "test_2026.jsonl"
    write_jsonl(test_path, test_rows)
    (PROC / "test_2026_ids.txt").write_text("\n".join(r["id"] for r in test_rows) + "\n")
    print(f"frozen test: {len(test_rows)} CVEs, sha256 {sha256(test_path)[:16]}…")

    # 2. Exact duplicates inside the training pool (keep the earliest).
    train_pool.sort(key=lambda r: (r["published"], r["id"]))
    seen, deduped, exact_dupes = set(), [], 0
    for r in train_pool:
        key = normalize(r["description"])
        if key in seen:
            exact_dupes += 1
            continue
        seen.add(key)
        deduped.append(r)

    # 3. Purge near-duplicates of the frozen test descriptions.
    vec = fit_vectorizer([r["description"] for r in deduped] + [r["description"] for r in test])
    pool_sim, pool_nearest = max_similarity(vec, [r["description"] for r in deduped],
                                            [r["description"] for r in test])
    keep = pool_sim < PURGE_THRESHOLD
    purged = [deduped[i]["id"] for i in np.where(~keep)[0]]
    clean_pool = [r for r, k in zip(deduped, keep) if k]
    print(f"train pool: {len(train_pool)} -> {len(deduped)} after exact dedupe "
          f"-> {len(clean_pool)} after purging {len(purged)} near-duplicates of test (cos >= {PURGE_THRESHOLD})")

    # 4. Sample training and validation sets.
    rng.shuffle(clean_pool)
    train = clean_pool[: args.n_train]
    valid_pool.sort(key=lambda r: r["id"])
    valid_all = rng.sample(valid_pool, N_VALID + N_VALID_GEN)
    valid, valid_gen = valid_all[:N_VALID], valid_all[N_VALID:]

    def chat_rows(rows):
        return [training_example(r["description"], r["nist_v31"]["vector"], target_cwe(r["nist_cwes"])) for r in rows]

    write_jsonl(PROC / "train.jsonl", chat_rows(train))
    write_jsonl(PROC / "valid.jsonl", chat_rows(valid))
    write_jsonl(PROC / "train_records.jsonl.gz", [slim(r) for r in train])
    write_jsonl(PROC / "train_pool_records.jsonl.gz", [slim(r) for r in clean_pool])
    write_jsonl(PROC / "valid_gen_records.jsonl", [slim(r) for r in valid_gen])
    (PROC / "purged_train_ids.txt").write_text("\n".join(purged) + "\n")

    # 5. Similarity of each test item to the final training sample (for stratified evaluation).
    test_sim, test_nearest = max_similarity(vec, [r["description"] for r in test], [r["description"] for r in train])
    sim_rows = [{"id": t["id"], "max_sim_train": round(float(s), 4), "nearest_train_id": train[int(j)]["id"]}
                for t, s, j in zip(test, test_sim, test_nearest)]
    write_jsonl(PROC / "test_similarity.jsonl", sim_rows)

    def counter(rows, key):
        return dict(collections.Counter(key(r) for r in rows).most_common())

    files = ["test_2026.jsonl", "test_2026_ids.txt", "train.jsonl", "valid.jsonl", "train_records.jsonl.gz",
             "train_pool_records.jsonl.gz", "valid_gen_records.jsonl", "purged_train_ids.txt", "test_similarity.jsonl"]
    manifest = {
        "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "seed": SEED,
        "label_rule": "CVSS v3.1 vector and CWE where weaknesses/metrics source == 'nvd@nist.gov'",
        "date_rules": {"train": "2019-01-01 <= published < 2025-01-01", "valid": "2025-01-01 <= published < 2026-01-01",
                       "test": "published >= 2026-01-01"},
        "system_prompt_sha256": hashlib.sha256(SYSTEM_PROMPT.encode()).hexdigest(),
        "pool_sizes": {"train": len(train_pool), "train_after_exact_dedupe": len(deduped),
                       "train_after_purge": len(clean_pool), "valid": len(valid_pool), "test": len(test_pool)},
        "exact_duplicates_removed": exact_dupes,
        "near_duplicates_purged": len(purged),
        "purge_threshold_cosine": PURGE_THRESHOLD,
        "sizes": {"train": len(train), "valid": len(valid), "valid_gen": len(valid_gen), "test": len(test)},
        "test_max_sim_to_train": {q: round(float(np.quantile(test_sim, q)), 4) for q in (0.5, 0.9, 0.99, 1.0)},
        "test_with_cna_vector": sum(1 for r in test_rows if r["cna_vector"]),
        "test_with_nist_cwe": sum(1 for r in test_rows if r["nist_cwes"]),
        "test_wordpress": sum(1 for r in test_rows if r["is_wordpress"]),
        "train_published_year": counter(train, lambda r: r["published"][:4]),
        "test_published_month": dict(sorted(counter(test, lambda r: r["published"][:7]).items())),
        "test_top_cnas": dict(list(counter(test, lambda r: r["cna"]).items())[:12]),
        "sha256": {name: sha256(PROC / name) for name in files},
    }
    (PROC / "split_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(json.dumps({k: manifest[k] for k in ("pool_sizes", "sizes", "test_max_sim_to_train", "test_with_cna_vector",
                                               "test_with_nist_cwe", "test_wordpress")}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
