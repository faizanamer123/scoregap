"""Independent checks of the dataset (quality gates G1 and G2).

Re-derives every guarantee from the files instead of trusting splits.py:

1. file hashes match split_manifest.json (the frozen test set has not changed)
2. no CVE id appears in more than one split
3. every row satisfies its split's date rule
4. every label is NIST's own: the vector/CWE equal the `nvd@nist.gov` entries in nvd_records
5. training chat targets equal the NIST labels; system prompt is the current one
6. no training prompt equals a test prompt, and no training description has
   TF-IDF cosine >= 0.90 to any test description (recomputed from scratch)
7. descriptions contain no CVSS vector text (label leak)

    python -m scoregap.data.validate          # exits non-zero on any failure
"""

from __future__ import annotations

import gzip
import hashlib
import json
import re
import sys
from pathlib import Path

from scoregap.data.deduplicate import fit_vectorizer, max_similarity
from scoregap.data.splits import PURGE_THRESHOLD, target_cwe
from scoregap.prompts import SYSTEM_PROMPT, user_message

ROOT = Path(__file__).resolve().parents[3]
PROC = ROOT / "data" / "processed"
NIST = "nvd@nist.gov"
VECTOR_TEXT = re.compile(r"CVSS:[234]\.\d/|AV:[NALP]/AC:[LH]/")


def read(path: Path) -> list[dict]:
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt", encoding="utf-8") as fh:
        return [json.loads(l) for l in fh if l.strip()]


def main() -> int:
    failures: list[str] = []
    passed: list[str] = []

    def check(ok: bool, message: str) -> None:
        (passed if ok else failures).append(message)

    manifest = json.loads((PROC / "split_manifest.json").read_text())
    for name, digest in manifest["sha256"].items():
        actual = hashlib.sha256((PROC / name).read_bytes()).hexdigest()
        check(actual == digest, f"hash of {name} matches manifest")
    check(hashlib.sha256(SYSTEM_PROMPT.encode()).hexdigest() == manifest["system_prompt_sha256"],
          "system prompt unchanged since the split was made")

    test = read(PROC / "test_2026.jsonl")
    train = read(PROC / "train_records.jsonl.gz")
    pool = read(PROC / "train_pool_records.jsonl.gz")
    valid_gen = read(PROC / "valid_gen_records.jsonl")
    train_chat = read(PROC / "train.jsonl")
    valid_chat = read(PROC / "valid.jsonl")

    # 2. ids
    ids = {"train_pool": {r["id"] for r in pool}, "valid_gen": {r["id"] for r in valid_gen},
           "test": {r["id"] for r in test}}
    check(not ids["train_pool"] & ids["test"], "no CVE id shared by training pool and test")
    check(not ids["valid_gen"] & ids["test"], "no CVE id shared by validation and test")
    check(not ids["train_pool"] & ids["valid_gen"], "no CVE id shared by training pool and validation")
    check({r["id"] for r in train} <= ids["train_pool"], "training sample drawn from the purged pool")
    check(len(test) == manifest["sizes"]["test"] and len(train) == manifest["sizes"]["train"], "split sizes as recorded")

    # 3. dates
    check(all("2019-01-01" <= r["published"] < "2025-01-01" for r in pool), "all training rows published 2019-2024")
    check(all("2025-01-01" <= r["published"] < "2026-01-01" for r in valid_gen), "all validation rows published 2025")
    check(all(r["published"] >= "2026-01-01" for r in test), "all test rows published in 2026")
    check(max(r["published"] for r in pool) < min(r["published"] for r in test), "every training CVE predates every test CVE")

    # 4. provenance against the processed NVD records
    wanted = ids["train_pool"] | ids["test"] | ids["valid_gen"]
    source = {}
    with gzip.open(PROC / "nvd_records.jsonl.gz", "rt", encoding="utf-8") as fh:
        for line in fh:
            r = json.loads(line)
            if r["id"] in wanted:
                source[r["id"]] = r
    bad = [r["id"] for r in pool + test + valid_gen
           if not source[r["id"]]["nist_v31"] or source[r["id"]]["nist_v31"]["source"] != NIST
           or source[r["id"]]["nist_v31"]["vector"] != r["nist_vector"]
           or source[r["id"]]["nist_cwes"] != r["nist_cwes"]]
    check(not bad, f"every label equals the nvd@nist.gov entry ({len(bad)} mismatches)")
    check(all(r["cna_source"] != NIST for r in test if r["cna_vector"]), "vendor reference vectors never come from NIST")

    # 5. chat targets
    by_desc = {user_message(r["description"]): r for r in train}
    mismatched = 0
    for ex in train_chat:
        msgs = ex["messages"]
        r = by_desc.get(msgs[1]["content"])
        ans = json.loads(msgs[2]["content"])
        if (msgs[0]["content"] != SYSTEM_PROMPT or r is None or ans["vector"] != r["nist_vector"]
                or ans["cwe"] != target_cwe(r["nist_cwes"])):
            mismatched += 1
    check(mismatched == 0 and len(train_chat) == len(train), f"training targets equal NIST labels ({mismatched} mismatches)")
    check(all(ex["messages"][0]["content"] == SYSTEM_PROMPT for ex in valid_chat), "validation uses the same system prompt")

    # 6. leakage
    test_prompts = {user_message(r["description"]) for r in test}
    check(not test_prompts & {ex["messages"][1]["content"] for ex in train_chat + valid_chat},
          "no training/validation prompt equals a test prompt")
    vec = fit_vectorizer([r["description"] for r in pool] + [r["description"] for r in test])
    sims, _ = max_similarity(vec, [r["description"] for r in pool], [r["description"] for r in test])
    check(float(sims.max()) < PURGE_THRESHOLD,
          f"max TF-IDF cosine between any training-pool and test description = {sims.max():.3f} (< {PURGE_THRESHOLD})")

    # 7. label text inside descriptions
    leaks = [r["id"] for r in pool + test + valid_gen if VECTOR_TEXT.search(r["description"])]
    check(not leaks, f"no CVSS vector text left in any description ({len(leaks)} found)")

    for m in passed:
        print("PASS", m)
    for m in failures:
        print("FAIL", m)
    print(f"\n{len(passed)} passed, {len(failures)} failed")
    (PROC / "validation_report.json").write_text(json.dumps({"passed": passed, "failed": failures}, indent=2) + "\n")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
