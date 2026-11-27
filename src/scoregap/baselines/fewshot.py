"""Few-shot examples for the un-tuned base model.

Two flavours, both drawn only from the 12k training sample:

* static    - hand-chosen archetypes (XSS, SQL injection, local privilege escalation, ...).
              For each archetype vector we take a short real training example with that exact
              NIST vector, so every example is a genuine NIST label.
* retrieval - for each query, the k most similar training descriptions (TF-IDF cosine).
              This is the strongest prompt-only competitor to fine-tuning ("why not RAG?").

    python -m scoregap.baselines.fewshot      # writes results/fewshot/static_k{4,8,12}.json
"""

from __future__ import annotations

import gzip
import json
import random
import sys
from pathlib import Path

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer

from scoregap.data.splits import target_cwe

ROOT = Path(__file__).resolve().parents[3]
TRAIN_RECORDS = ROOT / "data" / "processed" / "train_records.jsonl.gz"
OUT = ROOT / "results" / "fewshot"

# (vector, preferred CWEs) in priority order; the first k form the k-shot prompt.
ARCHETYPES = [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", ("CWE-79",)),             # reflected XSS
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", ("CWE-89", "CWE-78")),    # unauthenticated injection
    ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", ("CWE-416", "CWE-787")),  # local privilege escalation
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", ("CWE-400", "CWE-476")),  # remote denial of service
    ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N", ("CWE-79",)),             # stored XSS
    ("CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", ("CWE-787", "CWE-125")),  # malicious file opened by a user
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", ("CWE-200", "CWE-22")),   # information disclosure
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N", ("CWE-352",)),            # CSRF
    ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H", ("CWE-476", "CWE-400")),  # local denial of service
    ("CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", ("CWE-78", "CWE-434")),   # admin-only command injection
    ("CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", ("CWE-787", "CWE-120")),  # adjacent network
    ("CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", ("CWE-287", "CWE-306")),  # physical access
]


def load_train() -> list[dict]:
    with gzip.open(TRAIN_RECORDS, "rt", encoding="utf-8") as fh:
        return [json.loads(l) for l in fh]


def as_example(r: dict) -> dict:
    return {"id": r["id"], "description": r["description"], "vector": r["nist_vector"], "cwe": target_cwe(r["nist_cwes"])}


def static_examples(k: int, train: list[dict] | None = None, seed: int = 42) -> list[dict]:
    train = train or load_train()
    rng = random.Random(seed)
    chosen, used = [], set()
    for vector, cwes in ARCHETYPES[:k]:
        candidates = [r for r in train if r["nist_vector"] == vector and r["id"] not in used
                      and 120 <= len(r["description"]) <= 350 and not r["desc_truncated"]]
        preferred = [r for r in candidates if target_cwe(r["nist_cwes"]) in cwes] or candidates
        if not preferred:
            continue
        pick = rng.choice(sorted(preferred, key=lambda r: r["id"]))
        used.add(pick["id"])
        chosen.append(as_example(pick))
    return chosen


class Retriever:
    """k nearest training examples by TF-IDF cosine similarity."""

    def __init__(self, train: list[dict] | None = None, k: int = 8, max_chars: int = 600):
        # Long neighbours would blow up the prompt; prefer neighbours of reasonable length.
        self.train = [r for r in (train or load_train()) if len(r["description"]) <= max_chars]
        self.k = k
        self.vec = TfidfVectorizer(ngram_range=(1, 2), min_df=2, sublinear_tf=True, dtype=np.float32)
        self.matrix = self.vec.fit_transform([r["description"] for r in self.train])

    def examples(self, description: str) -> list[dict]:
        sims = (self.matrix @ self.vec.transform([description]).T).toarray().ravel()
        top = np.argsort(-sims)[: self.k]
        # Most similar example last, i.e. closest to the question.
        return [as_example(self.train[i]) for i in reversed(top)]


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    train = load_train()
    for k in (4, 8, 12):
        ex = static_examples(k, train)
        (OUT / f"static_k{k}.json").write_text(json.dumps(ex, indent=2, ensure_ascii=False) + "\n")
        print(f"static_k{k}: {len(ex)} examples:", [(e["id"], e["vector"].split('/', 1)[1][:23], e["cwe"]) for e in ex])
    return 0


if __name__ == "__main__":
    sys.exit(main())
