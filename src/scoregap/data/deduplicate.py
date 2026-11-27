"""Near-duplicate detection between descriptions.

Vulnerability descriptions are highly templated (e.g. WordPress plugin advisories,
Oracle patch notes), so a chronological split alone does not guarantee that test
texts are "new". We measure similarity with TF-IDF over word 1-2 grams after
masking digits (version numbers otherwise make identical templates look different)
and use cosine similarity.

* `normalize`   - text used for similarity and exact-duplicate checks
* `fit_vectorizer` / `max_similarity` - chunked sparse cosine search
"""

from __future__ import annotations

import re

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer

_DIGITS = re.compile(r"\d+")
_NON_WORD = re.compile(r"[^a-z0-9_ ]+")


def normalize(text: str) -> str:
    text = _DIGITS.sub("0", text.lower())
    return re.sub(r"\s+", " ", _NON_WORD.sub(" ", text)).strip()


def fit_vectorizer(texts: list[str]) -> TfidfVectorizer:
    vec = TfidfVectorizer(ngram_range=(1, 2), min_df=2, sublinear_tf=True, dtype=np.float32)
    vec.fit([normalize(t) for t in texts])
    return vec


def max_similarity(vec: TfidfVectorizer, queries: list[str], corpus: list[str],
                   chunk: int = 4000) -> tuple[np.ndarray, np.ndarray]:
    """For every query, the highest cosine similarity to any corpus text and its index."""
    q = vec.transform([normalize(t) for t in queries])
    c = vec.transform([normalize(t) for t in corpus]).T.tocsr()
    best = np.zeros(q.shape[0], dtype=np.float32)
    where = np.full(q.shape[0], -1, dtype=np.int64)
    for start in range(0, q.shape[0], chunk):
        sims = (q[start:start + chunk] @ c).toarray()
        if sims.size == 0:
            continue
        idx = sims.argmax(axis=1)
        best[start:start + chunk] = sims[np.arange(sims.shape[0]), idx]
        where[start:start + chunk] = idx
    return best, where
