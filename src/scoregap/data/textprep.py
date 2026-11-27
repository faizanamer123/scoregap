"""Description cleaning shared by training, evaluation and the app.

The *same* function must run everywhere a description reaches the model,
otherwise the model sees different text at test time than it learned from.

Two jobs:
1. Remove CVSS labels that some vendors paste into descriptions
   (e.g. Oracle: "CVSS 3.1 Base Score 7.5 (...). CVSS Vector: (CVSS:3.1/AV:N/...)").
   Leaving them in would let the model copy the answer instead of reading the text.
2. Bound the length. Very long descriptions (mostly Linux kernel commit messages)
   are cut at a word boundary; the opening sentences carry the key facts.
"""

from __future__ import annotations

import re

MAX_CHARS = 2000

_PATTERNS = [
    # "CVSS 3.1 Base Score 7.5 (Confidentiality impacts)."  /  "CVSS v3.1 base score: 9.8"
    re.compile(r"CVSS\s*(?:v(?:ersion)?\s*)?(?:[234](?:\.\d)?\s*)?(?:Base\s*)?Score\s*(?:of|is|:|=)?\s*\d{1,2}(?:\.\d)?"
               r"(?:\s*/\s*10(?:\.0)?)?\s*(?:\([^)]{0,120}\))?\s*\.?", re.I),
    # "CVSS Vector: (CVSS:3.1/AV:N/AC:L/...)."
    re.compile(r"CVSS\s*(?:v[234](?:\.\d)?\s*)?Vector\s*(?:String)?\s*:?\s*\(?\s*CVSS:[234]\.\d/[A-Za-z:/]+\)?\s*\.?", re.I),
    # Any remaining full vector, with or without prefix and brackets.
    re.compile(r"\(?\s*CVSS:[234]\.\d/[A-Za-z:/]+\s*\)?\s*\.?"),
    re.compile(r"\(?\s*\bAV:[NALP]/AC:[LH]/(?:[A-Za-z]{1,3}:[A-Za-z]/?){2,}\s*\)?\s*\.?"),
    # "with a CVSS score of 8.8" / "(CVSS: 7.5)" / "CVSSv3 8.1"
    re.compile(r"\(?\s*CVSS\s*(?:v?[234](?:\.\d)?)?\s*(?:score)?\s*(?:of|:|=)?\s*\d{1,2}\.\d\s*\)?", re.I),
]
_SPACES = re.compile(r"[ \t\r\f\v]+")
_BLANKS = re.compile(r"\n\s*\n+")


_MARK = "\x00"


def _normalize_space(text: str) -> str:
    return _BLANKS.sub("\n\n", _SPACES.sub(" ", text)).strip()


def strip_cvss(text: str) -> tuple[str, bool]:
    """Remove embedded CVSS scores and vectors. Returns (clean_text, changed).

    Whitespace is always normalised; punctuation is only tidied where a CVSS
    span was removed, so descriptions without CVSS text are otherwise unchanged.
    """
    out = text.replace(_MARK, " ")
    for pattern in _PATTERNS:
        out = pattern.sub(_MARK, out)
    changed = _MARK in out
    if changed:
        out = re.sub(r"[ \t]*\x00+[ \t\x00]*(?=[.,;:])", "", out)  # "SQL <removed>." -> "SQL."
        out = re.sub(r"[ \t]*\x00+[ \t\x00]*", " ", out)
    return _normalize_space(out), changed


def truncate(text: str, max_chars: int = MAX_CHARS) -> tuple[str, bool]:
    """Cut at the last word boundary before max_chars and append an ellipsis."""
    if len(text) <= max_chars:
        return text, False
    cut = text[:max_chars]
    space = cut.rfind(" ")
    if space > max_chars * 0.8:
        cut = cut[:space]
    return cut.rstrip() + " …", True


def clean_description(text: str, max_chars: int = MAX_CHARS) -> dict:
    """Full pipeline. Returns {"text", "had_cvss", "truncated"}."""
    stripped, had_cvss = strip_cvss(text or "")
    final, was_truncated = truncate(stripped, max_chars)
    return {"text": final, "had_cvss": had_cvss, "truncated": was_truncated}


def model_input(text: str) -> str:
    """The exact text the model receives for a description (cleaned)."""
    return clean_description(text)["text"]
