"""Turn raw model text into a safe, validated prediction. Never raises.

Strict path: the whole stripped output is exactly {"vector": ..., "cwe": ...} and both values
pass validator.validate_prediction -> strict_json=True.

Lenient path, used for whatever the strict path did not deliver. Stages, in order:
  1. drop <think>...</think> blocks; a stray </think> (its <think> was in the prompt) drops
     everything before it; an unclosed <think> tag is dropped but its text is kept,
  2. json.loads the cleaned text,
  3. strip Markdown code fences and retry,
  4. try each embedded {...} JSON object, in order of appearance,
  5. regex-search the cleaned text for a vector and a CWE.
Each field is taken from the first stage that yields a usable value; recovered=True when any
field came from this path. Inside parsed JSON, the first match in document order wins.

Alternate shapes accepted: a CVSS:3.0 prefix (or no prefix); temporal/environmental metrics
next to a complete base vector (ignored); the eight metrics as separate JSON keys (abbreviations
or NVD field names such as attackVector, possibly nested); full-word values (NETWORK, ADJACENT,
ADJACENT_NETWORK, LOCAL, PHYSICAL, LOW, HIGH, NONE, REQUIRED, UNCHANGED, CHANGED); any letter
case; a CWE as a bare number, with leading zeros, or followed by its name.

Never guess: a vector is returned only when all 8 base metrics are present exactly once with
legal values. Standard library only.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from dataclasses import dataclass, field

from scoregap.inference.cvss_calculator import ALLOWED, METRICS, build_vector
from scoregap.inference.validator import validate_prediction

MAX_SCAN_CHARS = 100_000  # lenient searches look at most at this much cleaned text
MAX_EMBEDDED_OBJECTS = 100  # '{' positions tried when looking for embedded JSON objects
MAX_DEPTH = 8  # how deep to look inside parsed JSON

# Full-word metric values, per metric (letters are accepted too).
_VALUE_WORDS = {
    "AV": {"NETWORK": "N", "ADJACENT": "A", "ADJACENT_NETWORK": "A", "LOCAL": "L", "PHYSICAL": "P"},
    "AC": {"LOW": "L", "HIGH": "H"},
    "PR": {"NONE": "N", "LOW": "L", "HIGH": "H"},
    "UI": {"NONE": "N", "REQUIRED": "R"},
    "S": {"UNCHANGED": "U", "CHANGED": "C"},
    "C": {"HIGH": "H", "LOW": "L", "NONE": "N"},
    "I": {"HIGH": "H", "LOW": "L", "NONE": "N"},
    "A": {"HIGH": "H", "LOW": "L", "NONE": "N"},
}
# Separate-key shape: abbreviations or NVD JSON names, compared lower-case without punctuation.
_KEY_NAMES = {
    "AV": ("av", "attackvector"),
    "AC": ("ac", "attackcomplexity"),
    "PR": ("pr", "privilegesrequired", "privilegerequired"),
    "UI": ("ui", "userinteraction"),
    "S": ("s", "scope"),
    "C": ("c", "confidentiality", "confidentialityimpact"),
    "I": ("i", "integrity", "integrityimpact"),
    "A": ("a", "availability", "availabilityimpact"),
}
_KEY_TO_METRIC = {alias: metric for metric, aliases in _KEY_NAMES.items() for alias in aliases}

# A vector written in text: optional "CVSS:3.x/" prefix, then NAME:VALUE items joined by "/".
_ITEM = r"[A-Za-z]{1,3}[ \t]*:[ \t]*[A-Za-z_]+"
_VECTOR_RUN = re.compile(
    r"(?<![A-Za-z0-9])"
    r"(?:CVSS[ \t]*:?[ \t]*v?(?P<version>\d+(?:\.\d+)?)[ \t]*/[ \t]*)?"
    rf"(?P<body>{_ITEM}(?:[ \t]*/[ \t]*{_ITEM})+)",
    re.IGNORECASE,
)
_CWE_TOKEN = re.compile(
    r"(?<![A-Za-z0-9])(?:(?P<pseudo>NVD-CWE-(?:noinfo|Other))"
    r"|CWE[ \t]*[-_:]?[ \t]*0*(?P<num>[1-9][0-9]{0,4}))(?![0-9])",
    re.IGNORECASE,
)
_BARE_CWE_NUMBER = re.compile(r"\s*0*([1-9][0-9]{0,4})\s*")
_THINK_TAG = re.compile(r"<\s*(/?)\s*think\s*>", re.IGNORECASE)
_FENCE = re.compile(r"```[A-Za-z0-9_+.-]*")


@dataclass
class ParsedOutput:
    """Result of parse_model_output. `vector` is canonical CVSS:3.1 when present."""

    raw: str
    strict_json: bool
    recovered: bool
    vector: str | None
    metrics: dict | None
    cwe: str | None
    errors: list[str] = field(default_factory=list)

    @property
    def vector_ok(self) -> bool:
        return self.vector is not None

    @property
    def cwe_ok(self) -> bool:
        return self.cwe is not None

    @property
    def ok(self) -> bool:
        return self.vector_ok and self.cwe_ok


# ---------------------------------------------------------------- JSON helpers


class _JsonObject(dict):
    """A decoded JSON object that remembers whether a key was repeated (first value kept)."""

    duplicate_keys = False


def _object_pairs(pairs) -> _JsonObject:
    obj = _JsonObject()
    for key, value in pairs:
        if key in obj:
            obj.duplicate_keys = True
        else:
            obj[key] = value
    return obj


_DECODER = json.JSONDecoder(object_pairs_hook=_object_pairs)
_NOT_JSON = object()


def _loads(text: str):
    """Decoded JSON value, or _NOT_JSON."""
    try:
        return _DECODER.decode(text)
    except (ValueError, RecursionError):
        return _NOT_JSON


def _embedded_objects(text: str) -> Iterator:
    """Each JSON object that starts at a '{' in the text, in order of appearance."""
    pos = tried = 0
    while tried < MAX_EMBEDDED_OBJECTS:
        start = text.find("{", pos)
        if start == -1:
            return
        tried += 1
        try:
            obj, end = _DECODER.raw_decode(text, start)
        except (ValueError, RecursionError):
            pos = start + 1
            continue
        yield obj
        pos = end


def _short(value, limit: int = 60) -> str:
    text = repr(value)
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _norm_key(key) -> str:
    return re.sub(r"[^a-z0-9]", "", key.lower()) if isinstance(key, str) else ""


# ---------------------------------------------------------------- vectors


def _metric_value(metric: str, value) -> str | None:
    """Letter for a metric value given as a letter or a full word in any case, else None."""
    if not isinstance(value, str):
        return None
    word = value.strip().upper().replace(" ", "_").replace("-", "_")
    if word in ALLOWED[metric]:
        return word
    return _VALUE_WORDS[metric].get(word)


def _complete(found: dict) -> tuple[dict | None, str | None]:
    missing = [m for m in METRICS if m not in found]
    if missing:
        return None, f"missing base metric(s): {', '.join(missing)}"
    return {m: found[m] for m in METRICS}, None


def _vector_from_items(body: str) -> tuple[dict | None, str | None]:
    """Parse 'AV:N/AC:L/...'; non-base items (temporal, environmental) are ignored."""
    found: dict[str, str] = {}
    for item in body.split("/"):
        name, _, value = item.partition(":")
        name = name.strip().upper()
        if name not in ALLOWED:
            continue
        if name in found:
            return None, f"metric {name} given twice"
        letter = _metric_value(name, value)
        if letter is None:
            return None, f"illegal value {value.strip()!r} for {name}"
        found[name] = letter
    return _complete(found)


def _vector_in_text(text: str) -> tuple[dict | None, str | None]:
    """First complete base vector written anywhere in the text, plus the first failure reason."""
    first_error = None
    for match in _VECTOR_RUN.finditer(text):
        version = match.group("version")
        if version is not None and version not in ("3", "3.0", "3.1"):
            first_error = first_error or f"unsupported CVSS version {version}"
            continue
        metrics, error = _vector_from_items(match.group("body"))
        if metrics:
            return metrics, None
        first_error = first_error or error
    return None, first_error


def _vector_from_keys(obj: dict) -> tuple[dict | None, str | None]:
    """The eight metrics given as separate keys of one JSON object."""
    found: dict[str, str] = {}
    for key, value in obj.items():
        metric = _KEY_TO_METRIC.get(_norm_key(key))
        if metric is None:
            continue
        if metric in found:
            return None, f"metric {metric} given twice"
        letter = _metric_value(metric, value)
        if letter is None:
            return None, f"illegal value {_short(value)} for {metric}"
        found[metric] = letter
    if not found:
        return None, None
    return _complete(found)


def _is_vector_key(key) -> bool:
    name = _norm_key(key)
    return name not in _KEY_TO_METRIC and ("vector" in name or name.startswith("cvss"))


def _vector_in_json(value, depth: int = 0) -> tuple[dict | None, str | None]:
    """First complete vector in parsed JSON: vector-like keys, then metric keys, then children."""
    if isinstance(value, str):
        return _vector_in_text(value[:MAX_SCAN_CHARS])
    if depth > MAX_DEPTH or not isinstance(value, (dict, list)):
        return None, None
    first_error = None
    children = value
    if isinstance(value, dict):
        for key, child in value.items():
            if isinstance(child, str) and _is_vector_key(key):
                metrics, error = _vector_in_text(child[:MAX_SCAN_CHARS])
                if metrics:
                    return metrics, None
                first_error = first_error or error
        metrics, error = _vector_from_keys(value)
        if metrics:
            return metrics, None
        first_error = first_error or error
        children = [child for child in value.values() if isinstance(child, (dict, list))]
    for child in children:
        metrics, error = _vector_in_json(child, depth + 1)
        if metrics:
            return metrics, None
        first_error = first_error or error
    return None, first_error


# ---------------------------------------------------------------- CWEs


def _cwe_in_text(text: str) -> str | None:
    """First CWE id ("CWE-79", "cwe 079", ...) or NVD pseudo value in the text, normalised."""
    match = _CWE_TOKEN.search(text)
    if match is None:
        return None
    if match.group("pseudo"):
        return "NVD-CWE-noinfo" if match.group("pseudo").lower().endswith("noinfo") else "NVD-CWE-Other"
    return f"CWE-{int(match.group('num'))}"


def _cwe_from_value(value) -> str | None:
    """Normalise the value of a 'cwe' key: 'CWE-79: name', 'CWE-079', '79', 79, or a list of those."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return f"CWE-{value}" if 1 <= value <= 99999 else None
    if isinstance(value, str):
        found = _cwe_in_text(value[:MAX_SCAN_CHARS])
        if found:
            return found
        bare = _BARE_CWE_NUMBER.fullmatch(value)
        return f"CWE-{int(bare.group(1))}" if bare else None
    if isinstance(value, list):
        for item in value[:20]:
            found = None if isinstance(item, list) else _cwe_from_value(item)
            if found:
                return found
    return None


def _cwe_in_json(value, depth: int = 0) -> tuple[str | None, str | None]:
    """First usable value of a key named like 'cwe' / 'cwe_id' in parsed JSON, plus a failure reason."""
    if depth > MAX_DEPTH or not isinstance(value, (dict, list)):
        return None, None
    first_error = None
    children = value
    if isinstance(value, dict):
        for key, child in value.items():
            if _norm_key(key).startswith("cwe"):
                cwe = _cwe_from_value(child)
                if cwe:
                    return cwe, None
                first_error = first_error or f"unusable CWE value {_short(child)}"
        children = list(value.values())
    for child in children:
        if isinstance(child, (dict, list)):
            cwe, error = _cwe_in_json(child, depth + 1)
            if cwe:
                return cwe, None
            first_error = first_error or error
    return None, first_error


# ---------------------------------------------------------------- cleanup


def _strip_think(text: str) -> str:
    """Remove reasoning: <think>..</think> blocks, text before a stray </think>, unclosed tags."""
    kept: list[str] = []
    cut, open_at = 0, None
    for tag in _THINK_TAG.finditer(text):
        if not tag.group(1):  # <think>
            if open_at is None:
                open_at = tag.start()
        elif open_at is not None:  # </think> closing a block
            kept.append(text[cut:open_at])
            cut, open_at = tag.end(), None
        else:  # stray </think>: its <think> was part of the prompt, so all before it is reasoning
            kept, cut = [], tag.end()
    kept.append(text[cut:])
    return _THINK_TAG.sub(" ", "".join(kept))  # an unclosed <think> tag goes, its text stays


def _json_candidates(stripped: str, whole, cleaned: str, scan: str) -> Iterator:
    """Parsed JSON values in recovery order (stages 1-4), produced lazily."""
    if whole is not _NOT_JSON:
        yield whole
    seen = {stripped}
    for text in (cleaned.strip(), _FENCE.sub(" ", cleaned).strip()):
        if text not in seen:
            seen.add(text)
            value = _loads(text)
            if value is not _NOT_JSON:
                yield value
    yield from _embedded_objects(scan)


# ---------------------------------------------------------------- entry point


def parse_model_output(text: str) -> ParsedOutput:
    """Parse raw model text into a ParsedOutput. Never raises, whatever the input."""
    try:
        return _parse(text)
    except Exception as exc:  # last-resort guard; tests assert this never triggers
        raw = text if isinstance(text, str) else ""
        return ParsedOutput(raw, False, False, None, None, None, [f"internal parser error: {type(exc).__name__}: {exc}"])


def _parse(text) -> ParsedOutput:
    if isinstance(text, (bytes, bytearray)):
        text = bytes(text).decode("utf-8", errors="replace")
    if not isinstance(text, str):
        return ParsedOutput("", False, False, None, None, None, [f"model output must be text, got {type(text).__name__}"])
    result = ParsedOutput(text, False, False, None, None, None)
    stripped = text.strip()
    if not stripped:
        result.errors.append("empty model output")
        return result

    # Strict: the whole output is exactly {"vector": ..., "cwe": ...} with valid values.
    whole = _loads(stripped)
    if isinstance(whole, _JsonObject) and not whole.duplicate_keys and set(whole) == {"vector", "cwe"}:
        check = validate_prediction(whole)
        result.vector, result.metrics, result.cwe = check.vector, check.metrics, check.cwe
        if check.ok:
            result.strict_json = True
            return result

    # Lenient recovery, field by field.
    cleaned = _strip_think(text)
    scan = cleaned[:MAX_SCAN_CHARS]
    vector_error = cwe_error = None
    for value in _json_candidates(stripped, whole, cleaned, scan):
        if result.vector is None:
            metrics, error = _vector_in_json(value)
            if metrics:
                result.metrics, result.vector, result.recovered = metrics, build_vector(metrics), True
            vector_error = vector_error or error
        if result.cwe is None:
            cwe, error = _cwe_in_json(value)
            if cwe:
                result.cwe, result.recovered = cwe, True
            cwe_error = cwe_error or error
        if result.vector and result.cwe:
            break
    if result.vector is None:  # stage 5: anywhere in the text
        metrics, error = _vector_in_text(scan)
        if metrics:
            result.metrics, result.vector, result.recovered = metrics, build_vector(metrics), True
        vector_error = vector_error or error
    if result.cwe is None:
        result.cwe = _cwe_in_text(scan)
        result.recovered = result.recovered or result.cwe is not None

    cap = f" (only the first {MAX_SCAN_CHARS} characters were searched)" if len(cleaned) > MAX_SCAN_CHARS else ""
    if result.vector is None:
        result.errors.append(f"vector: {vector_error or 'no complete CVSS v3.x base vector found'}{cap}")
    if result.cwe is None:
        result.errors.append(f"cwe: {cwe_error or 'no CWE id found'}{cap}")
    return result
