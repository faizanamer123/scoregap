"""Strict validation of a model prediction {"vector": ..., "cwe": ...}.

The vector must be a complete CVSS v3.1 base vector (see cvss_calculator.parse_vector) and the
CWE must look like "CWE-79" or be one of NVD's two pseudo values. The two fields are checked
independently, so a bad CWE never hides a good vector (and vice versa). Never raises.
Standard library only.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field

from scoregap.inference.cvss_calculator import build_vector, parse_vector

CWE_PSEUDO = ("NVD-CWE-noinfo", "NVD-CWE-Other")
_CWE_RE = re.compile(r"CWE-[1-9]\d{0,4}", re.ASCII)  # ASCII: \d must not match other scripts' digits


def is_valid_cwe(value) -> bool:
    """True for "CWE-<1..99999>" without leading zeros, or an exact NVD pseudo value."""
    if not isinstance(value, str):
        return False
    return value in CWE_PSEUDO or _CWE_RE.fullmatch(value) is not None


@dataclass
class ValidationResult:
    """Outcome of validate_prediction; `vector` is canonical when vector_ok."""

    vector_ok: bool
    cwe_ok: bool
    vector: str | None
    metrics: dict | None
    cwe: str | None
    errors: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.vector_ok and self.cwe_ok


def _short(value, limit: int = 60) -> str:
    text = repr(value)
    return text if len(text) <= limit else text[: limit - 3] + "..."


def validate_prediction(obj) -> ValidationResult:
    """Validate {"vector": str, "cwe": str} strictly. Extra keys are ignored; never raises."""
    result = ValidationResult(vector_ok=False, cwe_ok=False, vector=None, metrics=None, cwe=None)
    if not isinstance(obj, Mapping):
        result.errors.append(f"prediction must be a JSON object, got {type(obj).__name__}")
        return result

    if "vector" not in obj:
        result.errors.append("missing 'vector'")
    elif not isinstance(obj["vector"], str):
        result.errors.append(f"'vector' must be a string, got {type(obj['vector']).__name__}")
    else:
        try:
            metrics = parse_vector(obj["vector"])
        except ValueError as exc:
            result.errors.append(f"invalid vector: {exc}")
        else:
            result.vector_ok, result.metrics, result.vector = True, metrics, build_vector(metrics)

    if "cwe" not in obj:
        result.errors.append("missing 'cwe'")
    elif not isinstance(obj["cwe"], str):
        result.errors.append(f"'cwe' must be a string, got {type(obj['cwe']).__name__}")
    elif is_valid_cwe(obj["cwe"]):
        result.cwe_ok, result.cwe = True, obj["cwe"]
    else:
        result.errors.append(f"invalid cwe {_short(obj['cwe'])}: expected 'CWE-<number>', "
                             f"'NVD-CWE-noinfo' or 'NVD-CWE-Other'")
    return result
