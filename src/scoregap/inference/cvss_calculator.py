"""CVSS v3.1 base score calculator, written from the FIRST specification.

Source: https://www.first.org/cvss/v3.1/specification-document
  - Section 5   qualitative severity rating scale
  - Section 6   vector string format (metrics may appear in any order, never twice)
  - Section 7.1 base metric equations
  - Section 7.4 metric constants (Table 16)
  - Appendix A  integer-based Roundup, which avoids floating point surprises

The model only predicts a vector; every number shown to a user is computed here.
Standard library only.
"""

from __future__ import annotations

import math
from collections.abc import Mapping

PREFIX = "CVSS:3.1"
PREFIX_V30 = "CVSS:3.0"  # same base equations; accepted only when asked for
METRICS = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")  # canonical order (Table 15)
ALLOWED = {
    "AV": ("N", "A", "L", "P"),
    "AC": ("L", "H"),
    "PR": ("N", "L", "H"),
    "UI": ("N", "R"),
    "S": ("U", "C"),
    "C": ("H", "L", "N"),
    "I": ("H", "L", "N"),
    "A": ("H", "L", "N"),
}
SEVERITIES = ("NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL")

# Temporal and environmental metric names (Table 15). Only used to give a precise error,
# because this module scores base vectors only.
NON_BASE_METRICS = ("E", "RL", "RC", "CR", "IR", "AR", "MAV", "MAC", "MPR", "MUI", "MS", "MC", "MI", "MA")

# Metric constants, Section 7.4 Table 16.
AV_WEIGHT = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
AC_WEIGHT = {"L": 0.77, "H": 0.44}
PR_WEIGHT = {
    "U": {"N": 0.85, "L": 0.62, "H": 0.27},  # Scope Unchanged
    "C": {"N": 0.85, "L": 0.68, "H": 0.5},  # Scope Changed
}
UI_WEIGHT = {"N": 0.85, "R": 0.62}
CIA_WEIGHT = {"H": 0.56, "L": 0.22, "N": 0.0}


def parse_vector(vector: str, *, allow_v30: bool = False) -> dict[str, str]:
    """Parse a CVSS v3.1 base vector strictly and return its 8 metrics in canonical order.

    Metrics may appear in any order (the specification allows that). Raises ValueError for a
    missing or wrong prefix, any temporal/environmental metric, an unknown, duplicate, missing
    or malformed metric, or a value that is not allowed. With allow_v30=True a "CVSS:3.0"
    prefix is also accepted (the v3.0 and v3.1 base equations are identical).
    """
    if not isinstance(vector, str):
        raise ValueError(f"vector must be a string, got {type(vector).__name__}")
    prefixes = (PREFIX, PREFIX_V30) if allow_v30 else (PREFIX,)
    prefix, _, body = vector.partition("/")
    if prefix not in prefixes:
        wanted = " or ".join(repr(p + "/") for p in prefixes)
        raise ValueError(f"vector must start with {wanted}: {vector[:40]!r}")
    if not body:
        raise ValueError("vector has no metrics after the prefix")

    found: dict[str, str] = {}
    for item in body.split("/"):
        if not item:
            raise ValueError("empty metric item (look for '//' or a trailing '/')")
        name, colon, value = item.partition(":")
        if not colon or not name or ":" in value:
            raise ValueError(f"malformed metric item {item!r} (expected NAME:VALUE)")
        if name in NON_BASE_METRICS:
            raise ValueError(f"temporal/environmental metric {name!r} is not allowed; only base metrics")
        if name not in ALLOWED:
            raise ValueError(f"unknown metric {name!r}")
        if name in found:
            raise ValueError(f"duplicate metric {name!r}")
        if value not in ALLOWED[name]:
            raise ValueError(f"illegal value {value!r} for {name} (allowed: {', '.join(ALLOWED[name])})")
        found[name] = value

    missing = [m for m in METRICS if m not in found]
    if missing:
        raise ValueError(f"missing base metric(s): {', '.join(missing)}")
    return {m: found[m] for m in METRICS}


def _checked(metrics: Mapping[str, str]) -> dict[str, str]:
    """Validate a metrics mapping: exactly the 8 base metrics, each with an allowed value."""
    if not isinstance(metrics, Mapping):
        raise ValueError(f"metrics must be a mapping, got {type(metrics).__name__}")
    unknown = sorted(str(k) for k in metrics if k not in ALLOWED)
    if unknown:
        raise ValueError(f"unknown metric(s): {', '.join(unknown)}")
    missing = [m for m in METRICS if m not in metrics]
    if missing:
        raise ValueError(f"missing base metric(s): {', '.join(missing)}")
    for m in METRICS:
        if metrics[m] not in ALLOWED[m]:
            raise ValueError(f"illegal value {metrics[m]!r} for {m} (allowed: {', '.join(ALLOWED[m])})")
    return {m: metrics[m] for m in METRICS}


def _as_metrics(metrics_or_vector) -> dict[str, str]:
    """Accept a vector string (parsed strictly) or a metrics mapping (validated)."""
    if isinstance(metrics_or_vector, str):
        return parse_vector(metrics_or_vector)
    return _checked(metrics_or_vector)


def build_vector(metrics: Mapping[str, str]) -> str:
    """Return the canonical 'CVSS:3.1/AV:../A:..' string for a metrics mapping."""
    checked = _checked(metrics)
    return PREFIX + "/" + "/".join(f"{m}:{checked[m]}" for m in METRICS)


def roundup(value: float) -> float:
    """Specification Roundup: smallest 1-decimal number >= value (Appendix A integer method).

    Working on round(value * 100000) absorbs float noise, e.g. 0.1 + 0.2 gives 0.3, not 0.4.
    """
    int_input = math.floor(value * 100000 + 0.5)  # round to nearest integer (like JS Math.round)
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (int_input // 10000 + 1) / 10.0


def _round_half_up_1(value: float) -> float:
    """Round a non-negative value to 1 decimal place, halves up (NVD subscores)."""
    int_input = math.floor(value * 100000 + 0.5)  # same float-noise guard as roundup()
    return ((int_input + 5000) // 10000) / 10.0


def _raw_subscores(metrics: Mapping[str, str]) -> tuple[float, float]:
    """Unrounded (Impact, Exploitability) from Section 7.1."""
    iss = 1 - (1 - CIA_WEIGHT[metrics["C"]]) * (1 - CIA_WEIGHT[metrics["I"]]) * (1 - CIA_WEIGHT[metrics["A"]])
    if metrics["S"] == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    exploitability = (
        8.22
        * AV_WEIGHT[metrics["AV"]]
        * AC_WEIGHT[metrics["AC"]]
        * PR_WEIGHT[metrics["S"]][metrics["PR"]]
        * UI_WEIGHT[metrics["UI"]]
    )
    return impact, exploitability


def subscores(metrics: Mapping[str, str]) -> tuple[float, float]:
    """(impact, exploitability) rounded to 1 decimal the way NVD publishes them.

    NVD rounds these two to the nearest tenth (not Roundup), e.g. C:L/I:L/A:N with Scope
    Unchanged has impact 2.514 -> 2.5, and reports a negative Impact (Scope Changed with
    C:N/I:N/A:N gives -0.218) as 0.0. The base score is computed from the unrounded values.
    Accepts a metrics mapping or a vector string.
    """
    impact, exploitability = _raw_subscores(_as_metrics(metrics))
    return _round_half_up_1(max(impact, 0.0)), _round_half_up_1(exploitability)


def base_score(metrics_or_vector) -> float:
    """CVSS v3.1 base score (0.0-10.0) for a metrics mapping or a vector string."""
    metrics = _as_metrics(metrics_or_vector)
    impact, exploitability = _raw_subscores(metrics)
    if impact <= 0:
        return 0.0
    if metrics["S"] == "U":
        return roundup(min(impact + exploitability, 10))
    return roundup(min(1.08 * (impact + exploitability), 10))


def severity(score: float) -> str:
    """Qualitative rating from Section 5: NONE, LOW, MEDIUM, HIGH or CRITICAL."""
    if isinstance(score, bool) or not isinstance(score, (int, float)) or math.isnan(score):
        raise ValueError(f"score must be a number, got {score!r}")
    if not 0 <= score <= 10:
        raise ValueError(f"score must be between 0.0 and 10.0, got {score!r}")
    if score == 0:
        return "NONE"
    if score < 4.0:
        return "LOW"
    if score < 7.0:
        return "MEDIUM"
    if score < 9.0:
        return "HIGH"
    return "CRITICAL"


def score_vector(vector: str) -> dict:
    """Parse a vector strictly and return its canonical form, metrics, score, severity and subscores."""
    metrics = parse_vector(vector)
    score = base_score(metrics)
    impact, exploitability = subscores(metrics)
    return {
        "vector": build_vector(metrics),
        "metrics": metrics,
        "score": score,
        "severity": severity(score),
        "impact": impact,
        "exploitability": exploitability,
    }
