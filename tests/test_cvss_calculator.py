"""Tests for scoregap.inference.cvss_calculator.

Independent references used here:
  * the Red Hat `cvss` package (dev extra), for an exhaustive check of all 2,592 base vectors,
  * hand-computed scores and FIRST's official CVSS v3.1 examples document,
  * NVD-published subscores for common vectors.
"""

from __future__ import annotations

import ast
import itertools
import math
import sys
from decimal import ROUND_HALF_UP, Decimal
from pathlib import Path

import pytest

from scoregap.inference import cvss_calculator as calc
from scoregap.inference.cvss_calculator import (
    ALLOWED,
    METRICS,
    PREFIX,
    SEVERITIES,
    base_score,
    build_vector,
    parse_vector,
    roundup,
    score_vector,
    severity,
    subscores,
)

ALL_VECTORS = [
    PREFIX + "/" + "/".join(f"{m}:{v}" for m, v in zip(METRICS, combo))
    for combo in itertools.product(*(ALLOWED[m] for m in METRICS))
]


# ----------------------------------------------------------------- constants / contract


def test_public_constants():
    assert PREFIX == "CVSS:3.1"
    assert METRICS == ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
    assert SEVERITIES == ("NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL")
    assert ALLOWED == {"AV": ("N", "A", "L", "P"), "AC": ("L", "H"), "PR": ("N", "L", "H"), "UI": ("N", "R"),
                       "S": ("U", "C"), "C": ("H", "L", "N"), "I": ("H", "L", "N"), "A": ("H", "L", "N")}


def test_vector_space_has_2592_distinct_vectors():
    assert len(ALL_VECTORS) == len(set(ALL_VECTORS)) == 2592


def test_runtime_modules_use_only_the_standard_library():
    src = Path(calc.__file__).parent
    for name in ("cvss_calculator.py", "validator.py", "parser.py"):
        tree = ast.parse((src / name).read_text())
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported |= {alias.name.split(".")[0] for alias in node.names}
            elif isinstance(node, ast.ImportFrom):
                imported.add((node.module or "").split(".")[0])
        third_party = {m for m in imported if m not in sys.stdlib_module_names and m not in ("__future__", "scoregap")}
        assert not third_party, f"{name} imports {third_party}"


# ----------------------------------------------------------------- exhaustive reference check


def test_exhaustive_base_score_and_severity_match_reference_library():
    cvss = pytest.importorskip("cvss")
    checked, mismatches = 0, []
    for vector in ALL_VECTORS:
        ref = cvss.CVSS3(vector)
        score = base_score(vector)
        checked += 1
        if score != ref.scores()[0] or severity(score) != ref.severities()[0].upper():
            mismatches.append((vector, score, severity(score), ref.scores()[0], ref.severities()[0]))
    assert checked == 2592
    assert mismatches == []


def test_exhaustive_subscores_match_reference_exact_values():
    """Reference sub-scores are exact Decimals; NVD-style rounding is half-up to 0.1, negative Impact as 0.0."""
    cvss = pytest.importorskip("cvss")

    def tenth(x: Decimal) -> float:
        return float(x.quantize(Decimal("0.1"), ROUND_HALF_UP))

    mismatches = []
    for vector in ALL_VECTORS:
        ref = cvss.CVSS3(vector)
        expected = (tenth(max(ref.isc, Decimal(0))), tenth(ref.esc))
        if subscores(vector) != expected:
            mismatches.append((vector, subscores(vector), expected))
    assert mismatches == []


def test_exhaustive_dict_and_string_inputs_agree():
    for vector in ALL_VECTORS:
        metrics = parse_vector(vector)
        assert build_vector(metrics) == vector
        assert base_score(metrics) == base_score(vector)


def test_every_score_is_one_decimal_in_range():
    for vector in ALL_VECTORS:
        score = base_score(vector)
        assert 0.0 <= score <= 10.0
        assert score == round(score, 1)
        assert severity(score) in SEVERITIES


# ----------------------------------------------------------------- hand-checked vectors

# Each value was computed by hand from the Section 7.1 equations, e.g. the 9.8 vector:
# Impact = 6.42 x (1 - 0.44^3) = 5.8731; Exploitability = 8.22 x 0.85 x 0.77 x 0.85 x 0.85 = 3.8870;
# Roundup(9.7602) = 9.8.
HAND_CHECKED = [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "CRITICAL"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1, "MEDIUM"),  # 1.08 x (2.7268 + 2.8353) = 6.0070
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0, "CRITICAL"),  # 1.08 x 9.9347 capped at 10
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0, "NONE"),  # Impact 0
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:N/A:N", 0.0, "NONE"),  # Impact -0.218 <= 0
    ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 8.8, "HIGH"),  # 5.8731 + 2.8353 = 8.7084
    ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8, "HIGH"),  # 5.8731 + 1.8346 = 7.7077
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5, "HIGH"),  # 3.5952 + 3.8870 = 7.4822
    ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N", 5.4, "MEDIUM"),  # 2.5141 + 2.8353 = 5.3493
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3, "MEDIUM"),  # 1.4124 + 3.8870 = 5.2994
    ("CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.6, "LOW"),  # 1.4124 + 0.1211 = 1.5335
]


@pytest.mark.parametrize("vector, expected_score, expected_severity", HAND_CHECKED)
def test_hand_checked_vectors(vector, expected_score, expected_severity):
    assert base_score(vector) == expected_score
    assert severity(base_score(vector)) == expected_severity


# FIRST "CVSS v3.1 Examples" (https://www.first.org/cvss/v3.1/examples), fetched 2026-11-25.
# The document gives metric tables; vectors below are those tables in vector form.
FIRST_EXAMPLES = [
    ("CVE-2013-0375 MySQL stored SQL injection", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N", 6.4),
    ("CVE-2014-3566 SSLv3 POODLE", "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", 3.1),
    ("CVE-2012-1516 VMware guest to host escape", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", 9.9),
    ("CVE-2009-0783 Apache Tomcat XML parser", "CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:U/C:L/I:L/A:L", 4.2),
    ("CVE-2012-0384 Cisco IOS command execution", "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", 7.2),
    ("CVE-2015-1098 Apple iWork DoS", "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", 7.8),
    ("CVE-2014-0160 OpenSSL Heartbleed", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
    ("CVE-2014-0160 Heartbleed, embedding-app variant", "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N", 5.3),
    ("CVE-2014-6271 Shellshock", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    ("CVE-2008-1447 DNS Kaminsky bug", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:N/I:H/A:N", 6.8),
    ("CVE-2014-2005 Sophos login screen bypass", "CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 6.8),
    ("CVE-2010-0467 Joomla directory traversal", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:N/A:N", 5.8),
    ("CVE-2012-1342 Cisco access control bypass", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:L/A:N", 5.8),
    ("CVE-2013-6014 Juniper proxy ARP DoS", "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:H", 9.3),
    ("CVE-2019-7551 Cantemo stored XSS", "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:H/A:H", 9.0),
    ("CVE-2009-0658 Adobe Acrobat buffer overflow", "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", 7.8),
    ("CVE-2011-1265 Windows Bluetooth RCE", "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 8.8),
    ("CVE-2014-2019 Apple iOS security control bypass", "CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N", 4.6),
    ("CVE-2015-0970 SearchBlox CSRF", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", 8.8),
    ("CVE-2014-0224 SSL/TLS MITM", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N", 7.4),
    ("CVE-2012-5376 Chrome sandbox bypass", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H", 9.6),
    ("CVE-2016-1645 Chrome PDFium JPEG 2000 RCE", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", 8.8),
    ("CVE-2016-0128 Badlock (Windows)", "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N", 6.8),
    ("CVE-2016-2118 Badlock (Samba)", "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H", 7.5),
    ("CVE-2017-5942 WordPress reflected XSS", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
    ("CVE-2018-18913 Opera DLL hijacking", "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", 7.8),
    ("CVE-2016-5558 Oracle Outside In RCE", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L", 8.6),
    ("CVE-2016-5729 Lenovo ThinkPwn", "CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H", 8.2),
    ("CVE-2015-2890 flash lock on resume", "CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:U/C:N/I:H/A:H", 6.0),
    ("CVE-2018-3652 Intel DCI", "CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 7.6),
    ("CVE-2019-0884 scripting engine (IE 11)", "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H", 7.5),
    ("CVE-2019-0884 scripting engine (Edge)", "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N", 4.2),
]


@pytest.mark.parametrize("name, vector, expected", FIRST_EXAMPLES, ids=[e[0] for e in FIRST_EXAMPLES])
def test_first_official_examples(name, vector, expected):
    assert base_score(vector) == expected


# NVD-published impactScore / exploitabilityScore for these vectors.
NVD_SUBSCORES = [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", (5.9, 3.9)),
    ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", (5.9, 1.8)),
    ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N", (2.5, 2.8)),  # nearest, not Roundup (2.6, 2.9)
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", (2.7, 2.8)),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", (6.0, 3.9)),
    ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:N/I:N/A:N", (0.0, 2.2)),  # CVE-2024-57965: raw Impact -0.218
]


@pytest.mark.parametrize("vector, expected", NVD_SUBSCORES)
def test_subscores_match_nvd_convention(vector, expected):
    assert subscores(vector) == expected
    assert subscores(parse_vector(vector)) == expected


# ----------------------------------------------------------------- roundup (Appendix A)


@pytest.mark.parametrize("value, expected", [
    (4.02, 4.1),  # spec Section 7 example
    (4.00, 4.0),  # spec Section 7 example
    (0.1 + 0.2, 0.3),  # Appendix A motivating example: 0.30000000000000004
    (1.200003, 1.2),  # Appendix A example: within 0.000005 of x.x counts as x.x
    (4.000001, 4.0),
    (4.00001, 4.1),
    (5.299442775, 5.3),
    (9.9999, 10.0),
    (0.0, 0.0),
    (10.0, 10.0),
])
def test_roundup(value, expected):
    assert roundup(value) == expected


def test_naive_ceiling_would_be_wrong_where_appendix_a_is_right():
    assert math.ceil((0.1 + 0.2) * 10) / 10 == 0.4  # the trap Appendix A avoids
    assert roundup(0.1 + 0.2) == 0.3


# ----------------------------------------------------------------- severity


@pytest.mark.parametrize("score, expected", [
    (0.0, "NONE"), (0, "NONE"), (0.1, "LOW"), (3.9, "LOW"), (4.0, "MEDIUM"), (6.9, "MEDIUM"),
    (7.0, "HIGH"), (8.9, "HIGH"), (9.0, "CRITICAL"), (10.0, "CRITICAL"), (10, "CRITICAL"),
])
def test_severity_boundaries(score, expected):
    assert severity(score) == expected


@pytest.mark.parametrize("bad", [-0.1, 10.1, float("nan"), float("inf"), "5.0", None, True])
def test_severity_rejects_bad_input(bad):
    with pytest.raises(ValueError):
        severity(bad)


# ----------------------------------------------------------------- parse_vector


def test_parse_vector_canonical():
    metrics = parse_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N")
    assert metrics == {"AV": "N", "AC": "L", "PR": "N", "UI": "R", "S": "C", "C": "L", "I": "L", "A": "N"}
    assert tuple(metrics) == METRICS


def test_parse_vector_accepts_any_order_and_returns_canonical_order():
    shuffled = "CVSS:3.1/A:N/S:C/I:L/AV:N/C:L/UI:R/PR:N/AC:L"
    metrics = parse_vector(shuffled)
    assert tuple(metrics) == METRICS
    assert build_vector(metrics) == "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"


def test_parse_vector_v30_only_when_allowed():
    v30 = "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    with pytest.raises(ValueError, match="CVSS:3.1/"):
        parse_vector(v30)
    assert parse_vector(v30, allow_v30=True) == parse_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")


GOOD = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


@pytest.mark.parametrize("vector, message", [
    ("", "must start with"),
    ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "must start with"),
    ("cvss:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "must start with"),
    ("CVSS:3.2/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "must start with"),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "must start with"),
    (" " + GOOD, "must start with"),
    ("CVSS:3.1", "no metrics"),
    ("CVSS:3.1/", "no metrics"),
    (GOOD + "/", "empty metric item"),
    ("CVSS:3.1/AV:N//AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "empty metric item"),
    (GOOD + "/E:X", "temporal/environmental"),
    (GOOD + "/E:P/RL:O/RC:C", "temporal/environmental"),
    (GOOD + "/MAV:N", "temporal/environmental"),
    (GOOD + "/CR:H", "temporal/environmental"),
    (GOOD + "/FOO:N", "unknown metric"),
    ("CVSS:3.1/av:n/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "unknown metric"),
    ("CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "duplicate metric"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/A:H", "duplicate metric"),
    ("CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "illegal value 'X' for AV"),
    ("CVSS:3.1/AV:n/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "illegal value 'n' for AV"),
    ("CVSS:3.1/AV:NETWORK/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "illegal value"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:X/C:H/I:H/A:H", "illegal value 'X' for S"),
    ("CVSS:3.1/AV:N /AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "illegal value 'N ' for AV"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H", "missing base metric(s): A"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/S:U/C:H/I:H", "missing base metric(s): UI, A"),
    ("CVSS:3.1/AVN/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "malformed"),
    ("CVSS:3.1/AV:N:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "malformed"),
    ("CVSS:3.1/:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "malformed"),
])
def test_parse_vector_rejects(vector, message):
    with pytest.raises(ValueError, match=message.replace("(", r"\(").replace(")", r"\)")):
        parse_vector(vector)


@pytest.mark.parametrize("bad", [None, 123, b"CVSS:3.1/AV:N", ["CVSS:3.1"], {"AV": "N"}])
def test_parse_vector_rejects_non_strings_with_value_error(bad):
    with pytest.raises(ValueError, match="must be a string"):
        parse_vector(bad)


# ----------------------------------------------------------------- build_vector / base_score / score_vector


def test_build_vector_canonical_order():
    metrics = {"A": "N", "I": "L", "C": "L", "S": "C", "UI": "R", "PR": "N", "AC": "L", "AV": "N"}
    assert build_vector(metrics) == "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"


@pytest.mark.parametrize("metrics, message", [
    ({"AV": "N", "AC": "L", "PR": "N", "UI": "R", "S": "C", "C": "L", "I": "L"}, "missing"),
    ({"AV": "N", "AC": "L", "PR": "N", "UI": "R", "S": "C", "C": "L", "I": "L", "A": "N", "E": "X"}, "unknown"),
    ({"AV": "X", "AC": "L", "PR": "N", "UI": "R", "S": "C", "C": "L", "I": "L", "A": "N"}, "illegal value"),
    ({"AV": "n", "AC": "L", "PR": "N", "UI": "R", "S": "C", "C": "L", "I": "L", "A": "N"}, "illegal value"),
    ("CVSS:3.1/AV:N", "mapping"),
    (None, "mapping"),
])
def test_build_vector_validates(metrics, message):
    with pytest.raises(ValueError, match=message):
        build_vector(metrics)


@pytest.mark.parametrize("bad", [None, 9.8, ["AV:N"], {"AV": "N"}, "CVSS:3.1/AV:N/AC:L", "not a vector"])
def test_base_score_rejects_bad_input(bad):
    with pytest.raises(ValueError):
        base_score(bad)


def test_score_vector():
    result = score_vector("CVSS:3.1/S:C/AV:N/AC:L/PR:N/UI:R/C:L/I:L/A:N")
    assert result == {
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "metrics": {"AV": "N", "AC": "L", "PR": "N", "UI": "R", "S": "C", "C": "L", "I": "L", "A": "N"},
        "score": 6.1,
        "severity": "MEDIUM",
        "impact": 2.7,
        "exploitability": 2.8,
    }


def test_score_vector_is_strict():
    with pytest.raises(ValueError):
        score_vector("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    with pytest.raises(ValueError):
        score_vector(GOOD + "/E:X")
