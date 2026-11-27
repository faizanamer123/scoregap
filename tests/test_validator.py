"""Tests for scoregap.inference.validator (strict checks of {"vector", "cwe"})."""

from __future__ import annotations

import pytest

from scoregap.inference.validator import CWE_PSEUDO, ValidationResult, is_valid_cwe, validate_prediction

V = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
METRICS = {"AV": "N", "AC": "L", "PR": "N", "UI": "R", "S": "C", "C": "L", "I": "L", "A": "N"}


# ----------------------------------------------------------------- is_valid_cwe


@pytest.mark.parametrize("value", ["CWE-1", "CWE-20", "CWE-79", "CWE-1321", "CWE-99999", "NVD-CWE-noinfo", "NVD-CWE-Other"])
def test_valid_cwes(value):
    assert is_valid_cwe(value)


@pytest.mark.parametrize("value", [
    "CWE-0", "CWE-079", "CWE-00079", "CWE-100000", "CWE-", "CWE", "79", "CWE79", "CWE 79", "cwe-79", "Cwe-79",
    "CWE-79 ", " CWE-79", "CWE-79\n", "CWE-79: Cross-site Scripting", "CWE-79,CWE-80", "CWE--79", "CWE-7a",
    "CWE-٧٩",  # Arabic-Indic digits: \d must be ASCII only
    "nvd-cwe-noinfo", "NVD-CWE-NOINFO", "NVD-CWE-other", "NVD-CWE-noinfo ", "", None, 79, 79.0, True, ["CWE-79"],
])
def test_invalid_cwes(value):
    assert not is_valid_cwe(value)


def test_pseudo_constant():
    assert CWE_PSEUDO == ("NVD-CWE-noinfo", "NVD-CWE-Other")


# ----------------------------------------------------------------- validate_prediction


def test_valid_prediction():
    result = validate_prediction({"vector": V, "cwe": "CWE-79"})
    assert result == ValidationResult(True, True, V, METRICS, "CWE-79", [])
    assert result.ok


def test_non_canonical_order_is_valid_and_canonicalised():
    result = validate_prediction({"vector": "CVSS:3.1/S:C/A:N/AV:N/AC:L/PR:N/UI:R/C:L/I:L", "cwe": "NVD-CWE-noinfo"})
    assert result.ok
    assert result.vector == V
    assert result.cwe == "NVD-CWE-noinfo"


def test_extra_keys_are_ignored():
    assert validate_prediction({"vector": V, "cwe": "CWE-79", "reasoning": "..."}).ok


def test_bad_cwe_does_not_hide_good_vector():
    result = validate_prediction({"vector": V, "cwe": "CWE-079"})
    assert result.vector_ok and not result.cwe_ok and not result.ok
    assert result.vector == V and result.metrics == METRICS and result.cwe is None
    assert len(result.errors) == 1 and "cwe" in result.errors[0]


def test_bad_vector_does_not_hide_good_cwe():
    result = validate_prediction({"vector": V + "/E:X", "cwe": "CWE-79"})
    assert result.cwe_ok and not result.vector_ok and not result.ok
    assert result.cwe == "CWE-79" and result.vector is None and result.metrics is None
    assert len(result.errors) == 1 and "temporal/environmental" in result.errors[0]


@pytest.mark.parametrize("vector, fragment", [
    ("CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "must start with"),
    ("cvss:3.1/av:n/ac:l/pr:n/ui:r/s:c/c:l/i:l/a:n", "must start with"),
    ("AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "must start with"),
    (V + "/RL:O", "temporal/environmental"),
    ("CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "duplicate"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L", "missing base metric"),
    ("CVSS:3.1/AV:Z/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "illegal value"),
    (V + " ", "illegal value"),
    ("", "must start with"),
])
def test_invalid_vectors(vector, fragment):
    result = validate_prediction({"vector": vector, "cwe": "CWE-79"})
    assert not result.vector_ok and result.cwe_ok
    assert any(fragment in e for e in result.errors), result.errors


@pytest.mark.parametrize("obj", [None, "not a dict", 42, 4.2, True, [V, "CWE-79"], ("vector", V), b"{}", object()])
def test_non_dict_inputs_never_raise(obj):
    result = validate_prediction(obj)
    assert not result.vector_ok and not result.cwe_ok and not result.ok
    assert result.vector is None and result.cwe is None and result.metrics is None
    assert result.errors and "JSON object" in result.errors[0]


@pytest.mark.parametrize("obj, fragments", [
    ({}, ["missing 'vector'", "missing 'cwe'"]),
    ({"vector": V}, ["missing 'cwe'"]),
    ({"cwe": "CWE-79"}, ["missing 'vector'"]),
    ({"vector": None, "cwe": "CWE-79"}, ["'vector' must be a string"]),
    ({"vector": 9.8, "cwe": "CWE-79"}, ["'vector' must be a string"]),
    ({"vector": METRICS, "cwe": "CWE-79"}, ["'vector' must be a string"]),
    ({"vector": V, "cwe": 79}, ["'cwe' must be a string"]),
    ({"vector": V, "cwe": None}, ["'cwe' must be a string"]),
    ({"vector": V, "cwe": ["CWE-79"]}, ["'cwe' must be a string"]),
    ({"VECTOR": V, "CWE": "CWE-79"}, ["missing 'vector'", "missing 'cwe'"]),
])
def test_missing_and_wrong_types(obj, fragments):
    result = validate_prediction(obj)
    assert not result.ok
    for fragment in fragments:
        assert any(fragment in e for e in result.errors), result.errors


def test_long_bad_cwe_is_truncated_in_message():
    result = validate_prediction({"vector": V, "cwe": "x" * 10_000})
    assert not result.cwe_ok
    assert len(result.errors[0]) < 200
