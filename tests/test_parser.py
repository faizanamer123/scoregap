"""Tests for scoregap.inference.parser (raw model text -> safe ParsedOutput, never raises)."""

from __future__ import annotations

import itertools
import json
import random
import time

import pytest

from scoregap.inference.cvss_calculator import ALLOWED, METRICS, build_vector, parse_vector
from scoregap.inference.parser import ParsedOutput, parse_model_output
from scoregap.inference.validator import is_valid_cwe

V = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
METRICS_V = {"AV": "N", "AC": "L", "PR": "N", "UI": "R", "S": "C", "C": "L", "I": "L", "A": "N"}
OTHER = "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
STRICT = json.dumps({"vector": V, "cwe": "CWE-79"})


def check_invariants(result: ParsedOutput) -> None:
    """Properties every ParsedOutput must have, whatever the input."""
    assert isinstance(result, ParsedOutput)
    assert isinstance(result.raw, str)
    assert not any(e.startswith("internal parser error") for e in result.errors), result.errors
    if result.vector is not None:
        assert result.vector == build_vector(parse_vector(result.vector)) == build_vector(result.metrics)
    else:
        assert result.metrics is None
    if result.cwe is not None:
        assert is_valid_cwe(result.cwe)
    assert result.vector_ok == (result.vector is not None)
    assert result.cwe_ok == (result.cwe is not None)
    if result.strict_json:
        assert result.ok and not result.recovered
    if result.recovered:
        assert not result.strict_json and (result.vector_ok or result.cwe_ok)
    assert result.ok == (not result.errors)


def parse(text) -> ParsedOutput:
    result = parse_model_output(text)
    check_invariants(result)
    return result


def assert_recovered(text, vector=V, cwe="CWE-79") -> ParsedOutput:
    result = parse(text)
    assert not result.strict_json
    assert result.recovered
    assert result.vector == vector
    assert result.cwe == cwe
    return result


# ----------------------------------------------------------------- strict path


def test_strict_json():
    result = parse(STRICT)
    assert result.strict_json and not result.recovered and result.ok
    assert result.vector == V and result.metrics == METRICS_V and result.cwe == "CWE-79"
    assert result.raw == STRICT and result.errors == []


@pytest.mark.parametrize("text", [
    "  \n" + STRICT + "\n\n",
    json.dumps({"cwe": "CWE-79", "vector": V}),
    json.dumps({"vector": V, "cwe": "CWE-79"}, indent=2),
    json.dumps({"vector": V, "cwe": "NVD-CWE-noinfo"}),
    json.dumps({"vector": V, "cwe": "NVD-CWE-Other"}),
])
def test_strict_json_variants(text):
    result = parse(text)
    assert result.strict_json and not result.recovered


def test_strict_json_accepts_any_metric_order_and_canonicalises():
    result = parse(json.dumps({"vector": "CVSS:3.1/A:N/I:L/C:L/S:C/UI:R/PR:N/AC:L/AV:N", "cwe": "CWE-79"}))
    assert result.strict_json and result.vector == V


@pytest.mark.parametrize("text", [
    json.dumps({"vector": V, "cwe": "CWE-79", "explanation": "XSS"}),  # extra key
    '{"vector": "%s", "cwe": "CWE-79", "cwe": "CWE-79"}' % V,  # repeated key
    "Answer: " + STRICT,  # surrounding prose
    "```json\n" + STRICT + "\n```",  # fenced
    "[" + STRICT + "]",  # wrapped in a list
])
def test_not_strict_but_recovered(text):
    assert_recovered(text)


def test_repeated_key_keeps_first_value():
    result = parse('{"vector": "%s", "cwe": "CWE-79", "cwe": "CWE-89"}' % V)
    assert not result.strict_json and result.recovered and result.cwe == "CWE-79"


def test_exact_shape_with_valid_vector_and_bad_cwe_is_neither_strict_nor_recovered():
    result = parse(json.dumps({"vector": V, "cwe": "Cross-site scripting"}))
    assert not result.strict_json and not result.recovered
    assert result.vector == V and result.cwe is None
    assert len(result.errors) == 1 and result.errors[0].startswith("cwe:")


def test_exact_shape_with_bad_vector_and_valid_cwe():
    result = parse(json.dumps({"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L", "cwe": "CWE-79"}))
    assert not result.strict_json and not result.recovered
    assert result.vector is None and result.cwe == "CWE-79"
    assert result.errors == ["vector: missing base metric(s): A"]


# ----------------------------------------------------------------- cleanup stages


@pytest.mark.parametrize("text", [
    "```json\n" + STRICT + "\n```",
    "```\n" + STRICT + "\n```",
    "```JSON\n" + STRICT + "\n```\n",
    "```json" + STRICT + "```",
    "```json\n" + STRICT,  # unclosed fence (truncated output)
    "Here is my answer:\n```json\n" + STRICT + "\n```\nLet me know if you need more.",
    "`" + STRICT + "`",
])
def test_code_fences(text):
    assert_recovered(text)


@pytest.mark.parametrize("text", [
    "<think>XSS in a search box, user must click.</think>\n" + STRICT,
    "<think>\nmulti\nline\n</think>\n\n```json\n" + STRICT + "\n```",
    "<THINK>upper case tags</THINK>" + STRICT,
    "<think>first</think><think>second</think>" + STRICT,
    "<think></think>" + STRICT,
])
def test_think_blocks_are_removed(text):
    assert_recovered(text)


def test_vector_inside_think_block_is_not_used():
    text = f"<think>maybe {OTHER} or CWE-89?</think>\n" + STRICT
    assert_recovered(text)


def test_think_only_output_yields_nothing():
    result = parse(f"<think>I believe it is {V} and CWE-79</think>")
    assert result.vector is None and result.cwe is None and not result.recovered


def test_stray_closing_think_drops_reasoning_before_it():
    # Qwen3 chat templates may put "<think>" in the prompt, so the output starts mid-reasoning.
    text = f"The first idea was {OTHER} (CWE-89) but no.\n</think>\n\n" + STRICT
    assert_recovered(text)


@pytest.mark.parametrize("text", [
    "<think>\n" + STRICT,  # unclosed leading <think>: the tag goes, the text after it stays
    "  <think>Reasoning without a closing tag... final: " + STRICT,
])
def test_unclosed_leading_think(text):
    assert_recovered(text)


@pytest.mark.parametrize("text", [
    "Sure! " + STRICT + " Hope this helps.",
    "Prediction:\n" + STRICT + "\nConfidence: high",
    "Based on the description, {not json} the answer is " + STRICT,
    "{'vector': 'oops'} then " + STRICT,
])
def test_surrounding_prose(text):
    assert_recovered(text)


@pytest.mark.parametrize("text", [
    f"The CVSS vector is {V} and the weakness is CWE-79.",
    f"Vector: {V}\nCWE: CWE-79",
    f"**{V}** / **CWE-79**",
    f"vector={V}; cwe=CWE-79 (Cross-site Scripting)",
])
def test_regex_fallback_without_json(text):
    assert_recovered(text)


def test_truncated_json_with_complete_vector():
    result = parse('{"vector": "%s", "cwe": "CW' % V)
    assert result.recovered and result.vector == V and result.cwe is None
    assert result.errors == ["cwe: no CWE id found"]


def test_truncated_json_inside_the_vector():
    result = parse('{"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:')
    assert result.vector is None and result.cwe is None and not result.recovered
    assert result.errors[0] == "vector: missing base metric(s): A"


# ----------------------------------------------------------------- alternate shapes


@pytest.mark.parametrize("vector_text", [
    "CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N/E:P/RL:O/RC:C",
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N/E:X/RL:X/RC:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MPR:X/MUI:X/MS:X/MC:X/MI:X/MA:X",
    "CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N/E:F",
    "CVSS:3.1/E:P/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",  # extras first
    "cvss:3.1/av:n/ac:l/pr:n/ui:r/s:c/c:l/i:l/a:n",
    "CVSS:3.1/AV:n/AC:l/PR:n/UI:r/S:c/C:l/I:l/A:n",
    "CVSS:3.1/AV:NETWORK/AC:LOW/PR:NONE/UI:REQUIRED/S:CHANGED/C:LOW/I:LOW/A:NONE",
    "CVSS:3.1/AV:Network/AC:Low/PR:None/UI:Required/S:Changed/C:Low/I:Low/A:None",
    "CVSS:3.1/ AV:N / AC:L / PR:N / UI:R / S:C / C:L / I:L / A:N",
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N/",
    "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",  # no prefix: the eight metrics are all there
])
def test_alternate_vector_strings(vector_text):
    assert_recovered(json.dumps({"vector": vector_text, "cwe": "CWE-79"}))
    assert_recovered(f"Vector {vector_text} with CWE-79.")


def test_non_canonical_order_in_prose_is_canonicalised():
    assert_recovered("Vector CVSS:3.1/S:C/C:L/I:L/A:N/AV:N/AC:L/PR:N/UI:R with CWE-79.")


def test_v30_output_is_reported_as_canonical_v31():
    result = assert_recovered(json.dumps({"vector": "CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "cwe": "CWE-79"}))
    assert result.vector.startswith("CVSS:3.1/")


@pytest.mark.parametrize("obj", [
    {"AV": "N", "AC": "L", "PR": "N", "UI": "R", "S": "C", "C": "L", "I": "L", "A": "N", "cwe": "CWE-79"},
    {"metrics": {"AV": "N", "AC": "L", "PR": "N", "UI": "R", "S": "C", "C": "L", "I": "L", "A": "N"}, "cwe": "CWE-79"},
    {"cwe": "CWE-79", "cvss": {"metrics": {"av": "n", "ac": "l", "pr": "n", "ui": "r", "s": "c", "c": "l", "i": "l", "a": "n"}}},
    {"vector": {"AV": "N", "AC": "L", "PR": "N", "UI": "R", "S": "C", "C": "L", "I": "L", "A": "N"}, "cwe": "CWE-79"},
    {"cvssData": {"attackVector": "NETWORK", "attackComplexity": "LOW", "privilegesRequired": "NONE",
                  "userInteraction": "REQUIRED", "scope": "CHANGED", "confidentialityImpact": "LOW",
                  "integrityImpact": "LOW", "availabilityImpact": "NONE"}, "cwe": "CWE-79"},
    {"attack_vector": "network", "attack_complexity": "low", "privileges_required": "none",
     "user_interaction": "required", "scope": "changed", "confidentiality": "low", "integrity": "low",
     "availability": "none", "cwe_id": "CWE-79"},
    {"AV": "N", "AC": "L", "PR": "N", "UI": "R", "S": "C", "C": "L", "I": "L", "A": "N", "E": "X", "cwe": "CWE-79"},
    {"result": [{"prediction": {"vector": V, "cwe": "CWE-79"}}]},
])
def test_metrics_as_separate_or_nested_keys(obj):
    assert_recovered(json.dumps(obj))


@pytest.mark.parametrize("av_word, letter", [
    ("NETWORK", "N"), ("ADJACENT", "A"), ("ADJACENT_NETWORK", "A"), ("Adjacent Network", "A"),
    ("adjacent-network", "A"), ("LOCAL", "L"), ("PHYSICAL", "P"), ("network", "N"), ("n", "N"), ("p", "P"),
])
def test_full_word_attack_vector(av_word, letter):
    obj = {"AV": av_word, "AC": "LOW", "PR": "HIGH", "UI": "NONE", "S": "UNCHANGED", "C": "HIGH", "I": "LOW", "A": "NONE"}
    result = parse(json.dumps({"metrics": obj, "cwe": "CWE-20"}))
    assert result.recovered
    assert result.vector == f"CVSS:3.1/AV:{letter}/AC:L/PR:H/UI:N/S:U/C:H/I:L/A:N"


def test_every_full_word_value():
    words = {
        "AV": [("NETWORK", "N"), ("ADJACENT", "A"), ("ADJACENT_NETWORK", "A"), ("LOCAL", "L"), ("PHYSICAL", "P")],
        "AC": [("LOW", "L"), ("HIGH", "H")],
        "PR": [("NONE", "N"), ("LOW", "L"), ("HIGH", "H")],
        "UI": [("NONE", "N"), ("REQUIRED", "R")],
        "S": [("UNCHANGED", "U"), ("CHANGED", "C")],
        "C": [("HIGH", "H"), ("LOW", "L"), ("NONE", "N")],
        "I": [("HIGH", "H"), ("LOW", "L"), ("NONE", "N")],
        "A": [("HIGH", "H"), ("LOW", "L"), ("NONE", "N")],
    }
    base = dict(METRICS_V)
    for metric, pairs in words.items():
        for word, letter in pairs:
            for spelled in (word, word.lower(), word.title()):
                obj = {**base, metric: spelled}
                expected = build_vector({**METRICS_V, metric: letter})
                assert parse(json.dumps(obj)).vector == expected, (metric, spelled)
                as_text = "CVSS:3.1/" + "/".join(f"{m}:{obj[m]}" for m in METRICS)
                assert parse(as_text).vector == expected, as_text


@pytest.mark.parametrize("cwe_value, expected", [
    (79, "CWE-79"),
    ("79", "CWE-79"),
    (" 079 ", "CWE-79"),
    ("CWE-079", "CWE-79"),
    ("CWE-0079", "CWE-79"),
    ("CWE-79: Cross-site Scripting", "CWE-79"),
    ("CWE-79 (Improper Neutralization of Input During Web Page Generation)", "CWE-79"),
    ("CWE-79 - XSS", "CWE-79"),
    ("cwe-79", "CWE-79"),
    ("CWE 79", "CWE-79"),
    ("CWE79", "CWE-79"),
    ("CWE_79", "CWE-79"),
    ("CWE: 79", "CWE-79"),
    (["CWE-79", "CWE-80"], "CWE-79"),
    ("nvd-cwe-noinfo", "NVD-CWE-noinfo"),
    ("NVD-CWE-OTHER", "NVD-CWE-Other"),
    ("Probably CWE-79 (XSS)", "CWE-79"),
])
def test_cwe_shapes(cwe_value, expected):
    result = assert_recovered(json.dumps({"vector": V, "cwe": cwe_value}), cwe=expected)
    assert result.vector == V


@pytest.mark.parametrize("cwe_value", [0, -79, 100000, "CWE-0", "CWE-000", "CWE-123456", "0", "XSS", "", None, True, 79.0,
                                       "CVE-2021-44228", {"id": 79}])
def test_unusable_cwe_values(cwe_value):
    result = parse(json.dumps({"vector": V, "cwe": cwe_value}))
    assert result.vector == V and result.cwe is None
    assert result.errors and result.errors[-1].startswith("cwe:")


def test_bare_number_in_free_text_is_not_a_cwe():
    result = parse(f"{V} and the weakness id is 79")
    assert result.vector == V and result.cwe is None


# ----------------------------------------------------------------- never guess


@pytest.mark.parametrize("text, reason", [
    ("CVSS:3.1/AV:X/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "illegal value 'X' for AV"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:Q", "illegal value 'Q' for A"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:X/C:L/I:L/A:N", "illegal value 'X' for S"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:LOWISH", "illegal value 'LOWISH' for A"),
    ("CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "metric AV given twice"),
    ("CVSS:3.1/AV:N/AV:L/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "metric AV given twice"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L", "missing base metric(s): A"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/S:C/C:L/I:L/A:N", "missing base metric(s): UI"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/C:L/I:L/A:N/E:P", "missing base metric(s): S"),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "unsupported CVSS version 4.0"),
    ("CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P", "unsupported CVSS version 2.0"),
    ("AV:N/AC:L/Au:N/C:P/I:P/A:P", "illegal value 'P' for C"),  # CVSS v2 without prefix
])
def test_never_guess_vector(text, reason):
    for wrapped in (text, json.dumps({"vector": text, "cwe": "CWE-79"})):
        result = parse(wrapped)
        assert result.vector is None and result.metrics is None
        assert result.errors[0] == f"vector: {reason}"


@pytest.mark.parametrize("obj", [
    {"AV": "N", "AC": "L", "PR": "N", "UI": "R", "S": "C", "C": "L", "I": "L"},  # 7 metrics
    {"AV": "N", "AC": "L", "PR": "N", "UI": "R", "S": "C", "C": "L", "I": "L", "A": "MAYBE"},
    {"AV": "N", "AC": "L", "PR": "N", "UI": "R", "S": "C", "C": "L", "I": "L", "A": None},
    {"AV": "N", "AC": "L", "PR": "N", "UI": "R", "S": "C", "C": "L", "I": "L", "A": 0},
    {"AV": "X", "AC": "L", "PR": "N", "UI": "R", "S": "C", "C": "L", "I": "L", "A": "N"},
    {"AV": "N", "attackVector": "LOCAL", "AC": "L", "PR": "N", "UI": "R", "S": "C", "C": "L", "I": "L", "A": "N"},
    {"impact": {"C": "L", "I": "L", "A": "N"}, "exploitability": {"AV": "N", "AC": "L", "PR": "N", "UI": "R", "S": "C"}},
])
def test_never_guess_separate_keys(obj):
    result = parse(json.dumps({**obj, "cwe": "CWE-79"}))
    assert result.vector is None and result.cwe == "CWE-79"


def test_exhaustive_round_trip_of_alternate_shapes():
    """Every one of the 2,592 base vectors survives each alternate shape unchanged."""
    words = {
        "AV": {"N": "NETWORK", "A": "ADJACENT_NETWORK", "L": "LOCAL", "P": "PHYSICAL"},
        "AC": {"L": "LOW", "H": "HIGH"}, "PR": {"N": "NONE", "L": "LOW", "H": "HIGH"},
        "UI": {"N": "NONE", "R": "REQUIRED"}, "S": {"U": "UNCHANGED", "C": "CHANGED"},
        "C": {"H": "HIGH", "L": "LOW", "N": "NONE"}, "I": {"H": "HIGH", "L": "LOW", "N": "NONE"},
        "A": {"H": "HIGH", "L": "LOW", "N": "NONE"},
    }
    rng = random.Random(7)
    count = 0
    for combo in itertools.product(*(ALLOWED[m] for m in METRICS)):
        metrics = dict(zip(METRICS, combo))
        canonical = build_vector(metrics)
        items = [f"{m}:{metrics[m]}" for m in METRICS]
        shuffled = items[:]
        rng.shuffle(shuffled)
        shapes = {
            "strict": json.dumps({"vector": canonical, "cwe": "CWE-79"}),
            "shuffled strict": json.dumps({"vector": "CVSS:3.1/" + "/".join(shuffled), "cwe": "CWE-79"}),
            "v3.0": json.dumps({"vector": canonical.replace("3.1", "3.0"), "cwe": "CWE-79"}),
            "extras": json.dumps({"vector": canonical + "/E:U/RL:W/RC:R/MAV:P", "cwe": "CWE-79"}),
            "lower": json.dumps({"vector": canonical.lower(), "cwe": "CWE-79"}),
            "keys": json.dumps({"metrics": metrics, "cwe": 79}),
            "words": json.dumps({"metrics": {m: words[m][v] for m, v in metrics.items()}, "cwe": "CWE-079"}),
            "prose": f"<think>hmm</think>The vector is {canonical} (CWE-79: XSS).",
        }
        for name, text in shapes.items():
            result = parse_model_output(text)
            assert result.vector == canonical and result.cwe == "CWE-79", (name, text, result)
            assert result.strict_json == name.endswith("strict"), (name, result)
            count += 1
    assert count == 2592 * 8


# ----------------------------------------------------------------- several candidates


def test_two_vectors_in_text_take_the_first_complete_valid_one():
    assert parse(f"First {V}, or maybe {OTHER}.").vector == V
    assert parse(f"First {OTHER}, or maybe {V}.").vector == OTHER


def test_incomplete_first_vector_is_skipped():
    text = f"Partial CVSS:3.1/AV:N/AC:L/PR:N then complete {OTHER}"
    assert parse(text).vector == OTHER


def test_invalid_first_vector_is_skipped():
    text = f"CVSS:3.1/AV:X/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N is wrong, use {OTHER}"
    assert parse(text).vector == OTHER


def test_two_json_objects_take_the_first_usable():
    text = json.dumps({"vector": V, "cwe": "CWE-79"}) + "\n" + json.dumps({"vector": OTHER, "cwe": "CWE-89"})
    result = parse(text)
    assert result.vector == V and result.cwe == "CWE-79"


def test_fields_are_recovered_independently():
    text = json.dumps({"vector": "unknown", "cwe": "CWE-79"}) + f"\nOn reflection the vector is {OTHER}."
    result = assert_recovered(text, vector=OTHER)
    assert result.cwe == "CWE-79"


def test_json_answer_wins_over_vector_in_prose_before_it():
    text = f"Compared with {OTHER}, I answer: " + STRICT
    assert_recovered(text)


# ----------------------------------------------------------------- garbage never raises


GARBAGE = [
    "", "   ", "\n\t", "null", "true", "0", "[]", "{}", '""', "{", "}", "{{}}", "[{]", '{"vector":',
    '{"vector": "CVSS:3.1/AV:N', "not json at all", "CVSS", "CVSS:3.1/", "CWE-", "AV:N", "/" * 50,
    "\x00\x01\x02", "﻿" + STRICT[:-1], "<think>", "</think>", "<think></think>", "```", "```json\n```",
    "‮" + V, "😀" * 100, "{'vector': 1}", '{"vector": NaN, "cwe": Infinity}', '{"a": 1e999}',
    '{"cwe": 1' + "0" * 5000 + "}",  # an integer too long for Python's int-from-str limit
    None, 42, 4.2, True, [], {}, ["CWE-79"], object(),
]


@pytest.mark.parametrize("text", GARBAGE, ids=range(len(GARBAGE)))
def test_garbage_never_raises(text):
    result = parse(text)
    if not isinstance(text, (str, bytes)):
        assert result.raw == "" and result.vector is None and result.cwe is None and result.errors


def test_empty_and_non_text_inputs():
    assert parse("").errors == ["empty model output"]
    assert parse("  \n ").errors == ["empty model output"]
    assert parse(None).errors == ["model output must be text, got NoneType"]
    assert parse(42).errors == ["model output must be text, got int"]
    assert parse(3.14).errors == ["model output must be text, got float"]
    assert parse({"vector": V, "cwe": "CWE-79"}).errors == ["model output must be text, got dict"]


def test_bytes_input_is_decoded():
    result = parse(STRICT.encode())
    assert result.strict_json and result.raw == STRICT
    assert parse(b"\xff\xfe" + STRICT.encode()).vector == V


def test_raw_is_kept_verbatim():
    text = "  <think>x</think>\n" + STRICT + "\n"
    assert parse(text).raw == text


@pytest.mark.parametrize("text", [
    "{" * 200_000,
    "[" * 200_000,
    '{"a":' * 50_000,
    '{"vector": "' + "A" * 500_000,
    "<think>" * 50_000,
    "</think>" * 50_000,
    "AV:N/" * 100_000,
    "A:N/" * 100_000 + "A:N",
    "CWE-" * 100_000,
    "```" * 100_000,
    "x" * 2_000_000 + STRICT,
])
def test_pathological_inputs_are_fast_and_safe(text):
    started = time.perf_counter()
    parse(text)
    assert time.perf_counter() - started < 5


def test_scan_limit_is_reported():
    result = parse("x" * 2_000_000 + f" {V} CWE-79")
    assert result.vector is None
    assert all("only the first 100000 characters were searched" in e for e in result.errors)
    assert parse("x" * 50_000 + f" {V} CWE-79").ok  # well inside the limit


def test_random_fuzz_never_raises():
    rng = random.Random(1234)
    pieces = ['{', '}', '[', ']', '"', ':', ',', '/', '\\', ' ', '\n', '```', '<think>', '</think>', 'CVSS:3.1/',
              'CVSS:3.0/', 'AV:N', 'AC:L', 'PR:N', 'UI:R', 'S:C', 'C:L', 'I:L', 'A:N', 'E:P', '"vector"', '"cwe"',
              'CWE-79', 'CWE-0', '079', 'NVD-CWE-noinfo', 'NETWORK', 'null', '1e5', 'true', 'é', '\x00', '😀']
    for _ in range(3000):
        text = "".join(rng.choice(pieces) for _ in range(rng.randint(0, 40)))
        parse(text)
