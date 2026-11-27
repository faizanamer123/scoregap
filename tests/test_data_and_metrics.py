import json

import pytest

from scoregap.data.deduplicate import normalize
from scoregap.data.splits import target_cwe
from scoregap.data.textprep import MAX_CHARS, clean_description, strip_cvss
from scoregap.evaluation.metrics import per_row, summarize
from scoregap.prompts import SYSTEM_PROMPT, chat, training_example

ORACLE = ("Vulnerability in Oracle SQLcl. Successful attacks can result in takeover of SQLcl. "
          "CVSS 3.1 Base Score 7.0 (Confidentiality, Integrity and Availability impacts).  "
          "CVSS Vector: (CVSS:3.1/AV:L/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H).")


@pytest.mark.parametrize("text", [
    ORACLE,
    "SQL injection in foo (CVSS: 9.8). Fixed in 2.1.",
    "Advisory uses CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H; upgrade.",
    "Base vector AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H was assigned.",
    "This has a CVSS v3.1 base score of 8.8.",
])
def test_cvss_text_is_removed(text):
    out, changed = strip_cvss(text)
    assert changed
    assert "CVSS" not in out and "AV:" not in out
    assert not any(ch.isdigit() and f"{ch}." in out for ch in "789" if f"score {ch}." in text)


def test_text_without_cvss_is_untouched_except_whitespace():
    text = "A crafted request , e.g. ... to /api  crashes the server."
    out, changed = strip_cvss(text)
    assert not changed and out == "A crafted request , e.g. ... to /api crashes the server."


def test_oracle_sentence_keeps_its_content():
    out = clean_description(ORACLE)["text"]
    assert out == "Vulnerability in Oracle SQLcl. Successful attacks can result in takeover of SQLcl."


def test_truncation_at_word_boundary():
    res = clean_description("word " * 1000)
    assert res["truncated"] and len(res["text"]) <= MAX_CHARS + 2 and res["text"].endswith(" …")


def test_normalize_masks_digits_and_punctuation():
    assert normalize("Version 1.2.3 of Foo-Bar!") == normalize("version 4.5.6 of foo bar")


def test_target_cwe_prefers_real_cwe():
    assert target_cwe(["NVD-CWE-Other", "CWE-20"]) == "CWE-20"
    assert target_cwe(["NVD-CWE-noinfo"]) == "NVD-CWE-noinfo"


def test_prompt_and_training_example_shapes():
    msgs = chat("desc", few_shot=[{"description": "d1", "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "cwe": "CWE-89"}])
    assert [m["role"] for m in msgs] == ["system", "user", "assistant", "user"]
    assert msgs[0]["content"] == SYSTEM_PROMPT
    ex = training_example("desc", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "CWE-79")
    assert json.loads(ex["messages"][-1]["content"]) == {"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "cwe": "CWE-79"}


def _row(rid, vector, score, sev, cwes):
    return {"id": rid, "nist_vector": vector, "nist_score": score, "nist_severity": sev, "nist_cwes": cwes}


def test_metrics_count_invalid_as_wrong_and_score_severity():
    rows = [_row("a", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1, "MEDIUM", ["CWE-79"]),
            _row("b", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "CRITICAL", []),
            _row("c", "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8, "HIGH", ["CWE-416", "CWE-787"])]
    preds = [{"id": "a", "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "cwe": "CWE-79", "strict_json": True},
             {"id": "b", "vector": None, "cwe": None, "strict_json": False},
             {"id": "c", "vector": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N", "cwe": "CWE-787", "strict_json": True}]
    s = summarize(per_row(rows, preds))
    assert s["valid_vector_rate"] == pytest.approx(2 / 3)
    assert s["exact_vector_accuracy"] == pytest.approx(1 / 3)
    assert s["per_metric_accuracy"]["AV"] == pytest.approx(2 / 3)       # invalid row counts as wrong
    assert s["per_metric_accuracy"]["A"] == pytest.approx(1 / 3)
    assert s["severity_accuracy"] == pytest.approx(2 / 3)              # c: 7.1 is still HIGH
    assert s["cwe"]["n_with_nist_cwe"] == 2
    assert s["cwe"]["accuracy_any_nist_cwe"] == pytest.approx(1.0)      # CWE-787 is one of NIST's two
    assert s["cwe"]["accuracy_first_nist_cwe"] == pytest.approx(0.5)
