"""Tests for scoregap.ui.components (pure Python: no Streamlit session, no model)."""

from __future__ import annotations

import csv
import io
import re

import pytest

from scoregap.ui import components as ui

V_DRAFT = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"  # 9.8 CRITICAL
V_NIST = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
V_VENDOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L"  # 7.3 HIGH


def make_result(vector: str = V_DRAFT, confidence: float | None = 0.9, cwe: str = "CWE-89", ok: bool = True,
                known: bool = True, **extra) -> dict:
    """A result shaped like ScoreGap.predict() output."""
    from scoregap.inference.cvss_calculator import score_vector
    if not ok:
        return {"ok": False, "errors": ["no vector"], "raw_output": "garbage", "strict_json": False,
                "input": {"description_used": "x", "cvss_text_removed": False, "truncated": False,
                          "vector_found_in_description": None}, "seconds": 0.5}
    scored = score_vector(vector)
    metrics = {m: {"value": v, "name": f"Name {m}", "label": f"Label {v}", "explanation": f"Explains {m}={v}",
                   "confidence": confidence} for m, v in scored["metrics"].items()}
    res = {"ok": True, "vector": scored["vector"], "score": scored["score"], "severity": scored["severity"],
           "impact": scored["impact"], "exploitability": scored["exploitability"], "metrics": metrics,
           "cwe": {"id": cwe, "name": "SQL Injection" if known else None, "known": known},
           "input": {"description_used": "text", "cvss_text_removed": False, "truncated": False,
                     "vector_found_in_description": None},
           "raw_output": '{"vector": "%s", "cwe": "%s"}' % (vector, cwe), "strict_json": True, "errors": [],
           "seconds": 1.23}
    res.update(extra)
    return res


def no_external_urls(html: str) -> bool:
    return not re.search(r"(https?:)?//[a-z0-9.-]+\.[a-z]{2,}", html, re.I)


# ---------------------------------------------------------------- severity and formatting
@pytest.mark.parametrize("sev", ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"])
def test_every_severity_has_distinct_colours(sev):
    style = ui.severity_style(sev)
    assert re.fullmatch(r"#[0-9A-F]{6}", style["bg"]) and re.fullmatch(r"#[0-9A-F]{6}", style["fg"])
    others = [ui.severity_style(s)["bg"] for s in ui.SEVERITY_ORDER if s != sev]
    assert style["bg"] not in others


def _luminance(hex_colour: str) -> float:
    rgb = [int(hex_colour[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    lin = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in rgb]
    return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]


@pytest.mark.parametrize("sev", list(ui.SEVERITY_STYLES))
def test_severity_text_contrast_meets_wcag_aa(sev):
    style = ui.SEVERITY_STYLES[sev]
    hi, lo = sorted((_luminance(style["bg"]), _luminance(style["fg"])), reverse=True)
    assert (hi + 0.05) / (lo + 0.05) >= 4.5


def test_severity_helpers_handle_case_and_unknowns():
    assert ui.severity_label("critical") == "Critical"
    assert ui.severity_key(" high ") == "HIGH"
    assert ui.severity_key(None) == ui.NOT_SCORED
    assert ui.severity_label("bogus") == "Not scored"
    assert ui.severity_style("bogus") == ui.SEVERITY_STYLES[ui.NOT_SCORED]


@pytest.mark.parametrize("value,text", [(9.8, "9.8"), (10, "10.0"), (0, "0.0"), (None, "–"), ("x", "–")])
def test_format_score(value, text):
    assert ui.format_score(value) == text


@pytest.mark.parametrize("value,text,low", [(0.9993, "100%", False), (0.6, "60%", False), (0.5949, "59%", True),
                                            (0.0, "0%", True), (None, "n/a", False)])
def test_confidence_formatting_and_low_flag(value, text, low):
    assert ui.format_confidence(value) == text
    assert ui.is_low_confidence(value) is low


@pytest.mark.parametrize("n,text", [(None, "–"), (512, "512 bytes"), (1_282_439_584, "1.28 GB"), (34_500, "34.50 KB"),
                                    (5_000_000, "5.00 MB")])
def test_human_size(n, text):
    assert ui.human_size(n) == text


@pytest.mark.parametrize("raw,expected", [
    ("CVE-2026-24883", "CVE-2026-24883"), ("  cve-2026-0544 ", "CVE-2026-0544"), ("CVE–2021–44228", "CVE-2021-44228"),
    ("CVE-2026-123456", "CVE-2026-123456"), ("CVE-26-1", None), ("2026-0544", None), ("", None), (None, None),
    ("CVE-2026-0544; DROP TABLE", None),
])
def test_normalize_cve_id(raw, expected):
    assert ui.normalize_cve_id(raw) == expected


@pytest.mark.parametrize("source,label", [
    ("security-advisories@github.com", "github.com"), ("secalert_us@oracle.com", "oracle.com"),
    ("20be33e2-bf35-4d13-8fad-18bd2f3e3659", "CNA 20be33e2"), (None, "unknown source"), ("Siemens", "Siemens"),
])
def test_vendor_label(source, label):
    assert ui.vendor_label(source) == label


def test_published_note():
    assert "after the model's training data ends" in ui.published_note("2026-01-20")
    assert "within the period" in ui.published_note("2023-05-01")
    assert ui.published_note(None) is None and ui.published_note("not a date") is None


def test_snapshot_date_picks_latest_feed():
    manifest = {"feeds": {"2025": {"meta_lastModifiedDate": "2026-11-20T03:03:21-05:00"},
                          "2026": {"meta_lastModifiedDate": "2026-11-24T05:00:00-05:00"},
                          "bad": {"meta_lastModifiedDate": "garbage"}}}
    assert ui.snapshot_date(manifest) == "2026-11-24"
    assert ui.snapshot_date(None) is None and ui.snapshot_date({"feeds": {}}) is None


def test_load_id_set(tmp_path):
    f = tmp_path / "ids.txt"
    f.write_text("CVE-2026-1\nCVE-2026-2\n")
    assert ui.load_id_set(f) == {"CVE-2026-1", "CVE-2026-2"}
    assert ui.load_id_set(tmp_path / "missing.txt") == frozenset()


# ---------------------------------------------------------------- model files
def test_default_model_paths_and_env_override():
    tuned, base = ui.default_model_paths({})
    assert tuned.endswith("scoregap-1.7b-q4_k_m.gguf") and base.endswith("base-1.7b-q4_k_m.gguf")
    tuned, base = ui.default_model_paths({"SCOREGAP_TUNED_GGUF": "/x/t.gguf", "SCOREGAP_BASE_GGUF": "/x/b.gguf"})
    assert (tuned, base) == ("/x/t.gguf", "/x/b.gguf")


def test_resolve_model_path_is_relative_to_project_root(tmp_path):
    assert ui.resolve_model_path("models/a.gguf", tmp_path) == tmp_path / "models" / "a.gguf"
    assert ui.resolve_model_path("/abs/a.gguf", tmp_path) == ui.Path("/abs/a.gguf")
    assert ui.resolve_model_path("   ", tmp_path) is None


def test_model_file_info_missing_wrong_and_valid(tmp_path):
    missing = ui.model_file_info(tmp_path / "nope.gguf")
    assert not missing["exists"] and "not found" in missing["problem"]
    assert ui.model_file_info(None)["problem"]
    wrong = tmp_path / "wrong.gguf"
    wrong.write_bytes(b"PK\x03\x04 not a model")
    assert "not a GGUF" in ui.model_file_info(wrong)["problem"]
    good = tmp_path / "good.gguf"
    good.write_bytes(b"GGUF" + b"\0" * 2000)
    info = ui.model_file_info(good)
    assert info["exists"] and info["is_gguf"] and info["problem"] is None
    assert info["name"] == "good.gguf" and info["size"] == 2004 and info["size_text"] == "2.00 KB"


# ---------------------------------------------------------------- vectors, references, CWE
def test_parse_vector_safe():
    assert ui.parse_vector_safe(V_VENDOR)["score"] == 7.3
    assert ui.parse_vector_safe("CVSS:3.1/AV:N") is None
    assert ui.parse_vector_safe(None) is None


def test_differing_metrics_in_canonical_order():
    a = ui.parse_vector_safe(V_DRAFT)["metrics"]
    b = ui.parse_vector_safe(V_VENDOR)["metrics"]
    assert ui.differing_metrics(a, b) == ["C", "I", "A"]
    assert ui.differing_metrics(a, a) == []
    assert ui.differing_metrics(a, None) == []


def test_prediction_metrics():
    assert ui.prediction_metrics(make_result())["AV"] == "N"
    assert ui.prediction_metrics(make_result(ok=False)) is None
    assert ui.prediction_metrics(None) is None


def test_reference_scores_labels_and_sources():
    lookup = {"id": "CVE-2026-0544", "nist_vector": V_NIST, "cna_vector": V_VENDOR, "cna_source": "cna@vuldb.com",
              "nist_cwes": ["CWE-89"]}
    refs = ui.reference_scores(lookup)
    assert [r["label"] for r in refs] == ["NIST's score", "Vendor's score"]
    assert refs[0]["score"] == 9.8 and refs[1]["score"] == 7.3 and refs[1]["severity"] == "HIGH"
    assert "vuldb.com" in refs[1]["source"]
    assert ui.nist_metrics(lookup)["C"] == "H"


def test_reference_scores_skip_missing_and_invalid():
    assert ui.reference_scores(None) == []
    only_vendor = ui.reference_scores({"nist_vector": None, "cna_vector": V_VENDOR, "cna_source": "x@y.org"})
    assert [r["label"] for r in only_vendor] == ["Vendor's score"]
    assert ui.reference_scores({"nist_vector": "CVSS:2.0/AV:N", "cna_vector": None}) == []
    assert ui.nist_metrics({"nist_vector": None}) is None


def test_cwe_summary_flags_unknown_and_pseudo():
    assert ui.cwe_summary(None) is None
    known = ui.cwe_summary({"id": "CWE-89", "name": "SQL Injection", "known": True})
    assert known["known"] and known["note"] is None
    unknown = ui.cwe_summary({"id": "CWE-99999", "name": None, "known": False})
    assert not unknown["known"] and "check" in unknown["note"]
    pseudo = ui.cwe_summary({"id": "NVD-CWE-noinfo", "name": "Insufficient Information", "known": True})
    assert pseudo["pseudo"] and "placeholder" in pseudo["note"]


# ---------------------------------------------------------------- metric rows
def test_metric_rows_without_reference():
    rows = ui.metric_rows(make_result(confidence=0.42))
    assert [r["code"] for r in rows] == ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]
    assert rows[0]["confidence_text"] == "42%" and rows[0]["low_confidence"]
    assert not any(r["differs"] for r in rows) and rows[0]["reference_value"] is None


def test_metric_rows_with_reference_marks_differences():
    knowledge = {"C": {"values": {"L": {"label": "Low"}}}}
    ref = ui.parse_vector_safe(V_VENDOR)["metrics"]
    rows = {r["code"]: r for r in ui.metric_rows(make_result(), reference=ref, knowledge=knowledge)}
    assert rows["C"]["differs"] and rows["C"]["reference_value"] == "L" and rows["C"]["reference_label"] == "Low"
    assert not rows["AV"]["differs"] and rows["AV"]["reference_label"] == "N"  # label falls back to the letter


def test_metric_rows_confidence_none():
    rows = ui.metric_rows(make_result(confidence=None))
    assert all(r["confidence_text"] == "n/a" and not r["low_confidence"] for r in rows)


def test_low_confidence_metrics():
    res = make_result(confidence=0.95)
    res["metrics"]["AC"]["confidence"] = 0.51
    res["metrics"]["I"]["confidence"] = 0.3
    assert ui.low_confidence_metrics(res) == ["AC", "I"]


# ---------------------------------------------------------------- comparison
def test_compare_rows_and_summary_with_reference():
    base = make_result(V_VENDOR, confidence=0.7)
    tuned = make_result(V_DRAFT, confidence=0.95)
    rows = ui.compare_rows(base, tuned, reference=ui.parse_vector_safe(V_NIST)["metrics"])
    differ = [r["code"] for r in rows if r["differs"]]
    assert differ == ["C", "I", "A"]
    summary = ui.compare_summary(rows)
    assert summary == {"total": 8, "differ": 3, "has_reference": True, "base_matches_ref": 5, "tuned_matches_ref": 8}
    sentence = ui.compare_sentence(summary)
    assert "disagree on 3 of 8" in sentence and "fine-tuned matches 8 of 8" in sentence and "base matches 5 of 8" in sentence


def test_compare_without_reference_and_identical():
    res = make_result()
    rows = ui.compare_rows(res, res)
    summary = ui.compare_summary(rows)
    assert summary["differ"] == 0 and not summary["has_reference"] and summary["tuned_matches_ref"] is None
    assert ui.compare_sentence(summary) == "The two models agree on every metric."


def test_compare_rows_when_base_failed():
    rows = ui.compare_rows(make_result(ok=False), make_result())
    assert all(r["differs"] and r["base"] is None for r in rows)


def test_compare_table_html_highlights_and_marks_nist():
    base, tuned = make_result(V_VENDOR), make_result(V_DRAFT)
    rows = ui.compare_rows(base, tuned, reference=ui.parse_vector_safe(V_NIST)["metrics"])
    html = ui.compare_table_html(rows, base, tuned, reference_score="9.8 Critical", reference_cwe="CWE-89")
    assert html.count('class="sg-rowdiff"') == 3 + 1  # three metrics + the score row (CWE identical)
    assert "NIST (reference)" in html
    assert html.count('title="matches NIST"') == 5 + 8 and html.count('title="differs from NIST"') == 3
    assert "9.8 Critical" in html and no_external_urls(html)
    no_ref = ui.compare_table_html(ui.compare_rows(base, tuned), base, tuned)
    assert "NIST" not in no_ref


# ---------------------------------------------------------------- HTML helpers
def test_score_rows_keep_vector_next_to_score_and_highlight_differences():
    res = make_result(V_DRAFT)
    vendor = ui.reference_scores({"cna_vector": V_VENDOR, "cna_source": "a@b.com"})[0]
    html = ui.score_rows_html([ui.prediction_row(res, "ScoreGap draft", "Model output"),
                               ui.reference_row(vendor, compare_to=ui.prediction_metrics(res))])
    row_blocks = re.split(r'<div class="sg-row(?:"| sg-ref")>', html)[1:]
    assert len(row_blocks) == 2
    for row in row_blocks:
        assert 'class="sg-num"' in row and 'class="sg-vector">CVSS:3.1/' in row  # score and vector in one row
    assert html.count("sg-chip sg-diff") == 3  # C, I, A differ in the vendor row only
    assert "Impact subscore 5.9" in html and "Reference:" in html and "sg-sev-critical" in html
    assert no_external_urls(html)


def test_html_escapes_untrusted_text():
    evil = '<img src=x onerror=alert(1)>'
    res = make_result()
    res["metrics"]["AV"]["explanation"] = evil
    res["cwe"] = {"id": "CWE-79", "name": evil, "known": True}
    html = ui.metrics_table_html(ui.metric_rows(res)) + ui.cwe_html(res["cwe"]) + ui.disclaimer_html(evil)
    html += ui.checklist_html([(True, evil)]) + ui.offline_pill_html(True, evil)
    html += ui.score_rows_html([{"label": evil, "sublabel": evil, "score": 1, "severity": evil, "vector": evil,
                                 "metrics": None}])
    assert "<img" not in html and "&lt;img" in html


def test_metrics_table_reference_column_only_when_given():
    res = make_result()
    plain = ui.metrics_table_html(ui.metric_rows(res))
    assert "Model confidence" in plain and "NIST" not in plain and "sg-rowdiff" not in plain
    ref = ui.parse_vector_safe(V_VENDOR)["metrics"]
    with_ref = ui.metrics_table_html(ui.metric_rows(res, reference=ref), "NIST (reference)")
    assert "NIST (reference)" in with_ref and with_ref.count('class="sg-rowdiff"') == 3


def test_confidence_cell_marks_low_values():
    res = make_result(confidence=0.95)
    res["metrics"]["UI"]["confidence"] = 0.4
    html = ui.metrics_table_html(ui.metric_rows(res))
    assert html.count("sg-conf sg-low") == 1 and "40% low" in html and 'style="width:95%"' in html


def test_cwe_html_flags_unknown():
    assert "not in local catalogue" in ui.cwe_html({"id": "CWE-99999", "name": None, "known": False})
    assert "none predicted" in ui.cwe_html(None)
    assert "<code>CWE-89</code> SQL Injection" in ui.cwe_html({"id": "CWE-89", "name": "SQL Injection", "known": True})


def test_checklist_and_pill_states():
    html = ui.checklist_html([(True, "ok item"), (False, "bad item")])
    assert html.count("<li") == 2 and html.count('class="sg-bad"') == 1
    assert "sg-warn" in ui.offline_pill_html(False, "x") and "sg-warn" not in ui.offline_pill_html(True, "x")


def test_css_has_every_severity_class_and_no_remote_resources():
    css = ui.css()
    for sev in (*ui.SEVERITY_ORDER, ui.NOT_SCORED):
        assert f".sg-sev-{sev.lower().replace(' ', '-')}" in css
    assert "@import" not in css and "url(" not in css and no_external_urls(css)


def test_pretty_json():
    assert ui.pretty_json('{"a": 1}') == '{\n  "a": 1\n}'
    assert ui.pretty_json("not json") == "not json"
    assert ui.pretty_json(None) == ""


# ---------------------------------------------------------------- batch
def test_parse_batch_csv_with_and_without_id():
    rows, err = ui.parse_batch_csv(b"ID,Description\nCVE-1, first \nCVE-2,second\n")
    assert err is None and rows == [{"id": "CVE-1", "description": "first"}, {"id": "CVE-2", "description": "second"}]
    rows, err = ui.parse_batch_csv(b"description\nonly text\n\"quoted, with comma\"\n")
    assert err is None and [r["id"] for r in rows] == ["row 1", "row 2"] and rows[1]["description"] == "quoted, with comma"


def test_parse_batch_csv_bom_and_cp1252():
    rows, err = ui.parse_batch_csv("﻿id,description\nA,café overflow\n".encode("utf-8"))
    assert err is None and rows[0]["description"] == "café overflow"
    rows, err = ui.parse_batch_csv("id,description\nA,caf\xe9 \x93quoted\x94\n".encode("latin-1"))
    assert err is None and rows[0]["description"].startswith("café")


def test_parse_batch_csv_errors():
    assert "named 'description'" in ui.parse_batch_csv(b"id,text\n1,x\n")[1]
    assert "empty" in ui.parse_batch_csv(b"")[1]
    assert "no rows" in ui.parse_batch_csv(b"description\n")[1]


def test_parse_batch_csv_keeps_empty_descriptions_in_place():
    rows, err = ui.parse_batch_csv(b"id,description\na,x\nb,\nc,y\n")
    assert err is None and [r["description"] for r in rows] == ["x", "", "y"]


def test_batch_result_row_success_and_failure():
    res = make_result(confidence=0.9)
    res["metrics"]["PR"]["confidence"] = 0.55
    ok = ui.batch_result_row("CVE-1", "desc", res)
    assert ok["score"] == 9.8 and ok["severity"] == "CRITICAL" and ok["vector"] == V_DRAFT and ok["model_ok"]
    assert ok["cwe"] == "CWE-89" and ok["min_confidence"] == 0.55 and ok["low_confidence_metrics"] == "PR"
    bad = ui.batch_result_row("CVE-2", "", {"ok": False, "errors": ["empty description"]})
    assert bad["severity"] == ui.NOT_SCORED and bad["score"] is None and not bad["model_ok"]
    assert bad["errors"] == "empty description" and bad["min_confidence"] is None
    assert ui.batch_result_row("x", "y", None)["severity"] == ui.NOT_SCORED


def test_batch_reference_columns_and_summary():
    row = ui.batch_result_row("CVE-2026-1", "d", make_result())  # V_DRAFT, 9.8 CRITICAL
    exact = ui.batch_reference(row, {"nist_vector": V_DRAFT, "cna_vector": V_VENDOR})
    assert exact["vs_nist"] == "exact match" and exact["nist_score"] == 9.8 and exact["nist_severity"] == "CRITICAL"
    assert exact["vendor_score"] == 7.3
    differs = ui.batch_reference(row, {"nist_vector": V_VENDOR})
    assert differs["vs_nist"] == "differs" and differs["vendor_score"] is None
    unscored = ui.batch_reference(row, {"nist_vector": None, "cna_vector": V_VENDOR})
    assert unscored["nist_severity"] == ui.NOT_SCORED and unscored["nist_score"] is None and unscored["vs_nist"] == ""
    missing = ui.batch_reference(row, None)
    assert missing["nist_severity"] == "" and set(missing) == set(ui.REFERENCE_COLUMNS)
    failed = ui.batch_reference(ui.batch_result_row("x", "", None), {"nist_vector": V_DRAFT})
    assert failed["vs_nist"] == ""

    assert ui.batch_reference_summary([{**row, **missing}]) is None
    none_scored = ui.batch_reference_summary([{**row, **unscored}] * 3)
    assert none_scored.startswith("NIST has not scored any of the 3 CVEs")
    mixed = ui.batch_reference_summary([{**row, **exact}, {**row, **differs}, {**row, **unscored}, {**row, **missing}])
    assert "NIST has scored 2 of the 3 CVEs" in mixed and "exactly on 1 and its severity on 1" in mixed
    assert "The other 1 have no NIST score" in mixed


def test_severity_counts_order_and_unknowns():
    rows = [{"severity": "HIGH"}, {"severity": "HIGH"}, {"severity": "LOW"}, {"severity": None}, {"severity": "odd"}]
    counts = ui.severity_counts(rows)
    assert list(counts) == ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE", ui.NOT_SCORED]
    assert counts["HIGH"] == 2 and counts["LOW"] == 1 and counts[ui.NOT_SCORED] == 2 and counts["CRITICAL"] == 0
    html = ui.severity_counts_html(counts)
    assert "Not scored" in html and "sg-sev-high" in html
    assert "Not scored" not in ui.severity_counts_html(ui.severity_counts([{"severity": "LOW"}]))


def test_batch_to_csv_round_trip_and_formula_guard():
    rows = [ui.batch_result_row("=HYPERLINK(1)", "@evil", make_result()),
            ui.batch_result_row("CVE-2", "plain, with comma", make_result(V_VENDOR))]
    data = ui.batch_to_csv(rows)
    assert data.startswith("﻿".encode("utf-8"))
    back = list(csv.DictReader(io.StringIO(data.decode("utf-8-sig"))))
    assert back[0]["id"] == "'=HYPERLINK(1)" and back[0]["description"] == "'@evil"
    assert back[0]["vector"] == V_DRAFT and back[1]["score"] == "7.3" and back[1]["description"] == "plain, with comma"
    assert list(back[0]) == list(rows[0])
    header_only = ui.batch_to_csv([]).decode("utf-8-sig")
    assert header_only.startswith("id,score,severity,vector")


def test_sample_csv_is_valid_batch_input():
    data = ui.sample_csv([{"id": "CVE-1", "description": "a, b"}, {"id": "CVE-2", "description": "c"}])
    rows, err = ui.parse_batch_csv(data)
    assert err is None and rows == [{"id": "CVE-1", "description": "a, b"}, {"id": "CVE-2", "description": "c"}]


# ---------------------------------------------------------------- engine errors and registry
def test_engine_error_messages():
    missing_bin = FileNotFoundError(2, "No such file", "llama-server")
    assert "brew install llama.cpp" in ui.engine_error_message(missing_bin, "m.gguf")
    assert "did not become ready" in ui.engine_error_message(TimeoutError(), "m.gguf")
    assert "stopped while loading" in ui.engine_error_message(RuntimeError("llama-server exited early (code 1)"), "m")
    assert "did not answer" in ui.engine_error_message(ConnectionRefusedError("refused"), "m.gguf")
    assert ui.engine_error_message(ValueError("boom"), "m") == "ValueError: boom"


class FakeProc:
    def __init__(self):
        self.code = None

    def poll(self):
        return self.code


class FakeEngine:
    def __init__(self, path, fail=False):
        self.path, self.fail, self.entered, self.exited = path, fail, 0, 0
        self.server = type("S", (), {"proc": None})()

    def __enter__(self):
        if self.fail:
            raise RuntimeError("llama-server exited early (code 1)")
        self.entered += 1
        self.server.proc = FakeProc()
        return self

    def __exit__(self, *exc):
        self.exited += 1
        self.server.proc = None


def make_pool(fail_paths=()):
    made = []

    def factory(path, **settings):
        engine = FakeEngine(path, fail=path in fail_paths)
        engine.settings = settings
        made.append(engine)
        return engine
    return ui.EnginePool(factory), made


def test_pool_reuses_engine_and_stops_unselected(tmp_path):
    a, b = tmp_path / "a.gguf", tmp_path / "b.gguf"
    a.write_bytes(b"GGUF1")
    b.write_bytes(b"GGUF2")
    pool, made = make_pool()
    assert pool.peek(a) is None
    e1 = pool.get(a, parallel=1, ctx=4096)
    assert e1.settings == {"parallel": 1, "ctx": 4096}
    assert pool.get(str(a)) is e1 and pool.peek(a) is e1 and len(made) == 1 and e1.entered == 1
    e2 = pool.get(b)
    assert len(pool.running()) == 2
    pool.keep_only([b])
    assert e1.exited == 1 and pool.peek(a) is None and pool.peek(b) is e2
    pool.release_all()
    assert e2.exited == 1 and pool.running() == []


def test_pool_restarts_dead_or_changed_engine(tmp_path):
    a = tmp_path / "a.gguf"
    a.write_bytes(b"GGUF1")
    pool, made = make_pool()
    e1 = pool.get(a)
    e1.server.proc.code = 1  # server crashed
    assert pool.peek(a) is None
    e2 = pool.get(a)
    assert e2 is not e1 and e1.exited == 1
    a.write_bytes(b"GGUF-new-weights")  # file replaced (e.g. a new training run)
    assert pool.peek(a) is None  # never hand out an engine serving the old weights
    e3 = pool.get(a)
    assert e3 is not e2 and e2.exited == 1 and len(made) == 3


def test_pool_records_start_failures(tmp_path):
    a = tmp_path / "a.gguf"
    a.write_bytes(b"GGUF1")
    pool, _ = make_pool(fail_paths={str(a.resolve())})
    with pytest.raises(RuntimeError):
        pool.get(a)
    assert "exited early" in pool.failed(a) and pool.peek(a) is None and pool.running() == []
    a.write_bytes(b"GGUF-fixed")  # a different file version clears the remembered failure
    assert pool.failed(a) is None


def test_examples_are_valid_cve_ids():
    assert ui.EXAMPLES and all(ui.normalize_cve_id(cve) == cve for cve, _ in ui.EXAMPLES)
