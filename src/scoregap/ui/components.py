"""Formatting and rendering helpers for the ScoreGap Streamlit app.

Everything here is plain Python (no Streamlit import), so it can be unit-tested
without a browser or a model. Functions that return HTML escape every value they
interpolate and never reference an external URL: the app must work offline.
"""

from __future__ import annotations

import csv
import io
import json
import re
import threading
from collections.abc import Callable, Iterable, Mapping
from datetime import date
from html import escape
from pathlib import Path

from scoregap.inference.cvss_calculator import METRICS, score_vector

# ---------------------------------------------------------------- constants
SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE")
NOT_SCORED = "NOT SCORED"

# Domain-standard severity colours (dark red > orange-red > amber > green > grey).
# Every pair passes WCAG AA contrast for the text sizes used.
SEVERITY_STYLES = {
    "CRITICAL": {"bg": "#7A1022", "fg": "#FFFFFF", "soft": "#F8E4E7"},
    "HIGH": {"bg": "#B93A0E", "fg": "#FFFFFF", "soft": "#FBE9E1"},
    "MEDIUM": {"bg": "#D99A00", "fg": "#1B1B1B", "soft": "#FDF3D9"},
    "LOW": {"bg": "#2F7350", "fg": "#FFFFFF", "soft": "#E3F1E8"},
    "NONE": {"bg": "#5F6B76", "fg": "#FFFFFF", "soft": "#ECEFF2"},
    NOT_SCORED: {"bg": "#D5DDE3", "fg": "#1B2733", "soft": "#F2F5F7"},
}

LOW_CONFIDENCE = 0.6  # below this, a metric is flagged for a closer human look
TRAINING_CUTOFF = "2024-12-31"  # last publication date in the training split (DECISIONS D-02)

CONFIDENCE_NOTE = (
    "Model confidence is the model's own probability for the value it chose, among the values "
    "that metric allows. It is not a guarantee: how well these probabilities match real accuracy "
    "(calibration) is reported in the evaluation. Values below {:.0%} are marked for a closer look."
).format(LOW_CONFIDENCE)

REFERENCE_NOTE = ("Reference data from the local NVD snapshot, not model output. "
                  "Highlighted metrics differ from ScoreGap's draft.")

# Demo examples, all published in 2026 (after the training data ends).
EXAMPLES = (
    ("CVE-2026-10999", "Google Chrome info disclosure: NIST 6.5 vs base model 8.2"),
    ("CVE-2026-22278", "Dell PowerScale login: NIST 9.8 vs vendor 8.1"),
    ("CVE-2026-21433", "Emlog SSRF: no NIST score, only the vendor's"),
    ("CVE-2026-21922", "Oracle: the vendor's vector is inside the text"),
)

_CVE_RE = re.compile(r"^CVE-(\d{4})-(\d{4,})$")
_GGUF_MAGIC = b"GGUF"
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


# ---------------------------------------------------------------- small formatters
def severity_key(severity: str | None) -> str:
    sev = (severity or "").strip().upper()
    return sev if sev in SEVERITY_STYLES else NOT_SCORED


def severity_style(severity: str | None) -> dict:
    """Background, text and soft-tint colours for a severity (unknown -> neutral)."""
    return SEVERITY_STYLES[severity_key(severity)]


def severity_label(severity: str | None) -> str:
    """'CRITICAL' -> 'Critical'; unknown -> 'Not scored'."""
    return severity_key(severity).capitalize()


def format_score(score) -> str:
    try:
        return f"{float(score):.1f}"
    except (TypeError, ValueError):
        return "–"


def format_confidence(confidence: float | None) -> str:
    if confidence is None:
        return "n/a"
    return f"{100 * confidence:.0f}%"


def is_low_confidence(confidence: float | None) -> bool:
    return confidence is not None and confidence < LOW_CONFIDENCE


def human_size(num_bytes: int | None) -> str:
    if num_bytes is None:
        return "–"
    size = float(num_bytes)
    for unit in ("bytes", "KB", "MB", "GB"):
        if size < 1000 or unit == "GB":
            return f"{int(size)} bytes" if unit == "bytes" else f"{size:.2f} {unit}"
        size /= 1000
    return f"{size:.2f} GB"  # pragma: no cover


def normalize_cve_id(text: str | None) -> str | None:
    """'  cve-2026-1234 ' -> 'CVE-2026-1234'; anything that is not a CVE id -> None."""
    if not text:
        return None
    candidate = text.strip().upper().replace("–", "-").replace("—", "-")
    return candidate if _CVE_RE.match(candidate) else None


def vendor_label(source: str | None) -> str:
    """Readable name for a CNA source: an e-mail becomes its domain, a UUID is shortened."""
    if not source:
        return "unknown source"
    source = source.strip()
    if "@" in source:
        return source.rsplit("@", 1)[1]
    if re.fullmatch(r"[0-9a-fA-F-]{32,36}", source):
        return f"CNA {source[:8]}"
    return source


def published_note(published: str | None, cutoff: str = TRAINING_CUTOFF) -> str | None:
    """Plain-language note on whether a CVE was published after the training data ends."""
    if not published:
        return None
    try:
        when, end = date.fromisoformat(published[:10]), date.fromisoformat(cutoff)
    except ValueError:
        return None
    if when > end:
        return f"Published {when.isoformat()}, after the model's training data ends ({end.isoformat()})."
    return f"Published {when.isoformat()}, within the period the model's training data covers."


def snapshot_date(manifest: Mapping | None) -> str | None:
    """Latest feed modification date (YYYY-MM-DD) in data/raw/manifest.json, if any."""
    if not manifest:
        return None
    dates = [str(f.get("meta_lastModifiedDate", ""))[:10] for f in (manifest.get("feeds") or {}).values()]
    dates = [d for d in dates if re.fullmatch(r"\d{4}-\d{2}-\d{2}", d)]
    return max(dates) if dates else None


def load_id_set(path: str | Path) -> frozenset[str]:
    """A whitespace-separated id file (e.g. the frozen test ids); empty if missing."""
    p = Path(path)
    return frozenset(p.read_text().split()) if p.exists() else frozenset()


# ---------------------------------------------------------------- model files
def default_model_paths(env: Mapping[str, str] | None = None) -> tuple[str, str]:
    """(fine-tuned, base) GGUF paths; env vars SCOREGAP_TUNED_GGUF / SCOREGAP_BASE_GGUF win."""
    import os
    env = os.environ if env is None else env
    return (env.get("SCOREGAP_TUNED_GGUF") or "models/gguf/scoregap-1.7b-q4_k_m.gguf",
            env.get("SCOREGAP_BASE_GGUF") or "models/gguf/base-1.7b-q4_k_m.gguf")


def resolve_model_path(text: str | None, root: str | Path) -> Path | None:
    """Relative paths are taken from the project root (not the shell's working directory)."""
    if not text or not text.strip():
        return None
    p = Path(text.strip()).expanduser()
    return p if p.is_absolute() else Path(root) / p


def model_file_info(path: str | Path | None) -> dict:
    """Existence, size and a GGUF magic-number check, with a ready-to-show problem message."""
    info = {"path": str(path) if path else "", "name": Path(path).name if path else "", "exists": False,
            "size": None, "size_text": "–", "is_gguf": False, "problem": None}
    if not path:
        info["problem"] = "No model file set."
        return info
    p = Path(path)
    if not p.is_file():
        info["problem"] = f"File not found: {p}"
        return info
    info.update(exists=True, size=p.stat().st_size, size_text=human_size(p.stat().st_size))
    try:
        with open(p, "rb") as fh:
            info["is_gguf"] = fh.read(4) == _GGUF_MAGIC
    except OSError as exc:
        info["problem"] = f"Cannot read {p.name}: {exc}"
        return info
    if not info["is_gguf"]:
        info["problem"] = f"{p.name} is not a GGUF model file."
    return info


# ---------------------------------------------------------------- vectors and references
def parse_vector_safe(vector: str | None) -> dict | None:
    """score_vector() for reference data; None instead of an exception for bad input."""
    if not vector:
        return None
    try:
        return score_vector(vector)
    except ValueError:
        return None


def differing_metrics(a: Mapping[str, str] | None, b: Mapping[str, str] | None) -> list[str]:
    """Metric codes (canonical order) whose values differ; empty if either side is missing."""
    if not a or not b:
        return []
    return [m for m in METRICS if a.get(m) != b.get(m)]


def prediction_metrics(res: Mapping | None) -> dict[str, str] | None:
    """{'AV': 'N', ...} from an engine result, or None if it has no valid vector."""
    if not res or not res.get("ok") or not res.get("metrics"):
        return None
    return {m: res["metrics"][m]["value"] for m in METRICS if m in res["metrics"]}


def reference_scores(lookup: Mapping | None) -> list[dict]:
    """NIST and vendor (CNA) reference rows for a looked-up CVE, skipping missing/invalid vectors."""
    if not lookup:
        return []
    rows = []
    for key, label, source in (("nist_vector", "NIST's score", "NIST NVD analysts"),
                               ("cna_vector", "Vendor's score",
                                f"{vendor_label(lookup.get('cna_source'))} (the CVE's issuing authority)")):
        scored = parse_vector_safe(lookup.get(key))
        if scored:
            rows.append({"label": label, "source": source, "vector": scored["vector"], "score": scored["score"],
                         "severity": scored["severity"], "metrics": scored["metrics"]})
    return rows


def nist_metrics(lookup: Mapping | None) -> dict[str, str] | None:
    scored = parse_vector_safe((lookup or {}).get("nist_vector"))
    return scored["metrics"] if scored else None


def cwe_summary(cwe: Mapping | None) -> dict | None:
    """Display data for the predicted CWE, flagging ids missing from the local catalogue."""
    if not cwe or not cwe.get("id"):
        return None
    cwe_id = str(cwe["id"])
    pseudo = cwe_id.startswith("NVD-CWE-")
    known = bool(cwe.get("known"))
    name = cwe.get("name") or ""
    if not known:
        note = "Not in the local CWE catalogue; check this weakness id by hand."
    elif pseudo:
        note = "An NVD placeholder used when no specific CWE fits, not a MITRE weakness."
    else:
        note = None
    return {"id": cwe_id, "name": name, "known": known, "pseudo": pseudo, "note": note}


# ---------------------------------------------------------------- metric rows (single result)
def metric_rows(res: Mapping, reference: Mapping[str, str] | None = None,
                knowledge: Mapping | None = None) -> list[dict]:
    """One row per CVSS metric for the result table.

    `reference` (e.g. NIST's metrics) adds a reference value and a `differs` flag; `knowledge`
    (cvss_metrics.json) supplies the label for the reference value.
    """
    rows = []
    for m in METRICS:
        info = (res.get("metrics") or {}).get(m)
        if not info:
            continue
        conf = info.get("confidence")
        row = {"code": m, "name": info.get("name", m), "value": info.get("value"), "label": info.get("label", ""),
               "explanation": info.get("explanation", ""), "confidence": conf,
               "confidence_text": format_confidence(conf), "low_confidence": is_low_confidence(conf),
               "reference_value": None, "reference_label": None, "differs": False}
        if reference and m in reference:
            ref = reference[m]
            row["reference_value"] = ref
            row["reference_label"] = (((knowledge or {}).get(m) or {}).get("values", {}).get(ref, {})
                                      .get("label", ref))
            row["differs"] = ref != info.get("value")
        rows.append(row)
    return rows


def low_confidence_metrics(res: Mapping) -> list[str]:
    return [m for m in METRICS if is_low_confidence(((res.get("metrics") or {}).get(m) or {}).get("confidence"))]


# ---------------------------------------------------------------- comparison (base vs fine-tuned)
def compare_rows(base: Mapping, tuned: Mapping, reference: Mapping[str, str] | None = None) -> list[dict]:
    """Per-metric side-by-side rows. `differs` = the two models disagree; *_matches_ref vs NIST."""
    bm, tm = prediction_metrics(base) or {}, prediction_metrics(tuned) or {}
    rows = []
    for m in METRICS:
        b, t = bm.get(m), tm.get(m)
        info = ((tuned.get("metrics") or {}).get(m) or (base.get("metrics") or {}).get(m) or {})
        row = {"code": m, "name": info.get("name", m), "base": b, "tuned": t,
               "base_label": ((base.get("metrics") or {}).get(m) or {}).get("label"),
               "tuned_label": ((tuned.get("metrics") or {}).get(m) or {}).get("label"),
               "base_confidence": ((base.get("metrics") or {}).get(m) or {}).get("confidence"),
               "tuned_confidence": ((tuned.get("metrics") or {}).get(m) or {}).get("confidence"),
               "differs": b != t, "reference": None, "base_matches_ref": None, "tuned_matches_ref": None}
        if reference:
            row["reference"] = reference.get(m)
            row["base_matches_ref"] = b is not None and b == reference.get(m)
            row["tuned_matches_ref"] = t is not None and t == reference.get(m)
        rows.append(row)
    return rows


def compare_summary(rows: list[dict]) -> dict:
    has_ref = any(r["reference"] is not None for r in rows)
    out = {"total": len(rows), "differ": sum(r["differs"] for r in rows), "has_reference": has_ref,
           "base_matches_ref": None, "tuned_matches_ref": None}
    if has_ref:
        out["base_matches_ref"] = sum(bool(r["base_matches_ref"]) for r in rows)
        out["tuned_matches_ref"] = sum(bool(r["tuned_matches_ref"]) for r in rows)
    return out


def compare_sentence(summary: Mapping) -> str:
    n, d = summary["total"], summary["differ"]
    text = ("The two models agree on every metric." if d == 0
            else f"The two models disagree on {d} of {n} metrics (highlighted).")
    if summary.get("has_reference"):
        text += (f" Against NIST's score: fine-tuned matches {summary['tuned_matches_ref']} of {n}, "
                 f"base matches {summary['base_matches_ref']} of {n}.")
    return text


# ---------------------------------------------------------------- batch
def parse_batch_csv(data: bytes) -> tuple[list[dict], str | None]:
    """Rows [{'id', 'description'}] from an uploaded CSV, or ([], error message).

    Column names are matched case-insensitively; `id` is optional (row numbers are used).
    Rows with an empty description are kept so the output lines up with the input.
    """
    if not data:
        return [], "The file is empty."
    text = None
    for encoding in ("utf-8-sig", "cp1252", "latin-1"):
        try:
            text = data.decode(encoding)
            break
        except UnicodeDecodeError:
            continue
    try:
        reader = csv.DictReader(io.StringIO(text, newline=""))
        fields = reader.fieldnames or []
    except csv.Error as exc:
        return [], f"Could not read the CSV: {exc}"
    lookup = {str(f).strip().lower(): f for f in fields if f is not None}
    if "description" not in lookup:
        shown = ", ".join(str(f) for f in fields[:8]) or "none"
        return [], f"The CSV needs a column named 'description' (found: {shown})."
    desc_col, id_col = lookup["description"], lookup.get("id")
    rows = []
    try:
        for i, rec in enumerate(reader, start=1):
            rid = (rec.get(id_col) or "").strip() if id_col else ""
            rows.append({"id": rid or f"row {i}", "description": (rec.get(desc_col) or "").strip()})
    except csv.Error as exc:
        return [], f"Could not read the CSV: {exc}"
    if not rows:
        return [], "The CSV has a header but no rows."
    return rows, None


def batch_result_row(row_id: str, description: str, res: Mapping | None) -> dict:
    """Flatten one engine result into an export-friendly row."""
    res = res or {}
    ok = bool(res.get("ok"))
    cwe = res.get("cwe") or {}
    confs = {m: ((res.get("metrics") or {}).get(m) or {}).get("confidence") for m in METRICS}
    known = [c for c in confs.values() if c is not None]
    return {
        "id": row_id,
        "score": res.get("score") if ok else None,
        "severity": res.get("severity") if ok else NOT_SCORED,
        "vector": res.get("vector", "") if ok else "",
        "cwe": cwe.get("id", ""),
        "cwe_name": cwe.get("name") or "",
        "min_confidence": round(min(known), 4) if known else None,
        "low_confidence_metrics": " ".join(m for m, c in confs.items() if is_low_confidence(c)),
        "cvss_text_removed": bool((res.get("input") or {}).get("cvss_text_removed")),
        "model_ok": ok,
        "errors": "; ".join(res.get("errors") or []),
        "seconds": res.get("seconds"),
        "description": description,
    }


REFERENCE_COLUMNS = ("nist_score", "nist_severity", "vs_nist", "vendor_score", "vendor_severity")


def batch_reference(row: Mapping, lookup: Mapping | None) -> dict:
    """NIST and vendor reference columns for a batch row whose id was found in the local snapshot.

    nist_severity is NOT_SCORED when the CVE is in the snapshot but NIST has not scored it, and
    empty when the id was not found (or the row has no CVE id), so the two cases stay distinct.
    """
    out = {"nist_score": None, "nist_severity": "", "vs_nist": "", "vendor_score": None, "vendor_severity": ""}
    if not lookup:
        return out
    vendor = parse_vector_safe(lookup.get("cna_vector"))
    if vendor:
        out.update(vendor_score=vendor["score"], vendor_severity=vendor["severity"])
    nist = parse_vector_safe(lookup.get("nist_vector"))
    if not nist:
        out["nist_severity"] = NOT_SCORED
        return out
    out.update(nist_score=nist["score"], nist_severity=nist["severity"])
    if row.get("model_ok"):
        if row.get("vector") == nist["vector"]:
            out["vs_nist"] = "exact match"
        elif severity_key(row.get("severity")) == severity_key(nist["severity"]):
            out["vs_nist"] = "same severity"
        else:
            out["vs_nist"] = "differs"
    return out


def batch_reference_summary(rows: Iterable[Mapping]) -> str | None:
    """One sentence on how a batch compares with NIST, or None when no row was found in the snapshot."""
    found = [r for r in rows if r.get("nist_severity")]
    if not found:
        return None
    scored = [r for r in found if r.get("nist_score") is not None]
    unscored = len(found) - len(scored)
    if not scored:
        return (f"NIST has not scored any of the {len(found)} CVEs found in the local snapshot. "
                "These are the vulnerabilities ScoreGap is for; review the \"check first\" metrics before use.")
    exact = sum(r.get("vs_nist") == "exact match" for r in scored)
    same = sum(r.get("vs_nist") in ("exact match", "same severity") for r in scored)
    text = (f"NIST has scored {len(scored)} of the {len(found)} CVEs found in the local snapshot. On those, "
            f"ScoreGap matches NIST's vector exactly on {exact} and its severity on {same}.")
    if unscored:
        text += f" The other {unscored} have no NIST score."
    return text


def severity_counts(rows: Iterable[Mapping]) -> dict[str, int]:
    """Counts in fixed order CRITICAL..NONE, then NOT SCORED."""
    counts = {s: 0 for s in (*SEVERITY_ORDER, NOT_SCORED)}
    for r in rows:
        counts[severity_key(r.get("severity"))] += 1
    return counts


def _csv_safe(value):
    """Neutralise spreadsheet formula injection in free-text cells."""
    if isinstance(value, str) and value.startswith(_FORMULA_PREFIXES):
        return "'" + value
    return value


def batch_to_csv(rows: list[Mapping]) -> bytes:
    """UTF-8 CSV (with BOM, so spreadsheet apps detect the encoding) of batch result rows."""
    columns = list(rows[0].keys()) if rows else list(batch_result_row("", "", None).keys())
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=columns, extrasaction="ignore")
    writer.writeheader()
    for r in rows:
        writer.writerow({k: _csv_safe(r.get(k)) if k in ("id", "description", "cwe_name", "errors") else r.get(k)
                         for k in columns})
    return ("﻿" + buf.getvalue()).encode("utf-8")


def sample_csv(records: Iterable[Mapping]) -> bytes:
    """A small id,description CSV (e.g. from the example CVEs) for trying batch scoring."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["id", "description"])
    for r in records:
        writer.writerow([r["id"], r["description"]])
    return buf.getvalue().encode("utf-8")


# ---------------------------------------------------------------- HTML (escaped, no external URLs)
def css() -> str:
    """The app's only stylesheet. Uses fonts bundled with Streamlit; no remote resources."""
    sev = "\n".join(
        f".sg-sev-{k.lower().replace(' ', '-')} {{ background:{v['bg']}; color:{v['fg']}; }}"
        f" .sg-soft-{k.lower().replace(' ', '-')} {{ background:{v['soft']}; }}"
        for k, v in SEVERITY_STYLES.items())
    return """<style>
.block-container { padding-top: 2.2rem; max-width: 1240px; }
.sg-lede { color:#41505D; font-size:1.05rem; line-height:1.5; max-width:78ch; margin:-.4rem 0 .5rem 0; }
.sg-offline { display:inline-flex; align-items:center; gap:.45rem; border:1px solid #BFD8CB; background:#EEF6F1;
  color:#1E4D35; border-radius:999px; padding:.18rem .75rem; font-size:.86rem; }
.sg-offline.sg-warn { border-color:#E7C27A; background:#FDF6E7; color:#6A4A00; }
.sg-dot { width:.5rem; height:.5rem; border-radius:50%; background:#2F7350; display:inline-block; }
.sg-warn .sg-dot { background:#C77700; }
.sg-result { display:flex; gap:1.1rem; align-items:stretch; margin:.2rem 0 .4rem 0; }
.sg-score { min-width:8.2rem; border-radius:10px; padding:.65rem 1rem; display:flex; flex-direction:column;
  justify-content:center; }
.sg-score .sg-num { font-size:2.7rem; font-weight:700; line-height:1; letter-spacing:-.01em; }
.sg-score .sg-sevname { font-size:1rem; font-weight:600; margin-top:.25rem; }
.sg-score.sg-small { min-width:5.2rem; padding:.35rem .6rem; border-radius:8px; }
.sg-score.sg-small .sg-num { font-size:1.45rem; }
.sg-score.sg-small .sg-sevname { font-size:.8rem; margin-top:.1rem; }
.sg-vecbox { display:flex; flex-direction:column; justify-content:center; gap:.4rem; min-width:0; }
.sg-vector { font-family:"Source Code Pro", ui-monospace, Menlo, monospace; font-size:1.08rem; color:#1B2733;
  overflow-wrap:anywhere; user-select:all; }
.sg-chips { display:flex; flex-wrap:wrap; gap:.3rem; }
.sg-chip { font-family:"Source Code Pro", ui-monospace, Menlo, monospace; font-size:.84rem; border:1px solid #D5DDE3;
  background:#F7F9FA; border-radius:6px; padding:.06rem .42rem; color:#1B2733; }
.sg-chip.sg-diff { background:#FFEFC9; border-color:#D99A00; font-weight:600; }
.sg-subs { color:#55636F; font-size:.88rem; }
.sg-note { color:#55636F; font-size:.86rem; line-height:1.45; max-width:95ch; }
.sg-disclaimer { border-left:3px solid #1D4E6B; background:#F2F5F7; padding:.45rem .8rem; color:#2B3A47;
  font-size:.9rem; border-radius:0 6px 6px 0; margin:.5rem 0 .6rem 0; }
.sg-cwe { font-size:1rem; margin:.2rem 0; }
.sg-cwe code { font-size:.92rem; }
.sg-flag { display:inline-block; font-size:.78rem; border-radius:999px; padding:.02rem .5rem; margin-left:.4rem;
  background:#FDF3D9; color:#6A4A00; border:1px solid #E7C27A; vertical-align:middle; }
table.sg-table { width:100%; border-collapse:collapse; font-size:.92rem; margin:.25rem 0 .4rem 0; }
table.sg-table th { text-align:left; font-weight:600; color:#41505D; border:none; border-bottom:1px solid #CBD5DC;
  padding:.4rem .55rem; background:transparent; }
table.sg-table td { border:none; border-bottom:1px solid #E6EBEF; padding:.5rem .55rem; vertical-align:top; }
table.sg-table tr.sg-rowdiff td { background:#FFF8E6; }
table.sg-table td.sg-code { font-family:"Source Code Pro", ui-monospace, Menlo, monospace; white-space:nowrap; }
table.sg-table .sg-mname { font-weight:600; white-space:nowrap; }
table.sg-table .sg-expl { color:#41505D; }
.sg-conf { display:flex; align-items:center; gap:.45rem; white-space:nowrap; }
.sg-bar { width:56px; height:6px; background:#E3E8EC; border-radius:3px; overflow:hidden; }
.sg-bar > span { display:block; height:100%; background:#1D4E6B; }
.sg-conf.sg-low .sg-bar > span { background:#C77700; }
.sg-conf.sg-low { color:#6A4A00; font-weight:600; }
.sg-match { color:#2F7350; font-weight:600; font-family:inherit; }
.sg-miss { color:#9A2C0A; font-weight:600; font-family:inherit; }
table.sg-table td.sg-code .sg-match, table.sg-table td.sg-code .sg-miss { font-family:"Source Sans", sans-serif; }
.sg-rows { margin:.2rem 0 .3rem 0; }
.sg-row { display:grid; grid-template-columns:11.5rem auto minmax(0, 1fr); gap:1rem; align-items:center;
  padding:.6rem 0; border-bottom:1px solid #E6EBEF; }
.sg-row:last-child { border-bottom:none; }
.sg-row.sg-ref { background:linear-gradient(90deg, #F5F7F9, #F5F7F9 11.5rem, transparent 11.5rem); }
.sg-row .sg-rl { font-weight:600; color:#1B2733; padding-left:.5rem; }
.sg-row .sg-rs { color:#55636F; font-size:.82rem; padding-left:.5rem; line-height:1.35; }
.sg-row .sg-result { margin:0; }
.sg-check { list-style:none; padding:0; margin:.2rem 0; font-size:.88rem; }
.sg-check li { margin:.25rem 0; padding-left:1.3rem; position:relative; color:#2B3A47; line-height:1.4; }
.sg-check li::before { content:"✓"; position:absolute; left:0; color:#2F7350; font-weight:700; }
.sg-check li.sg-bad::before { content:"!"; color:#B93A0E; left:.25rem; }
.sg-counts { display:flex; flex-wrap:wrap; gap:.5rem; margin:.3rem 0 .6rem 0; }
.sg-count { border-radius:8px; padding:.35rem .8rem; min-width:6.5rem; }
.sg-count .sg-n { font-size:1.5rem; font-weight:700; line-height:1.1; }
.sg-count .sg-l { font-size:.82rem; }
""" + sev + "\n</style>"


def _sev_class(severity: str | None) -> str:
    return "sg-sev-" + severity_key(severity).lower().replace(" ", "-")


def score_badge_html(score, severity: str | None, small: bool = False) -> str:
    return (f'<div class="sg-score {_sev_class(severity)}{" sg-small" if small else ""}">'
            f'<div class="sg-num">{escape(format_score(score))}</div>'
            f'<div class="sg-sevname">{escape(severity_label(severity))}</div></div>')


def vector_chips_html(metrics: Mapping[str, str] | None, compare_to: Mapping[str, str] | None = None) -> str:
    """Eight 'AV:N' chips; chips that differ from `compare_to` are highlighted."""
    if not metrics:
        return ""
    diff = set(differing_metrics(metrics, compare_to)) if compare_to else set()
    chips = "".join(
        (f'<span class="sg-chip sg-diff" title="differs">' if m in diff else '<span class="sg-chip">')
        + f'{escape(m)}:{escape(str(metrics.get(m, "?")))}</span>' for m in METRICS)
    return f'<div class="sg-chips">{chips}</div>'


def result_header_html(res: Mapping, compare_to: Mapping[str, str] | None = None, small: bool = False) -> str:
    """Score badge with the full vector string right beside it (CVSS terms of use), chips, subscores."""
    if not res.get("ok"):
        return ""
    subs = (f'<div class="sg-subs">Impact subscore {escape(format_score(res.get("impact")))}, '
            f'exploitability subscore {escape(format_score(res.get("exploitability")))}</div>') if not small else ""
    return (f'<div class="sg-result">{score_badge_html(res.get("score"), res.get("severity"), small)}'
            f'<div class="sg-vecbox"><div class="sg-vector">{escape(res.get("vector", ""))}</div>'
            f'{vector_chips_html(prediction_metrics(res), compare_to)}{subs}</div></div>')


def reference_header_html(ref: Mapping, compare_to: Mapping[str, str] | None = None) -> str:
    """Same layout as a prediction, for a reference vector (NIST / vendor)."""
    return (f'<div class="sg-result">{score_badge_html(ref.get("score"), ref.get("severity"), small=True)}'
            f'<div class="sg-vecbox"><div class="sg-vector">{escape(ref.get("vector", ""))}</div>'
            f'{vector_chips_html(ref.get("metrics"), compare_to)}</div></div>')


def disclaimer_html(text: str) -> str:
    return f'<div class="sg-disclaimer">{escape(text)}</div>'


def cwe_html(cwe: Mapping | None) -> str:
    summary = cwe_summary(cwe)
    if not summary:
        return '<div class="sg-cwe">Weakness (CWE): <span class="sg-note">none predicted</span></div>'
    flag = '<span class="sg-flag">not in local catalogue</span>' if not summary["known"] else ""
    name = f" {escape(summary['name'])}" if summary["name"] else ""
    note = f'<div class="sg-note">{escape(summary["note"])}</div>' if summary["note"] else ""
    return f'<div class="sg-cwe">Weakness: <code>{escape(summary["id"])}</code>{name}{flag}</div>{note}'


def _confidence_cell(conf: float | None) -> str:
    if conf is None:
        return '<span class="sg-note">n/a</span>'
    width = max(0, min(100, round(100 * conf)))
    low = " sg-low" if is_low_confidence(conf) else ""
    return (f'<div class="sg-conf{low}"><div class="sg-bar"><span style="width:{width}%"></span></div>'
            f'{escape(format_confidence(conf))}{" low" if low else ""}</div>')


def metrics_table_html(rows: list[dict], reference_name: str | None = None) -> str:
    ref = reference_name is not None and any(r["reference_value"] for r in rows)
    head = ("<tr><th>Metric</th><th>Draft</th><th>What it means</th><th>Model confidence</th>"
            + (f"<th>{escape(reference_name)}</th>" if ref else "") + "</tr>")
    body = []
    for r in rows:
        cls = ' class="sg-rowdiff"' if ref and r["differs"] else ""
        ref_cell = ""
        if ref:
            mark = ('<span class="sg-miss">differs</span>' if r["differs"]
                    else '<span class="sg-match">same</span>')
            ref_cell = (f'<td class="sg-code">{escape(r["code"])}:{escape(str(r["reference_value"] or "–"))}'
                        f' <span class="sg-note">{escape(r["reference_label"] or "")}</span><br>{mark}</td>')
        body.append(
            f'<tr{cls}><td><span class="sg-mname">{escape(r["name"])}</span></td>'
            f'<td class="sg-code">{escape(r["code"])}:{escape(str(r["value"]))} '
            f'<span class="sg-note">{escape(r["label"])}</span></td>'
            f'<td class="sg-expl">{escape(r["explanation"])}</td>'
            f'<td>{_confidence_cell(r["confidence"])}</td>{ref_cell}</tr>')
    return f'<table class="sg-table">{head}{"".join(body)}</table>'


def compare_table_html(rows: list[dict], base: Mapping, tuned: Mapping, reference_score: str | None = None,
                       reference_cwe: str | None = None) -> str:
    """Metric-by-metric base vs fine-tuned table; disagreements highlighted, NIST column if known."""
    ref = any(r["reference"] is not None for r in rows)

    def cell(value, label, conf, matches):
        mark = ""
        if matches is not None:
            mark = (' <span class="sg-match" title="matches NIST">✓</span>' if matches
                    else ' <span class="sg-miss" title="differs from NIST">✗</span>')
        return (f'<td><span class="sg-code">{escape(str(value or "–"))}</span> '
                f'<span class="sg-note">{escape(label or "")} {escape(format_confidence(conf)) if conf is not None else ""}'
                f'</span>{mark}</td>')

    head = ("<tr><th>Metric</th><th>Base model (not fine-tuned)</th><th>Fine-tuned ScoreGap</th>"
            + ("<th>NIST (reference)</th>" if ref else "") + "</tr>")
    body = []
    for r in rows:
        cls = ' class="sg-rowdiff"' if r["differs"] else ""
        body.append(f'<tr{cls}><td class="sg-mname">{escape(r["name"])} <span class="sg-note">{escape(r["code"])}</span></td>'
                    + cell(r["base"], r["base_label"], r["base_confidence"], r["base_matches_ref"])
                    + cell(r["tuned"], r["tuned_label"], r["tuned_confidence"], r["tuned_matches_ref"])
                    + (f'<td class="sg-code">{escape(str(r["reference"] or "–"))}</td>' if ref else "") + "</tr>")

    def extra(label, b, t, ref_value):
        cls = ' class="sg-rowdiff"' if b != t else ""
        return (f'<tr{cls}><td class="sg-mname">{escape(label)}</td>'
                f'<td>{escape(str(b))}</td><td>{escape(str(t))}</td>'
                + (f"<td>{escape(str(ref_value or '–'))}</td>" if ref else "") + "</tr>")

    def score_text(res):
        return f"{format_score(res.get('score'))} {severity_label(res.get('severity'))}" if res.get("ok") else "not scored"

    body.append(extra("Base score", score_text(base), score_text(tuned), reference_score))
    body.append(extra("Weakness (CWE)", (base.get("cwe") or {}).get("id", "–"), (tuned.get("cwe") or {}).get("id", "–"),
                      reference_cwe))
    return f'<table class="sg-table">{head}{"".join(body)}</table>'


def score_rows_html(rows: list[Mapping]) -> str:
    """Stacked rows: label | score badge | vector + chips. The vector always sits next to its score.

    Each row: {label, sublabel, score, severity, vector, metrics, compare_to (optional),
    reference (bool, shaded label), small (bool), subscores (optional str)}.
    """
    out = []
    for r in rows:
        subs = f'<div class="sg-subs">{escape(r["subscores"])}</div>' if r.get("subscores") else ""
        out.append(
            f'<div class="sg-row{" sg-ref" if r.get("reference") else ""}">'
            f'<div><div class="sg-rl">{escape(r["label"])}</div><div class="sg-rs">{escape(r.get("sublabel") or "")}</div></div>'
            f'{score_badge_html(r.get("score"), r.get("severity"), small=r.get("small", False))}'
            f'<div class="sg-vecbox"><div class="sg-vector">{escape(r.get("vector") or "")}</div>'
            f'{vector_chips_html(r.get("metrics"), r.get("compare_to"))}{subs}</div></div>')
    return f'<div class="sg-rows">{"".join(out)}</div>'


def prediction_row(res: Mapping, label: str, sublabel: str, compare_to: Mapping[str, str] | None = None,
                   small: bool = False, subscores: bool = True) -> dict:
    """A score_rows_html() row for an engine result."""
    subs = None
    if subscores:
        subs = (f"Impact subscore {format_score(res.get('impact'))}, "
                f"exploitability subscore {format_score(res.get('exploitability'))}")
    return {"label": label, "sublabel": sublabel, "score": res.get("score"), "severity": res.get("severity"),
            "vector": res.get("vector"), "metrics": prediction_metrics(res), "compare_to": compare_to,
            "small": small, "subscores": subs}


def reference_row(ref: Mapping, compare_to: Mapping[str, str] | None = None) -> dict:
    return {"label": ref["label"], "sublabel": f"Reference: {ref['source']}", "score": ref["score"],
            "severity": ref["severity"], "vector": ref["vector"], "metrics": ref["metrics"],
            "compare_to": compare_to, "reference": True, "small": True}


def checklist_html(items: Iterable[tuple[bool, str]]) -> str:
    """Offline status list; False items are marked as problems."""
    bad = ' class="sg-bad"'
    lis = "".join(f'<li{"" if ok else bad}>{escape(text)}</li>' for ok, text in items)
    return f'<ul class="sg-check">{lis}</ul>'


def engine_error_message(exc: BaseException, model_name: str) -> str:
    """Plain-language reason a local model server could not start or answer."""
    if isinstance(exc, FileNotFoundError):
        missing = getattr(exc, "filename", None) or str(exc)
        if "llama-server" in str(missing):
            return ("llama-server (from llama.cpp) is not installed or not on PATH. "
                    "Install it with `brew install llama.cpp`, then reload this page.")
        return f"Model file not found: {missing}"
    if isinstance(exc, TimeoutError):
        return f"The local model server for {model_name} did not become ready in time. Try again."
    if isinstance(exc, RuntimeError) and "exited early" in str(exc):
        return (f"The local model server stopped while loading {model_name}. The file may be damaged, "
                "or there may not be enough free memory.")
    if isinstance(exc, OSError):
        return f"The local model server for {model_name} did not answer ({exc}). It will restart on the next try."
    return f"{type(exc).__name__}: {exc}"


def severity_counts_html(counts: Mapping[str, int]) -> str:
    tiles = []
    for sev, n in counts.items():
        if sev == NOT_SCORED and not n:
            continue
        tiles.append(f'<div class="sg-count {_sev_class(sev)}"><div class="sg-n">{int(n)}</div>'
                     f'<div class="sg-l">{escape(severity_label(sev))}</div></div>')
    return f'<div class="sg-counts">{"".join(tiles)}</div>'


def offline_pill_html(ok: bool, text: str) -> str:
    return f'<div class="sg-offline{"" if ok else " sg-warn"}"><span class="sg-dot"></span>{escape(text)}</div>'


def pretty_json(text: str) -> str:
    """Indent the model's raw JSON for display; return it unchanged if it is not JSON."""
    try:
        return json.dumps(json.loads(text), indent=2, ensure_ascii=False)
    except (TypeError, ValueError):
        return text or ""


# ---------------------------------------------------------------- engine registry
class EnginePool:
    """Keeps one running engine per model file, shared across Streamlit reruns and sessions.

    `factory(path, **settings)` must return an object with __enter__/__exit__ (ScoreGap). An
    engine is restarted if its model file changed on disk or its server process died.
    """

    def __init__(self, factory: Callable[..., object]):
        self._factory = factory
        self._engines: dict[str, tuple[tuple, object]] = {}
        self._errors: dict[str, tuple[tuple, str]] = {}
        self._lock = threading.RLock()

    @staticmethod
    def _key(path) -> str:
        return str(Path(path).expanduser().resolve())

    @staticmethod
    def _signature(path: str) -> tuple:
        st = Path(path).stat()
        return (st.st_mtime_ns, st.st_size)

    @staticmethod
    def _alive(engine) -> bool:
        server = getattr(engine, "server", None)
        if server is None:
            return True  # external URL mode: nothing to supervise
        proc = getattr(server, "proc", None)
        return proc is not None and proc.poll() is None

    def get(self, path, **settings) -> object:
        """Running engine for `path`, starting (or restarting) it if needed. Raises on failure.

        `settings` (e.g. parallel=1, ctx=4096) are passed to the factory when a server starts;
        an engine that is already running for this file is reused as it is.
        """
        key = self._key(path)
        with self._lock:
            sig = self._signature(key)
            current = self._engines.get(key)
            if current and (current[0] != sig or not self._alive(current[1])):
                self._stop(key)
                current = None
            if current:
                return current[1]
            engine = self._factory(key, **settings)
            try:
                engine.__enter__()
            except Exception as exc:
                self._errors[key] = (sig, str(exc) or type(exc).__name__)
                raise
            self._errors.pop(key, None)
            self._engines[key] = (sig, engine)
            return engine

    def peek(self, path) -> object | None:
        """The engine for `path` if it is running the current file version; never starts one."""
        key = self._key(path)
        with self._lock:
            current = self._engines.get(key)
            if not current or not self._alive(current[1]):
                return None
            try:
                return current[1] if current[0] == self._signature(key) else None
            except OSError:
                return None

    def failed(self, path) -> str | None:
        """Last start error for this exact file version, if any (avoids retry loops)."""
        key = self._key(path)
        with self._lock:
            err = self._errors.get(key)
            try:
                return err[1] if err and err[0] == self._signature(key) else None
            except OSError:
                return err[1] if err else None

    def running(self) -> list[str]:
        with self._lock:
            return [k for k, (_, e) in self._engines.items() if self._alive(e)]

    def _stop(self, key: str) -> None:
        sig_engine = self._engines.pop(key, None)
        if sig_engine:
            try:
                sig_engine[1].__exit__(None, None, None)
            except Exception:  # noqa: BLE001 - best effort during shutdown
                pass

    def release(self, path) -> None:
        with self._lock:
            self._stop(self._key(path))

    def keep_only(self, paths: Iterable) -> None:
        """Stop engines for model files that are no longer selected."""
        wanted = {self._key(p) for p in paths if p}
        with self._lock:
            for key in [k for k in self._engines if k not in wanted]:
                self._stop(key)

    def release_all(self) -> None:
        with self._lock:
            for key in list(self._engines):
                self._stop(key)
