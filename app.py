"""ScoreGap web app: an offline, independent draft of the CVSS 3.1 base vector and CWE.

    .venv/bin/streamlit run app.py        (from the project folder, so .streamlit/config.toml applies)

The model runs from a local GGUF file through llama.cpp on 127.0.0.1. CVE lookups read the
local NVD snapshot only. Rendering helpers live in scoregap.ui.components.
"""

from __future__ import annotations

import atexit
import json
import os
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

import pandas as pd
import streamlit as st

from scoregap.inference.predict import DISCLAIMER, INDEX, RECORDS, ROOT, ScoreGap, knowledge, lookup_cve
from scoregap.ui import components as ui

# Memory: the KV cache grows with ctx, so keep it small (prompts are under ~1,500 tokens).
# One server slot each; batch scoring still keeps the server busy with WORKERS client threads.
WORKERS = 2
TUNED_ENGINE = {"parallel": 1, "ctx": 4096, "gpu_layers": 99}  # parallel=2 scores batches faster if memory allows
BASE_ENGINE = {"parallel": 1, "ctx": 4096, "gpu_layers": 99}
LEDE = ("ScoreGap drafts the CVSS 3.1 base vector and weakness type (CWE) that NIST's analysts would most likely "
        "assign, giving you an independent score for vulnerabilities NIST has not scored, without the description "
        "ever leaving this computer.")

st.set_page_config(page_title="ScoreGap", layout="wide", initial_sidebar_state="expanded")
st.markdown(ui.css(), unsafe_allow_html=True)


# ---------------------------------------------------------------- cached resources
@st.cache_resource(show_spinner=False)
def engine_pool() -> ui.EnginePool:
    """One llama-server per model file, kept alive across reruns, stopped when Streamlit exits."""
    pool = ui.EnginePool(lambda path, **settings: ScoreGap(path, **settings))
    atexit.register(pool.release_all)
    return pool


@st.cache_data(show_spinner=False)
def find_cve(cve_id: str) -> dict | None:
    return lookup_cve(cve_id)  # local SQLite index only; built from the snapshot on first use


@st.cache_data(show_spinner=False)
def snapshot() -> dict:
    manifest = ROOT / "data" / "raw" / "manifest.json"
    data = json.loads(manifest.read_text()) if manifest.exists() else None
    return {"available": INDEX.exists() or RECORDS.exists(), "date": ui.snapshot_date(data)}


@st.cache_data(show_spinner=False)
def heldout_ids() -> frozenset[str]:
    return ui.load_id_set(ROOT / "data" / "processed" / "test_2026_ids.txt")


def start_engine(info: dict, what: str, settings: dict):
    """Running engine for a model file, or None after showing why it could not start."""
    pool = engine_pool()
    engine = pool.peek(info["path"])
    if engine:
        return engine
    try:
        with st.spinner(f"Starting the {what} on 127.0.0.1 (first use only)…"):
            return pool.get(info["path"], **settings)
    except Exception as exc:  # noqa: BLE001 - shown to the user
        st.error(ui.engine_error_message(exc, info["name"]))
        return None


def predict(engine, text: str, model_name: str) -> dict | None:
    try:
        return engine.predict(text, constrained=True, confidence=True)
    except Exception as exc:  # noqa: BLE001
        st.error(ui.engine_error_message(exc, model_name))
        return None


# ---------------------------------------------------------------- callbacks
def do_lookup() -> None:
    st.session_state.lookup_msg = None
    cve = ui.normalize_cve_id(st.session_state.get("cve_input"))
    if not cve:
        st.session_state.lookup_msg = ("error", "Enter a CVE id in the form CVE-2026-10999.")
        return
    try:
        found = find_cve(cve)
    except FileNotFoundError:
        st.session_state.lookup_msg = ("error", "There is no local NVD snapshot on this computer, so CVE ids "
                                                "cannot be looked up. Paste the description instead.")
        return
    if not found:
        when = f" (feeds up to {snapshot()['date']})" if snapshot()["date"] else ""
        st.session_state.lookup_msg = ("warning", f"{cve} is not in the local NVD snapshot{when}. Paste its "
                                                  "description instead; ScoreGap never looks anything up online.")
        return
    st.session_state.update(description=found["description"], lookup=found, cve_input=found["id"])
    if st.session_state.get("example") != found["id"]:
        st.session_state.example = None
    st.session_state.pop("single", None)


def load_example() -> None:
    if st.session_state.get("example"):
        st.session_state.cve_input = st.session_state.example
        do_lookup()


def description_changed() -> None:
    lookup = st.session_state.get("lookup")
    if lookup and st.session_state.get("description", "").strip() != (lookup["description"] or "").strip():
        st.session_state.lookup = None
        st.session_state.example = None
        st.session_state.lookup_msg = ("info", f"Reference scores for {lookup['id']} were cleared because the "
                                               "description no longer matches it. Look it up again to restore them.")


# ---------------------------------------------------------------- sidebar
def model_status(info: dict, running, idle_text: str) -> None:
    if info["problem"]:
        st.error(info["problem"])
        return
    where = f"running on {running.url.replace('http://', '')}" if running else idle_text
    st.caption(f"{info['name']}, {info['size_text']}, {where}.")


def sidebar() -> tuple[dict, dict]:
    pool = engine_pool()
    tuned_default, base_default = ui.default_model_paths()
    with st.sidebar:
        st.subheader("Models", anchor=False)
        tuned_text = st.text_input("Fine-tuned model (GGUF file)", value=tuned_default, key="tuned_path",
                                   help="Relative paths start at the project folder. "
                                        "The SCOREGAP_TUNED_GGUF environment variable sets the default.")
        tuned = ui.model_file_info(ui.resolve_model_path(tuned_text, ROOT))
        if tuned["problem"] and not tuned["exists"]:
            st.error(f"{tuned['problem']}\n\nThe fine-tuned model appears here when training finishes. "
                     "Until then, point this field at another GGUF file.")
        else:
            model_status(tuned, pool.peek(tuned["path"]), "starts on the first prediction")
        base_text = st.text_input("Base model for comparison (GGUF file)", value=base_default, key="base_path",
                                  help="Qwen3-1.7B without fine-tuning. Loaded only when you compare. "
                                       "The SCOREGAP_BASE_GGUF environment variable sets the default.")
        base = ui.model_file_info(ui.resolve_model_path(base_text, ROOT))
        model_status(base, pool.peek(base["path"]), "loaded only when you compare")
        pool.keep_only([i["path"] for i in (tuned, base) if i["exists"]])

        st.subheader("Offline", anchor=False)
        running = pool.peek(tuned["path"]) if tuned["exists"] else None
        snap = snapshot()
        address = str(st.get_option("server.address") or "")
        items = [
            (tuned["exists"] and not tuned["problem"],
             f"Model runs from a local file ({tuned['name'] or 'not set'}) with llama.cpp."),
            (True, f"Model server listens on {running.url.replace('http://', '')} only." if running
             else "Model server listens on 127.0.0.1 only."),
            (address in ("127.0.0.1", "localhost"),
             "This app is reachable from this computer only." if address in ("127.0.0.1", "localhost")
             else f"This app is not limited to this computer (server.address is '{address or 'unset'}'). "
                  "Start it from the project folder so .streamlit/config.toml applies."),
            (not st.get_option("browser.gatherUsageStats"),
             "Streamlit usage statistics are off." if not st.get_option("browser.gatherUsageStats")
             else "Streamlit usage statistics are on. Start the app from the project folder."),
            (snap["available"], f"CVE lookups read the local NVD snapshot"
                                f"{' (feeds up to ' + snap['date'] + ')' if snap['date'] else ''}, never the internet."
             if snap["available"] else "No local NVD snapshot: CVE lookup is unavailable, descriptions still work."),
            (True, "No network requests: nothing you paste leaves this computer."),
        ]
        st.markdown(ui.checklist_html(items), unsafe_allow_html=True)
        if pool.running():
            st.button("Stop model servers", on_click=pool.release_all,
                      help="Frees memory. They start again on the next prediction.")

        st.subheader("How it works", anchor=False)
        st.caption("The model reads the description and proposes the eight CVSS metric values and a CWE. "
                   "Python checks them and computes the score with the FIRST CVSS 3.1 equations; "
                   "the explanations come from a fixed table, not the model.")
    return tuned, base


# ---------------------------------------------------------------- header
def header(tuned: dict) -> None:
    st.title("ScoreGap", anchor=False)
    st.markdown(f'<p class="sg-lede">{LEDE}</p>', unsafe_allow_html=True)
    running = engine_pool().peek(tuned["path"]) if tuned["exists"] else None
    if tuned["problem"]:
        pill = ui.offline_pill_html(False, "Fine-tuned model file not found. Set its path in the sidebar.")
    elif running:
        pill = ui.offline_pill_html(True, f"Offline: {tuned['name']} ({tuned['size_text']}) running with llama.cpp "
                                          f"on {running.url.replace('http://', '')}. No network requests.")
    else:
        pill = ui.offline_pill_html(True, f"Offline: {tuned['name']} ({tuned['size_text']}) with llama.cpp on "
                                          "127.0.0.1, starts on the first prediction. No network requests.")
    st.markdown(pill, unsafe_allow_html=True)


# ---------------------------------------------------------------- single vulnerability
def single_tab(tuned: dict, base: dict) -> None:
    left, right = st.columns([3, 2], gap="large")
    with right:
        st.markdown("**Look up a CVE**")
        c1, c2 = st.columns([5, 2], vertical_alignment="bottom")
        c1.text_input("CVE id", key="cve_input", placeholder="CVE-2026-10999", label_visibility="collapsed")
        c2.button("Look up", on_click=do_lookup, width="stretch")
        labels = dict(ui.EXAMPLES)
        st.selectbox("Example", options=list(labels), index=None, key="example", on_change=load_example,
                     format_func=lambda cve: f"{cve}: {labels[cve]}", placeholder="Or load an example",
                     label_visibility="collapsed")
        msg = st.session_state.get("lookup_msg")
        if msg:
            getattr(st, msg[0])(msg[1])
        lookup = st.session_state.get("lookup")
        if lookup:
            notes = [n for n in [f"Loaded {lookup['id']} from the local snapshot.", ui.published_note(lookup["published"]),
                                 "It is in the frozen test set used for the evaluation." if lookup["id"] in heldout_ids()
                                 else None] if n]
            st.caption(" ".join(notes))
        snap = snapshot()
        st.caption("Lookups read only the local NVD snapshot"
                   f"{' (feeds up to ' + snap['date'] + ')' if snap['date'] else ''}; nothing is fetched online.")

    with left:
        st.text_area("Vulnerability description", key="description", height=190, on_change=description_changed,
                     placeholder="Paste the advisory text, for example: A heap buffer overflow in the web "
                                 "interface of ExampleOS 4.2 allows remote unauthenticated attackers to execute "
                                 "arbitrary code via a crafted HTTP request.")
        tuned_ok, base_ok = not tuned["problem"], not base["problem"]
        with st.container(horizontal=True):
            go = st.button("Draft score", type="primary", disabled=not tuned_ok)
            cmp = st.button("Compare with base model", disabled=not (tuned_ok and base_ok),
                            help="Runs the same description through Qwen3-1.7B without fine-tuning and shows "
                                 "both drafts side by side.")
        if not tuned_ok:
            st.caption("Set the fine-tuned model file in the sidebar to start scoring.")
        elif not base_ok:
            st.caption("Comparison needs the base model file (see the sidebar).")

    text = (st.session_state.get("description") or "").strip()
    if (go or cmp) and not text:
        st.warning("Paste a description or look up a CVE first.")
    elif go or cmp:
        engine = start_engine(tuned, "fine-tuned model", TUNED_ENGINE)
        res = predict(engine, text, tuned["name"]) if engine else None
        base_res = None
        if res and cmp:
            base_engine = start_engine(base, "base model", BASE_ENGINE)
            base_res = predict(base_engine, text, base["name"]) if base_engine else None
        if res and (base_res or not cmp):
            st.session_state.single = {"mode": "compare" if cmp else "draft", "tuned": res, "base": base_res,
                                       "text": text, "lookup": st.session_state.get("lookup"),
                                       "tuned_name": tuned["name"], "base_name": base["name"],
                                       "same_file": tuned["path"] == base["path"]}

    state = st.session_state.get("single")
    if state:
        st.divider()
        if state["text"] != text:
            st.caption("These results are for an earlier version of the description. "
                       "Click Draft score to update them.")
        (render_compare if state["mode"] == "compare" else render_draft)(state)


def render_draft(state: dict) -> None:
    res, lookup = state["tuned"], state["lookup"]
    if not res.get("ok"):
        st.error("The model did not produce a valid CVSS vector: " + "; ".join(res.get("errors") or ["unknown error"]))
        render_details([("Fine-tuned model", state["tuned_name"], res)])
        return
    st.subheader(f"Draft for {lookup['id']}" if lookup else "Draft score", anchor=False)
    refs = ui.reference_scores(lookup)
    draft = ui.prediction_metrics(res)
    rows = [ui.prediction_row(res, "ScoreGap draft", "Model output, fine-tuned model")]
    rows += [ui.reference_row(r, compare_to=draft) for r in refs]
    st.markdown(ui.score_rows_html(rows), unsafe_allow_html=True)
    if lookup and refs:
        st.caption(ui.REFERENCE_NOTE)
    elif lookup:
        st.caption(f"The local snapshot has no NIST or vendor CVSS 3.1 score for {lookup['id']}: "
                   "exactly the gap ScoreGap's draft is meant to fill.")
    st.markdown(ui.disclaimer_html(DISCLAIMER), unsafe_allow_html=True)
    if res["input"].get("vector_found_in_description"):
        st.caption("The description itself contained a CVSS vector. It was removed before the model read the "
                   "text (see Prediction details), so the draft is not a copy of it.")

    st.markdown(ui.cwe_html(res.get("cwe")), unsafe_allow_html=True)
    nist_cwes = (lookup or {}).get("nist_cwes") or []
    if nist_cwes:
        st.caption(f"NIST's CWE for {lookup['id']} (reference, local snapshot): {', '.join(nist_cwes)}")

    st.markdown("#### The eight base metrics")
    nist = ui.nist_metrics(lookup)
    table = ui.metric_rows(res, reference=nist, knowledge=knowledge()[0])
    st.markdown(ui.metrics_table_html(table, "NIST (reference)" if nist else None), unsafe_allow_html=True)
    low = [f"{r['name']} ({r['confidence_text']})" for r in table if r["low_confidence"]]
    st.caption(ui.CONFIDENCE_NOTE + (f" Check these first: {', '.join(low)}." if low else ""))
    render_details([("Fine-tuned model", state["tuned_name"], res)])


def render_compare(state: dict) -> None:
    base, tuned, lookup = state["base"], state["tuned"], state["lookup"]
    st.subheader("Base model vs fine-tuned, same description", anchor=False)
    if state["same_file"]:
        st.warning("Both model slots point to the same file, so the two drafts will be identical. "
                   "Set the fine-tuned model in the sidebar.")
    nist = ui.nist_metrics(lookup)
    refs = [r for r in ui.reference_scores(lookup) if r["label"] == "NIST's score"]
    tm = ui.prediction_metrics(tuned)
    rows = [ui.prediction_row(base, "Base model", "Qwen3-1.7B, not fine-tuned", compare_to=tm, small=True,
                              subscores=False),
            ui.prediction_row(tuned, "Fine-tuned ScoreGap", "Same size, trained on NIST's scores", small=True,
                              subscores=False)]
    rows += [ui.reference_row(r, compare_to=tm) for r in refs]
    st.markdown(ui.score_rows_html(rows), unsafe_allow_html=True)
    cmp_rows = ui.compare_rows(base, tuned, reference=nist)
    st.markdown(ui.compare_sentence(ui.compare_summary(cmp_rows)))
    ref_score = f"{ui.format_score(refs[0]['score'])} {ui.severity_label(refs[0]['severity'])}" if refs else None
    ref_cwe = ", ".join((lookup or {}).get("nist_cwes") or []) or None
    st.markdown(ui.compare_table_html(cmp_rows, base, tuned, reference_score=ref_score, reference_cwe=ref_cwe),
                unsafe_allow_html=True)
    st.caption("Highlighted rows: the two models disagree. Percentages are each model's own confidence. "
               + ("✓ and ✗ mark agreement with NIST's value, which is reference data from the local snapshot, "
                  "not model output." if nist else ""))
    st.markdown(ui.disclaimer_html(DISCLAIMER), unsafe_allow_html=True)
    render_details([("Base model", state["base_name"], base), ("Fine-tuned model", state["tuned_name"], tuned)])


def render_details(results: list[tuple[str, str, dict]]) -> None:
    with st.expander("Prediction details"):
        first = results[-1][2]
        inp = first.get("input") or {}
        st.markdown("**Text sent to the model** (after cleaning)")
        st.code(inp.get("description_used", ""), language=None, wrap_lines=True)
        facts = [f"CVSS text removed from the description: {'yes' if inp.get('cvss_text_removed') else 'no'}.",
                 f"Description shortened to fit: {'yes' if inp.get('truncated') else 'no'}."]
        st.markdown(" ".join(facts))
        if inp.get("vector_found_in_description"):
            found = ui.parse_vector_safe(inp["vector_found_in_description"])
            st.markdown("**Vector found in description, removed before the model read it**")
            st.code(inp["vector_found_in_description"]
                    + (f"   (score {ui.format_score(found['score'])} {ui.severity_label(found['severity'])})"
                       if found else ""), language=None)
        for title, name, res in results:
            st.markdown(f"**{title}** ({name}): raw output, {res.get('seconds', 0):.2f} s, "
                        f"{'valid JSON' if res.get('strict_json') else 'repaired output'}")
            st.code(ui.pretty_json(res.get("raw_output", "")), language="json")
            if res.get("errors"):
                st.caption("Parser notes: " + "; ".join(res["errors"]))


# ---------------------------------------------------------------- batch
def batch_tab(tuned: dict) -> None:
    st.markdown("Score many vulnerabilities at once. Upload a CSV with a `description` column; an `id` column "
                "is optional. Every row is scored by the fine-tuned model on this computer.")
    upload = st.file_uploader("CSV file", type=["csv"], key="batch_file")
    examples = [r for r in (safe_lookup(cve) for cve, _ in ui.EXAMPLES) if r]
    if examples:
        st.download_button("Download a sample CSV", data=ui.sample_csv(examples), file_name="scoregap_sample.csv",
                           mime="text/csv", on_click="ignore")
    if upload is not None:
        rows, error = ui.parse_batch_csv(upload.getvalue())
        if error:
            st.error(error)
        else:
            empty = sum(not r["description"] for r in rows)
            st.caption(f"{len(rows)} rows in {upload.name}"
                       + (f", {empty} with an empty description (marked not scored)." if empty else "."))
            st.dataframe(pd.DataFrame(rows).head(5), hide_index=True, width="stretch",
                         column_config={"description": st.column_config.TextColumn(width="large")})
            if st.button(f"Score {len(rows)} rows", type="primary", disabled=bool(tuned["problem"])):
                results = run_batch(rows, tuned)
                if results is not None:
                    add_references(results)
                    st.session_state.batch = {"file": upload.name, "rows": results}

    batch = st.session_state.get("batch")
    if batch:
        st.divider()
        st.subheader(f"Results for {batch['file']}", anchor=False)
        st.markdown(ui.severity_counts_html(ui.severity_counts(batch["rows"])), unsafe_allow_html=True)
        summary = ui.batch_reference_summary(batch["rows"])
        if summary:
            st.info(summary)
        df = pd.DataFrame(batch["rows"])
        # A blank "check first" cell would look like missing data: show a dash when every metric is >= 60%.
        df["low_confidence_metrics"] = [m if (m or not ok) else "—" for m, ok in
                                        zip(df["low_confidence_metrics"], df["model_ok"])]
        has_refs = summary is not None
        tinted = ["severity", "nist_severity"] if has_refs else ["severity"]
        styled = df.style.map(lambda v: f"background-color: {ui.severity_style(v)['soft']}", subset=tinted)
        refs = ["nist_score", "nist_severity", "vs_nist", "vendor_score"] if has_refs else []
        order = ["id", "score", "severity", *refs, "vector", "cwe", "min_confidence", "low_confidence_metrics",
                 "cwe_name", "description", "cvss_text_removed", "model_ok", "errors", "seconds"]
        st.dataframe(styled, hide_index=True, width="stretch", column_order=order, column_config={
            "score": st.column_config.NumberColumn("score", format="%.1f"),
            "nist_score": st.column_config.NumberColumn("NIST score", format="%.1f",
                                                        help="NIST's published score (local snapshot, reference only)"),
            "nist_severity": st.column_config.TextColumn("NIST severity"),
            "vs_nist": st.column_config.TextColumn("vs NIST"),
            "vendor_score": st.column_config.NumberColumn("vendor score", format="%.1f",
                                                          help="The CVE issuer's own score (local snapshot)"),
            "min_confidence": st.column_config.ProgressColumn("lowest model confidence", min_value=0.0,
                                                              max_value=1.0, format="percent", width="small"),
            "low_confidence_metrics": st.column_config.TextColumn(
                "check first (<60%)", width="small",
                help="Metrics whose model confidence is below 60%. A dash means every metric is at least 60%."),
            "cwe_name": st.column_config.TextColumn("cwe name", width="medium"),
            "description": st.column_config.TextColumn(width="large"),
            "seconds": st.column_config.NumberColumn(format="%.2f")})
        st.download_button("Download results (CSV)", data=ui.batch_to_csv(batch["rows"]),
                           file_name=batch["file"].rsplit(".", 1)[0] + "_scored.csv", mime="text/csv",
                           type="primary", on_click="ignore")
        st.markdown(ui.disclaimer_html(DISCLAIMER), unsafe_allow_html=True)


def add_references(results: list[dict]) -> None:
    """Attach NIST and vendor reference columns to batch rows whose id is a CVE in the local snapshot."""
    for r in results:
        cve = ui.normalize_cve_id(r.get("id"))
        r.update(ui.batch_reference(r, safe_lookup(cve) if cve else None))


def safe_lookup(cve: str) -> dict | None:
    try:
        return find_cve(cve)
    except FileNotFoundError:
        return None


def run_batch(rows: list[dict], tuned: dict) -> list[dict] | None:
    engine = start_engine(tuned, "fine-tuned model", TUNED_ENGINE)
    if not engine:
        return None
    n, out = len(rows), [None] * len(rows)
    bar = st.progress(0.0, text=f"Scored 0 of {n}")
    for i, r in enumerate(rows):
        if not r["description"]:
            out[i] = ui.batch_result_row(r["id"], r["description"], {"ok": False, "errors": ["empty description"]})
    done, start = sum(o is not None for o in out), time.time()
    pool = ThreadPoolExecutor(WORKERS)
    try:
        futures = {pool.submit(engine.predict, r["description"], constrained=True, confidence=True): i
                   for i, r in enumerate(rows) if r["description"]}
        for fut in as_completed(futures):
            i = futures[fut]
            try:
                res = fut.result()
            except Exception as exc:  # noqa: BLE001 - one bad row must not stop the batch
                res = {"ok": False, "errors": [ui.engine_error_message(exc, tuned["name"])]}
            out[i] = ui.batch_result_row(rows[i]["id"], rows[i]["description"], res)
            done += 1
            left = (time.time() - start) / max(done, 1) * (n - done)
            bar.progress(done / n, text=f"Scored {done} of {n}" + (f", about {left:.0f} s left" if n > done else ""))
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    bar.empty()
    return out


# ---------------------------------------------------------------- page
for key, value in (("description", ""), ("cve_input", ""), ("lookup", None), ("lookup_msg", None)):
    st.session_state.setdefault(key, value)

tuned_info, base_info = sidebar()
header(tuned_info)
single, batch = st.tabs(["Single vulnerability", "Batch CSV"])
with single:
    single_tab(tuned_info, base_info)
with batch:
    batch_tab(tuned_info)

# Optional warm-up (SCOREGAP_PRELOAD=1, e.g. before recording a demo): start the fine-tuned model once
# the page is on screen so the first prediction is quick. Off by default to save memory.
if (os.environ.get("SCOREGAP_PRELOAD") == "1" and not tuned_info["problem"]
        and not engine_pool().peek(tuned_info["path"]) and not engine_pool().failed(tuned_info["path"])):
    try:
        with st.sidebar, st.spinner("Starting the fine-tuned model on 127.0.0.1…"):
            engine_pool().get(tuned_info["path"], **TUNED_ENGINE)
        st.rerun()
    except Exception:  # noqa: BLE001 - recorded by the pool; shown again on the next prediction
        pass
