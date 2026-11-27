"""ScoreGap prediction engine and command-line tool. Fully offline.

    scoregap "A buffer overflow in the web interface allows remote attackers ..."
    scoregap --cve CVE-2026-12345            # description from the local NVD snapshot, never the internet
    scoregap --csv in.csv --out scored.csv   # batch: column "description" (optional "id")

The model only proposes the eight metric letters and a CWE. Python validates them,
computes the CVSS 3.1 score, and attaches fixed plain-English explanations.
"""

from __future__ import annotations

import argparse
import csv
import gzip
import json
import math
import re
import sqlite3
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
from pathlib import Path

from scoregap.data.textprep import clean_description
from scoregap.inference.cvss_calculator import ALLOWED, METRICS, score_vector
from scoregap.inference.llm_client import LocalServer, chat
from scoregap.inference.parser import parse_model_output
from scoregap.prompts import chat as build_chat

ROOT = Path(__file__).resolve().parents[3]
KNOWLEDGE = Path(__file__).resolve().parents[1] / "knowledge"
DEFAULT_GGUF = ROOT / "models" / "gguf" / "scoregap-1.7b-q4_k_m.gguf"
RECORDS = ROOT / "data" / "processed" / "nvd_records.jsonl.gz"
INDEX = ROOT / "data" / "processed" / "cve_index.sqlite"

DISCLAIMER = ("ScoreGap's output is a machine estimate of the score NIST analysts would likely assign. "
              "It is not an official or authoritative assessment; a human should review it before use.")

# Grammar-constrained decoding: the model can only emit a well-formed answer whose CWE
# exists in MITRE's catalogue (or is one of NVD's two pseudo-values).
_GRAMMAR_HEAD = r'''
root ::= "{\"vector\": \"CVSS:3.1/AV:" av "/AC:" ac "/PR:" pr "/UI:" ui "/S:" s "/C:" cia "/I:" cia "/A:" cia "\", \"cwe\": \"" cwe "\"}"
av ::= "N" | "A" | "L" | "P"
ac ::= "L" | "H"
pr ::= "N" | "L" | "H"
ui ::= "N" | "R"
s ::= "U" | "C"
cia ::= "H" | "L" | "N"
'''.strip()


@lru_cache(maxsize=1)
def grammar() -> str:
    _, cwes = knowledge()
    ids = sorted(k for k, v in cwes.items() if not k.startswith("_") and v.get("kind") in ("weakness", "nvd-pseudo"))
    return _GRAMMAR_HEAD + "\ncwe ::= " + " | ".join(json.dumps(i) for i in ids) + "\n"

_EMBEDDED_VECTOR = re.compile(r"CVSS:3\.[01]/(?:[A-Z]{1,2}:[A-Z]/?){8}")


@lru_cache(maxsize=1)
def knowledge() -> tuple[dict, dict]:
    metrics = json.loads((KNOWLEDGE / "cvss_metrics.json").read_text())
    cwes = json.loads((KNOWLEDGE / "cwe_names.json").read_text())
    return metrics, cwes


# ---------------------------------------------------------------- local CVE lookup
def build_index(records: Path = RECORDS, index: Path = INDEX) -> Path:
    """One-off: CVE id -> description (+ reference scores) from the local NVD snapshot."""
    tmp = index.with_suffix(".tmp")
    tmp.unlink(missing_ok=True)
    con = sqlite3.connect(tmp)
    con.execute("CREATE TABLE cve (id TEXT PRIMARY KEY, published TEXT, description TEXT, nist_vector TEXT, "
                "cna_vector TEXT, cna_source TEXT, nist_cwes TEXT)")
    with gzip.open(records, "rt", encoding="utf-8") as fh:
        rows = []
        for line in fh:
            r = json.loads(line)
            rows.append((r["id"], r["published"], r["description_raw"],
                         r["nist_v31"]["vector"] if r["nist_v31"] else None,
                         r["cna_v31"]["vector"] if r["cna_v31"] else None,
                         r["cna_v31"]["source"] if r["cna_v31"] else None, json.dumps(r["nist_cwes"])))
    con.executemany("INSERT OR REPLACE INTO cve VALUES (?,?,?,?,?,?,?)", rows)
    con.commit()
    con.close()
    tmp.replace(index)
    return index


def lookup_cve(cve_id: str, index: Path = INDEX) -> dict | None:
    if not index.exists():
        if not RECORDS.exists():
            raise FileNotFoundError("no local NVD snapshot; paste the description instead")
        build_index()
    con = sqlite3.connect(index)
    row = con.execute("SELECT id, published, description, nist_vector, cna_vector, cna_source, nist_cwes "
                      "FROM cve WHERE id = ?", (cve_id.strip().upper(),)).fetchone()
    con.close()
    if not row:
        return None
    keys = ("id", "published", "description", "nist_vector", "cna_vector", "cna_source", "nist_cwes")
    out = dict(zip(keys, row))
    out["nist_cwes"] = json.loads(out["nist_cwes"])
    return out


# ---------------------------------------------------------------- confidence
def metric_confidence(content: str, logprobs: list[dict] | None) -> dict[str, float | None]:
    """Probability the model gave each chosen letter, renormalised over that metric's allowed letters.

    Only reported when the letter is its own token (true for Qwen3's tokenizer on this format);
    otherwise None rather than a made-up number.
    """
    out = {m: None for m in METRICS}
    if not logprobs:
        return out
    starts, pos = [], 0
    for tok in logprobs:
        starts.append(pos)
        pos += len(tok.get("token", ""))
    for m in METRICS:
        match = re.search(rf"/{m}:([A-Z])", content)
        if not match:
            continue
        char = match.start(1)
        for i, tok in enumerate(logprobs):
            text = tok.get("token", "")
            if not (starts[i] <= char < starts[i] + len(text)):
                continue
            # The letter may share a token with neighbours (Qwen3 emits ":N"); alternatives must
            # have the same surrounding characters with a different allowed letter.
            k = char - starts[i]
            prefix, suffix = text[:k], text[k + 1:]
            alts = {}
            for t in tok.get("top_logprobs", []):
                cand = t["token"]
                if len(cand) == len(text) and cand.startswith(prefix) and cand.endswith(suffix) \
                        and cand[k] in ALLOWED[m]:
                    alts[cand[k]] = t["logprob"]
            alts.setdefault(match.group(1), tok["logprob"])
            total = sum(math.exp(lp) for lp in alts.values())
            out[m] = round(math.exp(alts[match.group(1)]) / total, 4) if total else None
            break
    return out


# ---------------------------------------------------------------- engine
class ScoreGap:
    """Owns a local llama.cpp server for one GGUF model."""

    def __init__(self, gguf: str | Path = DEFAULT_GGUF, *, parallel: int = 2, ctx: int = 8192,
                 gpu_layers: int = 99, threads: int | None = None, url: str | None = None):
        self.gguf = Path(gguf)
        self.server = None if url else LocalServer(self.gguf, parallel=parallel, ctx=ctx,
                                                   gpu_layers=gpu_layers, threads=threads)
        self._url = url

    def __enter__(self):
        if self.server:
            self.server.start()
        return self

    def __exit__(self, *exc):
        if self.server:
            self.server.stop()

    @property
    def url(self) -> str:
        return self._url or self.server.url

    def predict(self, description: str, *, constrained: bool = True, confidence: bool = True) -> dict:
        prepared = clean_description(description)
        vendor_vector = _EMBEDDED_VECTOR.search(description or "")
        if not prepared["text"]:
            return {"ok": False, "errors": ["empty description (nothing left after removing CVSS text)"],
                    "input": {"description_used": "", "cvss_text_removed": prepared["had_cvss"], "truncated": False,
                              "vector_found_in_description": vendor_vector.group(0) if vendor_vector else None},
                    "raw_output": "", "strict_json": False, "seconds": 0.0, "disclaimer": DISCLAIMER}
        messages = build_chat(prepared["text"])
        result = _chat_with_logprobs(self.url, messages, grammar() if constrained else None, confidence)
        parsed = parse_model_output(result["content"])
        metrics_text, cwe_names = knowledge()
        out = {
            "ok": parsed.vector is not None,
            "input": {"description_used": prepared["text"], "cvss_text_removed": prepared["had_cvss"],
                      "truncated": prepared["truncated"],
                      "vector_found_in_description": vendor_vector.group(0) if vendor_vector else None},
            "raw_output": result["content"], "strict_json": parsed.strict_json, "errors": parsed.errors,
            "seconds": result["seconds"], "disclaimer": DISCLAIMER,
        }
        if parsed.vector:
            scored = score_vector(parsed.vector)
            conf = metric_confidence(result["content"], result.get("logprobs"))
            out.update(vector=scored["vector"], score=scored["score"], severity=scored["severity"],
                       impact=scored["impact"], exploitability=scored["exploitability"])
            out["metrics"] = {
                m: {"value": v, "name": metrics_text[m]["name"], "label": metrics_text[m]["values"][v]["label"],
                    "explanation": metrics_text[m]["values"][v]["explanation"], "confidence": conf[m]}
                for m, v in scored["metrics"].items()}
        if parsed.cwe:
            info = cwe_names.get(parsed.cwe, {})
            out["cwe"] = {"id": parsed.cwe, "name": info.get("name"), "known": bool(info)}
        return out

    def predict_many(self, descriptions: list[str], workers: int = 2, **kw) -> list[dict]:
        with ThreadPoolExecutor(workers) as pool:
            return list(pool.map(lambda d: self.predict(d, **kw), descriptions))


def _chat_with_logprobs(url: str, messages: list[dict], grammar: str | None, logprobs: bool) -> dict:
    import urllib.request
    payload = {"messages": messages, "temperature": 0, "top_k": 1, "max_tokens": 96, "stream": False,
               "cache_prompt": True, "chat_template_kwargs": {"enable_thinking": False}}
    if grammar:
        payload["grammar"] = grammar
    if logprobs:
        payload.update(logprobs=True, top_logprobs=5)
    if not (url.startswith("http://127.0.0.1") or url.startswith("http://localhost")):
        raise ValueError("ScoreGap only talks to a model on this computer")
    req = urllib.request.Request(url.rstrip("/") + "/v1/chat/completions", json.dumps(payload).encode(),
                                 {"Content-Type": "application/json"})
    start = time.time()
    with urllib.request.urlopen(req, timeout=300) as resp:
        data = json.load(resp)
    choice = data["choices"][0]
    return {"content": choice["message"].get("content") or "", "seconds": round(time.time() - start, 3),
            "logprobs": (choice.get("logprobs") or {}).get("content")}


# ---------------------------------------------------------------- CLI
def _print_human(res: dict) -> None:
    if not res.get("ok"):
        print("Could not produce a valid CVSS vector:", "; ".join(res.get("errors", [])))
        return
    print(f"{res['vector']}\nScore {res['score']} ({res['severity']})")
    for m, info in res["metrics"].items():
        conf = f"  [{100 * info['confidence']:.0f}%]" if info["confidence"] is not None else ""
        print(f"  {m:<2} {info['value']}  {info['name']}: {info['label']}{conf} — {info['explanation']}")
    if res.get("cwe"):
        print(f"Weakness: {res['cwe']['id']} {res['cwe']['name'] or ''}")
    if res["input"]["vector_found_in_description"]:
        print(f"Note: the description itself contains a vector ({res['input']['vector_found_in_description']}); "
              "it was removed before the model read the text.")
    print(f"\n{res['disclaimer']}")


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="scoregap", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("description", nargs="?")
    p.add_argument("--cve", help="look up the description in the local NVD snapshot")
    p.add_argument("--csv", type=Path, help="batch input with a 'description' column")
    p.add_argument("--out", type=Path, help="batch output CSV")
    p.add_argument("--gguf", type=Path, default=DEFAULT_GGUF)
    p.add_argument("--json", action="store_true", help="print JSON")
    p.add_argument("--unconstrained", action="store_true", help="disable grammar-constrained decoding")
    p.add_argument("--cpu", action="store_true", help="run without the GPU (-ngl 0)")
    a = p.parse_args(argv)

    if a.csv:
        with open(a.csv, newline="", encoding="utf-8") as fh:
            rows = list(csv.DictReader(fh))
        if not rows or "description" not in rows[0]:
            p.error("CSV needs a 'description' column")
    elif a.cve:
        found = lookup_cve(a.cve)
        if not found:
            p.error(f"{a.cve} is not in the local NVD snapshot; pass the description as text instead")
        rows = [{"id": found["id"], "description": found["description"]}]
    elif a.description:
        rows = [{"id": "", "description": a.description}]
    else:
        p.error("give a description, --cve or --csv")

    with ScoreGap(a.gguf, gpu_layers=0 if a.cpu else 99) as engine:
        results = engine.predict_many([r["description"] for r in rows], constrained=not a.unconstrained)

    if a.csv:
        out = a.out or a.csv.with_name(a.csv.stem + "_scored.csv")
        with open(out, "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["id", "vector", "score", "severity", "cwe", "cwe_name", "valid", "description"])
            for r, res in zip(rows, results):
                w.writerow([r.get("id", ""), res.get("vector", ""), res.get("score", ""), res.get("severity", ""),
                            (res.get("cwe") or {}).get("id", ""), (res.get("cwe") or {}).get("name", ""),
                            res.get("ok"), r["description"]])
        print(f"scored {len(rows)} rows -> {out}")
    elif a.json:
        print(json.dumps(results[0], indent=2, ensure_ascii=False))
    else:
        _print_human(results[0])
    return 0


if __name__ == "__main__":
    sys.exit(main())
