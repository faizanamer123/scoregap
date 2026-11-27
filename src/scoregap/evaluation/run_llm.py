"""Run a GGUF model over a records file and save its predictions.

Used for every language-model condition (base zero-shot, base few-shot, fine-tuned),
so they share the prompt, decoding settings and parser.

    python -m scoregap.evaluation.run_llm --gguf models/gguf/base-1.7b-q4_k_m.gguf \
        --records data/processed/test_2026.jsonl --name base_zeroshot

Writes results/predictions/<name>.jsonl and <name>.meta.json. Re-running resumes:
ids already in the output file are skipped.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from scoregap.inference.llm_client import LocalServer, chat
from scoregap.inference.parser import parse_model_output
from scoregap.prompts import SYSTEM_PROMPT, chat as build_chat

ROOT = Path(__file__).resolve().parents[3]
PRED_DIR = ROOT / "results" / "predictions"


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 22), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines() if line.strip()]


def predict_one(url: str, row: dict, few_shot: list[dict], max_tokens: int, retriever=None,
                grammar: str | None = None) -> dict:
    if retriever is not None:
        few_shot = retriever.examples(row["description"])
    messages = build_chat(row["description"], few_shot)
    try:
        result = chat(url, messages, max_tokens=max_tokens, grammar=grammar)
    except Exception as exc:  # recorded as an invalid prediction, never dropped
        result = {"content": "", "prompt_tokens": None, "completion_tokens": None, "seconds": None,
                  "error": f"{type(exc).__name__}: {exc}"}
    parsed = parse_model_output(result["content"])
    return {"id": row["id"], "vector": parsed.vector, "cwe": parsed.cwe, "strict_json": parsed.strict_json,
            "recovered": parsed.recovered, "raw": result["content"], "seconds": result["seconds"],
            "prompt_tokens": result["prompt_tokens"], "completion_tokens": result["completion_tokens"],
            **({"error": result["error"]} if "error" in result else {})}


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--gguf", type=Path, required=True)
    p.add_argument("--records", type=Path, required=True)
    p.add_argument("--name", required=True)
    p.add_argument("--few-shot-file", type=Path, help="JSON list of {description, vector, cwe}")
    p.add_argument("--retrieval-k", type=int, help="per-query few-shot: k most similar training examples")
    p.add_argument("--limit", type=int)
    p.add_argument("--parallel", type=int, default=4)
    p.add_argument("--max-tokens", type=int, default=96)
    p.add_argument("--ctx", type=int, default=16384)
    p.add_argument("--gpu-layers", type=int, default=99)
    p.add_argument("--threads", type=int)
    p.add_argument("--out-dir", type=Path, default=PRED_DIR)
    p.add_argument("--grammar", action="store_true",
                   help="grammar-constrained decoding (the shipped CLI/app default; see inference.predict.grammar)")
    a = p.parse_args(argv)

    rows = read_jsonl(a.records)[: a.limit] if a.limit else read_jsonl(a.records)
    few_shot = json.loads(a.few_shot_file.read_text()) if a.few_shot_file else []
    retriever = None
    if a.retrieval_k:
        from scoregap.baselines.fewshot import Retriever
        retriever = Retriever(k=a.retrieval_k)
    gbnf = None
    if a.grammar:
        from scoregap.inference.predict import grammar
        gbnf = grammar()
    a.out_dir.mkdir(parents=True, exist_ok=True)
    out_path = a.out_dir / f"{a.name}.jsonl"
    done = {json.loads(l)["id"] for l in out_path.read_text().splitlines()} if out_path.exists() else set()
    todo = [r for r in rows if r["id"] not in done]
    print(f"{a.name}: {len(rows)} rows, {len(done)} already done, {len(todo)} to run", flush=True)

    log = a.out_dir / f"{a.name}.server.log"
    server = LocalServer(a.gguf, ctx=a.ctx, parallel=a.parallel, gpu_layers=a.gpu_layers, threads=a.threads,
                         log_path=log)
    start = time.time()
    with server, open(out_path, "a", encoding="utf-8") as out, ThreadPoolExecutor(a.parallel) as pool:
        futures = [pool.submit(predict_one, server.url, r, few_shot, a.max_tokens, retriever, gbnf) for r in todo]
        for i, fut in enumerate(as_completed(futures), 1):
            out.write(json.dumps(fut.result(), ensure_ascii=False) + "\n")
            out.flush()
            if i % 100 == 0 or i == len(todo):
                rate = i / (time.time() - start)
                print(f"  {i}/{len(todo)}  {rate:.2f} rows/s", flush=True)
    elapsed = time.time() - start

    try:
        version = subprocess.run([server.binary, "--version"], capture_output=True, text=True).stderr.strip().splitlines()[0]
    except Exception:
        version = None
    meta = {"name": a.name, "gguf": str(a.gguf), "gguf_sha256": file_sha256(a.gguf), "records": str(a.records),
            "records_sha256": file_sha256(a.records), "n_rows": len(rows), "few_shot_ids": [x.get("id") for x in few_shot],
            "few_shot_k": len(few_shot), "retrieval_k": a.retrieval_k, "system_prompt_sha256": hashlib.sha256(SYSTEM_PROMPT.encode()).hexdigest(),
            "decoding": {"temperature": 0, "top_k": 1, "max_tokens": a.max_tokens, "thinking": False,
                         "grammar": bool(a.grammar),
                         "grammar_sha256": hashlib.sha256(gbnf.encode()).hexdigest() if gbnf else None},
            "server": {"ctx": a.ctx, "parallel": a.parallel, "gpu_layers": a.gpu_layers, "threads": a.threads},
            "llama_cpp_version": version, "seconds_this_run": round(elapsed, 1), "rows_this_run": len(todo)}
    (a.out_dir / f"{a.name}.meta.json").write_text(json.dumps(meta, indent=2) + "\n")
    print(f"done in {elapsed:.0f}s -> {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
