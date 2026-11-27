"""Measure how fast and how heavy ScoreGap is on this machine (run with nothing else busy).

    .venv/bin/python scripts/benchmark_speed.py --gguf models/gguf/scoregap-1.7b-run2-q4_k_m.gguf --name run2

Uses 2025 validation CVEs (never the test set). Measures, for the GGUF given:
  * cold start: launching llama-server until /health answers (model load included);
  * one request at a time on the GPU (Metal) and on the CPU only: end-to-end latency, prompt and
    generation tokens/s (llama.cpp's own timings);
  * throughput with 8 requests in flight (batch use, e.g. a CSV of CVEs);
  * the app's real path, ScoreGap.predict() with grammar + per-metric confidence;
  * memory: resident set size and macOS physical footprint of the llama-server process.
Writes results/benchmarks/<name>.json and prints a summary table.
"""

from __future__ import annotations

import argparse
import json
import platform
import re
import statistics
import subprocess
import sys
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from scoregap.inference.llm_client import LocalServer  # noqa: E402
from scoregap.prompts import chat as build_chat  # noqa: E402


def sh(cmd: list[str]) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=60).stdout.strip()
    except Exception:
        return ""


def memory_mb(pid: int) -> dict:
    rss_kb = sh(["ps", "-o", "rss=", "-p", str(pid)])
    out = {"rss_mb": round(int(rss_kb) / 1024, 1) if rss_kb.isdigit() else None}
    fp = sh(["footprint", str(pid)])
    m = re.search(r"Footprint:\s*([\d.]+)\s*([KMG]B)", fp)
    if m:
        scale = {"KB": 1 / 1024, "MB": 1, "GB": 1024}[m.group(2)]
        out["phys_footprint_mb"] = round(float(m.group(1)) * scale, 1)
    return out


def request(url: str, description: str) -> dict:
    payload = {"messages": build_chat(description), "temperature": 0, "top_k": 1, "max_tokens": 96, "stream": False,
               "cache_prompt": False, "chat_template_kwargs": {"enable_thinking": False}}
    req = urllib.request.Request(url + "/v1/chat/completions", json.dumps(payload).encode(),
                                 {"Content-Type": "application/json"})
    t0 = time.perf_counter()
    with urllib.request.urlopen(req, timeout=600) as r:
        data = json.load(r)
    seconds = time.perf_counter() - t0
    t = data.get("timings", {})
    return {"seconds": seconds, "prompt_tokens": t.get("prompt_n"), "prompt_tps": t.get("prompt_per_second"),
            "gen_tokens": t.get("predicted_n"), "gen_tps": t.get("predicted_per_second")}


def summarize(rows: list[dict]) -> dict:
    s = sorted(r["seconds"] for r in rows)
    pick = lambda q: s[min(len(s) - 1, int(q * len(s)))]
    mean = lambda k: round(statistics.mean(r[k] for r in rows if r.get(k)), 1) if any(r.get(k) for r in rows) else None
    return {"n": len(rows), "latency_median_s": round(statistics.median(s), 3), "latency_p90_s": round(pick(0.9), 3),
            "prompt_tokens_mean": mean("prompt_tokens"), "prompt_tokens_per_s": mean("prompt_tps"),
            "gen_tokens_mean": mean("gen_tokens"), "gen_tokens_per_s": mean("gen_tps")}


def server_phase(gguf: Path, descriptions: list[str], *, gpu_layers: int, parallel: int, n_seq: int, n_batch: int) -> dict:
    srv = LocalServer(gguf, ctx=4096 * max(parallel, 1), parallel=parallel, gpu_layers=gpu_layers,
                      log_path=ROOT / "results" / "benchmarks" / f"server_ngl{gpu_layers}_np{parallel}.log")
    t0 = time.perf_counter()
    srv.start()
    cold = time.perf_counter() - t0
    out = {"gpu_layers": gpu_layers, "parallel": parallel, "cold_start_s": round(cold, 2)}
    try:
        out["memory_after_load"] = memory_mb(srv.proc.pid)
        request(srv.url, descriptions[0])                       # warm-up (first Metal kernels compile here)
        if n_seq:
            seq = [request(srv.url, d) for d in descriptions[1:1 + n_seq]]
            out["sequential"] = summarize(seq)
        if n_batch:
            batch = descriptions[1:1 + n_batch]
            t1 = time.perf_counter()
            with ThreadPoolExecutor(parallel) as pool:
                rows = list(pool.map(lambda d: request(srv.url, d), batch))
            wall = time.perf_counter() - t1
            out["batch"] = {"n": len(batch), "wall_s": round(wall, 2), "cves_per_s": round(len(batch) / wall, 2),
                            **{k: v for k, v in summarize(rows).items() if k.startswith("latency")}}
        out["memory_peak_seen"] = memory_mb(srv.proc.pid)
    finally:
        srv.stop()
    return out


def app_phase(gguf: Path, descriptions: list[str], n: int) -> dict:
    from scoregap.inference.predict import ScoreGap
    t0 = time.perf_counter()
    with ScoreGap(gguf=gguf) as sg:
        cold = time.perf_counter() - t0
        sg.predict(descriptions[0])
        secs = []
        for d in descriptions[1:1 + n]:
            t1 = time.perf_counter()
            sg.predict(d, constrained=True, confidence=True)
            secs.append(time.perf_counter() - t1)
    secs.sort()
    return {"cold_start_s": round(cold, 2), "n": len(secs), "latency_median_s": round(statistics.median(secs), 3),
            "latency_p90_s": round(secs[int(0.9 * len(secs))], 3)}


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--gguf", type=Path, required=True)
    p.add_argument("--name", required=True)
    p.add_argument("--records", type=Path, default=ROOT / "data/processed/run3/valid_nocwe_records.jsonl")
    p.add_argument("--n-seq", type=int, default=40)
    p.add_argument("--n-batch", type=int, default=160)
    p.add_argument("--n-cpu", type=int, default=15)
    a = p.parse_args()
    (ROOT / "results" / "benchmarks").mkdir(parents=True, exist_ok=True)
    descriptions = [json.loads(l)["description"] for l in a.records.read_text().splitlines() if l.strip()]

    result = {
        "name": a.name, "gguf": str(a.gguf), "gguf_bytes": a.gguf.stat().st_size,
        "machine": {"cpu": sh(["sysctl", "-n", "machdep.cpu.brand_string"]),
                    "memory_gb": round(int(sh(["sysctl", "-n", "hw.memsize"]) or 0) / 2**30, 1),
                    "macos": platform.mac_ver()[0], "llama_server": (sh(["llama-server", "--version"]) or "").splitlines()[:1]},
        "records": str(a.records), "when": time.strftime("%Y-%m-%d %H:%M:%S %Z"),
    }
    print("Metal, one request at a time ...", flush=True)
    result["metal_single"] = server_phase(a.gguf, descriptions, gpu_layers=99, parallel=1, n_seq=a.n_seq, n_batch=0)
    print("Metal, 8 requests in flight ...", flush=True)
    result["metal_batch8"] = server_phase(a.gguf, descriptions, gpu_layers=99, parallel=8, n_seq=0, n_batch=a.n_batch)
    print("CPU only, one request at a time ...", flush=True)
    result["cpu_single"] = server_phase(a.gguf, descriptions, gpu_layers=0, parallel=1, n_seq=a.n_cpu, n_batch=0)
    print("App path (grammar + confidence) ...", flush=True)
    result["app_predict"] = app_phase(a.gguf, descriptions, n=20)

    out = ROOT / "results" / "benchmarks" / f"{a.name}.json"
    out.write_text(json.dumps(result, indent=2) + "\n")
    ms, mb, cs, ap = result["metal_single"], result["metal_batch8"], result["cpu_single"], result["app_predict"]
    print(f"\nGGUF {result['gguf_bytes']/1e9:.2f} GB on {result['machine']['cpu']} ({result['machine']['memory_gb']} GB)")
    print(f"cold start (Metal): {ms['cold_start_s']} s; memory after load: {ms['memory_after_load']}")
    print(f"Metal single: median {ms['sequential']['latency_median_s']} s, p90 {ms['sequential']['latency_p90_s']} s, "
          f"prompt {ms['sequential']['prompt_tokens_per_s']} tok/s, gen {ms['sequential']['gen_tokens_per_s']} tok/s")
    print(f"Metal 8 in flight: {mb['batch']['cves_per_s']} CVEs/s; memory {mb['memory_peak_seen']}")
    print(f"CPU only single: median {cs['sequential']['latency_median_s']} s, gen {cs['sequential']['gen_tokens_per_s']} tok/s; "
          f"memory {cs['memory_peak_seen']}")
    print(f"app predict (grammar + confidence): median {ap['latency_median_s']} s, p90 {ap['latency_p90_s']} s")
    print("wrote", out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
