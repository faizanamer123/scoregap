"""Talk to a local llama.cpp server. Never contacts anything but 127.0.0.1.

`LocalServer` starts `llama-server` for one GGUF file and stops it afterwards;
`chat()` sends one OpenAI-style chat request with greedy decoding.
"""

from __future__ import annotations

import functools
import json
import shutil
import socket
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path

LOCALHOST = "127.0.0.1"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind((LOCALHOST, 0))
        return s.getsockname()[1]


@functools.lru_cache(maxsize=None)
def _supports(binary: str, flag: str) -> bool:
    """True if this llama-server build lists `flag` in its --help output (older builds reject unknown flags)."""
    try:
        out = subprocess.run([binary, "--help"], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return False
    return flag in (out.stdout + out.stderr)


class LocalServer:
    """Context manager around `llama-server` bound to 127.0.0.1 only."""

    def __init__(self, gguf: str | Path, *, port: int | None = None, ctx: int = 16384, parallel: int = 4,
                 gpu_layers: int = 99, threads: int | None = None, log_path: str | Path | None = None,
                 binary: str = "llama-server"):
        self.gguf = Path(gguf)
        if not self.gguf.exists():
            raise FileNotFoundError(self.gguf)
        self.binary = shutil.which(binary) or binary
        self.port = port or _free_port()
        self.args = [self.binary, "-m", str(self.gguf), "--host", LOCALHOST, "--port", str(self.port),
                     "-c", str(ctx), "-np", str(parallel), "-ngl", str(gpu_layers), "--jinja"]
        if _supports(self.binary, "--cache-ram"):
            # Recent llama.cpp keeps an extra host-memory prompt cache of up to 8 GB by default. On a 16 GB
            # laptop that pushed the machine into swap during long batch runs (E-20); outputs do not depend on it.
            self.args += ["--cache-ram", "0"]
        if threads:
            self.args += ["-t", str(threads)]
        self.log_path = Path(log_path) if log_path else None
        self.proc: subprocess.Popen | None = None

    @property
    def url(self) -> str:
        return f"http://{LOCALHOST}:{self.port}"

    def start(self, timeout: float = 180) -> "LocalServer":
        log = open(self.log_path, "w") if self.log_path else subprocess.DEVNULL
        self.proc = subprocess.Popen(self.args, stdout=log, stderr=subprocess.STDOUT)
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError(f"llama-server exited early (code {self.proc.returncode}); see {self.log_path}")
            try:
                with urllib.request.urlopen(self.url + "/health", timeout=2) as r:
                    if r.status == 200:
                        return self
            except (urllib.error.URLError, ConnectionError, TimeoutError):
                pass
            time.sleep(0.5)
        self.stop()
        raise TimeoutError("llama-server did not become healthy")

    def stop(self) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=20)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        self.proc = None

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.stop()


def chat(base_url: str, messages: list[dict], *, max_tokens: int = 96, timeout: float = 300,
         grammar: str | None = None) -> dict:
    """Greedy chat completion. Returns {"content", "prompt_tokens", "completion_tokens", "seconds"}."""
    if not base_url.startswith(f"http://{LOCALHOST}") and not base_url.startswith("http://localhost"):
        raise ValueError("ScoreGap only talks to a model on this computer")
    payload = {"messages": messages, "temperature": 0, "top_k": 1, "max_tokens": max_tokens, "stream": False,
               "cache_prompt": True, "chat_template_kwargs": {"enable_thinking": False}}
    if grammar:
        payload["grammar"] = grammar
    request = urllib.request.Request(base_url.rstrip("/") + "/v1/chat/completions", json.dumps(payload).encode(),
                                     {"Content-Type": "application/json"})
    start = time.time()
    with urllib.request.urlopen(request, timeout=timeout) as response:
        data = json.load(response)
    usage = data.get("usage", {})
    return {"content": data["choices"][0]["message"].get("content") or "",
            "prompt_tokens": usage.get("prompt_tokens"), "completion_tokens": usage.get("completion_tokens"),
            "seconds": round(time.time() - start, 3)}
