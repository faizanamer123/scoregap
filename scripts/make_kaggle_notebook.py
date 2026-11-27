"""Generate the unattended Kaggle notebook for a training run from scripts/train_unsloth.py.

    python scripts/make_kaggle_notebook.py configs/run3.json notebooks/train_scoregap_run3_kaggle.ipynb

configs/run3.json holds a list of 1-2 train_unsloth.py configs; each gets its own GPU (Kaggle "GPU T4 x2"),
so two recipes train at the same time. The training script is embedded verbatim, the data hashes come
from data/processed/run3/manifest.json, and every run writes <name>_adapter.zip (+ logs) to the output.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def md(text: str) -> dict:
    return {"cell_type": "markdown", "metadata": {}, "source": text.strip("\n").splitlines(keepends=True)}


def code(text: str) -> dict:
    return {"cell_type": "code", "metadata": {}, "execution_count": None, "outputs": [],
            "source": text.strip("\n").splitlines(keepends=True)}


PREFLIGHT_CELL = """
import socket, subprocess
try:
    out = subprocess.run(['nvidia-smi', '--query-gpu=index,name,memory.total', '--format=csv,noheader'],
                         capture_output=True, text=True).stdout
    gpus = [line for line in out.splitlines() if line.strip()]
except FileNotFoundError:
    gpus = []
print('GPUs:', gpus or 'none')
try:
    for host in ('huggingface.co', 'pypi.org', 'download.pytorch.org'):
        socket.getaddrinfo(host, 443)
    online = True
except OSError:
    online = False
print('Internet:', 'on' if online else 'OFF')
assert online, ('Internet is OFF. In the right-hand panel open Session options and switch Internet on '
                '(this needs a phone-verified Kaggle account), then run again.')
assert len(gpus) >= __N_GPUS__, ('Found %d GPU(s); this notebook needs __N_GPUS__. Settings > Accelerator > GPU T4 x2 '
                                 '(needs a phone-verified Kaggle account), then run again.' % len(gpus))
print('Preflight OK')
"""

SMOKE_CELL = """
import importlib.metadata as md, subprocess, sys
TEST = ('import torch; print("torch", torch.__version__, "| CUDA", torch.version.cuda, "| GPU available", torch.cuda.is_available()); '
        'from unsloth import FastLanguageModel; print("unsloth imports OK")')

def import_test():
    r = subprocess.run([sys.executable, '-c', TEST], capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr

def installed(dist):
    try:
        md.version(dist)
        return True
    except md.PackageNotFoundError:
        return False

code, out = import_test()
if code != 0 and 'mslk' in out:
    # mslk (Meta's GenAI kernels, formerly FBGEMM GenAI) only loads with the torch build it was compiled for.
    # ScoreGap never uses those kernels, so remove the mismatched optional package and try again.
    extra = sorted(set(md.packages_distributions().get('mslk', []))
                   | {d for d in ('mslk', 'mslk-cuda', 'mslk-cuda-nightly') if installed(d)})
    print('mslk does not match this torch build; removing', extra, 'and retrying', flush=True)
    subprocess.run([sys.executable, '-m', 'pip', 'uninstall', '-y', *extra], check=False)
    code, out = import_test()
print(out[-4000:])
for dist in ('torch', 'torchao', 'mslk', 'mslk-cuda', 'unsloth', 'unsloth_zoo', 'transformers', 'trl', 'peft',
             'bitsandbytes', 'xformers', 'triton'):
    if installed(dist):
        print(f'{dist:14} {md.version(dist)}')
assert code == 0, 'Unsloth does not import in this environment: see the output above'
print('Smoke test OK')
"""

LAUNCH_CELL = """
import json, os, subprocess, sys, time
CONFIGS = json.loads(r'''__CONFIGS__''')
SESSION_T0 = time.time()
BUDGET_H = max(c['time_budget_hours'] for c in CONFIGS)   # per-GPU wall-clock budget for the whole session
procs = []          # [name, process, log handle, start time, config, gpu]

def launch(gpu, cfg):
    run_cfg = {k: v for k, v in cfg.items() if k not in ('fallback', 'then')}
    env = dict(os.environ, CUDA_VISIBLE_DEVICES=str(gpu), PYTHONUNBUFFERED='1')
    log = open(f"/kaggle/working/{run_cfg['name']}.log", 'w')
    workdir = Path(f"/tmp/run_{run_cfg['name']}"); workdir.mkdir(exist_ok=True)   # own unsloth_compiled_cache per run
    p = subprocess.Popen([sys.executable, '/kaggle/working/train_unsloth.py', '--config', json.dumps(run_cfg)],
                         env=env, stdout=log, stderr=subprocess.STDOUT, cwd=workdir)
    procs.append([run_cfg['name'], p, log, time.time(), cfg, gpu])
    print('started', run_cfg['name'], 'on GPU', gpu, 'pid', p.pid, flush=True)

for gpu, cfg in enumerate(CONFIGS):
    launch(gpu, cfg)
    time.sleep(180)   # stagger start-up (tokenisation and model load share 4 vCPUs and the disk)

def last_progress(name):
    lines = Path(f'/kaggle/working/{name}.log').read_text(errors='replace').splitlines()
    keep = [l for l in lines if ' step ' in l or 'DONE' in l or 'Error' in l or 'Traceback' in l or 'time budget' in l]
    return (keep or lines or [''])[-1][:300]

handled = set()

def follow_up(cfg, key):
    nxt = {**{k: v for k, v in cfg.items() if k not in ('fallback', 'then')}, **cfg[key]}
    if key == 'fallback' and 'then' in cfg:
        nxt['then'] = cfg['then']           # a fallback still runs the planned follow-up
    nxt['time_budget_hours'] = round(BUDGET_H - (time.time() - SESSION_T0) / 3600, 2)
    return nxt

def start_fallbacks():
    for name, p, log, t0, cfg, gpu in list(procs):
        code = p.poll()
        if code is None or name in handled:
            continue
        handled.add(name)
        if code != 0:
            print(name, 'failed with exit code', code, '|', last_progress(name), flush=True)
            if cfg.get('fallback') and time.time() - t0 < 5400:
                fb = follow_up(cfg, 'fallback')
                print('starting fallback', fb['name'], 'on GPU', gpu, 'with budget', fb['time_budget_hours'], 'h', flush=True)
                launch(gpu, fb)
        elif cfg.get('then'):
            nxt = follow_up(cfg, 'then')
            if nxt['time_budget_hours'] >= nxt.pop('min_hours', 3.0):
                print('starting follow-up', nxt['name'], 'on GPU', gpu, 'with budget', nxt['time_budget_hours'], 'h', flush=True)
                launch(gpu, nxt)
            else:
                print('skipping follow-up', nxt['name'], ': only', nxt['time_budget_hours'], 'h left', flush=True)

while True:
    start_fallbacks()                       # before deciding to stop, so an early crash still gets its fallback
    if all(r[1].poll() is not None for r in procs):
        break
    time.sleep(300)
    for name, p, *_ in procs:
        code = p.poll()
        print(time.strftime('%H:%M'), name, 'running' if code is None else f'exit {code}', '|', last_progress(name), flush=True)
for name, p, log, *_ in procs:
    log.close()
    print(name, 'exit code', p.returncode)
"""


def main() -> int:
    cfg_path, out_path = Path(sys.argv[1]), Path(sys.argv[2])
    configs = json.loads(cfg_path.read_text())
    assert 1 <= len(configs) <= 2, "one config per GPU, at most two"
    manifest = json.loads((ROOT / "data/processed/run3/manifest.json").read_text())
    files = sorted({c.get("train_file", "train_all.jsonl") for c in configs}
                   | {f for c in configs for f in c.get("valid_files", ["valid.jsonl", "valid_nocwe.jsonl"])})
    expected = {f: manifest["files"][f] for f in files}
    script = (ROOT / "scripts/train_unsloth.py").read_text()
    models = sorted({(c.get("model_id", "Qwen/Qwen3-1.7B"), c.get("revision", "70d244cc86ccca08cf5af4e1e306ecf908b1ad5e"))
                     for c in configs})
    names = ", ".join(c["name"] for c in configs)

    cells = [
        md(f"""
# ScoreGap run 3: LoRA fine-tunes on GPU T4 x2 (unattended)

**Start it with Save Version → Save & Run All (Commit)**, never by running the cells here: Kaggle cancels idle interactive sessions, while a committed version runs in the background for up to 12 h even with the browser closed.
**Settings:** Accelerator **GPU T4 x2**, **Internet on**. **Input:** the `scoregap-run3` dataset
(`train_all.jsonl`, `valid.jsonl`, `valid_nocwe.jsonl`, built by `python -m scoregap.data.build_run3`;
NIST labels, CVEs published 2019-2025; the frozen 2026 test set is not in it).

Runs ({len(configs)}, one per GPU, in parallel): **{names}**.
Each run stops itself before its time budget, so the notebook always finishes and saves its output.
If a run crashes in its first 90 minutes, its `fallback` settings (if any) are started on the same GPU.
Outputs:
`/kaggle/working/<name>_adapter.zip` (LoRA adapter + run.json) and `<name>.log`.
"""),
        md("## 0. Preflight: stop early if Internet or the GPUs are missing"),
        code(PREFLIGHT_CELL.replace("__N_GPUS__", str(len(configs)))),
        md("## 1. Install (same pinned stack as run 2)"),
        code("""
%pip install -q torch torchvision torchaudio xformers --index-url https://download.pytorch.org/whl/cu128
%pip install -q unsloth==2026.11.11 pyyaml
%pip install -q --no-deps --upgrade "torchao>=0.16.0"
%pip install -q transformers==4.57.6
%pip install -q --no-deps trl==0.22.2
"""),
        md("## 1b. Check that Unsloth imports, exactly as the training processes will"),
        code(SMOKE_CELL),
        md("## 2. Find and verify the data (sha256 must match the laptop build)"),
        code(f"""
import hashlib, json, shutil
from pathlib import Path
EXPECTED = {json.dumps(expected, indent=1)}
DATA = Path('/kaggle/working/data'); DATA.mkdir(parents=True, exist_ok=True)
for z in sorted(Path('/kaggle/input').rglob('scoregap*.zip')):   # Kaggle usually unpacks uploads; handle a kept zip too
    print('unpacking', z); shutil.unpack_archive(z, DATA)
for name, digest in EXPECTED.items():
    if not (DATA / name).exists():
        found = sorted(Path('/kaggle/input').rglob(name))
        assert found, f'{{name}} not found under /kaggle/input - attach the scoregap-run3 dataset'
        shutil.copy(found[0], DATA / name)
    got = hashlib.sha256((DATA / name).read_bytes()).hexdigest()
    print(name, sum(1 for _ in open(DATA / name)), 'rows, sha256', got[:16])
    assert got == digest, f'{{name}} differs from the laptop build'
"""),
        md("## 3. Training script (identical to `scripts/train_unsloth.py` in the repo)"),
        code("%%writefile /kaggle/working/train_unsloth.py\n" + script),
        md("## 4. Download the pinned base model(s) once, before the parallel runs start"),
        code(f"""
from huggingface_hub import snapshot_download
for repo, rev in {json.dumps(models)}:
    path = snapshot_download(repo, revision=rev)
    print(repo, rev[:10], '->', path)
"""),
        md("## 5. Launch one run per GPU and wait (progress every 5 minutes)"),
        code(LAUNCH_CELL.replace("__CONFIGS__", json.dumps(configs, indent=1))),
        md("## 6. Collect outputs (fall back to the last exported adapter if a run crashed)"),
        code("""
import glob
for name in [r[0] for r in procs]:
    root = Path('/kaggle/working') / name
    zip_path = Path(f'/kaggle/working/{name}_adapter.zip')
    if not zip_path.exists() and (root / 'adapter_latest').exists():
        shutil.make_archive(f'/kaggle/working/{name}_adapter_latest', 'zip', root / 'adapter_latest')
        print(name, 'crashed or stopped early: saved', f'{name}_adapter_latest.zip')
    run_json = root / 'adapter' / 'run.json'
    if run_json.exists():
        r = json.loads(run_json.read_text())
        evals = [(h['step'], round(h['eval_loss'], 4)) for h in r['log_history'] if 'eval_loss' in h]
        print(name, '| rows used', r['n_train_rows_used'], '| steps', r['global_step'], '/', r['max_steps'],
              '| hours', round(r['training_seconds'] / 3600, 2), '| stopped_by_budget', r['stopped_by_budget'],
              '| peak VRAM GiB', round(r['peak_vram_bytes'] / 2**30, 2))
        print('  eval loss by step:', evals)
    shutil.rmtree(root / 'checkpoints', ignore_errors=True)
shutil.rmtree('/kaggle/working/data', ignore_errors=True)
for p in sorted(Path('/kaggle/working').iterdir()):
    print(p.name, p.stat().st_size if p.is_file() else '(dir)')
"""),
    ]
    nb = {"cells": cells, "metadata": {"kernelspec": {"display_name": "Python 3", "language": "python", "name": "python3"},
                                       "language_info": {"name": "python"}},
          "nbformat": 4, "nbformat_minor": 5}
    out_path.write_text(json.dumps(nb, indent=1) + "\n")
    print("wrote", out_path, "with runs:", names)
    return 0


if __name__ == "__main__":
    sys.exit(main())
