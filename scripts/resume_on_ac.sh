#!/usr/bin/env bash
# Wait for AC power, then finish the run-3 evaluation (E-20). Every step resumes or is safe to repeat.
# On battery this Mac drops into maintenance sleep and throttles, and llama.cpp ran at ~0.7 rows/min.
set -uo pipefail
cd "$(dirname "$0")/.."
until pmset -g batt | grep -q "AC Power"; do sleep 60; done
echo "== AC power at $(date +%H:%M); resuming" | tee -a results/run3_test.log
# caffeinate -is: no idle or system sleep while this runs on AC power
caffeinate -is bash -c '
  scripts/run_r3a_test.sh >> results/run3_test.log 2>&1 || { echo "TEST_FAILED $(date +%H:%M)"; exit 1; }
  echo "TEST_DONE $(date +%H:%M)"
  .venv/bin/python -u -m scoregap.baselines.classical --variants tfidf_r3_new80k --jobs 2 > results/tfidf_r3.log 2>&1 \
      && echo "TFIDF_DONE $(date +%H:%M)" || echo "TFIDF_FAILED $(date +%H:%M)"
  scripts/run_final_eval.sh > results/final_eval.log 2>&1 && echo "EVAL_DONE $(date +%H:%M)" || echo EVAL_FAILED
  .venv/bin/python scripts/benchmark_speed.py --gguf models/gguf/scoregap-1.7b-r3a-q4_k_m.gguf --name r3a_q4km \
      > results/benchmark_r3a.log 2>&1 && echo "BENCH_DONE $(date +%H:%M)" || echo BENCH_FAILED
  .venv/bin/python scripts/calibration.py --gguf models/gguf/scoregap-1.7b-r3a-q4_k_m.gguf --name r3a \
      > results/calibration_r3a.log 2>&1 && echo "CALIB_DONE $(date +%H:%M)" || echo CALIB_FAILED
'
echo "CHAIN_DONE $(date +%H:%M)"
