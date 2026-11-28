#!/usr/bin/env bash
# One GPU pair's M2 bench, unattended: for each KV type, start a llama-server with
# memory-cliff's settings, check the KV type in its log, run socgw-bench in retrieve then
# stuff mode, and stop that server (only the one this script started).
#
#   tools/run_bench_pair.sh <model.gguf> <model_id> <gpus> <port> [kv ...]   (default kv: f16 q4_0)
#   e.g. tools/run_bench_pair.sh ~/models/Meta-Llama-3.1-8B-Instruct-Q4_K_M.gguf llama31-8b-q4km 0,1 8090
#
# Run from the repository root after tools/export_bench.py wrote data/private/bench/tasks.jsonl.
# Safe to run again after a stop: socgw-bench skips the tasks already in its results file.
# Env: LLAMA_SERVER (default ~/llama.cpp/build/bin/llama-server), CTX (default 131072),
#      MAX (optional: at most this many new tasks per bench call, for a dry run).
set -uo pipefail

if [ $# -lt 4 ]; then
  sed -n '2,13p' "$0"
  exit 2
fi
model=$1 id=$2 gpus=$3 port=$4
shift 4
kvs=("$@")
[ ${#kvs[@]} -eq 0 ] && kvs=(f16 q4_0)

llama=${LLAMA_SERVER:-$HOME/llama.cpp/build/bin/llama-server}
ctx=${CTX:-131072}
bench=./build/release/tools/socgw-bench
out=data/private/bench
mkdir -p "$out/logs"
[ -x "$bench" ] || { echo "error: $bench not built (cmake --build --preset release)"; exit 1; }
[ -f "$out/tasks.jsonl" ] || { echo "error: $out/tasks.jsonl missing (run tools/export_bench.py)"; exit 1; }
[ -z "${LLAMA_ATTN_ROT_DISABLE:-}" ] || { echo "error: LLAMA_ATTN_ROT_DISABLE is set; unset it (memory-cliff ran with rotation on)"; exit 1; }
for v in $(env | grep -o '^LLAMA_ARG_[A-Z_]*'); do unset "$v"; done

split=()
case "$gpus" in *,*) split=(-sm layer -ts "$(echo "$gpus" | sed 's/[0-9]\+/1/g')" --main-gpu 0) ;; esac

pid=""
stop_server() { if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then kill "$pid"; wait "$pid" 2>/dev/null; fi; pid=""; }
trap stop_server EXIT
trap 'stop_server; exit 130' INT TERM

for kv in "${kvs[@]}"; do
  log=$out/logs/llama_${id}_${kv}.log
  echo "[$(date '+%F %T')] $id kv=$kv: starting llama-server on GPUs $gpus, port $port (log $log)"
  CUDA_VISIBLE_DEVICES=$gpus "$llama" -m "$model" -c "$ctx" -ctk "$kv" -ctv "$kv" -fa on --parallel 1 -ngl 999 \
    "${split[@]}" --cache-ram 0 --no-context-shift --no-cache-prompt -fit off -lv 4 \
    --host 127.0.0.1 --port "$port" > "$log" 2>&1 &
  pid=$!
  up=0
  for _ in $(seq 1 600); do
    kill -0 "$pid" 2>/dev/null || break
    if curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$port/health" | grep -q 200; then up=1; break; fi
    sleep 1
  done
  if [ "$up" -ne 1 ]; then echo "error: llama-server did not become ready; see $log"; tail -5 "$log"; stop_server; exit 1; fi
  if ! grep -q "K ($kv)" "$log" || ! grep -q "V ($kv)" "$log"; then
    echo "error: the server log does not show K ($kv) / V ($kv); not running this condition"; grep -m2 "llama_kv_cache: size" "$log"
    stop_server; exit 1
  fi
  echo "[$(date '+%F %T')] $id kv=$kv: $(grep -m1 'llama_kv_cache: size' "$log" | sed 's/.*llama_kv_cache: //')"
  for mode in retrieve stuff; do
    echo "[$(date '+%F %T')] $id kv=$kv mode=$mode"
    "$bench" --tasks "$out/tasks.jsonl" --model-id "$id" --mode "$mode" --kv "$kv" \
      --llm "http://127.0.0.1:$port" --out "$out/results_${id}_${mode}_${kv}.jsonl" ${MAX:+--max "$MAX"} || exit 1
  done
  stop_server
done
echo "[$(date '+%F %T')] $id: all conditions done"
