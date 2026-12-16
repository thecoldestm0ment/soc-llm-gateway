#!/usr/bin/env bash
# M3 Task 6 on one GPU pair, unattended: start a llama-server (f16 KV), run socgw-investigate over
# the demo goals (each goal with the LLM picking the steps, and its playbook if it has one), stop
# the server (only the one this script started).
#
#   tools/run_investigate.sh <model.gguf> <model_id> <gpus> <port>
#   e.g. tools/run_investigate.sh ~/models/Meta-Llama-3.1-8B-Instruct-Q4_K_M.gguf llama31-8b-q4km 0,1 8090
#
# Run from the repository root. Env: LLAMA_SERVER (default ~/llama.cpp/build/bin/llama-server),
# CTX (default 32768), OUT (default data/private/investigate), MAX_STEPS (default 4),
# PLANNER_HELP (default all; none is the M3 loop, or a list: overview,drop_values,count_tops,hints,
# file_names,skip_known,rare_rows,clashes),
# DEMOS (default "data/demo data/demo/unrelated data/demo/gap": each folder's incident.jsonl and
# goals.json; results_<id>.jsonl for data/demo, results_<id>_<folder>.jsonl for the others).
set -uo pipefail

if [ $# -lt 4 ]; then
  sed -n '2,14p' "$0"
  exit 2
fi
model=$1 id=$2 gpus=$3 port=$4
llama=${LLAMA_SERVER:-$HOME/llama.cpp/build/bin/llama-server}
ctx=${CTX:-32768}
out=${OUT:-data/private/investigate}
demos=${DEMOS:-data/demo data/demo/unrelated data/demo/gap}
bin=./build/release/tools/socgw-investigate
for d in $demos; do
  [ -f "$d/incident.jsonl" ] && [ -f "$d/goals.json" ] || { echo "error: $d needs incident.jsonl and goals.json"; exit 1; }
done
mkdir -p "$out/logs"
[ -x "$bin" ] || { echo "error: $bin not built (cmake --build --preset release)"; exit 1; }
for v in $(env | grep -o '^LLAMA_ARG_[A-Z_]*'); do unset "$v"; done

split=()
case "$gpus" in *,*) split=(-sm layer -ts "$(echo "$gpus" | sed 's/[0-9]\+/1/g')" --main-gpu 0) ;; esac
commit=$(git rev-parse --verify -q HEAD 2>/dev/null) || commit=unknown
dirty=$(git status --porcelain --untracked-files=no 2>/dev/null | wc -l | tr -d ' ')

pid=""
stop_server() { if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then kill "$pid"; wait "$pid" 2>/dev/null; fi; pid=""; }
trap stop_server EXIT
trap 'stop_server; exit 130' INT TERM

server_log=$out/logs/llama_${id}.log
echo "[$(date '+%F %T')] $id: starting llama-server on GPUs $gpus, port $port (log $server_log)"
CUDA_VISIBLE_DEVICES=$gpus "$llama" -m "$model" -c "$ctx" -ctk f16 -ctv f16 -fa on --parallel 1 -ngl 999 \
  "${split[@]}" --cache-ram 0 --no-context-shift --no-cache-prompt -fit off \
  --host 127.0.0.1 --port "$port" > "$server_log" 2>&1 &
pid=$!
up=0
for _ in $(seq 1 600); do
  kill -0 "$pid" 2>/dev/null || break
  if curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$port/health" | grep -q 200; then up=1; break; fi
  sleep 1
done
if [ "$up" -ne 1 ]; then echo "error: llama-server did not become ready; see $server_log"; tail -5 "$server_log"; exit 1; fi

meta=$(printf '{"gateway_commit":"%s","gateway_dirty_files":%d,"model":"%s","ctx":%d,"kv":"f16","gpus":"%s"}' \
  "$commit" "$dirty" "$model" "$ctx" "$gpus")
for d in $demos; do
  name=$(basename "$d")
  suffix=""; [ "$name" = demo ] || suffix="_$name"
  echo "[$(date '+%F %T')] $id: $d"
  "$bin" --log "$d/incident.jsonl" --goals "$d/goals.json" --out "$out/results_${id}${suffix}.jsonl" \
    --llm "http://127.0.0.1:$port" --model-id "$id" --max-steps "${MAX_STEPS:-4}" --planner-help "${PLANNER_HELP:-all}" --meta "$meta" || exit 1
done
stop_server
echo "[$(date '+%F %T')] $id: investigations done"
