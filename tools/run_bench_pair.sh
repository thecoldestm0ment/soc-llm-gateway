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
#      OUT (default data/private/bench: tasks.jsonl in, results_*.jsonl and logs out),
#      MAX (optional: at most this many new tasks per bench call, for a dry run),
#      MODES (default "retrieve stuff"; e.g. MODES=retrieve to run only the gateway),
#      TIME_MATCH (default normalized; text = the M2 baseline of the M3 time comparison, written
#      to results_*_m2time.jsonl next to the normalized results),
#      QUESTION_TIME (default on; off = the planner's time as written, the M3.1 behaviour, written
#      to results_*_noqt.jsonl; with TIME_MATCH=text it is always off),
#      ABSENT_FIELDS (default drop; keep = filters on fields the log lacks stay, the M3.2
#      behaviour, written to results_*_keepabsent.jsonl).
# The task file, llama-server and model sha256, the gateway commit, ctx, the KV line of the server
# log and the GPU names are passed to socgw-bench as the run's conditions (--meta): a results
# file is never resumed under different ones.
set -uo pipefail

if [ $# -lt 4 ]; then
  sed -n '2,23p' "$0"
  exit 2
fi
model=$1 id=$2 gpus=$3 port=$4
shift 4
kvs=("$@")
[ ${#kvs[@]} -eq 0 ] && kvs=(f16 q4_0)

llama=${LLAMA_SERVER:-$HOME/llama.cpp/build/bin/llama-server}
ctx=${CTX:-131072}
bench=./build/release/tools/socgw-bench
out=${OUT:-data/private/bench}
tm=${TIME_MATCH:-normalized}
qt=${QUESTION_TIME:-on}
case "$qt" in on|off) ;; *) echo "error: QUESTION_TIME must be on or off"; exit 2 ;; esac
case "$tm" in
  normalized) suffix=""; [ "$qt" = off ] && suffix="_noqt" ;;
  text) suffix="_m2time"; qt=off ;;
  *) echo "error: TIME_MATCH must be normalized or text"; exit 2 ;;
esac
af=${ABSENT_FIELDS:-drop}
case "$af" in drop) ;; keep) suffix="${suffix}_keepabsent" ;; *) echo "error: ABSENT_FIELDS must be drop or keep"; exit 2 ;; esac
mkdir -p "$out/logs"
[ -x "$bench" ] || { echo "error: $bench not built (cmake --build --preset release)"; exit 1; }
[ -f "$out/tasks.jsonl" ] || { echo "error: $out/tasks.jsonl missing (run tools/export_bench.py)"; exit 1; }
[ -z "${LLAMA_ATTN_ROT_DISABLE:-}" ] || { echo "error: LLAMA_ATTN_ROT_DISABLE is set; unset it (memory-cliff ran with rotation on)"; exit 1; }
for v in $(env | grep -o '^LLAMA_ARG_[A-Z_]*'); do unset "$v"; done

split=()
case "$gpus" in *,*) split=(-sm layer -ts "$(echo "$gpus" | sed 's/[0-9]\+/1/g')" --main-gpu 0) ;; esac

# the run's conditions, compared by socgw-bench on every (re)start of a results file
echo "[$(date '+%F %T')] hashing the task file, llama-server and the model (once)..."
tasks_sha=$(sha256sum "$out/tasks.jsonl" | cut -d' ' -f1)
llama_sha=$(sha256sum "$llama" | cut -d' ' -f1)
model_sha=$(sha256sum "$model" | cut -d' ' -f1)
commit=$(git rev-parse --verify -q HEAD 2>/dev/null) || commit=unknown
dirty=$(git status --porcelain --untracked-files=no 2>/dev/null | wc -l | tr -d ' ')
gpu_names=$(nvidia-smi --query-gpu=name --format=csv,noheader -i "$gpus" 2>/dev/null | paste -sd'|' - || true)
[ -n "$gpu_names" ] || gpu_names=unknown
if [ "$dirty" -ne 0 ]; then echo "warning: $dirty tracked files differ from commit $commit (recorded in the meta)"; fi

pid=""
stop_server() { if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then kill "$pid"; wait "$pid" 2>/dev/null; fi; pid=""; }
trap stop_server EXIT
trap 'stop_server; exit 130' INT TERM

for kv in "${kvs[@]}"; do
  log=$out/logs/llama_${id}_${kv}${suffix}.log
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
  kv_log=$(grep -m1 'llama_kv_cache: size' "$log" | sed 's/.*llama_kv_cache: //; s/  */ /g')
  echo "[$(date '+%F %T')] $id kv=$kv: $kv_log"
  meta=$(printf '{"tasks_sha256":"%s","gateway_commit":"%s","gateway_dirty_files":%d,"llama_server":"%s","llama_server_sha256":"%s","model":"%s","model_sha256":"%s","ctx":%d,"kv":"%s","kv_cache_log":"%s","gpus":"%s","gpu_names":"%s"}' \
    "$tasks_sha" "$commit" "$dirty" "$llama" "$llama_sha" "$model" "$model_sha" "$ctx" "$kv" "$kv_log" "$gpus" "$gpu_names")
  for mode in ${MODES:-retrieve stuff}; do
    echo "[$(date '+%F %T')] $id kv=$kv mode=$mode time=$tm question_time=$qt absent_fields=$af"
    "$bench" --tasks "$out/tasks.jsonl" --model-id "$id" --mode "$mode" --kv "$kv" --meta "$meta" --time-match "$tm" \
      --question-time "$qt" --absent-fields "$af" \
      --llm "http://127.0.0.1:$port" --out "$out/results_${id}_${mode}_${kv}${suffix}.jsonl" ${MAX:+--max "$MAX"} || exit 1
  done
  stop_server
done
echo "[$(date '+%F %T')] $id: all conditions done"
