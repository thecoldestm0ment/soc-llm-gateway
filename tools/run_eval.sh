#!/usr/bin/env bash
# The M4 comparison on one GPU pair, unattended: the goals of data/eval under three planner settings,
# each into its own folder, for tools/investigate_compare.py.
#
#   tools/run_eval.sh <model.gguf> <model_id> <gpus> <port>
#
# Run from the repository root. Env: OUT (default data/private/eval), EVAL (default "data/eval/stolen_key
# data/eval/bad_installer data/eval/lateral data/eval/quiet_day"), and run_investigate.sh's own
# (LLAMA_SERVER, CTX, MAX_STEPS). A setting whose results for this model exist is refused, not overwritten.
set -uo pipefail
[ $# -ge 4 ] || { sed -n '2,10p' "$0"; exit 2; }
out=${OUT:-data/private/eval}
eval_dirs=${EVAL:-data/eval/stolen_key data/eval/bad_installer data/eval/lateral data/eval/quiet_day}
settings=(none=none all=all no_drop=overview,count_tops,hints,file_names)
for s in "${settings[@]}"; do
  if compgen -G "$out/${s%%=*}/results_$2_*.jsonl" > /dev/null; then
    echo "error: $out/${s%%=*} already has results for $2; set OUT to a new folder"; exit 1
  fi
done
for s in "${settings[@]}"; do
  OUT="$out/${s%%=*}" DEMOS="$eval_dirs" PLANNER_HELP="${s#*=}" "$(dirname "$0")/run_investigate.sh" "$@" || exit 1
done
echo "compare: python3 tools/investigate_compare.py --eval $eval_dirs --out $out/compare.md --sheet $out/sheet" \
  "none=$out/none all=$out/all no_drop=$out/no_drop"
