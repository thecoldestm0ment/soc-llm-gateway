#!/usr/bin/env bash
# The second M4 comparison on one GPU pair, unattended: the goals of data/eval2 under three planner settings,
# each into its own folder, for tools/investigate_compare.py (decision 28).
#
#   tools/run_eval.sh <model.gguf> <model_id> <gpus> <port>
#
# Settings: none (the M3 loop), before (the help as in the first comparison, decision 23), all (the help now).
# Run from the repository root. Env: OUT (default data/private/eval2), EVAL (default every folder of
# data/eval2), and run_investigate.sh's own (LLAMA_SERVER, CTX, MAX_STEPS). A setting whose results for this
# model exist is refused, not overwritten. The first comparison (data/eval) ran at commit ad11f32.
set -uo pipefail
[ $# -ge 4 ] || { sed -n '2,11p' "$0"; exit 2; }
out=${OUT:-data/private/eval2}
eval_dirs=${EVAL:-$(echo data/eval2/*)}
settings=(none=none before=overview,drop_values,count_tops,hints all=all)
for s in "${settings[@]}"; do
  if compgen -G "$out/${s%%=*}/results_$2_*.jsonl" > /dev/null; then
    echo "error: $out/${s%%=*} already has results for $2; set OUT to a new folder"; exit 1
  fi
done
for s in "${settings[@]}"; do
  OUT="$out/${s%%=*}" DEMOS="$eval_dirs" PLANNER_HELP="${s#*=}" "$(dirname "$0")/run_investigate.sh" "$@" || exit 1
done
echo "compare: python3 tools/investigate_compare.py --eval $eval_dirs --out $out/compare.md --sheet $out/sheet" \
  "before=$out/before all=$out/all none=$out/none"
