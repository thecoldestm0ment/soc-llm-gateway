#!/usr/bin/env bash
# The third M4 comparison on one GPU pair, unattended: the goals of data/eval3 under three planner settings,
# each into its own folder, for tools/investigate_compare.py (decision 31).
#
#   tools/run_eval.sh <model.gguf> <model_id> <gpus> <port>
#
# Settings: before (all the help of the second comparison), rare (with rare_rows, decision 29), all (with clashes
# too, decision 30).
# Run from the repository root. Env: OUT (default data/private/eval3), EVAL (default every folder of
# data/eval3), and run_investigate.sh's own (LLAMA_SERVER, CTX, MAX_STEPS). A setting whose results for this
# model exist is refused, not overwritten. The first comparison (data/eval) ran at commit ad11f32,
# the second (data/eval2) at 3e51c36.
set -uo pipefail
[ $# -ge 4 ] || { sed -n '2,13p' "$0"; exit 2; }
out=${OUT:-data/private/eval3}
eval_dirs=${EVAL:-$(echo data/eval3/*)}
before=overview,drop_values,count_tops,hints,file_names,skip_known
settings=(before=$before "rare=$before,rare_rows" "all=$before,rare_rows,clashes")
for s in "${settings[@]}"; do
  if compgen -G "$out/${s%%=*}/results_$2_*.jsonl" > /dev/null; then
    echo "error: $out/${s%%=*} already has results for $2; set OUT to a new folder"; exit 1
  fi
done
for s in "${settings[@]}"; do
  OUT="$out/${s%%=*}" DEMOS="$eval_dirs" PLANNER_HELP="${s#*=}" "$(dirname "$0")/run_investigate.sh" "$@" || exit 1
done
echo "compare: python3 tools/investigate_compare.py --eval $eval_dirs --out $out/compare.md --sheet $out/sheet" \
  "before=$out/before rare=$out/rare all=$out/all"
