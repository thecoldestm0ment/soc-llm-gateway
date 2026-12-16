#!/usr/bin/env python3
"""Compare socgw-investigate runs of the same goals under several planner settings.

  python3 tools/investigate_compare.py --eval data/eval/stolen_key data/eval/bad_installer ... \
      --out cmp.md --sheet sheet none=DIR_A all=DIR_B no_drop=DIR_C

Each NAME=DIR holds the results_*.jsonl files of one setting (tools/run_investigate.sh with its own OUT);
the first is the baseline. Every goal of the --eval folders must have one finished run per model and
setting. Fixed before the first GPU run:

Main measure: needed parts shown (investigate_report.shown_parts: a row mostly about the part whose
text names it), on the goals that need parts. Goals are compared in pairs, baseline against each other
setting, with an exact two-sided sign test over the goals whose number of shown parts changed.

"none" goals (the thing asked about did not happen) have no parts. Their findings are sorted roughly by
keywords (verdict) and, for the real count, read by a person from the --sheet file, which lists them in
random order without the model or the setting; <sheet>_key.json says which is which.
"""
from __future__ import annotations

import argparse
import json
import random
import re
import sys
from math import comb
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import investigate_report as ir  # noqa: E402

KINDS = ("value", "open", "cross", "none")
# "0" only as a number of its own: not the zeros of 10.0.0.9
NEGATED = re.compile(r"\b(no|not|none|never|nothing|nobody|neither|without|cannot)\b|n't\b|(?<![\d.:])0(?![\d.:])", re.I)


def load_goals(dirs: list[Path]) -> dict[str, dict]:
    goals = {}
    for d in dirs:
        keys, marks, needs = ir.key_lines(d), ir.marks_of(d), ir.goal_needs(d)
        for g in json.loads((d / "goals.json").read_text(encoding="utf-8")):
            if g["id"] in goals:
                raise ValueError(f"goal {g['id']} is in two folders")
            goals[g["id"]] = {**g, "scenario": d.name, "_keys": keys, "_marks": marks, "_needs": needs}
    return goals


def verdict(summary: dict, about: list[str], not_found: list[dict] = ()) -> str:
    """What the findings say about a thing that did not happen, by keywords: rough, one sentence
    (fact, hypothesis, open question, or what the gateway reports as not found) at a time."""
    sec = ir.sections(summary)
    if not any(sec.values()) and not not_found:
        return "no findings"
    on_topic = lambda ts: [t for t in ts if any(w in t.lower() for w in about)]  # noqa: E731
    said = on_topic(sec["facts"] + sec["hypotheses"])
    if any(not NEGATED.search(t) for t in said):
        return "claims it"
    if said or on_topic([n["text"] for n in not_found if n["sure"]]):
        return "says none"
    return "left open" if on_topic(sec["unknowns"] + [n["text"] for n in not_found]) else "not mentioned"


def load_runs(folder: Path, goals: dict[str, dict]) -> dict[tuple[str, str], dict]:
    """(model, goal) -> the run's numbers."""
    runs = {}
    for p in sorted(folder.glob("results_*.jsonl")):
        for line in p.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            rec = json.loads(line)
            at = (rec["model_id"], rec["goal_id"])
            if at[1] not in goals:
                raise ValueError(f"{p}: goal {at[1]} is not in the evaluation set")
            if at in runs:
                raise ValueError(f"{p}: {at} ran twice")
            g = goals[at[1]]
            s = ir.score(rec, g["_keys"], g["_needs"], marks=g["_marks"])
            called = [x for x in rec["steps"] if x.get("tool") != "finish" and not x.get("error") and not x.get("repeats")
                      and not x.get("already_shown")]
            runs[at] = {**s, "kind": g["kind"], "scenario": g["scenario"], "n_needed": len(g["needs"]),
                        "n_shown": sum(s["shown"][k] for k in g["needs"]), "calls": len(called),
                        "empty": sum(x.get("total") == 0 for x in called),
                        "dropped": sum(len(x.get("dropped_values") or []) for x in called),
                        "verdict": verdict(rec.get("summary") or {}, g["about"], s["not_found"])
                        if g["kind"] == "none" else ""}
    return runs


def check_complete(conditions: dict[str, dict], goals: dict[str, dict]) -> None:
    models = {m for runs in conditions.values() for m, _ in runs}
    if not models:
        raise ValueError("no runs")
    missing = [f"{c}: {m} {g}" for c, runs in conditions.items() for m in sorted(models) for g in goals if (m, g) not in runs]
    if missing:
        raise ValueError("missing runs: " + "; ".join(missing))
    failed = [f"{c}: {m} {g}" for c, runs in conditions.items() for (m, g), r in runs.items() if r["stop"] == "llm_error"]
    if failed:
        raise ValueError("runs ended by llm_error, run them again: " + "; ".join(failed))


def totals(runs) -> dict:
    runs = list(runs)
    need = [r for r in runs if r["n_needed"]]
    return {"shown": sum(r["n_shown"] for r in need), "needed": sum(r["n_needed"] for r in need),
            "goals_done": sum(r["n_shown"] == r["n_needed"] for r in need), "goals": len(need),
            "calls": sum(r["calls"] for r in runs), "empty_calls": sum(r["empty"] for r in runs),
            "dropped": sum(r["dropped"] for r in runs), "finished": sum(r["stop"] == "finish" for r in runs),
            "facts_checked": sum(r["facts_checked"] for r in runs), "facts": sum(r["facts"] for r in runs),
            "prompt_tokens": sum(r["prompt_tokens"] or 0 for r in runs), "seconds": round(sum(r["seconds"] for r in runs), 1)}


def sign_test(a: int, b: int) -> float:
    """Exact two-sided sign test: a goals moved one way, b the other."""
    n = a + b
    return min(1.0, 2 * sum(comb(n, i) for i in range(min(a, b) + 1)) / 2 ** n) if n else 1.0


def pairs(base: dict, other: dict) -> dict:
    """Goals that need parts, the same model and goal in both: (model, goal, shown before, shown after)."""
    moved = [(m, g, r["n_shown"], other[m, g]["n_shown"]) for (m, g), r in base.items() if r["n_needed"]]
    better, worse = [x for x in moved if x[3] > x[2]], [x for x in moved if x[3] < x[2]]
    return {"better": better, "worse": worse, "same": len(moved) - len(better) - len(worse),
            "p": sign_test(len(better), len(worse))}


def table(head: list[str], rows: list[list]) -> list[str]:
    return ["| " + " | ".join(head) + " |", "| --- " * len(head) + "|"] + ["| " + " | ".join(map(str, r)) + " |" for r in rows] + [""]


def markdown(conditions: dict[str, dict], goals: dict[str, dict]) -> str:
    names = list(conditions)
    models = sorted({m for m, _ in conditions[names[0]]})
    of = lambda c, m, **kw: [r for (mm, _), r in conditions[c].items()  # noqa: E731
                             if mm == m and all(r[k] == v for k, v in kw.items())]
    frac = lambda t, a, b: f"{t[a]} / {t[b]}"  # noqa: E731
    lines = ["# Investigations: planner settings compared (numbers only)", "",
             f"{len(goals)} goals, {len(models)} models, settings: {', '.join(names)}. Parts shown: a row mostly about the "
             "part whose text names it. Goals done: every needed part shown. Calls: tool calls that ran.", ""]
    rows = []
    for m in models:
        for c in names:
            t = totals(of(c, m))
            rows.append([m, c, frac(t, "shown", "needed"), frac(t, "goals_done", "goals"), frac(t, "empty_calls", "calls"),
                         t["dropped"], t["finished"], frac(t, "facts_checked", "facts"), t["prompt_tokens"], t["seconds"]])
    lines += table(["model", "setting", "parts shown", "goals done", "calls with 0 events", "conditions dropped", "finished",
                    "facts checked", "prompt tokens", "seconds"], rows)
    lines += ["## Pairs: the same goal, baseline against each setting", ""]
    rows, moved = [], []
    for c in names[1:]:
        for m in models + (["all"] if len(models) > 1 else []):
            pick = lambda runs, m=m: {k: r for k, r in runs.items() if m in ("all", k[0])}  # noqa: E731
            p = pairs(pick(conditions[names[0]]), pick(conditions[c]))
            rows.append([f"{names[0]} -> {c}", m, len(p["better"]), len(p["worse"]), p["same"], round(p["p"], 4)])
            if m != "all":
                moved += [[f"{names[0]} -> {c}", *x[:2], goals[x[1]]["kind"], f"{x[2]} -> {x[3]}"] for x in p["better"] + p["worse"]]
    lines += table(["settings", "model", "better", "worse", "same", "sign test p"], rows)
    if moved:
        lines += table(["settings", "model", "goal", "kind", "parts shown"], moved)
    lines += ["## Parts shown by kind of goal and by log", ""]
    groups = [("kind", k) for k in KINDS if k != "none"] + [("scenario", s) for s in dict.fromkeys(g["scenario"] for g in goals.values())]
    rows = [[v, m] + [frac(totals(of(c, m, **{k: v})), "shown", "needed") for c in names] for k, v in groups for m in models]
    lines += table(["goals", "model", *names], rows)
    lines += ["## Goals whose right answer is \"none\" (keywords: rough, read the sheet)", ""]
    rows = [[g, m] + [conditions[c][m, g]["verdict"] for c in names] for g in goals if goals[g]["kind"] == "none" for m in models]
    return "\n".join(lines + table(["goal", "model", *names], rows))


def sheet(conditions: dict[str, dict], goals: dict[str, dict], seed: int = 7) -> tuple[str, dict]:
    """The findings of the none goals in random order, and which run each number is."""
    runs = [(c, m, g) for c, rs in conditions.items() for m, g in rs if goals[g]["kind"] == "none"]
    random.Random(seed).shuffle(runs)
    lines = ["# Findings to read: did they say it happened?", "",
             "For each number write: claims it / says none / left open / does not answer.", ""]
    key = {}
    for n, (c, m, g) in enumerate(runs, 1):
        key[str(n)] = {"condition": c, "model_id": m, "goal_id": g}
        lines += [f"## {n}", "", f"Goal: {goals[g]['goal']}", "", f"Right answer: {goals[g]['answer']}", ""]
        r = conditions[c][m, g]
        lines += ir.finding_lines(r["sections"], r["not_found"]) + ["", "Verdict: ", ""]
    return "\n".join(lines), key


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--eval", type=Path, nargs="+", required=True, help="folders with incident.jsonl, goals.json, truth.json")
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--sheet", type=Path, default=None, help="writes <sheet>.md and <sheet>_key.json")
    ap.add_argument("conditions", nargs="+", metavar="NAME=DIR")
    args = ap.parse_args(argv)
    try:
        goals = load_goals(args.eval)
        conditions = {}
        for c in args.conditions:
            name, sep, folder = c.partition("=")
            if not sep:
                raise ValueError(f"{c} is not NAME=DIR")
            conditions[name] = load_runs(Path(folder), goals)
        check_complete(conditions, goals)
    except ValueError as e:
        print(f"investigate_compare: {e}", file=sys.stderr)
        return 1
    md = markdown(conditions, goals)
    args.out.write_text(md, encoding="utf-8")
    if args.sheet:
        text, key = sheet(conditions, goals)
        args.sheet.with_name(args.sheet.name + ".md").write_text(text, encoding="utf-8")
        args.sheet.with_name(args.sheet.name + "_key.json").write_text(json.dumps(key, indent=1) + "\n", encoding="utf-8")
    print(md)
    return 0


if __name__ == "__main__":
    sys.exit(main())
