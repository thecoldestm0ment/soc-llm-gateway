#!/usr/bin/env python3
"""Grade and summarize the M2 bench (socgw-bench results against memory-cliff's baseline).

  PYTHONPATH=/root/memory-cliff /root/memory-cliff/.venv/bin/python tools/bench_report.py \
      --bench data/private/bench --out data/private/bench/report

Reads <bench>/tasks.jsonl, <bench>/memcliff_baseline.jsonl and every <bench>/results*.jsonl (files
sort by name and the last record per (task, mode, kv) wins, so results_X.reverified.jsonl from
socgw-reverify overrides results_X.jsonl). Grades each answer with memory-cliff's scoring.score
(the grader of the baseline) and writes CSV tables, summary.json and report.md (numbers only).
Descriptive: no tests.

Methods: retrieve and gateway_stuff (socgw-bench), lookup (the answer_field value of the single
event the query found: the planner alone, no second LLM call), memcliff_stuff (the baseline).
- Accuracy counts every expected task: a missing result or a run that failed (error) counts as
  wrong, and the tables show done/expected so an unfinished condition is never read as complete.
- Verifier tables count only answered runs (no error); failures are "system errors", not blocks.
- Planner tables count only runs whose planner finished.
"""
from __future__ import annotations

import argparse
import csv
import json
import statistics
import sys
from collections import defaultdict
from pathlib import Path

from memcliff.config import Scenario
from memcliff.scoring import score

KV_LABEL = {"f16": "f16-f16", "q4_0": "q4_0-q4_0", "f16-f16": "f16-f16", "q4_0-q4_0": "q4_0-q4_0"}
STAGES = ("plan_ms", "query_ms", "reason_ms", "verify_ms", "total_ms")


def read_jsonl(path: Path) -> list[dict]:
    out = []
    with path.open(encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                pass  # a line cut by a crash; socgw-bench reran that task
    return out


def grade(scenario: str, gold: str, text) -> bool:
    return bool(text) and score(Scenario(scenario), gold, text).correct


def grade_results(tasks: dict[str, dict], results: list[dict]) -> list[dict]:
    """One row per (key, method, kv): the last record per (key, mode, kv), plus a lookup row per
    retrieve record."""
    last: dict[tuple, dict] = {}
    for r in results:
        last[(r["key"], r["mode"], r["kv"])] = r
    rows = []
    for (key, mode, kv), r in last.items():
        t = tasks[key]
        base = {**r, "kv": KV_LABEL.get(kv, kv), "length": t["length"], "scenario": t["scenario"],
                "model_id": t["model_id"]}
        failed = r.get("error") is not None
        rows.append({**base, "method": "retrieve" if mode == "retrieve" else "gateway_stuff",
                     "correct": (not failed) and grade(t["scenario"], t["gold"], r.get("answer"))})
        if mode == "retrieve":
            rows.append({**base, "method": "lookup", "verdict": None,
                         "correct": grade(t["scenario"], t["gold"], r.get("lookup_answer"))})
    return rows


def baseline_rows(baseline: list[dict], tasks: dict[str, dict]) -> list[dict]:
    return [{**b, "method": "memcliff_stuff", "length": tasks[b["key"]]["length"], "error": None, "verdict": None}
            for b in baseline]


def pct(a: int, n: int) -> float | None:
    return round(100.0 * a / n, 1) if n else None


def expected_counts(tasks: dict[str, dict]) -> dict[tuple, int]:
    c: dict[tuple, int] = defaultdict(int)
    for t in tasks.values():
        c[(t["model_id"], t["scenario"], t["length"])] += 1
        c[(t["model_id"], t["scenario"], "all")] += 1
    return c


def accuracy(rows: list[dict], expected: dict[tuple, int]) -> list[dict]:
    """Accuracy over the expected tasks (missing = wrong), with done/expected and errors."""
    acc = defaultdict(lambda: [0, 0, 0])  # done, correct, errors
    for r in rows:
        for length in (r["length"], "all"):
            c = acc[(r["model_id"], r["scenario"], r["kv"], r["method"], length)]
            c[0] += 1
            c[1] += r["correct"]
            c[2] += r.get("error") is not None
    out = []
    for (m, s, kv, me, L), (done, k, errs) in sorted(acc.items(), key=lambda x: tuple(str(v) for v in x[0])):
        exp = expected.get((m, s, L), done)
        out.append({"model_id": m, "scenario": s, "kv": kv, "method": me, "length": L, "expected": exp, "done": done,
                    "missing": exp - done, "errors": errs, "correct": k, "accuracy": pct(k, exp),
                    "complete": done == exp})
    return out


def paired(rows: list[dict]) -> list[dict]:
    by = defaultdict(dict)
    for r in rows:
        by[(r["model_id"], r["scenario"], r["kv"])][(r["method"], r["key"])] = r["correct"]
    out = []
    for (m, s, kv), d in sorted(by.items()):
        for other in ("gateway_stuff", "memcliff_stuff", "lookup"):
            keys = [k for (me, k) in d if me == "retrieve" and (other, k) in d]
            if not keys:
                continue
            c = {"both": 0, "only_retrieve": 0, "only_other": 0, "neither": 0}
            for k in keys:
                a, b = d[("retrieve", k)], d[(other, k)]
                c["both" if a and b else "only_retrieve" if a else "only_other" if b else "neither"] += 1
            out.append({"model_id": m, "scenario": s, "kv": kv, "versus": other, "n": len(keys), **c})
    return out


def planner(rows: list[dict]) -> list[dict]:
    g = defaultdict(list)
    for r in rows:
        if r["method"] == "retrieve":
            g[(r["model_id"], r["scenario"], r["kv"])].append(r)
    out = []
    for (m, s, kv), rs in sorted(g.items()):
        finished = [r for r in rs if r.get("gold_retrieved") is not None]
        n = len(finished)
        out.append({"model_id": m, "scenario": s, "kv": kv, "runs": len(rs), "planner_finished": n,
                    "plan_errors": sum((r.get("error") or {}).get("stage") == "plan" for r in rs),
                    "gold_retrieved": pct(sum(bool(r["gold_retrieved"]) for r in finished), n),
                    "gold_shown": pct(sum(bool(r.get("gold_shown")) for r in finished), n),
                    "query_error": sum(bool(r.get("query_error")) for r in finished),
                    "zero_results": sum(r.get("retrieved_total") == 0 and not r.get("query_error") for r in finished),
                    "zero_retries": sum(bool(r.get("zero_result_retry")) for r in finished)})
    return out


def verifier(rows: list[dict]) -> list[dict]:
    g = defaultdict(list)
    for r in rows:
        if r["method"] in ("retrieve", "gateway_stuff"):
            g[(r["model_id"], r["scenario"], r["kv"], r["method"])].append(r)
    out = []
    for (m, s, kv, me), rs in sorted(g.items()):
        answered = [r for r in rs if r.get("error") is None]
        ver = [r for r in answered if r.get("verdict") == "verified"]
        wrong = [r for r in answered if not r["correct"]]
        out.append({"model_id": m, "scenario": s, "kv": kv, "method": me, "answered": len(answered),
                    "system_errors": len(rs) - len(answered),
                    "verified": len(ver), "verified_correct": sum(r["correct"] for r in ver),
                    "precision": pct(sum(r["correct"] for r in ver), len(ver)),
                    "wrong": len(wrong), "wrong_blocked": sum(r.get("verdict") != "verified" for r in wrong),
                    "malformed": sum(r.get("verdict") == "malformed" for r in answered),
                    "verified_correct_of_answered": pct(sum(r["correct"] for r in ver), len(answered))})
    return out


def latency(rows: list[dict]) -> list[dict]:
    g = defaultdict(lambda: defaultdict(list))
    for r in rows:
        t = r.get("timings")
        if r["method"] not in ("retrieve", "gateway_stuff") or not t or r.get("error") is not None:
            continue
        for st in STAGES:
            g[(r["model_id"], r["scenario"], r["kv"], r["method"])][st].append(t.get(st, 0.0))
    out = []
    for (m, s, kv, me), st in sorted(g.items()):
        for stage, v in st.items():
            v = sorted(v)
            q = statistics.quantiles(v, n=20) if len(v) >= 2 else v * 19
            out.append({"model_id": m, "scenario": s, "kv": kv, "method": me, "stage": stage, "n": len(v),
                        "p50_ms": round(statistics.median(v), 2), "p95_ms": round(q[18], 2)})
    return out


def errors(rows: list[dict]) -> list[dict]:
    c = defaultdict(int)
    for r in rows:
        e = r.get("error")
        if e and r["method"] in ("retrieve", "gateway_stuff"):
            c[(r["model_id"], r["scenario"], r["kv"], r["method"], e.get("stage"), e.get("kind"), e.get("status"),
               r["length"])] += 1
    return [{"model_id": m, "scenario": s, "kv": kv, "method": me, "stage": st, "kind": k, "status": code,
             "length": L, "count": n}
            for (m, s, kv, me, st, k, code, L), n in sorted(c.items(), key=lambda x: tuple(str(v) for v in x[0]))]


def write_csv(path: Path, rows: list[dict]) -> None:
    if not rows:
        path.write_text("", encoding="utf-8")
        return
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)


def markdown(summary: dict) -> str:
    methods = ("retrieve", "lookup", "gateway_stuff", "memcliff_stuff")
    lines = ["# M2 bench report (numbers only)", "",
             "Accuracy over the expected tasks (missing or failed runs count as wrong), shown as "
             "`acc% (done/expected)`.", "",
             "| model | task | KV | " + " | ".join(methods) + " |", "| --- | --- | --- |" + " --- |" * len(methods)]
    overall = defaultdict(dict)
    incomplete = []
    for a in summary["accuracy"]:
        if a["length"] == "all":
            overall[(a["model_id"], a["scenario"], a["kv"])][a["method"]] = f"{a['accuracy']} ({a['done']}/{a['expected']})"
            if not a["complete"]:
                incomplete.append(f"{a['model_id']} {a['scenario']} {a['kv']} {a['method']}: {a['done']}/{a['expected']}")
    for (m, s, kv), d in sorted(overall.items()):
        lines.append(f"| {m} | {s} | {kv} | " + " | ".join(d.get(me, "-") for me in methods) + " |")
    if incomplete:
        lines += ["", "**Incomplete conditions (do not read as final):**", ""] + [f"- {x}" for x in incomplete]
    lines += ["", "## Planner (retrieve, runs whose planner finished)", "",
              "| model | task | KV | finished/runs | gold retrieved % | gold shown % | query errors | zero results | zero-result retries |",
              "| --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    for p in summary["planner"]:
        lines.append(f"| {p['model_id']} | {p['scenario']} | {p['kv']} | {p['planner_finished']}/{p['runs']} | "
                     f"{p['gold_retrieved']} | {p['gold_shown']} | {p['query_error']} | {p['zero_results']} | {p['zero_retries']} |")
    lines += ["", "## Verifier (answered runs only)", "",
              "| model | task | KV | method | answered | verified | precision % | wrong | wrong blocked | malformed | system errors |",
              "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    for v in summary["verifier"]:
        lines.append(f"| {v['model_id']} | {v['scenario']} | {v['kv']} | {v['method']} | {v['answered']} | {v['verified']} | "
                     f"{v['precision']} | {v['wrong']} | {v['wrong_blocked']} | {v['malformed']} | {v['system_errors']} |")
    lines += ["", "## System errors", ""]
    lines += [f"- {e['model_id']} {e['scenario']} {e['kv']} {e['method']} {e['stage']} {e['kind']} {e['status']} "
              f"at {e['length']}: {e['count']}" for e in summary["errors"]] or ["- none"]
    return "\n".join(lines) + "\n"


def build(bench: Path) -> dict:
    tasks = {t["key"]: t for t in read_jsonl(bench / "tasks.jsonl")}
    results = [r for p in sorted(bench.glob("results*.jsonl")) for r in read_jsonl(p)]
    rows = grade_results(tasks, results) + baseline_rows(read_jsonl(bench / "memcliff_baseline.jsonl"), tasks)
    return {"accuracy": accuracy(rows, expected_counts(tasks)), "paired": paired(rows), "planner": planner(rows),
            "verifier": verifier(rows), "latency": latency(rows), "errors": errors(rows)}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--bench", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    summary = build(args.bench)
    args.out.mkdir(parents=True, exist_ok=True)
    for name in ("accuracy", "paired", "planner", "verifier", "latency", "errors"):
        write_csv(args.out / f"{name}.csv", summary[name])
    (args.out / "summary.json").write_text(json.dumps(summary, indent=1), encoding="utf-8")
    (args.out / "report.md").write_text(markdown(summary), encoding="utf-8")
    incomplete = [a for a in summary["accuracy"] if a["length"] == "all" and not a["complete"]]
    print(f"wrote {args.out}/report.md and 6 tables" + (f"; {len(incomplete)} conditions incomplete" if incomplete else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
