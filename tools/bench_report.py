#!/usr/bin/env python3
"""Grade and summarize the M2 bench (socgw-bench results against memory-cliff's baseline).

  PYTHONPATH=/root/memory-cliff /root/memory-cliff/.venv/bin/python tools/bench_report.py \
      --bench data/private/bench --out data/private/bench/report

Reads <bench>/tasks.jsonl, <bench>/memcliff_baseline.jsonl and every <bench>/results*.jsonl;
grades each gateway answer with memory-cliff's scoring.score (the grader of the baseline), and
writes CSV tables, summary.json and report.md (numbers only). Descriptive: no tests.
Methods: retrieve and gateway_stuff (socgw-bench), memcliff_stuff (the baseline). A record with
an error (e.g. a prompt over the context) counts as wrong and is listed in errors.csv.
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


def grade_results(tasks: dict[str, dict], results: list[dict]) -> list[dict]:
    """The last record per (key, mode, kv), with method, kv label and correct."""
    last: dict[tuple, dict] = {}
    for r in results:
        last[(r["key"], r["mode"], r["kv"])] = r
    graded = []
    for (key, mode, kv), r in last.items():
        t = tasks[key]
        ok = False
        if r.get("error") is None and r.get("answer") is not None:
            ok = score(Scenario(t["scenario"]), t["gold"], r["answer"]).correct
        graded.append({**r, "method": "retrieve" if mode == "retrieve" else "gateway_stuff",
                       "kv": KV_LABEL.get(kv, kv), "correct": bool(ok), "length": t["length"],
                       "scenario": t["scenario"], "model_id": t["model_id"]})
    return graded


def baseline_rows(baseline: list[dict], tasks: dict[str, dict]) -> list[dict]:
    return [{**b, "method": "memcliff_stuff", "length": tasks[b["key"]]["length"], "error": None, "verdict": None}
            for b in baseline]


def pct(a: int, n: int) -> float | None:
    return round(100.0 * a / n, 1) if n else None


def accuracy(rows: list[dict]) -> list[dict]:
    acc = defaultdict(lambda: [0, 0])
    for r in rows:
        for length in (r["length"], "all"):
            c = acc[(r["model_id"], r["scenario"], r["kv"], r["method"], length)]
            c[0] += 1
            c[1] += r["correct"]
    return [{"model_id": m, "scenario": s, "kv": kv, "method": me, "length": L, "n": n, "correct": k, "accuracy": pct(k, n)}
            for (m, s, kv, me, L), (n, k) in sorted(acc.items(), key=lambda x: tuple(str(v) for v in x[0]))]


def paired(rows: list[dict]) -> list[dict]:
    by = defaultdict(dict)
    for r in rows:
        by[(r["model_id"], r["scenario"], r["kv"])][(r["method"], r["key"])] = r["correct"]
    out = []
    for (m, s, kv), d in sorted(by.items()):
        for other in ("gateway_stuff", "memcliff_stuff"):
            keys = [k for (me, k) in d if me == "retrieve" and (other, k) in d]
            if not keys:
                continue
            c = {"both": 0, "only_retrieve": 0, "only_" + other: 0, "neither": 0}
            for k in keys:
                a, b = d[("retrieve", k)], d[(other, k)]
                c["both" if a and b else "only_retrieve" if a else ("only_" + other) if b else "neither"] += 1
            out.append({"model_id": m, "scenario": s, "kv": kv, "versus": other, "n": len(keys),
                        "both": c["both"], "only_retrieve": c["only_retrieve"], "only_other": c["only_" + other],
                        "neither": c["neither"]})
    return out


def planner(rows: list[dict]) -> list[dict]:
    g = defaultdict(list)
    for r in rows:
        if r["method"] == "retrieve":
            g[(r["model_id"], r["scenario"], r["kv"])].append(r)
    out = []
    for (m, s, kv), rs in sorted(g.items()):
        n = len(rs)
        out.append({"model_id": m, "scenario": s, "kv": kv, "n": n,
                    "gold_retrieved": pct(sum(bool(r.get("gold_retrieved")) for r in rs), n),
                    "gold_shown": pct(sum(bool(r.get("gold_shown")) for r in rs), n),
                    "query_error": sum(bool(r.get("query_error")) for r in rs),
                    "zero_results": sum(r.get("error") is None and r.get("retrieved_total") == 0 for r in rs)})
    return out


def verifier(rows: list[dict]) -> list[dict]:
    g = defaultdict(list)
    for r in rows:
        if r["method"] != "memcliff_stuff":
            g[(r["model_id"], r["scenario"], r["kv"], r["method"])].append(r)
    out = []
    for (m, s, kv, me), rs in sorted(g.items()):
        n = len(rs)
        ver = [r for r in rs if r.get("verdict") == "verified"]
        wrong = [r for r in rs if not r["correct"]]
        out.append({"model_id": m, "scenario": s, "kv": kv, "method": me, "n": n,
                    "verified": len(ver), "verified_correct": sum(r["correct"] for r in ver),
                    "precision": pct(sum(r["correct"] for r in ver), len(ver)),
                    "wrong": len(wrong), "wrong_blocked": sum(r.get("verdict") != "verified" for r in wrong),
                    "verified_correct_of_all": pct(sum(r["correct"] for r in ver), n)})
    return out


def latency(rows: list[dict]) -> list[dict]:
    g = defaultdict(lambda: defaultdict(list))
    for r in rows:
        t = r.get("timings")
        if r["method"] == "memcliff_stuff" or not t:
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
        if e:
            c[(r["model_id"], r["scenario"], r["kv"], r["method"], e.get("kind"), e.get("status"), r["length"])] += 1
    return [{"model_id": m, "scenario": s, "kv": kv, "method": me, "kind": k, "status": st, "length": L, "count": n}
            for (m, s, kv, me, k, st, L), n in sorted(c.items(), key=lambda x: tuple(str(v) for v in x[0]))]


def write_csv(path: Path, rows: list[dict]) -> None:
    if not rows:
        path.write_text("", encoding="utf-8")
        return
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)


def markdown(summary: dict) -> str:
    lines = ["# M2 bench report (numbers only)", "", "## Overall accuracy (%)", "",
             "| model | task | KV | retrieve | gateway stuff | memory-cliff stuff |", "| --- | --- | --- | --- | --- | --- |"]
    overall = defaultdict(dict)
    for a in summary["accuracy"]:
        if a["length"] == "all":
            overall[(a["model_id"], a["scenario"], a["kv"])][a["method"]] = a["accuracy"]
    for (m, s, kv), d in sorted(overall.items()):
        lines.append(f"| {m} | {s} | {kv} | {d.get('retrieve', '-')} | {d.get('gateway_stuff', '-')} | {d.get('memcliff_stuff', '-')} |")
    lines += ["", "## Planner (retrieve)", "", "| model | task | KV | n | gold retrieved % | gold shown % | query errors | zero results |",
              "| --- | --- | --- | --- | --- | --- | --- | --- |"]
    for p in summary["planner"]:
        lines.append(f"| {p['model_id']} | {p['scenario']} | {p['kv']} | {p['n']} | {p['gold_retrieved']} | {p['gold_shown']} | {p['query_error']} | {p['zero_results']} |")
    lines += ["", "## Verifier", "", "| model | task | KV | method | verified | precision % | wrong | wrong blocked |",
              "| --- | --- | --- | --- | --- | --- | --- | --- |"]
    for v in summary["verifier"]:
        lines.append(f"| {v['model_id']} | {v['scenario']} | {v['kv']} | {v['method']} | {v['verified']} | {v['precision']} | {v['wrong']} | {v['wrong_blocked']} |")
    lines += ["", "## Errors", ""]
    lines += [f"- {e['model_id']} {e['scenario']} {e['kv']} {e['method']} {e['kind']} {e['status']} at {e['length']}: {e['count']}"
              for e in summary["errors"]] or ["- none"]
    return "\n".join(lines) + "\n"


def build(bench: Path) -> dict:
    tasks = {t["key"]: t for t in read_jsonl(bench / "tasks.jsonl")}
    results = [r for p in sorted(bench.glob("results*.jsonl")) for r in read_jsonl(p)]
    rows = grade_results(tasks, results) + baseline_rows(read_jsonl(bench / "memcliff_baseline.jsonl"), tasks)
    return {"accuracy": accuracy(rows), "paired": paired(rows), "planner": planner(rows), "verifier": verifier(rows),
            "latency": latency(rows), "errors": errors(rows)}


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
    print(f"wrote {args.out}/report.md and 6 tables")
    return 0


if __name__ == "__main__":
    sys.exit(main())
