#!/usr/bin/env python3
"""Export the M2 bench: memory-cliff's S8 (real Sysmon hash) and S6 (real OpenSSH log IP) tasks for
Llama 3.1 8B and Gemma 3 12B, and memory-cliff's whole-document answers to them (the baseline).

The output holds GPL-3.0-derived documents and model answers: it goes under a private folder only.

  PYTHONPATH=/root/memory-cliff /root/memory-cliff/.venv/bin/python tools/export_bench.py \
      --work /root/memcliff-server/posthoc_b6 --out data/private/bench

Writes <out>/tasks.jsonl (one task per line: key, model_id, scenario, length, depth_idx, rep, lines,
question, gold, gold_line) and <out>/memcliff_baseline.jsonl (key, model_id, scenario, kv, output,
correct: memory-cliff's last valid answer per trial, graded with memcliff.scoring.score).
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path

from memcliff.config import Scenario
from memcliff.scoring import score

sys.path.insert(0, str(Path(__file__).resolve().parent))
from sysmon_fields import default_csv, sysmon_rows  # noqa: E402

MODELS = ("llama31-8b-q4km", "gemma3-12b-q4km")
SCENARIOS = ("S8", "S6")
KVS = ("f16-f16", "q4_0-q4_0")
# (model, scenario) -> (run, phase, combo) of memory-cliff's answers to those tasks
BASELINE = {
    ("llama31-8b-q4km", "S8"): ("run_post5", "phase27", "C1"),
    ("gemma3-12b-q4km", "S8"): ("run_post5", "phase26", "C3"),
    ("gemma3-12b-q4km", "S6"): ("run_post5", "phase25", "C3"),
    ("llama31-8b-q4km", "S6"): ("run1", "phase5", "C1"),
}
USER_PREFIXES = ("<start_of_turn>user\n", "<|start_header_id|>user<|end_header_id|>\n\n")
SUFFIX = " Answer with the exact value only."
QUESTION = {
    "S8": re.compile(r"\n\n(What is the SHA256 hash of the process (?P<image>.+?) started at (?P<utc>.+?) "
                     r"with process ID (?P<pid>\d+)\?)" + re.escape(SUFFIX)),
    "S6": re.compile(r"\n\n(From which IP address did (?P<user>\S+) log in with a public key\?)" + re.escape(SUFFIX)),
}


def split_prompt(prompt: str, scenario: str) -> tuple[list[str], str, re.Match]:
    """The document's lines, the question (without the answer instruction) and its match."""
    matches = list(QUESTION[scenario].finditer(prompt))
    if len(matches) != 1:
        raise ValueError(f"expected one {scenario} question in the prompt, found {len(matches)}")
    q = matches[0]
    starts = [prompt.rfind(p, 0, q.start()) + len(p) for p in USER_PREFIXES if prompt.rfind(p, 0, q.start()) >= 0]
    if not starts:
        raise ValueError("no known chat-template user prefix before the question")
    return prompt[max(starts):q.start()].split("\n"), q.group(1), q


def gold_line(lines: list[str], scenario: str, q: re.Match, gold: str) -> int:
    """Index of the line that holds the answer; ValueError unless exactly one line does."""
    if scenario == "S8":
        hits = [i for i, l in enumerate(lines)
                if " EventID=1 " in l and f"UtcTime={q['utc']} " in l and f"ProcessId={q['pid']} " in l
                and f"Image={q['image']}" in l]
    else:
        needle = f"Accepted publickey for {q['user']} from {gold} "
        hits = [i for i, l in enumerate(lines) if needle in l]
    if len(hits) != 1:
        raise ValueError(f"{scenario}: the answer line occurs {len(hits)} times")
    return hits[0]


def read_tasks(path: Path) -> list[dict]:
    with path.open(encoding="utf-8") as f:
        return [json.loads(line) for line in f]


def last_valid(path: Path) -> dict[str, dict]:
    out: dict[str, dict] = {}
    with path.open(encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            if r.get("valid"):
                out[r["task_key"]] = r
    return out


def check_private(path: Path) -> None:
    if "private" not in path.parts:
        raise SystemExit(f"refusing to write GPL-derived records outside a private folder: {path}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--work", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--sysmon-csv", type=Path, default=None,
                    help="the pinned evtx_data.csv (default: <work>/data/sysmon/, else memory-cliff's copy)")
    args = ap.parse_args()
    check_private(args.out)
    args.out.mkdir(parents=True, exist_ok=True)
    # S8 lines get their CSV fields (field boundaries) attached; cut edge lines match no row
    line_fields = {line: fields for line, fields in sysmon_rows(args.sysmon_csv or default_csv(args.work))}
    matched = total_s8 = 0

    n_tasks = 0
    accuracy: dict[tuple, Counter] = {}
    with (args.out / "tasks.jsonl").open("w", encoding="utf-8") as tout, \
            (args.out / "memcliff_baseline.jsonl").open("w", encoding="utf-8") as bout:
        for model in MODELS:
            for sc in SCENARIOS:
                tasks = read_tasks(args.work / "tasks" / model / f"{sc}.jsonl")
                for t in tasks:
                    lines, question, q = split_prompt(t["prompt"], sc)
                    rec = {"key": t["key"], "model_id": model, "scenario": sc, "length": t["length"],
                           "depth_idx": t["depth_idx"], "rep": t["rep"], "lines": lines, "question": question,
                           "gold": t["answer"], "gold_line": gold_line(lines, sc, q, t["answer"])}
                    if sc == "S8":
                        rec["fields"] = [line_fields.get(l) for l in lines]
                        matched += sum(f is not None for f in rec["fields"])
                        total_s8 += len(lines)
                        if rec["fields"][rec["gold_line"]] is None:
                            raise SystemExit(f"{t['key']}: the answer line matches no CSV row")
                    tout.write(json.dumps(rec, ensure_ascii=False) + "\n")
                    n_tasks += 1
                run, phase, combo = BASELINE[(model, sc)]
                by_key = {t["key"]: t for t in tasks}
                for kv in KVS:
                    answers = last_valid(args.work / "results" / run / phase / f"answers_{combo}_{kv}.jsonl")
                    c = accuracy.setdefault((model, sc, kv), Counter())
                    for key, t in by_key.items():
                        if key not in answers:
                            raise SystemExit(f"{run}/{phase} {kv}: no valid answer for {key}")
                        out = answers[key]["output"]
                        ok = score(Scenario(sc), t["answer"], out, tuple(t.get("distractors", ()))).correct
                        bout.write(json.dumps({"key": key, "model_id": model, "scenario": sc, "kv": kv,
                                               "output": out, "correct": ok}, ensure_ascii=False) + "\n")
                        c["n"] += 1
                        c["correct"] += ok
    print(f"wrote {n_tasks} tasks and the memory-cliff baseline to {args.out}")
    print(f"  S8 lines with CSV fields attached: {matched} of {total_s8} (the rest are edge lines cut to fit)")
    for (model, sc, kv), c in sorted(accuracy.items()):
        print(f"  baseline {model} {sc} {kv}: {c['correct']}/{c['n']} = {100 * c['correct'] / c['n']:.1f}%")
    return 0


if __name__ == "__main__":
    sys.exit(main())
