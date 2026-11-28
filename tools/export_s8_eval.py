#!/usr/bin/env python3
"""Export memory-cliff batch-5 S8 trials as socgw-eval records (one JSON object per line).

The records hold documents and answers made from EVTX-ATTACK-SAMPLES (GPL-3.0): write them
under data/private/ only (git-ignored) and never publish them.

Run with memory-cliff's venv and code (its s8_error_kind labels the answers):
  PYTHONPATH=/root/memory-cliff /root/memory-cliff/.venv/bin/python tools/export_s8_eval.py \
      --work /root/memcliff-server/posthoc_b5 --out data/private/s8_eval.jsonl

A record: key, model_id, kv, length, lines (the document's log lines), target (ECS where-pairs
of the asked process: process.executable, process.start, process.pid), gold (lowercase
SHA256), output (the model's answer), label (memcliff.sysmon.s8_error_kind).
"""
from __future__ import annotations

import argparse
import collections
import json
import re
import sys
from pathlib import Path

from memcliff.sysmon import s8_error_kind

# (phase folder, combo, model_id) of the S8 phases of run_post5, and their KV conditions
PHASES = (("phase26", "C3", "gemma3-12b-q4km"), ("phase27", "C1", "llama31-8b-q4km"))
KVS = ("f16-f16", "q4_0-q4_0")
# where the user turn's text starts in the two chat templates
USER_PREFIXES = ("<start_of_turn>user\n", "<|start_header_id|>user<|end_header_id|>\n\n")
QUESTION = re.compile(
    r"\n\nWhat is the SHA256 hash of the process (?P<image>.+?) started at (?P<utc>.+?) "
    r"with process ID (?P<pid>\d+)\? Answer with the exact value only\.")


def split_prompt(prompt: str) -> tuple[list[str], dict[str, str]]:
    """The document's lines and the asked process of an S8 prompt."""
    matches = list(QUESTION.finditer(prompt))
    if len(matches) != 1:
        raise ValueError(f"expected one S8 question in the prompt, found {len(matches)}")
    q = matches[0]
    starts = [prompt.rfind(p, 0, q.start()) + len(p) for p in USER_PREFIXES
              if prompt.rfind(p, 0, q.start()) >= 0]
    if not starts:
        raise ValueError("no known chat-template user prefix before the question")
    document = prompt[max(starts):q.start()]
    target = {"process.executable": q["image"], "process.start": q["utc"], "process.pid": q["pid"]}
    return document.split("\n"), target


def last_valid_answers(path: Path) -> dict[str, dict]:
    """task_key -> the last record with "valid": true (a retried request keeps its last try)."""
    out: dict[str, dict] = {}
    with path.open(encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            if r.get("valid"):
                out[r["task_key"]] = r
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--work", type=Path, required=True,
                    help="an analysis folder with results/run_post5 and tasks/<model_id>/S8.jsonl")
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    if "private" not in args.out.parts:
        print(f"refusing to write GPL-derived records outside a private folder: {args.out}",
              file=sys.stderr)
        return 2

    args.out.parent.mkdir(parents=True, exist_ok=True)
    labels: collections.Counter[str] = collections.Counter()
    n = 0
    with args.out.open("w", encoding="utf-8") as out:
        for phase, combo, model_id in PHASES:
            tasks_path = args.work / "tasks" / model_id / "S8.jsonl"
            tasks = {}
            with tasks_path.open(encoding="utf-8") as f:
                for line in f:
                    t = json.loads(line)
                    tasks[t["key"]] = t
            for kv in KVS:
                answers = last_valid_answers(
                    args.work / "results" / "run_post5" / phase / f"answers_{combo}_{kv}.jsonl")
                for key, t in tasks.items():
                    if key not in answers:
                        raise SystemExit(f"{phase} {kv}: no valid answer for {key}")
                    output = answers[key]["output"]
                    lines, target = split_prompt(t["prompt"])
                    label = s8_error_kind(t["prompt"], t["answer"], tuple(t["distractors"]), output)
                    out.write(json.dumps({
                        "key": key, "model_id": model_id, "kv": kv, "length": t["length"],
                        "lines": lines, "target": target, "gold": t["answer"],
                        "output": output, "label": label}, ensure_ascii=False) + "\n")
                    labels[label] += 1
                    n += 1
    print(f"wrote {n} records to {args.out}")
    for label, k in sorted(labels.items()):
        print(f"  {label}: {k}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
