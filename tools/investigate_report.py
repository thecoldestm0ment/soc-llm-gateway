#!/usr/bin/env python3
"""Score socgw-investigate runs on the demo incident against data/demo/truth.json.

  python3 tools/investigate_report.py --demo data/demo --out data/private/investigate/report.md \
      data/private/investigate/results_*.jsonl

Key events of the story, each found when an evidence row of the run holds one of its lines:
brute (a failed login from the workstation), success (deploy's login), c2 (a beacon to the C2
address), tool (updsvc.exe started), powershell (PowerShell started by Word), phishing (Word
opening the document). The table also gives steps, why the run stopped, LLM calls, prompt
tokens, time, and the findings' facts checked / written.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

KEYS = ("brute", "success", "c2", "tool", "powershell", "phishing")


def key_lines(demo: Path) -> dict[str, set[int]]:
    truth = json.loads((demo / "truth.json").read_text(encoding="utf-8"))
    raw = [json.loads(l)["raw"] for l in (demo / "incident.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
    ws, c2 = truth["brute_force"]["source_ip"], truth["c2"]["ip"]
    return {
        "brute": {i for i, r in enumerate(raw) if "Failed password" in r and f" from {ws} " in r},
        "success": {truth["success"]["line"]},
        "c2": {i for i, r in enumerate(raw) if f"DestinationIp={c2} " in r},
        "tool": {truth["tool"]["line"]},
        "powershell": {truth["powershell"]["line"]},
        "phishing": {truth["phishing_document"]["line"]},
    }


def score(rec: dict, keys: dict[str, set[int]]) -> dict:
    ids = set(rec.get("evidence_ids") or [])
    facts = (rec.get("summary") or {}).get("facts") or []
    return {"model_id": rec.get("model_id"), "goal_id": rec.get("goal_id"), "mode": rec.get("mode"),
            "steps": len(rec.get("steps") or []), "stop": rec.get("stop"), "llm_calls": rec.get("llm_calls"),
            "prompt_tokens": rec.get("prompt_tokens"), "seconds": round((rec.get("total_ms") or 0) / 1000, 1),
            "found": {k: bool(ids & keys[k]) for k in KEYS},
            "facts": len(facts), "facts_checked": sum(1 for f in facts if f.get("ok")),
            "refused": sum(1 for s in rec.get("steps") or [] if s.get("error")),
            "repeats": sum(1 for s in rec.get("steps") or [] if s.get("repeats"))}


def markdown(rows: list[dict]) -> str:
    lines = ["# M3 Task 6: investigations on the demo incident (numbers only)", "",
             "Found: the run's evidence holds a line of that part of the story. Facts: checked / written.", "",
             "| model | goal | mode | steps | stop | refused | repeats | LLM calls | prompt tokens | s | "
             + " | ".join(KEYS) + " | facts |",
             "| --- " * (10 + len(KEYS) + 1) + "|"]
    for r in rows:
        lines.append(f"| {r['model_id']} | {r['goal_id']} | {r['mode']} | {r['steps']} | {r['stop']} | {r['refused']} | "
                     f"{r['repeats']} | {r['llm_calls']} | {r['prompt_tokens']} | {r['seconds']} | "
                     + " | ".join("yes" if r["found"][k] else "-" for k in KEYS)
                     + f" | {r['facts_checked']}/{r['facts']} |")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--demo", type=Path, default=Path("data/demo"))
    ap.add_argument("--out", type=Path, default=None)
    ap.add_argument("results", type=Path, nargs="+")
    args = ap.parse_args(argv)
    keys = key_lines(args.demo)
    rows = []
    for p in args.results:
        for line in p.read_text(encoding="utf-8").splitlines():
            if line.strip():
                rows.append(score(json.loads(line), keys))
    rows.sort(key=lambda r: (r["goal_id"] or "", r["model_id"] or "", r["mode"] or ""))
    md = markdown(rows)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(md, encoding="utf-8")
    print(md)
    return 0


if __name__ == "__main__":
    sys.exit(main())
