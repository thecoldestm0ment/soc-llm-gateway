#!/usr/bin/env python3
"""Render the pinned EVTX-ATTACK-SAMPLES Sysmon CSV for socgw-server, one event per line, in file
order: with --out *.jsonl, {"raw": <line>, "fields": [[name, value], ...]} (field boundaries kept:
use this); otherwise plain "Name=value ..." text lines (the server then infers the fields from the
text, which a value containing "Name=" can fool).

The output is GPL-3.0-derived data: it must go under a private folder (git-ignored).

  PYTHONPATH=/root/memory-cliff /root/memory-cliff/.venv/bin/python tools/render_sysmon.py \
      --csv /root/memory-cliff/data/sysmon/evtx_data.csv --out data/private/sysmon_events.jsonl
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from sysmon_fields import sysmon_rows  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--csv", type=Path, required=True, help="evtx_data.csv (sha256-checked)")
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    if "private" not in args.out.parts:
        print(f"refusing to write GPL-derived lines outside a private folder: {args.out}", file=sys.stderr)
        return 2
    rows = sysmon_rows(args.csv)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    structured = args.out.suffix == ".jsonl"
    with args.out.open("w", encoding="utf-8", newline="\n") as f:
        for line, fields in rows:
            f.write((json.dumps({"raw": line, "fields": fields}, ensure_ascii=False) if structured else line) + "\n")
    print(f"wrote {len(rows)} events to {args.out} ({'with field boundaries' if structured else 'text lines'})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
