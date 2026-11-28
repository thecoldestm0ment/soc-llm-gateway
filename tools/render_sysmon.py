#!/usr/bin/env python3
"""Render the pinned EVTX-ATTACK-SAMPLES Sysmon CSV as socgw-server log lines, one event per line,
in memory-cliff's S8 format ("Name=value ..."), in file order.

The output is GPL-3.0-derived data: it must go under a private folder (git-ignored).

  PYTHONPATH=/root/memory-cliff /root/memory-cliff/.venv/bin/python tools/render_sysmon.py \
      --csv /root/memory-cliff/data/sysmon/evtx_data.csv --out data/private/sysmon_lines.txt
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from memcliff.sysmon import load_sysmon


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--csv", type=Path, required=True, help="evtx_data.csv (sha256-checked)")
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    if "private" not in args.out.parts:
        print(f"refusing to write GPL-derived lines outside a private folder: {args.out}", file=sys.stderr)
        return 2
    log = load_sysmon(args.csv)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", encoding="utf-8", newline="\n") as f:
        for line in log.lines:
            f.write(line + "\n")
    print(f"wrote {len(log.lines)} lines to {args.out} ({len(log.candidates)} S8 candidate process lines)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
