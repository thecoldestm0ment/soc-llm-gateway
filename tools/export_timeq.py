#!/usr/bin/env python3
"""Build the M3 time-range question set: which events of one kind were logged in a time range.

  python3 tools/export_timeq.py --tasks data/private/bench2/tasks.jsonl --out data/private/timeq

One question per document, from each model's S8 (Sysmon) and S6 (OpenSSH) bench documents:
- S8: "Which process creation events (Sysmon EventID 1) were logged between T1 and T2?"
- S6: "Which failed password attempts were logged between T1 and T2?"
The gold is every line of that kind in the range, by @timestamp (Sysmon SystemTime; the syslog
time, which has no year). The question writes the time in one format, in turn:
- S8: log (2019-04-27 18:47:00.046848, as SystemTime), iso (2019-04-27T18:47:00Z),
  iso_ms (2019-04-27T18:47:00.046Z), minute (2019-04-27 18:47), date ("on 2019-04-27")
- S6: syslog (Dec 10 06:55:46, as the log), syslog_minute (Dec 10 06:55), date ("on Dec 10")
so the set shows whether a format the log does not use still selects the right events.

The range is chosen so that readings of the question cannot differ: every event of the kind
before `from` is strictly earlier than it, and none falls from `to` up to the end of its unit (a
range ending at 18:49 ends at 18:49:59.999999 read as a range end and at 18:49:00 read as an
instant; no event of the kind lies in between). A range holds 1 to 10 such events; a date, all
of that day (at most 50).

Per model: --s8 documents (default 30) and --s6 (default 20), in a fixed shuffled order.
--exclude <earlier tasks.jsonl> (repeatable) builds a held-out set: the earlier set's documents
are skipped, and so is any range it already asked about (M3.2: the first set was used to fix the
gateway, so it only checks for regressions).
Writes <out>/tasks.jsonl: the bench task format with the new question, gold "" (the answer is a
set of lines), gold_line the first gold line, and "time_question": {base_key, format, field,
value, from, to, gold_lines}. The key is "<base key>|time|<format>".
The documents derive from GPL-3.0 data: the output goes under a private folder only.
"""
from __future__ import annotations

import argparse
import json
import random
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path

FORMATS = {"S8": ["log", "iso", "iso_ms", "minute", "date"], "S6": ["syslog", "syslog_minute", "date"]}
UNIT_US = {"log": 1, "iso": 1_000_000, "iso_ms": 1_000, "minute": 60_000_000,
           "syslog": 1_000_000, "syslog_minute": 60_000_000}
DAY_US = 86_400_000_000
MAX_EVENTS, MAX_DAY_EVENTS = 10, 50
KIND = {"S8": ("process creation events (Sysmon EventID 1)", "event.code", "1"),
        "S6": ("failed password attempts", "event.action", "failed_password")}
MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
EPOCH = datetime(1970, 1, 1)
SYSMON_TIME = re.compile(r"^(\d{4})-(\d\d)-(\d\d)[ T](\d\d):(\d\d):(\d\d)(?:\.(\d{1,9}))?Z?$")
SYSMON_TEXT = re.compile(r"^SystemTime=(\S+(?: \d\d:\d\d:\d\d(?:\.\d+)?)?) .*?\bEventID=1 ")
SSH_LINE = re.compile(r"^(?P<mon>[A-Z][a-z]{2}) {1,2}(?P<day>\d{1,2}) (?P<hms>\d\d:\d\d:\d\d) \S+ sshd\[\d+\]: (?P<msg>.*)$")


def check_private(path: Path) -> None:
    if "private" not in path.parts:
        raise SystemExit(f"refusing to write GPL-derived records outside a private folder: {path}")


def sysmon_time(v: str | None) -> int | None:
    """SystemTime as microseconds since 1970 (UTC), or None."""
    m = SYSMON_TIME.match(v or "")
    if not m:
        return None
    y, mo, d, hh, mm, ss, frac = m.groups()
    try:
        dt = datetime(int(y), int(mo), int(d), int(hh), int(mm), int(ss))
    except ValueError:
        return None
    return (dt - EPOCH) // timedelta(microseconds=1) + int((frac or "")[:6].ljust(6, "0"))


def syslog_key(mon: str, day: str, hms: str) -> int:
    """A yearless syslog time as the gateway orders it: month, day, time (microseconds)."""
    h, m, s = (int(x) for x in hms.split(":"))
    return ((MONTHS.index(mon) + 1) * 32 + int(day)) * DAY_US + (h * 3600 + m * 60 + s) * 1_000_000


def kind_times(task: dict) -> list[tuple[int, int]]:
    """(time, line) of every event of the scenario's kind, by time then line."""
    out = []
    if task["scenario"] == "S8":
        fields = task.get("fields") or [None] * len(task["lines"])
        for i, (line, fs) in enumerate(zip(task["lines"], fields)):
            if fs is not None:
                d = dict(fs)
                t = sysmon_time(d.get("SystemTime")) if d.get("EventID") == "1" else None
            else:  # a line without exported fields: the gateway parses its text
                m = SYSMON_TEXT.match(line)
                t = sysmon_time(m.group(1)) if m else None
            if t is not None:
                out.append((t, i))
    else:
        for i, line in enumerate(task["lines"]):
            m = SSH_LINE.match(line)
            if m and m["mon"] in MONTHS and m["msg"].startswith("Failed password for "):
                out.append((syslog_key(m["mon"], m["day"], m["hms"]), i))
    return sorted(out)


def write_time(t: int, fmt: str, scenario: str) -> str:
    if scenario == "S6":
        days, rest = divmod(t, DAY_US)
        month, day = divmod(days, 32)
        s = rest // 1_000_000
        hms = f"{s // 3600:02d}:{s // 60 % 60:02d}:{s % 60:02d}"
        mon = MONTHS[month - 1]
        return {"syslog": f"{mon} {day:>2} {hms}", "syslog_minute": f"{mon} {day:>2} {hms[:5]}",
                "date": f"{mon} {day}"}[fmt]
    dt = EPOCH + timedelta(microseconds=t)
    if fmt == "iso_ms":
        return dt.strftime("%Y-%m-%dT%H:%M:%S") + f".{dt.microsecond // 1000:03d}Z"
    return dt.strftime({"log": "%Y-%m-%d %H:%M:%S.%f", "iso": "%Y-%m-%dT%H:%M:%SZ", "minute": "%Y-%m-%d %H:%M",
                        "date": "%Y-%m-%d"}[fmt])


def ranges(times: list[int], unit: int) -> list[tuple[int, int, int, int]]:
    """Every (from, to, i, j) over the sorted `times`: from = times[i] floored to the unit, to =
    times[j] raised to it, every earlier time below from, no later time before to + unit, and 1
    to MAX_EVENTS times."""
    found = []
    for i, ti in enumerate(times):
        lo = ti - ti % unit
        if i > 0 and times[i - 1] >= lo:
            continue
        for j in range(i, min(len(times), i + MAX_EVENTS)):
            hi = -(-times[j] // unit) * unit
            if j + 1 < len(times) and times[j + 1] < hi + unit:
                continue
            found.append((lo, hi, i, j))
    return found


def choose_range(times: list[int], unit: int, rng: random.Random) -> tuple[int, int, int, int] | None:
    found = ranges(times, unit)
    return rng.choice(found) if found else None


def make_question(task: dict, fmt: str, rng: random.Random) -> dict | None:
    """The task with a time question in `fmt`, or None when its log has no fitting range."""
    sc = task["scenario"]
    tl = kind_times(task)
    times = [t for t, _ in tl]
    if not times:
        return None
    desc, field, value = KIND[sc]
    if fmt == "date":
        by_day = defaultdict(list)
        for t, line in tl:
            by_day[t // DAY_US].append(line)
        days = sorted(d for d, ls in by_day.items() if len(ls) <= MAX_DAY_EVENTS)
        if not days:
            return None
        day = rng.choice(days)
        gold = sorted(by_day[day])
        frm = to = write_time(day * DAY_US, "date", sc)
        question = f"Which {desc} were logged on {frm}? List them all."
    else:
        r = choose_range(times, UNIT_US[fmt], rng)
        if r is None:
            return None
        lo, hi, i, j = r
        gold = sorted(line for _, line in tl[i:j + 1])
        frm, to = write_time(lo, fmt, sc), write_time(hi, fmt, sc)
        question = f"Which {desc} were logged between {frm} and {to}? List them all."
    t = json.loads(json.dumps(task))  # deep copy
    t["key"] = f"{task['key']}|time|{fmt}"
    t["question"] = question
    t["gold"] = ""
    t["gold_line"] = gold[0]
    t["time_question"] = {"base_key": task["key"], "format": fmt, "field": field, "value": value,
                          "from": frm, "to": to, "gold_lines": gold}
    return t


def build(tasks: list[dict], per_scenario: dict[str, int], exclude: list[dict] | None = None) -> list[dict]:
    """`exclude`: earlier time questions. Their documents are skipped, and so is a new question
    whose range equals one of theirs, so a new set does not repeat what the gateway was fixed on.
    Such a document is tried with the next format instead (every S6 log is one day, so an S6 date
    question always repeats one). Without `exclude` the set is the same as before."""
    used_docs = {e["time_question"]["base_key"] for e in exclude or []}
    used_ranges = {(e["model_id"], e["scenario"], e["time_question"]["from"], e["time_question"]["to"])
                   for e in exclude or []}
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for t in tasks:
        if t["scenario"] in per_scenario and t["key"] not in used_docs:
            groups[(t["model_id"], t["scenario"])].append(t)
    out = []
    for (model, sc), docs in sorted(groups.items()):
        docs = sorted(docs, key=lambda t: t["key"])
        random.Random(f"{model}|{sc}").shuffle(docs)
        fmts = FORMATS[sc]
        made = 0
        for doc in docs:
            if made == per_scenario[sc]:
                break
            for k in range(len(fmts)):
                fmt = fmts[(made + k) % len(fmts)]
                q = make_question(doc, fmt, random.Random(f"{doc['key']}|{fmt}"))
                if q is None:
                    if k == 0:
                        break  # as always: no fitting range in its turn's format, the document is skipped
                    continue
                if (model, sc, q["time_question"]["from"], q["time_question"]["to"]) in used_ranges:
                    continue  # asked in the earlier set: the next format
                out.append(q)
                made += 1
                break
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--tasks", type=Path, required=True, help="bench tasks.jsonl (export_bench.py)")
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--s8", type=int, default=30)
    ap.add_argument("--s6", type=int, default=20)
    ap.add_argument("--exclude", type=Path, action="append", default=[],
                    help="an earlier time set's tasks.jsonl: its documents and ranges are not used again")
    args = ap.parse_args(argv)
    check_private(args.out)
    with args.tasks.open(encoding="utf-8") as f:
        tasks = [json.loads(line) for line in f if line.strip()]
    exclude = [json.loads(line) for p in args.exclude for line in p.read_text(encoding="utf-8").splitlines()
               if line.strip()]
    rows = build(tasks, {"S8": args.s8, "S6": args.s6}, exclude)
    args.out.mkdir(parents=True, exist_ok=True)
    with (args.out / "tasks.jsonl").open("w", encoding="utf-8") as out:
        for r in rows:
            out.write(json.dumps(r, ensure_ascii=False) + "\n")
    counts = Counter((r["model_id"], r["scenario"], r["time_question"]["format"]) for r in rows)
    print(f"wrote {len(rows)} time questions to {args.out / 'tasks.jsonl'}")
    for (m, sc, fmt), n in sorted(counts.items()):
        print(f"  {m} {sc} {fmt}: {n}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
