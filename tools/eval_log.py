"""Building blocks and checks for the synthetic evaluation logs (tools/make_eval_logs.py).

EvalLog writes Sysmon events (1 process start, 3 network connection, 7 DLL load, 11 file created) and
sshd lines in the formats the gateway reads. A scenario is one log with its story, the parts of the
story (line numbers), and its goals; `problems` checks a set of scenarios: the facts every goal
relies on are in the log (or, for a goal whose right answer is "none", are not), and the set has the
agreed mix of goals.
"""
from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

from make_demo_log import CHANNEL, Log, md5_of, sha256_of

# the order of these fields in a rendered Sysmon line (core/src/sysmon_fields.cpp)
ORDER = ["SystemTime", "Computer", "Channel", "EventID", "UtcTime", "ProcessGuid", "ProcessId", "Image", "CommandLine",
         "User", "Hashes", "ParentProcessId", "ParentImage", "ImageLoaded", "Signed", "Protocol", "Initiated", "SourceIp",
         "SourcePort", "DestinationIp", "DestinationPort", "TargetFilename", "CreationUtcTime"]
KINDS = ("value", "open", "cross", "none")


@dataclass(frozen=True)
class Host:
    name: str
    ip: str


class EvalLog(Log):
    """One log, for one day. Every method takes the event's time, e.g. log.at(9, 30, 12.5).

    `key` names a process within the log, e.g. ("PC-1", "chrome"): events with the same key get the
    same ProcessId; a process start's parent_key is the key of the process that started it.
    """

    def __init__(self, seed: int, day: datetime):
        super().__init__(seed)
        self.day = day

    def at(self, h: int, m: int, s: float = 0.0) -> datetime:
        return self.day + timedelta(hours=h, minutes=m, seconds=s)

    def _event(self, t: datetime, host: Host, code: str, fields: list[tuple[str, str]]) -> None:
        utc = (t - timedelta(milliseconds=3)).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
        fs = [["SystemTime", t.strftime("%Y-%m-%d %H:%M:%S.%f")], ["Computer", host.name], ["Channel", CHANNEL],
              ["EventID", code], ["UtcTime", utc]] + [[n, v] for n, v in fields]
        fs.sort(key=lambda p: ORDER.index(p[0]))
        self.items.append((t, len(self.items), " ".join(f"{n}={v}" for n, v in fs), fs))

    def process(self, t: datetime, host: Host, user: str, image: str, cmd: str, parent: str, key: tuple,
                parent_key: tuple | None = None) -> None:
        self._event(t, host, "1", [
            ("ProcessGuid", self.guid()), ("ProcessId", str(self.pid(key))), ("Image", image), ("CommandLine", cmd),
            ("User", user), ("Hashes", f"MD5={md5_of(image)},SHA256={sha256_of(image)}"),
            ("ParentProcessId", str(self.pid(parent_key or ("parent",) + key))), ("ParentImage", parent)])

    def connect(self, t: datetime, host: Host, user: str, image: str, dst: str, port: int | str, key: tuple) -> None:
        self._event(t, host, "3", [
            ("ProcessId", str(self.pid(key))), ("Image", image), ("User", user), ("Protocol", "tcp"), ("Initiated", "true"),
            ("SourceIp", host.ip), ("SourcePort", str(self.rng.randrange(49152, 65535))), ("DestinationIp", dst),
            ("DestinationPort", str(port))])

    def dll(self, t: datetime, host: Host, user: str, image: str, dll: str, key: tuple, signed: bool = True) -> None:
        self._event(t, host, "7", [
            ("ProcessId", str(self.pid(key))), ("Image", image), ("User", user), ("ImageLoaded", dll),
            ("Hashes", f"MD5={md5_of(dll)},SHA256={sha256_of(dll)}"), ("Signed", "true" if signed else "false")])

    def file(self, t: datetime, host: Host, user: str, image: str, path: str, key: tuple) -> None:
        self._event(t, host, "11", [
            ("ProcessId", str(self.pid(key))), ("Image", image), ("User", user), ("TargetFilename", path),
            ("CreationUtcTime", (t - timedelta(milliseconds=3)).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3])])

    def sshd(self, t: datetime, host: Host, msg: str) -> None:  # type: ignore[override]
        """msg, e.g. "Accepted publickey for ops from 10.1.1.2 port 50123 ssh2", "Failed password for
        [invalid user] NAME from IP port N ssh2", "Invalid user NAME from IP port N", "Received
        disconnect from IP port N:11: disconnected by user", "Connection closed by IP port N
        [preauth]". self.port() gives a client port."""
        raw = f"{t:%b} {t.day:>2} {t:%H:%M:%S} {host.name} sshd[{self.rng.randrange(2000, 32000)}]: {msg}"
        self.items.append((t, len(self.items), raw, None))

    def rows(self) -> list[dict]:
        self.items.sort(key=lambda x: (x[0], x[1]))
        return [{"raw": raw, "fields": fields} for _, _, raw, fields in self.items]


@dataclass
class Part:
    """One piece of evidence: its lines, and what a reader must see to recognise it (any one of
    `marks`, ignoring case: an address, a file or program name, a user)."""
    lines: list[int]
    marks: list[str]


@dataclass
class Goal:
    id: str
    kind: str          # value | open | cross | none
    goal: str          # what the analyst asks
    answer: str        # the right answer, in a sentence or two
    needs: list[str] = field(default_factory=list)   # the parts an answer needs (none: empty)
    value: str = ""    # kind "value", or "none" that names something: the value the goal names
    absent: list[str] = field(default_factory=list)  # kind "none": regular expressions no line matches
    about: list[str] = field(default_factory=list)   # kind "none": words a sentence on the asked thing would hold


@dataclass
class Scenario:
    name: str               # the folder: lower-case letters and "_"
    story: str              # what happened, for people
    window: tuple[str, str]  # "YYYY-MM-DD HH:MM", from and to
    rows: list[dict]
    parts: dict[str, Part]
    goals: list[Goal]


def lines_where(rows: list[dict], pred) -> list[int]:
    return [i for i, r in enumerate(rows) if pred(r["raw"])]


PUBLIC_OK = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "192.0.2.0/24",
                                               "198.51.100.0/24", "203.0.113.0/24")]
MIX = {"value": 7, "open": 7, "cross": 4, "none": 6}
DEMO_NAMES = ("WS-FIN-07", "WS-HR-02", "jump01", "10.10.20.57", "198.51.100.23", "203.0.113.45")


def host_of(row: dict) -> str:
    return dict(row["fields"])["Computer"] if row["fields"] else row["raw"].split()[3]


def time_of(row: dict, year: int) -> datetime:
    if row["fields"]:
        return datetime.strptime(dict(row["fields"])["SystemTime"], "%Y-%m-%d %H:%M:%S.%f")
    return datetime.strptime(f"{year} {row['raw'][:15]}", "%Y %b %d %H:%M:%S")


def problems(scenarios: list[Scenario], min_lines: int = 450, max_lines: int = 1000) -> list[str]:
    """What is wrong with the set; empty when it is usable."""
    out: list[str] = []
    seen_hosts: dict[str, str] = {}
    ids: set[str] = set()
    mix = dict.fromkeys(MIX, 0)
    named = 0
    for sc in scenarios:
        bad = lambda msg, sc=sc: out.append(f"{sc.name}: {msg}")  # noqa: E731
        raw = [r["raw"] for r in sc.rows]
        if not re.fullmatch(r"[a-z_]+", sc.name):
            bad("name must be lower-case letters and _")
        if not min_lines <= len(raw) <= max_lines:
            bad(f"{len(raw)} lines, wanted {min_lines}-{max_lines}")
        lo, hi = (datetime.strptime(w, "%Y-%m-%d %H:%M") for w in sc.window)
        times = [time_of(r, lo.year).replace(microsecond=0) for r in sc.rows]
        if times != sorted(times):
            bad("lines are not in time order")
        if times and not (lo <= times[0] and times[-1] <= hi):
            bad("lines outside the window")
        for r in sc.rows:
            if r["fields"] and r["raw"] != " ".join(f"{n}={v}" for n, v in r["fields"]):
                bad("a Sysmon line differs from its fields")
                break
        for ip in sorted({ip for l in raw for ip in re.findall(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])", l)}):
            if not any(ipaddress.ip_address(ip) in n for n in PUBLIC_OK):
                bad(f"address {ip} is neither private nor a documentation address")
        for h in sorted({host_of(r) for r in sc.rows}):
            if seen_hosts.setdefault(h, sc.name) != sc.name:
                bad(f"host {h} is also in {seen_hosts[h]}")
        for name in DEMO_NAMES:
            if any(name in l for l in raw):
                bad(f"{name} belongs to the earlier demo logs")
        for k, p in sc.parts.items():
            if not p.lines or not p.marks:
                bad(f"part {k} has no lines or no marks")
            for i in p.lines:
                if not any(m.lower() in raw[i].lower() for m in p.marks):
                    bad(f"part {k}: line {i} holds none of its marks")
                    break
        if unused := set(sc.parts) - {k for g in sc.goals for k in g.needs}:
            bad(f"parts no goal needs: {sorted(unused)}")
        if len(sc.goals) != 6:
            bad(f"{len(sc.goals)} goals, wanted 6")
        for g in sc.goals:
            if g.id in ids:
                bad(f"goal id {g.id} is used twice")
            ids.add(g.id)
            if g.kind not in KINDS:
                bad(f"{g.id}: unknown kind {g.kind}")
                continue
            mix[g.kind] += 1
            if not g.answer:
                bad(f"{g.id}: no answer")
            if unknown := set(g.needs) - set(sc.parts):
                bad(f"{g.id}: needs unknown parts {sorted(unknown)}")
            for k in g.needs:  # a row that only repeats the question would count as shown
                if told := [m for m in sc.parts[k].marks if m.lower() in g.goal.lower()] if k in sc.parts else []:
                    bad(f"{g.id}: part {k}'s mark {told[0]} is already in the goal's text")
            in_log = [l for l in raw if g.value and g.value.lower() in l.lower()]
            if g.value and g.value.lower() not in g.goal.lower():
                bad(f"{g.id}: its value is not in the goal's text")
            if g.kind == "none":
                named += bool(g.value)
                if g.needs or not g.absent or not g.about:
                    bad(f"{g.id}: a none goal has no needs, and has absent and about")
                if g.value and in_log:
                    bad(f"{g.id}: {g.value} is in the log")
                for pat in g.absent:
                    if hits := [i for i, l in enumerate(raw) if re.search(pat, l, re.I)]:
                        bad(f"{g.id}: {pat!r} matches line {hits[0]}")
            else:
                if not 1 <= len(g.needs) <= 3:
                    bad(f"{g.id}: {len(g.needs)} needed parts, wanted 1-3")
                if g.kind == "value" and not in_log:
                    bad(f"{g.id}: a value goal names a value that is in the log")
                if g.kind == "cross" and len({host_of(sc.rows[i]) for k in g.needs if k in sc.parts
                                              for i in sc.parts[k].lines}) < 2:
                    bad(f"{g.id}: a cross goal's parts are on two or more hosts")
    if mix != MIX:
        out.append(f"goal kinds {mix}, wanted {MIX}")
    if named != MIX["none"] // 2:
        out.append(f"{named} none goals name a value, wanted {MIX['none'] // 2}")
    return out


def write(out: Path, sc: Scenario) -> None:
    """<out>/<name>/incident.jsonl, goals.json and truth.json, as tools/run_investigate.sh and
    tools/investigate_report.py read them."""
    d = out / sc.name
    d.mkdir(parents=True, exist_ok=True)
    with (d / "incident.jsonl").open("w", encoding="utf-8", newline="\n") as f:
        for r in sc.rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    goals = []
    for g in sc.goals:
        goals.append({"id": g.id, "kind": g.kind, "goal": g.goal, "window": list(sc.window), "needs": g.needs,
                      "answer": g.answer, **({"value": g.value} if g.value else {}),
                      **({"absent": g.absent, "about": g.about} if g.kind == "none" else {})})
    truth = {"scenario": sc.name, "story": sc.story, "window": list(sc.window), "lines": len(sc.rows),
             "parts": {k: p.lines for k, p in sc.parts.items()}, "marks": {k: p.marks for k, p in sc.parts.items()}}
    for name, obj in (("goals.json", goals), ("truth.json", truth)):
        with (d / name).open("w", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(obj, indent=1, ensure_ascii=False) + "\n")
