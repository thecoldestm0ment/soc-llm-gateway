"""pytest for tools/make_demo_log.py: the public synthetic demo incident."""
import importlib.util
import ipaddress
import json
import re
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).parent.parent
spec = importlib.util.spec_from_file_location("make_demo_log", ROOT / "tools" / "make_demo_log.py")
md = importlib.util.module_from_spec(spec)
spec.loader.exec_module(md)

ALLOWED = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]


def time_of(row: dict) -> datetime:
    if row["fields"]:
        return datetime.strptime(dict(row["fields"])["SystemTime"], "%Y-%m-%d %H:%M:%S.%f")
    return datetime.strptime("2026 " + row["raw"][:15], "%Y %b %d %H:%M:%S")


def test_deterministic_and_sorted():
    rows, truth = md.build()
    assert (rows, truth) == md.build()
    times = [time_of(r).replace(microsecond=0) for r in rows]  # syslog writes whole seconds
    assert times == sorted(times)
    assert truth["lines"] == len(rows)


def test_sysmon_lines_match_their_fields():
    rows, _ = md.build()
    order = {n: i for i, n in enumerate(md.SYSMON_ORDER)}
    for r in rows:
        if r["fields"]:
            assert r["raw"] == " ".join(f"{n}={v}" for n, v in r["fields"])
            assert [order[n] for n, _ in r["fields"]] == sorted(order[n] for n, _ in r["fields"])
        else:
            assert re.match(r"^Nov 20 \d\d:\d\d:\d\d jump01 sshd\[\d+\]: ", r["raw"])


def test_truth_counts_the_story():
    rows, truth = md.build()
    raw = [r["raw"] for r in rows]
    ws = truth["brute_force"]["source_ip"]
    assert sum(f"Failed password for " in l and f" from {ws} " in l for l in raw) == truth["brute_force"]["failed_password"]
    assert sum(f"Invalid user " in l and f" from {ws} " in l for l in raw) == truth["brute_force"]["invalid_user_lines"]
    assert truth["brute_force"]["failed_password"] > 100
    assert sum("Accepted " in l and f" from {ws} " in l for l in raw) == 1
    assert "Accepted password for deploy from 10.10.20.57" in raw[truth["success"]["line"]]
    sc = truth["scanner"]["ip"]
    assert sum("Failed password" in l and sc in l for l in raw) == truth["scanner"]["failed_password"] == 12
    assert not any("Accepted" in l and sc in l for l in raw)
    assert sum("DestinationIp=198.51.100.23 " in l for l in raw) == truth["c2"]["connections"]
    word = dict(rows[truth["phishing_document"]["line"]]["fields"])
    ps = dict(rows[truth["powershell"]["line"]]["fields"])
    assert ps["ParentImage"].endswith("WINWORD.EXE") and ps["ParentProcessId"] == word["ProcessId"]  # one chain
    tool = dict(rows[truth["tool"]["line"]]["fields"])
    assert tool["ParentProcessId"] == ps["ProcessId"]
    assert any(truth["injected_user"] in l and "Failed password for invalid user" in l for l in raw)


def test_only_private_and_documentation_addresses():
    rows, _ = md.build()
    for r in rows:
        for ip in re.findall(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])", r["raw"]):
            assert any(ipaddress.ip_address(ip) in n for n in ALLOWED), ip


def test_committed_demo_is_current(tmp_path):
    assert md.main(["--out", str(tmp_path)]) == 0
    for name in ("incident.jsonl", "truth.json"):
        assert (tmp_path / name).read_bytes() == (ROOT / "data" / "demo" / name).read_bytes(), \
            f"data/demo/{name} is stale: run tools/make_demo_log.py"
