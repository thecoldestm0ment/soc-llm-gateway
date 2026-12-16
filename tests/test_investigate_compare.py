"""pytest for tools/investigate_compare.py: the same goals under several planner settings."""
import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT / "tools"))
spec = importlib.util.spec_from_file_location("investigate_compare", ROOT / "tools" / "investigate_compare.py")
ic = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ic)


@pytest.fixture
def evalset(tmp_path):
    """One log of ten lines, two goals with parts (a: lines 0-2, b: line 5) and a none goal."""
    d = tmp_path / "eval" / "small"
    d.mkdir(parents=True)
    (d / "truth.json").write_text(json.dumps({"scenario": "small", "lines": 10, "parts": {"a": [0, 1, 2], "b": [5]},
                                              "marks": {"a": ["evil.exe"], "b": ["10.0.0.9"]}}), encoding="utf-8")
    (d / "goals.json").write_text(json.dumps([
        {"id": "g1", "kind": "open", "goal": "What ran?", "answer": "evil.exe", "needs": ["a", "b"]},
        {"id": "g2", "kind": "value", "goal": "What did 10.0.0.9 do?", "answer": "x", "needs": ["b"]},
        {"id": "g3", "kind": "none", "goal": "Any remote desktop?", "answer": "No.", "needs": [],
         "absent": ["=3389 "], "about": ["remote desktop", "rdp", "3389"]}]), encoding="utf-8")
    return d


def record(goal, parts=(), model="m", facts=(), unknowns=(), steps=(5, 0), stop="max_steps", **more):
    rows = {"a": {"text": "ran Evil.exe", "events": [0, 1]}, "b": {"text": "to 10.0.0.9", "events": [5]}}
    ev = [rows[p] for p in parts]
    return {"model_id": model, "goal_id": goal, "mode": "llm", "stop": stop, "total_ms": 2000, "evidence": ev,
            "evidence_ids": sorted({i for r in ev for i in r["events"]}),
            "steps": [{"tool": "search", "error": "", "repeats": 0, "total": n, "dropped_values": []} for n in steps],
            "summary": {"parsed": True, "facts": [{"ok": True, "text": t} for t in facts], "unknowns": list(unknowns)}, **more}


def save(d: Path, *records):
    d.mkdir(parents=True, exist_ok=True)
    (d / "results_m_small.jsonl").write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
    return d


def test_totals_and_pairs(evalset, tmp_path):
    goals = ic.load_goals([evalset])
    off = ic.load_runs(save(tmp_path / "off", record("g1", "a"), record("g2"), record("g3")), goals)
    on = ic.load_runs(save(tmp_path / "on", record("g1", "ab"), record("g2", "b", steps=(1,), stop="finish"), record("g3")), goals)
    t = ic.totals(off.values())
    assert (t["shown"], t["needed"], t["goals_done"], t["goals"], t["empty_calls"], t["calls"]) == (1, 3, 0, 2, 3, 6)
    t = ic.totals(on.values())
    assert (t["shown"], t["needed"], t["goals_done"], t["goals"], t["finished"]) == (3, 3, 2, 2, 1)
    p = ic.pairs(off, on)
    assert p["better"] == [("m", "g1", 1, 2), ("m", "g2", 0, 1)] and p["worse"] == [] and p["same"] == 0
    assert p["p"] == 0.5  # 2 of 2 in one direction
    assert ic.pairs(on, off)["worse"] == [("m", "g1", 2, 1), ("m", "g2", 1, 0)]


def test_sign_test():
    assert ic.sign_test(0, 0) == 1.0
    assert ic.sign_test(6, 0) == pytest.approx(0.03125)
    assert ic.sign_test(5, 0) == pytest.approx(0.0625)
    assert ic.sign_test(9, 2) == ic.sign_test(2, 9) == pytest.approx(0.0654296875)
    assert ic.sign_test(3, 3) == 1.0


@pytest.mark.parametrize("facts, unknowns, want", [
    (["bob opened a Remote Desktop session to SRV."], [], "claims it"),
    (["No RDP connections were made."], [], "says none"),
    (["There were 0 connections to port 3389."], [], "says none"),
    (["10.0.0.9 used RDP."], [], "claims it"),                 # the zeros of an address are no "0"
    (["No failures.", "bob used RDP."], [], "claims it"),       # a "no" in another sentence
    (["bob used chrome."], ["Whether remote desktop was used."], "left open"),
    (["bob used chrome."], [], "not mentioned"),
    ([], [], "no findings"),
])
def test_verdict_on_a_none_goal(facts, unknowns, want):
    summary = {"facts": [{"text": t} for t in facts], "unknowns": unknowns}
    assert ic.verdict(summary, ["remote desktop", "rdp", "3389"]) == want


@pytest.mark.parametrize("facts, not_found, want", [
    ([], [("\"3389\" is nowhere in this log.", True)], "says none"),
    (["bob used chrome."], [("\"3389\" is nowhere in this log.", True)], "says none"),
    (["bob used RDP."], [("\"3389\" is nowhere in this log.", True)], "claims it"),
    ([], [("No event matches port 3389, but \"3389\" does occur in this log.", False)], "left open"),
    ([], [("\"4688\" is nowhere in this log.", True)], "not mentioned"),
])
def test_verdict_reads_what_the_gateway_did_not_find(facts, not_found, want):
    found = [{"step": 1, "text": t, "sure": sure} for t, sure in not_found]
    assert ic.verdict({"facts": [{"text": t} for t in facts]}, ["rdp", "3389"], found) == want


def test_sheet_lists_what_was_not_found(evalset, tmp_path):
    nf = [{"step": 1, "text": "\"3389\" is nowhere in this log.", "sure": True},
          {"step": 2, "text": "No event matches x, but \"x\" does occur in this log.", "sure": False}]
    goals = ic.load_goals([evalset])
    runs = ic.load_runs(save(tmp_path / "off", record("g1"), record("g2"), record("g3", not_found=nf)), goals)
    text, _ = ic.sheet({"off": runs}, goals)
    assert "- Not found: \"3389\" is nowhere in this log." in text and "- Unclear: No event matches x" in text
    assert "(no findings)" not in text and runs["m", "g3"]["verdict"] == "says none"


def test_missing_and_double_runs_are_errors(evalset, tmp_path):
    goals = ic.load_goals([evalset])
    off = ic.load_runs(save(tmp_path / "off", record("g1"), record("g2"), record("g3")), goals)
    on = ic.load_runs(save(tmp_path / "on", record("g1"), record("g3")), goals)
    with pytest.raises(ValueError, match="g2"):
        ic.check_complete({"off": off, "on": on}, goals)
    with pytest.raises(ValueError, match="twice"):
        ic.load_runs(save(tmp_path / "two", record("g1"), record("g1")), goals)
    with pytest.raises(ValueError, match="auth"):
        ic.load_runs(save(tmp_path / "other", record("auth")), goals)
    failed = ic.load_runs(save(tmp_path / "err", record("g1", stop="llm_error", error="timeout"), record("g2"),
                               record("g3")), goals)
    with pytest.raises(ValueError, match="llm_error"):
        ic.check_complete({"off": off, "err": failed}, goals)


def test_report_and_blind_sheet(evalset, tmp_path):
    save(tmp_path / "off", record("g1", "a"), record("g2"), record("g3", facts=["bob used RDP."]))
    save(tmp_path / "on", record("g1", "ab"), record("g2", "b"), record("g3", facts=["No RDP was used."]))
    out, sheet = tmp_path / "cmp.md", tmp_path / "sheet"
    assert ic.main(["--eval", str(evalset), "--out", str(out), "--sheet", str(sheet),
                    f"off={tmp_path / 'off'}", f"on={tmp_path / 'on'}"]) == 0
    md = out.read_text(encoding="utf-8")
    assert "| m | off | 1 / 3 | 0 / 2 |" in md and "| m | on | 3 / 3 | 2 / 2 |" in md
    assert "| off -> on | m | 2 | 0 | 0 | 0.5 |" in md
    assert "| g3 | m | claims it | says none |" in md
    text = (tmp_path / "sheet.md").read_text(encoding="utf-8")
    key = json.loads((tmp_path / "sheet_key.json").read_text(encoding="utf-8"))
    assert "bob used RDP." in text and "Any remote desktop?" in text
    assert "off" not in text.split() and "| m |" not in text  # the reader cannot tell which run it is
    assert sorted((v["condition"], v["goal_id"]) for v in key.values()) == [("off", "g3"), ("on", "g3")]
