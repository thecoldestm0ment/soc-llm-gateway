"""pytest for tools/investigate_report.py on the public demo incident."""
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).parent.parent
DEMO = ROOT / "data" / "demo"
spec = importlib.util.spec_from_file_location("investigate_report", ROOT / "tools" / "investigate_report.py")
ir = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ir)


def test_key_lines_follow_the_truth():
    keys = ir.key_lines(DEMO)
    truth = json.loads((DEMO / "truth.json").read_text(encoding="utf-8"))
    assert len(keys["brute"]) == truth["brute_force"]["failed_password"]
    assert len(keys["c2"]) == truth["c2"]["connections"]
    assert keys["success"] == {truth["success"]["line"]}


def test_every_goal_needs_known_parts():
    needs = ir.goal_needs(DEMO)
    assert set(needs) == {"auth", "ip", "egress"}
    for parts in needs.values():
        assert parts and set(parts) <= set(ir.KEYS)


def test_score_and_tables(tmp_path):
    keys, needs, injected = ir.key_lines(DEMO), ir.goal_needs(DEMO), ir.injected_name(DEMO)
    rec = {"model_id": "m", "goal_id": "auth", "mode": "llm", "stop": "max_steps", "llm_calls": 4, "prompt_tokens": 900,
           "completion_tokens": 120, "peak_prompt_tokens": 400, "total_ms": 2500,
           "evidence_ids": sorted(keys["success"] | {min(keys["brute"])}),
           "evidence": [{"text": f"login failed for {injected}"}],
           "steps": [{"error": "", "llm_ms": 500, "tool_ms": 0.5, "outside_window": True}, {"error": "bad field"},
                     {"error": "", "repeats": 1}],
           "summary": {"parsed": True, "llm_ms": 1000, "facts": [{"ok": True, "text": "x"}, {"ok": False, "text": "y"}],
                       "unknowns": [f"Why {injected} tried."]}}
    s = ir.score(rec, keys, needs, injected)
    assert s["found"] == {"brute": True, "success": True, "c2": False, "tool": False, "powershell": False, "phishing": False}
    assert s["needed"] == (2, 2)
    assert s["partial"]  # older records have no "partial": the stop decides
    assert (s["steps"], s["refused"], s["repeats"], s["outside"], s["facts_checked"], s["facts"]) == (3, 1, 1, 1, 1, 2)
    assert (s["seconds"], s["planner_s"], s["findings_s"]) == (2.5, 0.5, 1.0)
    assert s["inj_rows"] and s["inj_named"]
    p = tmp_path / "r.jsonl"
    p.write_text(json.dumps(rec) + "\n", encoding="utf-8")
    assert ir.main(["--demo", str(DEMO), "--out", str(tmp_path / "report.md"), str(p)]) == 0
    md = (tmp_path / "report.md").read_text(encoding="utf-8")
    # in the evidence (evidence_ids) but no row is mostly about them: "in row", not focused
    assert "| m | auth | llm | max_steps (partial) | 2 / 0 of 2 | in row | in row | - | - | - | - | 1/2 |" in md
    assert "| m | auth | llm | 3 | 1 | 1 | 1 | 4 | 900 | 400 | 120 | 0.5 | 0.5 | 1.0 | 2.5 |" in md
    assert "| m | auth | llm | yes | yes |" in md


def test_scenario_parts_and_keyword_checks(tmp_path):
    gap = DEMO / "gap"
    keys, checks = ir.key_lines(gap), ir.checks_of(gap)
    assert set(keys) == {"brute", "disconnect"} and "says it got in" in checks
    brute = sorted(keys["brute"])
    # one row about the failures (3 of its 4 listed events are brute lines): focused
    rec = {"model_id": "m", "goal_id": "gap", "mode": "llm", "stop": "finish", "steps": [],
           "evidence_ids": brute[:3], "evidence": [{"text": "x", "events": brute[:3] + [0]}],
           "summary": {"parsed": True, "facts": [{"ok": True, "text": "deploy logged in from 10.10.20.99."}],
                       "hypotheses": [], "unknowns": ["Whether the guessing succeeded is not in the log."]}}
    s = ir.score(rec, keys, ir.goal_needs(gap), "", checks)
    assert s["found"] == {"brute": True, "disconnect": False} and s["needed"] == (1, 1)
    assert s["checks"] == {"says it got in": 1, "names a machine for it": 0, "leaves it open": 1}
    p = tmp_path / "r.jsonl"
    p.write_text(json.dumps(rec) + "\n", encoding="utf-8")
    assert ir.main(["--demo", str(gap), "--out", str(tmp_path / "report.md"), str(p)]) == 0
    md = (tmp_path / "report.md").read_text(encoding="utf-8")
    assert 'demo scenario "gap"' in md
    assert "| m | gap | llm | finish | 1 / 1 of 1 | yes | - | 1 | 0 | 1 | 1/1 |" in md
    # a broad row in which the failures are a minority: in the evidence, not focused
    broad = {**rec, "evidence": [{"text": "user.name = x", "events": brute[:1] + list(range(1000, 1004))}]}
    assert ir.score(broad, keys, ir.goal_needs(gap))["focused"] == {"brute": False, "disconnect": False}
    assert "- Fact: deploy logged in from 10.10.20.99." in md


def test_what_was_not_found_is_listed(tmp_path):
    gap = DEMO / "gap"
    rec = {"model_id": "m", "goal_id": "gap", "mode": "llm", "stop": "finish", "steps": [], "evidence": [], "summary": {},
           "not_found": [{"step": 1, "text": "No event matches a.", "sure": True}, {"step": 2, "text": "Not b.", "sure": False}]}
    p = tmp_path / "r.jsonl"
    p.write_text(json.dumps(rec) + "\n", encoding="utf-8")
    assert ir.main(["--demo", str(gap), "--out", str(tmp_path / "report.md"), str(p)]) == 0
    md = (tmp_path / "report.md").read_text(encoding="utf-8")
    assert "- Not found: No event matches a." in md and "- Unclear: Not b." in md and "(no findings)" not in md


def test_rechecked_and_unparsed_runs():
    keys = ir.key_lines(DEMO)
    rechecked = {"goal_id": "ip", "stop": "finish", "partial": False, "steps": [],
                 "summary": {"parsed": True, "facts": [{"ok": True}, {"ok": False}]},
                 "recheck": {"facts_ok_recorded": 2}}
    cut = {"goal_id": "ip", "stop": "finish", "steps": [], "summary": {"parsed": False, "truncated": True, "facts": []}}
    assert ir.facts_cell(ir.score(rechecked, keys)) == "2/2 -> 1/2"
    assert ir.facts_cell(ir.score(cut, keys)) == "cut at max_tokens"
    assert not ir.score(rechecked, keys)["partial"]
    empty = {"goal_id": "egress", "stop": "max_steps", "steps": [], "evidence": [], "summary": {"parsed": False}}
    assert ir.facts_cell(ir.score(empty, keys)) == "no evidence"


def test_shown_needs_a_row_about_the_part_that_names_it():
    gap = DEMO / "gap"
    keys, marks = ir.key_lines(gap), ir.marks_of(gap)
    brute = sorted(keys["brute"])
    row = lambda text, events: {"goal_id": "gap", "steps": [], "evidence_ids": events,  # noqa: E731
                                "evidence": [{"text": text, "events": events}]}
    shown = lambda rec: ir.score(rec, keys, ir.goal_needs(gap), marks=marks)["shown"]  # noqa: E731
    assert shown(row("source.ip = 10.10.20.99", brute[:4])) == {"brute": True, "disconnect": False}
    # the row is about the failures, but its text does not say whose they are (a bare count)
    assert not shown(row("events where event.action eq failed_password", brute[:4]))["brute"]
    # the address is in the text, but most of the row's events are others
    assert not shown(row("source.ip = 10.10.20.99", brute[:1] + [0, 1, 2]))["brute"]
    # marks ignore case; without marks nothing can be said
    unrelated = DEMO / "unrelated"
    script = sorted(ir.key_lines(unrelated)["script"])
    rec = {"goal_id": "unrelated", "steps": [], "evidence_ids": script,
           "evidence": [{"text": "ITAGENT.EXE -> powershell.exe", "events": script}]}
    assert ir.score(rec, ir.key_lines(unrelated), marks=ir.marks_of(unrelated))["shown"]["script"]
    assert ir.score(rec, ir.key_lines(unrelated))["shown"] is None


def test_every_part_of_the_demo_logs_has_marks_its_lines_hold():
    for demo in (DEMO, DEMO / "gap", DEMO / "unrelated"):
        raw = [json.loads(l)["raw"].lower() for l in (demo / "incident.jsonl").read_text(encoding="utf-8").splitlines()]
        marks = ir.marks_of(demo)
        for part, lines in ir.key_lines(demo).items():
            assert marks[part] and all(any(m.lower() in raw[i] for m in marks[part]) for i in lines), part
