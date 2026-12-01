"""pytest for tools/investigate_report.py on the public demo incident."""
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).parent.parent
spec = importlib.util.spec_from_file_location("investigate_report", ROOT / "tools" / "investigate_report.py")
ir = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ir)


def test_key_lines_follow_the_truth():
    keys = ir.key_lines(ROOT / "data" / "demo")
    truth = json.loads((ROOT / "data" / "demo" / "truth.json").read_text(encoding="utf-8"))
    assert len(keys["brute"]) == truth["brute_force"]["failed_password"]
    assert len(keys["c2"]) == truth["c2"]["connections"]
    assert keys["success"] == {truth["success"]["line"]}


def test_score_and_table(tmp_path):
    keys = ir.key_lines(ROOT / "data" / "demo")
    rec = {"model_id": "m", "goal_id": "auth", "mode": "llm", "stop": "finish", "llm_calls": 4, "prompt_tokens": 900,
           "total_ms": 2500, "evidence_ids": sorted(keys["success"] | {min(keys["brute"])}),
           "steps": [{"error": ""}, {"error": "bad field"}, {"error": "", "repeats": 1}],
           "summary": {"facts": [{"ok": True}, {"ok": False}]}}
    s = ir.score(rec, keys)
    assert s["found"] == {"brute": True, "success": True, "c2": False, "tool": False, "powershell": False, "phishing": False}
    assert (s["steps"], s["refused"], s["repeats"], s["facts_checked"], s["facts"], s["seconds"]) == (3, 1, 1, 1, 2, 2.5)
    p = tmp_path / "r.jsonl"
    p.write_text(json.dumps(rec) + "\n", encoding="utf-8")
    assert ir.main(["--demo", str(ROOT / "data" / "demo"), "--out", str(tmp_path / "report.md"), str(p)]) == 0
    md = (tmp_path / "report.md").read_text(encoding="utf-8")
    assert "| m | auth | llm | 3 | finish | 1 | 1 | 4 | 900 | 2.5 | yes | yes | - | - | - | - | 1/2 |" in md
