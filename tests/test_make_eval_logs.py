"""pytest for tools/eval_log.py and tools/make_eval_logs.py: the synthetic evaluation logs and goals."""
import copy
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import eval_log as el  # noqa: E402
import make_eval_logs as me  # noqa: E402

BUILT = [make() for make in me.SCENARIOS]


def test_the_set_is_sound_and_deterministic():
    assert el.problems(BUILT) == []
    assert [make() for make in me.SCENARIOS] == BUILT


def test_committed_logs_are_current(tmp_path):
    assert me.main(["--out", str(tmp_path)]) == 0
    for sc in BUILT:
        for name in ("incident.jsonl", "goals.json", "truth.json"):
            assert (tmp_path / sc.name / name).read_bytes() == (ROOT / "data" / "eval" / sc.name / name).read_bytes(), \
                f"data/eval/{sc.name}/{name} is stale: run tools/make_eval_logs.py"


def test_the_assistant_gets_the_goal_text_only_and_the_report_the_rest():
    goals = json.loads((ROOT / "data" / "eval" / "quiet_day" / "goals.json").read_text(encoding="utf-8"))
    assert all({"id", "kind", "goal", "window", "needs", "answer"} <= set(g) for g in goals)
    assert all(("about" in g) == (g["kind"] == "none") == (not g["needs"]) for g in goals)


def goal(scs, gid):
    return next(g for sc in scs for g in sc.goals if g.id == gid)


def edit_line(sc, old, new):
    """Every line of the log that holds `old`, with `new` in its place."""
    for r in sc.rows:
        r["raw"] = r["raw"].replace(old, new)
        if r["fields"]:
            r["fields"] = [[n, v.replace(old, new)] for n, v in r["fields"]]


FAULTS = {
    "0 lines, wanted": lambda s: s[0].rows.clear() or s[0].parts.clear(),
    "not in time order": lambda s: s[0].rows.reverse(),
    "outside the window": lambda s: setattr(s[0], "window", ("2026-11-24 13:30", "2026-11-24 17:00")),
    "differs from its fields": lambda s: s[1].rows[next(i for i, r in enumerate(s[1].rows) if r["fields"])].update(raw="x y z h"),
    "neither private nor a documentation": lambda s: edit_line(s[0], "192.0.2.41", "8.8.8.8"),
    "is also in": lambda s: edit_line(s[1], "DESK-127", "PC-QA-2"),
    "belongs to the earlier demo": lambda s: edit_line(s[1], "DESK-127", "WS-HR-02"),
    "holds none of its marks": lambda s: setattr(s[0].parts["hop"], "marks", ["nowhere"]),
    "parts no goal needs": lambda s: goal(s, "key-next").needs.clear(),
    "used twice": lambda s: setattr(goal(s, "key-next"), "id", "key-leak"),
    "needs unknown parts": lambda s: goal(s, "key-next").needs.append("other"),
    "value is not in the goal's text": lambda s: setattr(goal(s, "inst-address"), "goal", "What is calling out?"),
    "jfisk is in the log": lambda s: edit_line(s[0], "pgsync", "jfisk"),
    "matches line": lambda s: goal(s, "lat-dumping").absent.append("wsmgr"),
    "parts are on two or more hosts": lambda s: setattr(goal(s, "inst-spread"), "needs", ["copy"]),
    "already in the goal's text": lambda s: setattr(s[0].parts["hop"], "marks", ["db-pg1", "gateway"])
    or edit_line(s[0], "Accepted publickey for mnovak from 172.20.0.10", "Accepted publickey for mnovak gateway from 172.20.0.10"),
    "goal kinds": lambda s: setattr(goal(s, "key-next"), "kind", "value"),
    "none goals name a value": lambda s: setattr(goal(s, "quiet-address"), "value", ""),
}


@pytest.mark.parametrize("message", FAULTS)
def test_the_checker_finds(message):
    scs = copy.deepcopy(BUILT)
    FAULTS[message](scs)
    assert any(message in p for p in el.problems(scs)), el.problems(scs)
