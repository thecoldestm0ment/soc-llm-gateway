"""pytest for tools/eval_log.py and tools/make_eval_logs*.py: the synthetic evaluation logs and goals."""
import copy
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import eval_log as el  # noqa: E402
import make_eval_logs as me  # noqa: E402
import make_eval_logs_b as mb  # noqa: E402
import make_eval_logs_c as mc  # noqa: E402
import make_eval_logs_d as md  # noqa: E402
import make_eval_logs_e as me3  # noqa: E402
import make_eval_logs_f as mf  # noqa: E402
import make_eval_logs_g as mg  # noqa: E402

BUILT = [make() for make in me.SCENARIOS]
SETS = {"eval": [me], "eval2": [mb, mc], "eval3": [md, me3, mf, mg]}  # folder of data -> what writes it


@pytest.mark.parametrize("maker", [m for ms in SETS.values() for m in ms], ids=lambda m: m.__name__)
def test_the_set_is_sound_and_deterministic(maker):
    built = [make() for make in maker.SCENARIOS]
    assert el.problems(built) == []
    assert [make() for make in maker.SCENARIOS] == built


def test_no_host_and_no_goal_is_in_two_logs():
    built = [make() for ms in SETS.values() for m in ms for make in m.SCENARIOS]
    hosts = [h for sc in built for h in {el.host_of(r) for r in sc.rows}]
    ids = [g.id for sc in built for g in sc.goals]
    assert len(hosts) == len(set(hosts)) and len(ids) == len(set(ids)) == 168


@pytest.mark.parametrize("folder", SETS)
def test_committed_logs_are_current(folder, tmp_path):
    for m in SETS[folder]:
        assert m.main(["--out", str(tmp_path)]) == 0
    committed = ROOT / "data" / folder
    assert {d.name for d in committed.iterdir()} == {d.name for d in tmp_path.iterdir()}
    for new in tmp_path.glob("*/*"):
        old = committed / new.relative_to(tmp_path)
        assert new.read_bytes() == old.read_bytes(), f"{old} is stale: run tools/{' and '.join(m.__name__ for m in SETS[folder])}.py"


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
