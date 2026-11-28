"""pytest for tools/bench_report.py on synthetic S6 records (no GPL data)."""
import importlib.util
import json
from pathlib import Path

spec = importlib.util.spec_from_file_location("bench_report", Path(__file__).parent.parent / "tools" / "bench_report.py")
br = importlib.util.module_from_spec(spec)
spec.loader.exec_module(br)

GOLD = "192.0.2.7"


def write(path: Path, rows: list[dict]) -> None:
    path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")


def setup(tmp: Path) -> Path:
    tasks = [{"key": f"m|S6|2048|0|{i}", "model_id": "m", "scenario": "S6", "length": 2048, "gold": GOLD} for i in range(3)]
    write(tmp / "tasks.jsonl", tasks)
    res = []
    for i, (ans, verdict) in enumerate([(GOLD, "verified"), ("10.0.0.1", "rejected"), (GOLD, "verified")]):
        res.append({"key": tasks[i]["key"], "mode": "retrieve", "kv": "f16", "answer": ans, "verdict": verdict,
                    "error": None, "gold_retrieved": i != 1, "gold_shown": i != 1, "query_error": "",
                    "retrieved_total": 1, "timings": {"plan_ms": 10.0 + i, "query_ms": 0.1, "reason_ms": 20.0,
                                                       "verify_ms": 0.1, "total_ms": 31.0 + i}})
    # stuff: one right, one error (context), one wrong but verified (a verifier miss)
    res.append({"key": tasks[0]["key"], "mode": "stuff", "kv": "f16", "answer": GOLD, "verdict": "verified", "error": None})
    res.append({"key": tasks[1]["key"], "mode": "stuff", "kv": "f16", "answer": None, "verdict": None,
                "error": {"kind": "http_status", "status": 400, "message": "exceeds the available context"}})
    res.append({"key": tasks[2]["key"], "mode": "stuff", "kv": "f16", "answer": "10.9.9.9", "verdict": "verified", "error": None})
    res.append('{"key": "cut')  # a crashed line
    (tmp / "results_a.jsonl").write_text("".join((json.dumps(r) if isinstance(r, dict) else r) + "\n" for r in res), encoding="utf-8")
    write(tmp / "memcliff_baseline.jsonl", [{"key": t["key"], "model_id": "m", "scenario": "S6", "kv": "f16-f16",
                                             "output": GOLD, "correct": i != 0} for i, t in enumerate(tasks)])
    return tmp


def test_accuracy_and_pairing(tmp_path):
    s = br.build(setup(tmp_path))
    acc = {(a["method"], a["length"]): a["accuracy"] for a in s["accuracy"]}
    assert acc[("retrieve", "all")] == 66.7
    assert acc[("gateway_stuff", "all")] == 33.3
    assert acc[("memcliff_stuff", "all")] == 66.7
    p = {x["versus"]: x for x in s["paired"]}
    assert p["gateway_stuff"]["only_retrieve"] == 1 and p["gateway_stuff"]["both"] == 1 and p["gateway_stuff"]["neither"] == 1
    assert p["memcliff_stuff"]["only_retrieve"] == 1 and p["memcliff_stuff"]["only_other"] == 1


def test_errors_count_as_wrong_and_are_listed(tmp_path):
    s = br.build(setup(tmp_path))
    assert s["errors"] == [{"model_id": "m", "scenario": "S6", "kv": "f16-f16", "method": "gateway_stuff",
                            "kind": "http_status", "status": 400, "length": 2048, "count": 1}]


def test_verifier_precision_and_planner(tmp_path):
    s = br.build(setup(tmp_path))
    v = {x["method"]: x for x in s["verifier"]}
    assert v["retrieve"]["precision"] == 100.0 and v["retrieve"]["wrong_blocked"] == 1
    assert v["gateway_stuff"]["verified"] == 2 and v["gateway_stuff"]["precision"] == 50.0
    pl = s["planner"][0]
    assert pl["gold_retrieved"] == 66.7 and pl["n"] == 3
    md = br.markdown(s)
    assert "| m | S6 | f16-f16 | 66.7 | 33.3 | 66.7 |" in md
