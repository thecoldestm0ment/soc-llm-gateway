"""pytest for tools/export_timeq.py on synthetic tasks (no GPL data)."""
import importlib.util
import json
import random
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location("export_timeq", Path(__file__).parent.parent / "tools" / "export_timeq.py")
tq = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tq)


def sysmon(time: str, event_id: str, pid: int) -> list:
    return [["SystemTime", time], ["EventID", event_id], ["ProcessId", str(pid)]]


# process creations at these times (and one image load in between, not of the kind)
S8_TIMES = ["2019-04-27 18:46:59.999000", "2019-04-27 18:47:00.046848", "2019-04-27 18:47:30.000001",
            "2019-04-27 18:49:10.500000", "2019-04-28 09:00:00"]


def s8_task(key="m|S8|2048|0|0") -> dict:
    fields = [sysmon(t, "1", 100 + i) for i, t in enumerate(S8_TIMES)]
    fields.insert(2, sysmon("2019-04-27 18:47:00.100000", "7", 101))
    lines = [" ".join(f"{n}={v}" for n, v in fs) for fs in fields]
    return {"key": key, "model_id": "m", "scenario": "S8", "length": 2048, "lines": lines, "fields": fields,
            "question": "q?", "gold": "x", "gold_line": 0}


def s6_task(key="m|S6|2048|0|0") -> dict:
    lines = ["Dec 10 06:55:40 LabSZ sshd[1]: Failed password for root from 192.0.2.1 port 1 ssh2",
             "Dec 10 06:55:46 LabSZ sshd[2]: Failed password for invalid user bob from 192.0.2.2 port 2 ssh2",
             "Dec 10 06:55:46 LabSZ sshd[3]: Accepted publickey for alice from 192.0.2.3 port 3 ssh2",
             "Dec 10 06:57:01 LabSZ sshd[4]: Failed password for root from 192.0.2.1 port 4 ssh2",
             "Dec 11 01:00:00 LabSZ sshd[5]: Failed password for root from 192.0.2.1 port 5 ssh2"]
    return {"key": key, "model_id": "m", "scenario": "S6", "length": 2048, "lines": lines, "question": "q?",
            "gold": "192.0.2.3", "gold_line": 2}


def test_kind_times_take_only_the_kind():
    assert [line for _, line in tq.kind_times(s8_task())] == [0, 1, 3, 4, 5]  # line 2 is EventID 7
    assert [line for _, line in tq.kind_times(s6_task())] == [0, 1, 3, 4]  # line 2 is a login
    no_fraction = tq.sysmon_time("2019-04-28 09:00:00")
    assert tq.sysmon_time("2019-04-28T09:00:00.000Z") == no_fraction


def test_formats_write_the_same_instant():
    t = tq.sysmon_time("2019-04-27 18:47:00.046848")
    assert tq.write_time(t, "log", "S8") == "2019-04-27 18:47:00.046848"
    assert tq.write_time(t, "iso", "S8") == "2019-04-27T18:47:00Z"
    assert tq.write_time(t, "iso_ms", "S8") == "2019-04-27T18:47:00.046Z"
    assert tq.write_time(t, "minute", "S8") == "2019-04-27 18:47"
    assert tq.write_time(t, "date", "S8") == "2019-04-27"
    k = tq.syslog_key("Dec", "1", "06:55:46")
    assert tq.write_time(k, "syslog", "S6") == "Dec  1 06:55:46"
    assert tq.write_time(k, "syslog_minute", "S6") == "Dec  1 06:55"
    assert tq.write_time(k, "date", "S6") == "Dec 1"


def test_range_ends_leave_no_room_for_readings_to_differ():
    times = sorted(t for t, _ in tq.kind_times(s8_task()))
    for unit in tq.UNIT_US.values():
        for seed in range(30):
            r = tq.choose_range(times, unit, random.Random(seed))
            if r is None:
                continue
            lo, hi, i, j = r
            assert lo <= times[i] and (i == 0 or times[i - 1] < lo)
            assert times[j] <= hi and (j + 1 == len(times) or times[j + 1] >= hi + unit)
            assert 1 <= j - i + 1 <= tq.MAX_EVENTS
    # minute: 18:46:59.999 and 18:47:00.04 sit on both sides of 18:47:00, 18:47:30 and
    # 18:49:10 in other minutes: a range may start at 18:47 but never end in it
    found = {r[2:] for r in tq.ranges(times, 60_000_000)}
    assert (1, 1) not in found and (1, 2) in found and not any(i == 2 for i, _ in found)


def test_ties_are_never_split():
    t = tq.sysmon_time("2019-04-27 18:47:00")
    times = [t, t, t + 5_000_000]
    assert sorted(r[2:] for r in tq.ranges(times, 1)) == [(0, 1), (0, 2), (2, 2)]  # the equal times go together


def test_s8_question_and_gold():
    q = tq.make_question(s8_task(), "iso", random.Random(1))
    inj = q["time_question"]
    assert q["key"] == "m|S8|2048|0|0|time|iso" and inj["base_key"] == "m|S8|2048|0|0"
    assert (inj["field"], inj["value"], inj["format"]) == ("event.code", "1", "iso")
    assert f"between {inj['from']} and {inj['to']}" in q["question"] and "EventID 1" in q["question"]
    assert q["gold"] == "" and q["gold_line"] == inj["gold_lines"][0]
    lo, hi = tq.sysmon_time(inj["from"]), tq.sysmon_time(inj["to"]) + 999_999  # a second covers the second
    expected = [line for t, line in tq.kind_times(s8_task()) if lo <= t <= hi]
    assert inj["gold_lines"] == expected and 2 not in expected  # never the image load


def test_date_question_holds_the_whole_day():
    q = tq.make_question(s8_task(), "date", random.Random(0))
    day = q["time_question"]["from"]
    assert q["time_question"]["to"] == day and f"logged on {day}?" in q["question"]
    assert q["time_question"]["gold_lines"] == ([0, 1, 3, 4] if day == "2019-04-27" else [5])
    s6 = tq.make_question(s6_task(), "date", random.Random(0))
    assert s6["time_question"]["gold_lines"] in ([0, 1, 3], [4])
    assert s6["time_question"]["from"] in ("Dec 10", "Dec 11")


def test_s6_syslog_question():
    q = tq.make_question(s6_task(), "syslog", random.Random(3))
    inj = q["time_question"]
    assert (inj["field"], inj["value"]) == ("event.action", "failed_password")
    assert "failed password attempts" in q["question"]
    assert 2 not in inj["gold_lines"]  # the accepted login at the same second
    assert inj["from"].startswith("Dec ")


def test_build_cycles_formats_and_main_is_private(tmp_path):
    tasks = [s8_task(f"m|S8|2048|{i}|0") for i in range(6)] + [s6_task(f"m|S6|2048|{i}|0") for i in range(4)]
    rows = tq.build(tasks, {"S8": 5, "S6": 3})
    assert sorted(r["time_question"]["format"] for r in rows if r["scenario"] == "S8") == sorted(tq.FORMATS["S8"])
    assert sorted(r["time_question"]["format"] for r in rows if r["scenario"] == "S6") == sorted(tq.FORMATS["S6"])
    assert len({r["time_question"]["base_key"] for r in rows}) == len(rows)  # one question per document
    src = tmp_path / "private" / "in.jsonl"
    src.parent.mkdir()
    src.write_text("".join(json.dumps(t) + "\n" for t in tasks), encoding="utf-8")
    assert tq.main(["--tasks", str(src), "--out", str(tmp_path / "private" / "timeq"), "--s8", "2", "--s6", "1"]) == 0
    assert len((tmp_path / "private" / "timeq" / "tasks.jsonl").read_text(encoding="utf-8").splitlines()) == 3
    with pytest.raises(SystemExit):
        tq.main(["--tasks", str(src), "--out", str(tmp_path / "public")])


def test_held_out_set_skips_earlier_documents_and_ranges(tmp_path):
    tasks = [s8_task(f"m|S8|2048|{i}|0") for i in range(8)] + [s6_task(f"m|S6|2048|{i}|0") for i in range(6)]
    first = tq.build(tasks, {"S8": 2, "S6": 1})
    second = tq.build(tasks, {"S8": 2, "S6": 1}, exclude=first)
    assert second
    docs = lambda rows: {r["time_question"]["base_key"] for r in rows}  # noqa: E731
    spans = lambda rows: {(r["scenario"], r["time_question"]["from"], r["time_question"]["to"]) for r in rows}  # noqa: E731
    assert not docs(first) & docs(second)
    assert not spans(first) & spans(second)
    # through main, with the earlier set's file
    src, old = tmp_path / "private" / "in.jsonl", tmp_path / "private" / "old.jsonl"
    src.parent.mkdir()
    src.write_text("".join(json.dumps(t) + "\n" for t in tasks), encoding="utf-8")
    old.write_text("".join(json.dumps(r) + "\n" for r in first), encoding="utf-8")
    assert tq.main(["--tasks", str(src), "--out", str(tmp_path / "private" / "new"), "--s8", "2", "--s6", "1",
                    "--exclude", str(old)]) == 0
    new = [json.loads(l) for l in (tmp_path / "private" / "new" / "tasks.jsonl").read_text(encoding="utf-8").splitlines()]
    assert not docs(first) & docs(new)
