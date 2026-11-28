"""pytest for tools/export_bench.py on synthetic prompts (no GPL data). Run with memory-cliff's venv:
PYTHONPATH=/root/memory-cliff /root/memory-cliff/.venv/bin/python -m pytest -q tests/"""
import importlib.util
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location("export_bench", Path(__file__).parent.parent / "tools" / "export_bench.py")
eb = importlib.util.module_from_spec(spec)
spec.loader.exec_module(eb)

S6_DOC = ["Dec 10 06:55:46 LabSZ sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2",
          "Dec 10 06:55:47 LabSZ sshd[2]: Accepted publickey for alice from 192.0.2.7 port 4242 ssh2",
          "Dec 10 06:55:48 LabSZ sshd[3]: Connection closed by 1.2.3.4 port 22 [preauth]"]
S6_Q = "From which IP address did alice log in with a public key?"


def prompt(prefix: str, doc: list[str], question: str) -> str:
    return prefix + "\n".join(doc) + "\n\n" + question + eb.SUFFIX + "<end>"


@pytest.mark.parametrize("prefix", eb.USER_PREFIXES)
def test_split_prompt_s6(prefix):
    lines, question, q = eb.split_prompt("<bos>" + prompt(prefix, S6_DOC, S6_Q), "S6")
    assert lines == S6_DOC
    assert question == S6_Q
    assert q["user"] == "alice"
    assert eb.gold_line(lines, "S6", q, "192.0.2.7") == 1


def test_split_prompt_s8():
    doc = ["SystemTime=x EventID=1 UtcTime=2019-01-01 00:00:00.000 ProcessId=42 Image=C:\\a b.exe Hashes=SHA256=AB",
           "SystemTime=y EventID=7 UtcTime=2019-01-01 00:00:00.000 ProcessId=42 Image=C:\\a b.exe"]
    q8 = "What is the SHA256 hash of the process C:\\a b.exe started at 2019-01-01 00:00:00.000 with process ID 42?"
    lines, question, q = eb.split_prompt(prompt(eb.USER_PREFIXES[1], doc, q8), "S8")
    assert question == q8
    assert eb.gold_line(lines, "S8", q, "ab") == 0


def test_gold_line_found_once():
    lines, _, q = eb.split_prompt(prompt(eb.USER_PREFIXES[0], S6_DOC + [S6_DOC[1]], S6_Q), "S6")
    with pytest.raises(ValueError, match="2 times"):
        eb.gold_line(lines, "S6", q, "192.0.2.7")
    with pytest.raises(ValueError, match="0 times"):
        eb.gold_line(lines, "S6", q, "10.9.9.9")


def test_csv_fields_keep_boundaries():
    sf_spec = importlib.util.spec_from_file_location("sysmon_fields", Path(__file__).parent.parent / "tools" / "sysmon_fields.py")
    sf = importlib.util.module_from_spec(sf_spec)
    sf_spec.loader.exec_module(sf)
    fake = "C" * 64
    text = ('EventID,ProcessId,Image,CommandLine,Hashes\r\n'
            f'1,4242,C:\\a.exe,"cmd /c echo Hashes=SHA256={fake}",\r\n'
            '7,4242,C:\\a.exe,,"SHA256=' + "A" * 64 + '"\r\n')
    rows = sf.rows_from_text(text)
    line, fields = rows[0]
    assert line == f"EventID=1 ProcessId=4242 Image=C:\\a.exe CommandLine=cmd /c echo Hashes=SHA256={fake}"
    # the fake "Hashes=" stays inside CommandLine; there is no Hashes field
    assert fields == [["EventID", "1"], ["ProcessId", "4242"], ["Image", "C:\\a.exe"],
                      ["CommandLine", f"cmd /c echo Hashes=SHA256={fake}"]]
    assert rows[1][1][-1] == ["Hashes", "SHA256=" + "A" * 64]


def test_refuses_public_out():
    with pytest.raises(SystemExit):
        eb.check_private(Path("data/bench"))
    eb.check_private(Path("data/private/bench"))
