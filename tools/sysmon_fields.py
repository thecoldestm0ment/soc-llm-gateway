"""The pinned Sysmon CSV as (rendered line, fields) pairs: each event as memory-cliff renders it
("Name=value ...", the text the models saw) together with its fields as separate [name, value]
pairs, so the gateway can index field boundaries instead of inferring them from the text (a value
may contain "Hashes=..." or another field name). Shared by export_bench.py and render_sysmon.py.
"""
from __future__ import annotations

import csv
import hashlib
import io
from pathlib import Path

from memcliff.sysmon import _CONTROL, _FIELD_SIZE_LIMIT, SYSMON_FIELDS, SYSMON_SHA256, render_event


def rows_from_text(text: str) -> list[tuple[str, list[list[str]]]]:
    csv.field_size_limit(max(csv.field_size_limit(), _FIELD_SIZE_LIMIT))
    out = []
    for row in csv.DictReader(io.StringIO(text, newline="")):
        fields = []
        for name in SYSMON_FIELDS:
            value = _CONTROL.sub(" ", row.get(name) or "").strip()
            if value:
                fields.append([name, value])
        line = render_event(row)
        if line != " ".join(f"{n}={v}" for n, v in fields):  # same cleaning as memory-cliff, or stop
            raise ValueError("rendered line and fields disagree")
        out.append((line, fields))
    return out


def sysmon_rows(csv_path: Path, check_sha: bool = True) -> list[tuple[str, list[list[str]]]]:
    data = Path(csv_path).read_bytes()
    if check_sha and hashlib.sha256(data).hexdigest() != SYSMON_SHA256:
        raise ValueError(f"{csv_path} is not the pinned evtx_data.csv (sha256 differs)")
    return rows_from_text(data.decode("utf-8"))


def default_csv(work: Path | None = None) -> Path:
    """<work>/data/sysmon/evtx_data.csv if it exists, else memory-cliff's own copy."""
    import memcliff
    if work is not None and (work / "data" / "sysmon" / "evtx_data.csv").is_file():
        return work / "data" / "sysmon" / "evtx_data.csv"
    return Path(memcliff.__file__).resolve().parent.parent / "data" / "sysmon" / "evtx_data.csv"
