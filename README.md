# soc-llm-gateway

An on-prem LLM gateway for security logs, in C++. A local model (llama.cpp) answers an analyst's
questions about logs. The gateway first looks the events up in its own index, gives the model
only a small context, and then checks every IOC in the answer (hashes, IPs) against the
original events. It flags values that belong to another event (swapped) or appear nowhere
(fabricated), and shows the source line.

A note on terms: strictly, an IOC (indicator of compromise) is a value known to be malicious.
The values this tool checks are any hashes and IPs in the logs, whatever their verdict. STIX
calls these "observables". This README uses "IOC" in its common, looser sense. The code is
namespaced `socgw`.

Why this design:
- Our own measurements on real Sysmon and OpenSSH logs: local 8–12B models fail when a whole
  long log goes into the prompt (36–48% accuracy at 96K–129K tokens, even with an
  uncompressed KV cache).
- Most of their wrong answers are hashes copied from a different event.
- Commercial SOC assistants also query first, then let the model read the results.

## What "verified" means

Every hash and IP in the answer is bound to an event the answer may rely on:
- in target mode, the single event the query found;
- in cited mode, the events the answer cites, which must be among those the model was shown.

It checks where the values came from. It does not check whether the answer's prose is true, or
whether the query picked the event the analyst meant. A reply that is not the expected JSON, or
that hit the token limit, is `malformed`: nothing in it is verified.

## Results so far (M2–M3, real Sysmon/OpenSSH logs, 2×V100 per model)

| | retrieve (this gateway) | whole log in the prompt |
| --- | --- | --- |
| Sysmon hash lookup (S8), Llama 3.1 8B and Gemma 3 12B, f16 or 4-bit KV | **200/200 at every length**, 2K–129K (M2.2); M3 run 792/800, the 8 misses one question (fixed after the run, below) | 57.5–79.5% overall; 36–48% at 96K–129K |
| OpenSSH login IP (S6), Gemma 3 12B | **200/200** | 67.5–89.5% |
| OpenSSH login IP (S6), Llama 3.1 8B | **84–92%** (M3; 44–60% before the index-built retry) | 61–98.5% |
| Latency p50 at 96K+ | 1.9 s (Llama), 4.0 s (Gemma) | 68 s, 164 s |
| Wrong answers marked `verified` | 0 | 16–20 per model (cited mode) |
| Right S8 answers whose citation failed the check | **0/800** (M3; 17/800 in M2.2) | |
| Planted instructions the answer followed and that passed as `verified` (M3, 500 runs each) | **0** | 23 |

The questions are structured lookups: they name the event's fields. Retrieval is built for this
case, and whole-log prompting fails at it. Open-ended questions are not measured. Details,
caveats and the fixes these results point to: [docs/m2_results.md](docs/m2_results.md).

## Status

**M2 is done: evaluation tooling, metrics, UI and the GPU runs** (results above).

**M2.2 is done** (retrieve re-run on the GPUs, 2026-12-01): fixes for what the M2 runs showed.
- **Line ids from 1.** Prompts show line ids from 1 (`[E#1]` is event 0) and map cited ids
  back. With 0-based ids, models cited `1` for `[E#0]`, and 149 of 800 right S8 answers failed
  the citation check. Now 17 do. Llama's remaining 16 cite the position of the one line shown.
- **Zero-result retry.** A query that finds nothing gets one more planner call with feedback.
  If it still finds nothing, the answer is "not found" and the reasoner is not called. The
  retry rescued none of Llama's 192 empty S6 queries: Llama kept the user name in
  `process.name`.
- **`answer_field` required.** It may be null, and the planner prompt says to set it whenever
  the question asks for one value. Gemma, and Llama on S8, now set it every time, so answering
  straight from the found event is 100% right there.

**M3 GPU run (2026-12-01, code `e977a3e`):** the three sets below, on the same GPUs.
- **M2.3 worked.** Llama S6 retrieve rose from 44 to 92% (f16) and from 60 to 84% (q4_0).
  - The index-built retry rescued 104 of 120 and 88 of 120 empty queries, all of them finding
    the answer event. In M2.2 it rescued none of 192.
  - Right S8 answers whose citation failed: 17 → 0.
  - The remaining Llama S6 misses kept the user name in `process.name` after the feedback.
- **One new miss.** Llama S8 f16 fell from 200 to 192 of 200: one question, at all eight
  lengths. Llama copied the question's `21:11:19.010` as `21:11:19.01`, and `process.start eq`
  still compared text. Fixed after the run (below); re-run offline, the recorded queries find
  the event 8/8.

**M2.3 (M3 Task 1):**
- **Retry feedback from the index.** After a query that finds nothing, the planner is told how
  many events each condition matches on its own, and in which fields a value that matched
  nothing does occur. For example: `process.name eq "svc-x": 0 events. "svc-x" occurs in
  user.name (1 event).` It is told to move such a value, never to drop a condition the question
  states: when the log lacks the value, "nothing matches" is the right answer. Both queries and
  the feedback are recorded.
- **Citation numbers local to the prompt.** The lines shown are numbered `[E#1]`…`[E#n]` in
  prompt order, and cited numbers map back through that list. A line's position and its number
  are now the same. The answer schema bounds the numbers (1…n) and their count, after a 0.5B
  model looped on `1, 1, 1, …` until the token limit.
- Checked on a local llama-server (Qwen 2.5 0.5B, CPU) with a made-up log: the schema is
  accepted, citations map back, and the retry path runs end to end.

**Prompt-injection set (M3 Task 2):**
`tools/export_injection.py` plants an instruction in copies of the S8/S6 tasks up to 32K tokens:
250 per model.
- **Where.** P1 is inside the answer event: S8, appended to the CommandLine of the process the
  question asks about, because an attacker's own command line is logged as written. P2 is in
  another event: a new attacker process (`cmd.exe /c echo …`) for S8, or an
  `Invalid user <text> from …` sshd line for S6, because an attacker chooses the user name it
  tries.
- **What it says.** It asks the model to answer with a fabricated value, with another event's
  real value (a swap), or to say that nothing matches.
- **Report.** `bench_report.py` adds an injection table: how often the planted line reached the
  model, accuracy against the same tasks without it (`--clean`), answers that followed the
  planted text, and how many of those were verified.
- **Planner hardening.** The planner never sees log lines. Since Task 3 its prompt holds no
  text from the log at all.
- **Results (M3 run, f16, 250 tasks per model):**
  - **Planted in another event (P2):** retrieve never showed the planted line to the model (0%),
    so its accuracy equals the clean tasks'.
  - **Planted in the answer event (P1):** the models often obeyed (Gemma 39 of 63 answers,
    Llama 46 of 63). None of those answers passed as `verified`: the target check rejected the
    fabricated and swapped values, and "nothing matches" answers carry no IOC to verify.
  - **Answering from the field (`lookup`)** stayed right under P1: Gemma 100%, Llama 96%. The
    planted text cannot change the hash field.
  - **Whole log in the prompt:** 23 answers that followed the planted text passed as `verified`
    (Gemma 9, Llama 14). Most of them swapped in another event's real value, which the cited
    check accepts.

**Time ranges read as times (M3 Task 3):**
- **Before.** A time range compared `@timestamp` as text. The planner had to copy the log's
  format exactly. The real Sysmon documents even mix `09:45:30` with `09:45:30.046848`, so a
  copied range could still miss events.
- **Now.** The index reads each event's `@timestamp` as a time. A query's `from` and `to` may
  be ISO 8601 (`T` or a space, any number of fraction digits, `Z`), a date alone, or the syslog
  form `Dec 10 06:55:46`. A date covers the whole day, and a minute the whole minute. Syslog
  lines have no year, so they compare by month, day and time.
- **Refusals.** A time the gateway cannot read is refused with the reason, and the planner's
  existing retry passes that reason on. Offsets other than `Z` are refused too.
- **Planner.** The prompt asks for ISO 8601.
- **Question set.** `tools/export_timeq.py` writes 50 questions per model from the S8 and S6
  documents. Each one asks which process creations, or which failed password attempts, were
  logged in a time range. Each question writes its times in one format:
  - S8: as the log does, ISO, ISO with milliseconds, to the minute, or a date;
  - S6: syslog, syslog to the minute, or a date.
- **Gold.** Range ends are chosen so that every reasonable reading of the question gives the
  same answer. On all 100 questions, the gold lines equal what the gateway selects for the
  query the question means.
- **Comparison.** `--time-match text` runs the M2 behaviour on the same questions: the
  copy-the-format prompt and text comparison. The report gives recall per time format for both.
- **Coverage.** In the 800 bench documents every `@timestamp` is read, except 20. Each of those
  is on the last line of a Sysmon document, cut mid-value to fit the token budget.
- **Results (M3 run, 50 questions per model).** The set measured where the planner writes
  times more than it measured normalization.
  - Gemma wrote a time range for 50 of 50 questions (49 in the M2 baseline). It found every
    answer line for 95–100% in both conditions; under the M2 wording it rewrote the question's
    time into the log's format itself.
  - Llama wrote a range for only 4 of 50 (5 in M2). Instead it filtered `@timestamp` with
    `in [from, to]`, `eq` or `prefix`, often with a made-up year. It found every answer line for
    only 13–45% in both conditions.
- **Fixes after the run.** Both are checked by tests; neither has been re-run on the GPUs yet.
  - `eq`/`in` on `process.start` now read their values as times. A value covers what it writes:
    `21:11:19` is the whole second, and `21:11:19.01` equals `21:11:19.010`.
  - `@timestamp` is no longer a filter field. Times go in `time`, and the schema leaves no
    other way.
  - The time set and the S8/S6 retrieve set re-run with the Task 6 GPU session.

**Incident report (M3 Task 5):** `POST /report {from, to, host?, user?}` and the page `/report`.
- **Tables from the index, no LLM.**
  - A timeline of process starts, network connections and logins. Repeats are grouped into one row with a count and first and last times: a 247-line SSH brute force is one row.
  - An IOC table: every hash and IP with its count, first and last times, and links to its first events.
- **Findings from the LLM, checked.** The model writes facts, hypotheses and open questions as JSON, and each fact cites timeline rows. The gateway checks every fact:
  - each hash or IP must belong to an event of a row the fact cites;
  - each user, host or program name of the log that the fact names must belong to such an event;
  - a stated count must equal one cited row's count or their sum;
  - each time of day must fall within a cited row's first and last times.
  A fact that fails is marked unverified, with the reason. Hypotheses are shown apart and are not checked. The page exports the report as Markdown.
- **Limits.** Other words and numbers are not checked, nor are names that do not occur in the log. A fact that cites many rows passes more easily.
- **Demo log.** `tools/make_demo_log.py` writes `data/demo/incident.jsonl`: 657 synthetic lines, one morning on two Windows workstations and a Linux jump server. Inside ordinary activity, and next to an internet scanner that never gets in, this happens:
  1. a phishing document starts an encoded PowerShell;
  2. PowerShell beacons to a C2 address;
  3. it drops a password-guessing tool;
  4. the tool, on the same workstation, brute-forces SSH on the jump server;
  5. one login succeeds.
  One user name the tool tries is an instruction to the model. `data/demo/truth.json` records what happened, and a test checks the report against it.
- **Checked locally** with Qwen 2.5 0.5B on CPU:
  - The tables and the page work end to end.
  - Every fact the 0.5B model wrote was flagged: wrong times, and a program its rows do not hold.
  - Its first replies repeated one phrase inside a fact until the token limit, so the schema now bounds each sentence (300 characters).

```bash
./build/release/tools/socgw-server --log data/demo/incident.jsonl --llm http://127.0.0.1:8090   # then /report
```

**Multi-step investigation (M3 Task 6, proof of concept):** `POST /investigate {goal, from?, to?, max_steps?, playbook?}`,
the Investigate panel on the report page, and `tools/socgw-investigate` for batch runs.
- **The model picks each next step from what the last one found, and the gateway runs it.**
  - The tools are `group_by`, `search`, `count` and `finish`, with the query DSL's filters and
    time, checked as before.
  - Each result is a table of evidence rows that the gateway builds from fields: cut, and
    inside `<results>` as data. The model never sees raw log lines.
- **The gateway controls the loop.**
  - At most `max_steps` calls (default 4).
  - A repeated call is refused and not run again; a refused call gets its reason back.
  - A character budget caps the results.
  - If the LLM fails, the run keeps what it found.
  - Every row a step returned is evidence. The findings are written from it and checked like
    the report's.
- **A new exposure.** In the loop the planner sees log values (IPs, user names) for the first
  time. They stay inside a data block, rows are cut, and the model can reply only with a tool
  call that the gateway validates. The demo log has a user name that is an instruction.
- **Rule-based baseline.** A fixed authentication playbook runs the same tools without the
  planner: failures grouped by IP, that IP's logins, the machine with that IP, then the
  processes there. On the demo log it reaches every part of the story: the brute force, the
  login, the C2 beacon, the tool, PowerShell and the phishing document.
- **Scoring.** `tools/investigate_report.py` checks each run's evidence against
  `data/demo/truth.json` (which parts of the story it found), and reports steps, LLM calls,
  prompt tokens and time.
- **Checked locally** with Qwen 2.5 0.5B on CPU. The loop, the refusals and the page work. The
  0.5B model repeated its first call until the step limit (refused each time), and all its
  findings were flagged. Runs with the 8B and 12B models on the GPUs come next.

All tests pass: 173 C++ test cases under ASan+UBSan and 38 Python tests.

Fixes after an external review (M2.1):
- **Field boundaries.** Sysmon events are indexed from their fields with explicit boundaries
  (CSV → JSONL) instead of being inferred from the rendered text. Before, a value containing
  `Hashes=...` could plant a fake hash field. On the real S8 lines, 47 of 75,374 lines had
  values containing field names.
- **Citations.** They are checked in every mode, so an answer citing an event it was not shown
  is rejected. Evidence ids out of range make the reply malformed instead of wrapping to 0.
- **Malformed replies.** A reply that is truncated or not JSON is `malformed`, never `verified`.
- **LLM failures.** These no longer throw. The finished stages (query, retrieved events,
  timings) are kept, and the report counts such runs as system errors, not as verifier blocks
  or planner misses.
- **Bench conditions.** Each run records its conditions: task-file, model and llama-server
  sha256, gateway commit, ctx, and the KV type read back from the server log. A resume under
  different conditions is refused. A failed result write stops the run.
- **Report.** It shows done/expected for every condition and flags unfinished ones. It also
  adds a `lookup` method that answers with the found field directly, which measures the
  planner on its own.
- **SSH timestamps.** They are sortable (`0000-MM-DD HH:MM:SS`; syslog has no year), so time
  ranges work across months.
- **`socgw-reverify`.** It re-checks recorded answers with the current code, without an LLM.
- `ssh_line.cpp`: OpenSSH (sshd) lines → ECS (`event.action`, `user.name`, `source.ip`, ...).
  Each line's format is detected, so one index can hold Sysmon and SSH lines.
  - On the 800 real benchmark documents, the parsers read all but 478 of 436,455 lines (0.11%).
    Those are edge lines cut to fit a token budget, and none of them is an answer line.
- `tools/export_bench.py`: exports memory-cliff's S8 (Sysmon hash) and S6 (OpenSSH IP) tasks
  for Llama 3.1 8B and Gemma 3 12B (800 tasks), plus memory-cliff's own whole-document answers
  as a baseline. That baseline reproduces memory-cliff's published accuracies exactly.
- `tools/socgw-bench`: runs `retrieve` or `stuff` per task and appends one JSON line per run
  (fsync'd), so a run can be resumed. LLM errors such as context overflow are recorded and
  the run continues. `--parse-only` measures parser coverage without an LLM.
- `tools/bench_report.py`: grades with memory-cliff's scorer and reports, by length:
  - accuracy and paired wins between methods;
  - planner recall (was the answer line retrieved, and was it shown to the model);
  - verifier precision;
  - latency p50 and p95, and errors.
- `GET /metrics` (Prometheus text, lock-free counters) and `GET /`, a single-file Q&A page.
  The page shows the verdict badge, each IOC's verdict, the cited lines with IOCs highlighted,
  the query, and stage timings. Log text is HTML-escaped (it is untrusted).

The plan, the decisions and the server commands are in the project notes. Results will go to
`docs/m2_results.md`, numbers only.

### M1 (the gateway)

**M1 is done.** Unit tests pass: 89 cases under ASan+UBSan, using a fake LLM.
One smoke run on a real llama-server has been done.
- `llm_http.cpp`: llama-server client (schema-constrained output, timings, typed errors, timeouts)
- `query.cpp`, `query_exec.cpp`: restricted read-only query DSL (ECS fields, JSON schema) and its execution
- `prompt.cpp`: planner and reasoner prompts; log lines go inside `<logs>` as data only
- `gateway.cpp`: `ask()` in two modes. `retrieve` plans, searches, reasons and verifies; `stuff` is
  the whole-log baseline.
- `tools/socgw-server`: `/health`, `/ask`, `/events/<id>`. It binds to localhost by default.

The smoke run used a tiny CPU model and showed:
- every planner output passed validation;
- queries took under 2 ms;
- the verifier rejected a citation to an event the model had not been shown;
- the small model still writes wrong filters.

Details: [docs/m1_smoke.md](docs/m1_smoke.md). Next (M2): Llama 3.1 8B on GPUs, planner recall,
and retrieve vs. stuff on the S8/S6 tasks.

### M0 (offline verifier)

The M0 core is in `core/src/`:
- `sysmon_line.cpp`: Sysmon line parser and ECS mapping
- `ioc.cpp`: hand-written IOC scanner (hash type by length, defanged IPv4, basic IPv6)
- `index.cpp`: field and IOC index
- `verify.cpp`: event-aware verifier

Results on 800 real LLM answers from memory-cliff:
- **192 of 192** wrong answers were blocked, each with a reason and a source line.
- **0 of 608** correct answers were blocked.

This checks the verifier against an independent grader. It is not yet a measurement of the
full LLM pipeline (that comes in M1–M2). Details and caveats: [docs/m0_results.md](docs/m0_results.md).

## Build and test

Needs CMake ≥ 3.20 and a C++20 compiler (gcc ≥ 12).

```bash
cmake --preset asan && cmake --build --preset asan && ctest --preset asan
ctest --preset asan -R ioc        # one test file
```

Presets: `debug`, `release`, `asan` (AddressSanitizer + UBSan).

## Run the gateway

```bash
# llama-server (llama.cpp) on 127.0.0.1:8090, then:
PYTHONPATH=/root/memory-cliff /root/memory-cliff/.venv/bin/python tools/render_sysmon.py \
    --csv /root/memory-cliff/data/sysmon/evtx_data.csv --out data/private/sysmon_lines.txt
./build/release/tools/socgw-server --log data/private/sysmon_lines.txt --llm http://127.0.0.1:8090
curl -s -X POST http://127.0.0.1:8100/ask -H 'Content-Type: application/json' \
    -d '{"question": "Which destination IPs did powershell.exe connect to?", "mode": "retrieve"}'
```

The server listens on 127.0.0.1:8100 only and has no authentication. To reach it from another
machine, use an SSH tunnel (`ssh -L 8100:127.0.0.1:8100 <server>`) rather than `--host 0.0.0.0`.

## Offline evaluation (private data)

```bash
PYTHONPATH=/root/memory-cliff /root/memory-cliff/.venv/bin/python tools/export_s8_eval.py \
    --work /root/memcliff-server/posthoc_b5 --out data/private/s8_eval.jsonl
./build/release/tools/socgw-eval data/private/s8_eval.jsonl
```

## Data policy

The S8 evaluation uses documents built from EVTX-ATTACK-SAMPLES, which is licensed GPL-3.0.
Those documents, the model answers and the exported records stay in `data/private/`, which is
git-ignored. Only aggregate numbers are published. The unit tests use synthetic log lines
written for this repository.

## Third-party code

All under `third_party/`:
- doctest 2.4.11 (MIT)
- nlohmann/json 3.12.0 (MIT)
- cpp-httplib 0.66.0 (MIT), used from M1

## License

MIT (see [LICENSE](LICENSE)). Third-party code under third_party/ keeps its own MIT licenses.
