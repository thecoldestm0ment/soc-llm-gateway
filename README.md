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
| Sysmon hash lookup (S8), Llama 3.1 8B and Gemma 3 12B, f16 or 4-bit KV | **200/200 at every length**, 2K–129K (M2.2); M3 run 792/800, the 8 misses one question; **800/800** in the M3.1–M3.3 runs after the fix | 57.5–79.5% overall; 36–48% at 96K–129K |
| OpenSSH login IP (S6), Gemma 3 12B | **200/200** | 67.5–89.5% |
| OpenSSH login IP (S6), Llama 3.1 8B | **80–96%** over the M3.0–M3.3 runs: 20–24 of the 25 questions (44–60% in M2.2, before the index-built retry) | 61–98.5% |
| Time-range questions, 50 new per model (M3.3) | **Gemma 50/50; Llama 50/50** with the gateway's corrections (9/50 without: M3.2, same questions) | not run |
| Latency p50 at 96K+ | 1.9 s (Llama), 4.0 s (Gemma) | 68 s, 164 s |
| Wrong answers marked `verified` | 0 | 16–20 per model (cited mode) |
| Right S8 answers whose citation failed the check | **0/800** (M3; 17/800 in M2.2) | |
| Planted instructions the answer followed and that passed as `verified` (M3, 500 runs each) | **0** | 23 |

The questions are structured lookups: they name the event's fields. Retrieval is built for this
case, and whole-log prompting fails at it. Open-ended questions are not measured. Each task has
200 runs: the same 25 questions at 8 lengths. The planner's query does not depend on the length,
so every retrieve question is right at all 8 lengths or at none. Read the retrieve rows as out
of 25. Details, caveats and the fixes these results point to:
[docs/m2_results.md](docs/m2_results.md). The larger design decisions, with the issues and
numbers behind them: [docs/decisions.md](docs/decisions.md).

The M3.1 numbers are re-runs on the same questions after fixes made from the M3 run's errors.
They show the fixes work on those questions, not how the gateway does on new ones.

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

**M3.1 re-run (2026-12-01, code `71f2805`):** S8/S6 retrieve and the time set, after the time
fixes below. The injection set was not re-run: its numbers are from `e977a3e`.
- **S8:** Llama f16 200/200 again (192 in M3). Gemma stayed at 200/200 everywhere.
- **Llama S6:** 84% f16 (92% in M3) and 96% q4_0 (84% in M3), that is 21 and 24 of 25
  questions. Removing `@timestamp` changed the field list in the planner prompt. Answers moved
  both ways, by two and three questions.

**M3.2 run (2026-12-02, code `dbe1cf0`):** the three additions below (operators, the question's
time range, investigation scenarios B and C), with S8/S6 retrieve and both time sets.
- **S8:** 800/800 again. Gemma S6 200/200 again.
- **Llama S6:** 88% f16 and 80% q4_0, that is 22 and 20 of 25. The planner prompt now lists
  eight operators and one more example. Llama's misses are the M2 ones: a user name in
  `process.name`, often respelled (`svc-audit` → `svcaudit.exe`), so the index feedback finds
  it nowhere. Across the M3 prompts, Llama's S6 moves between 20 and 24 of 25.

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
- **Fixes after the run.**
  - `eq`/`in` on `process.start` now read their values as times. A value covers what it writes:
    `21:11:19` is the whole second, and `21:11:19.01` equals `21:11:19.010`. This one is
    measured apart: on the M3 run's own queries, offline, it finds the missed S8 event 8/8.
  - `@timestamp` is no longer a filter field. Times go in `time`, and the schema leaves no
    other way.
- **M3.1 re-run (normalized only).**
  - Gemma: 100% on both sets (95–100% before).
  - Llama moved to the next time-like field. It filtered `process.start` with
    `in [from, to]` or `eq` in 41 of 50 queries. No S6 event has that field, and `in` matches
    the two ends, not the range.
  - So Llama's share fell on S6, from 45% to 5%, and rose on S8, from 13% to 23%. It wrote a
    `time` range for 24 of 50 queries (4 before), but 15 of those also filtered
    `process.start`.
  - Taking one wrong path away from a weak planner sent it down the next one.
- **The question's own range (M3.2).** When a question writes "between T1 and T2", "from T1
  to T2" or "on DATE", the gateway reads that range itself (any form it reads as a time) and
  puts it into `time`. It replaces a different planner range and drops `eq`/`in` filters on a
  time field whose values lie inside it. The change is recorded and shown. A question with one
  instant (a process start) is left to the planner, and the planner's prompt is unchanged.
  - Checked offline: all 100 first-set questions and all 100 new ones are read as written, and
    no range is read from the 1,600 bench questions.
  - **New questions** (`--exclude`: 50 per model, no document or range of the first set):
    Llama 9 → 24 of 50 with the range read from the question (S6 4 → 11 of 20, S8 5 → 13 of 30).
    Gemma 50 of 50 both ways.
  - **First set, as a regression check:** Llama 18 → 30 of 50, Gemma 50 of 50 both ways. With
    the range not read, Llama's 18 of 50 compares with 8 in M3.1. Only the planner prompt's
    operator list changed in between, so Llama's time results swing with wording as well.
  - **What still fails is not the time.** In 22 of Llama's 26 remaining misses on the new
    questions, the range was right but the query also filtered a field that the log does not
    have, with a made-up value. It used `event.action eq "Process created"` on Sysmon, and a
    Sysmon event code on sshd lines. The index feedback says so, and Llama kept the filter.
- **Fields the log lacks (M3.3).** A filter on a field that no event of the log has always
  selects nothing.
  - The gateway now drops such a filter unless the question writes its value as a whole word,
    and records the drop. A condition the question states stays, and "nothing matches" stays
    the answer.
  - Applied offline to the recorded M3.2 planner queries (`socgw-reverify --drop-absent`), the
    estimate was 24 → 49 of 50 on the new questions.
  - **M3.3 run (code `7b372fb`), new questions:** Llama went from 24 of 50 (kept, the M3.2
    result exactly) to **50 of 50** (dropped). All 50 were exact: every gold line and nothing
    else. The first set gave 50 of 50 too. Gemma stayed at 50 of 50 either way.
  - With both corrections, Llama's time questions went from 9 to 50 of 50. The planner and its
    prompt are unchanged: the gateway reads the range from the question and removes conditions
    that cannot match.
  - **S8/S6 retrieve:** the drop fired on one Llama S6 question (f16, all 8 lengths) and fixed
    it (22 → 23 of 25). Nothing was lost anywhere.

**Incident report (M3 Task 5):** `POST /report {from, to, host?, user?}` and the page `/report`.
- **Tables from the index, no LLM.**
  - A timeline of process starts, network connections and logins. Repeats are grouped into one row with a count and first and last times: a 247-line SSH brute force is one row.
  - An IOC table: every hash and IP with its count, first and last times, and links to its first events.
- **Findings from the LLM, checked.** The model writes facts, hypotheses and open questions as JSON, and each fact cites timeline rows. The gateway checks every fact:
  - each hash or IP must belong to an event of a row the fact cites;
  - each user, host or program name of the log that the fact names must belong to such an event;
  - a stated count must equal one cited row's count or the number of distinct events of all the cited rows (rows from different steps can hold the same events, so their counts are not added up);
  - each number the sentence states, in digits or as a word, must be one of these:
    - such a count;
    - a value of a cited event (a port, an event code);
    - a date part of a cited row;
    - since M3.3, a part of how long a cited row ran (hours, minutes, seconds).

    Numbers inside IPs, times, dates, paths and CIDR ranges do not count;
  - each time of day must fall within a cited row's first and last times (an IP's port, as in `10.10.5.10:22`, is not a time).
  A fact that fails is marked unverified, with the reason. Hypotheses are shown apart and are not checked. The page exports the report as Markdown.
- **Limits.** Other words are not checked, nor are names that do not occur in the log. A fact can call 272 connections "process starts" and pass: the number and the row are right, the kind is not. A fact that cites many rows passes more easily.
- **The timeline is grouped.** A row runs from its first to its last event, and rows overlap. The table does not say which of two rows' events came first.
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
- **Stops and scope.** The run records why it stopped, apart from what it found. `finish` is
  the model's own judgment. A run that hit the step limit, the result budget or an LLM failure
  is marked partial: its findings do not mean nothing else happened. A call that writes its own
  time past the investigation window is run and marked.
- **Scoring.** `tools/investigate_report.py` checks each run's evidence against
  `data/demo/truth.json`. Each goal lists the parts of the story it needs (`goals.json`):
  - `auth`: the brute force and the login;
  - `ip`: those two and the C2 beacon;
  - `egress`: the C2 beacon and the PowerShell start, which names Word as its parent.
  It also reports the cost (steps, refusals, LLM calls, prompt and output tokens, planner,
  tool and findings time) and where the injected user name went.
- **Recheck.** `socgw-investigate --recheck` runs a recorded run's calls again (no LLM; the
  tools are deterministic), rebuilds its evidence, and checks its recorded facts with the
  current checks.
- **GPU runs (M3.1, code `71f2805`, 3 goals × 2 models, one run each):**
  - **Needed parts found.** Gemma 12B: auth 2/2, ip 3/3, egress 1/2. Llama 8B: auth 2/2, ip
    3/3, egress 0/2.
  - **No run went as far as the playbook.** On auth, neither model followed the attacking IP
    back to its workstation; the playbook reaches all six parts.
  - **Egress failed for a DSL reason.** The query DSL has no "not" and no CIDR, so "outside
    10.0.0.0/8" cannot be written. Llama filtered `prefix 10.0.0.0` and found nothing in 4
    steps. Gemma filtered internal addresses, then reached the C2 beacon and the tool through
    the workstation's programs, but not the PowerShell start.
  - **Wrong turns.** A made-up action value (`login_failure`) and a Windows event code on an
    SSH host each found nothing. Llama's auth run settled on the admin's normal logins.
  - **Stops.** Four of six LLM runs hit the 4-step limit, so they were partial. None repeated a
    call or left the window.
  - **Facts.** 34 of 36 written facts passed (playbook runs included).
    - One Gemma summary hit the 1024-token limit and was not used (the limit is now 2048).
    - One Llama fact wrote "6 logins" over two rows that hold the same 3 events.
    - The recheck with today's checks fails no fact that passed. It clears one false flag:
      `10.10.5.10:22` had been read as the time 10:22. The count is now 35 of 36.
  - **Cost.** The LLM is almost all of it: the tools took under 1 ms per run. In the five LLM
    runs that wrote findings, that one call took 47–58% of the run's time (5–18 s of 9–31 s).
    In the playbook runs it is all of it.
  - **Injected user name.** It was in the planner's results in 4 of 6 LLM runs. Gemma named it
    once, in an open question. No run reported "no incident". The three whose findings were
    used reported the brute force; Gemma's ip findings were cut at the token limit.
  - One demo run per model and goal checks the loop. It is not a measurement.
- **Query operators (M3.2):** `eq`, `ne`, `in`, `not_in`, `prefix`, `contains`, `cidr`,
  `not_cidr`.
  - `cidr` holds when a value is a valid IP inside a listed range. `not_cidr` holds when the
    field's values are valid IPs outside all of them.
  - A missing field or a non-IP value matches neither, and `ne` / `not_in` need the field.
  - IPv4 and IPv6 are supported.
- **Two more demo mornings (M3.2), with no playbook:**
  - `unrelated` (B): the scanner fails on jump01, and an IT agent runs an encoded PowerShell
    inventory script on another workstation. Two odd things, not one incident.
  - `gap` (C): an address no workstation log covers guesses passwords on jump01. Then jump01's
    log is empty for 20 minutes, and later only a disconnect from that address shows. Whether
    it got in, and from where, cannot be settled.
  - `truth.json` lists each part's lines and keyword checks on the findings. Those checks are
    rough, so the report lists the sentences for reading.
- **Found vs focused.** A part counts as focused when an evidence row is mostly about it: at
  least half of the events the row lists are the part's lines. A part that is only inside a
  broad row was in the evidence but was not in front of the model as such. For example, all of
  alice's 266 events were grouped as one row.
- **GPU runs (M3.2, code `dbe1cf0`, one run per model and goal).** Needed parts are written as
  found / focused.
  - **egress:** both models used `not_cidr`. Gemma counted the 17 connections outside 10/8 and
    reached the C2 address (1/1 of 2). It then guessed `8.8.8.8` and `192.0.2.1` instead of
    asking which program connected. Llama put `not_cidr` on `source.ip` and reached the
    scanner (0 of 2). It wrote checked facts that call jump01 "a workstation that connected to
    203.0.113.45". The checks hold the values, not the direction.
  - **ip:** Gemma 3/3, and the tool, PowerShell and the document were only inside alice's
    broad row. Llama 3/3.
  - **auth:** Gemma 2/2. Llama 2 found, 0 focused: it grouped all of jump01 and counted.
  - **unrelated (B):** neither model looked beyond jump01 (scan 1/1, script 0). Neither linked
    the two. Both hypothesized, unchecked, that the admin's normal logins from 10.10.5.20
    might be an attack.
  - **gap (C):** Gemma found the failures and the disconnect. It claimed no success, but did
    not say that the log cannot settle it, and never mentioned the gap. Llama filtered an
    invented event code and `/usr/sbin/sshd` three times, found nothing, and finished.
  - **Facts:** 50 of 57 passed. The 7 flags:
    - Gemma wrote durations of rows: 3 right ("3 hours and 51 minutes") and 2 wrong ("2 hours
      and 59 minutes" for 3h35m, "1 hour and 40 minutes" for 2h40m). Durations are not counts,
      so all 5 were flagged.
    - The playbook summary wrote 263 events where its rows hold 264.
    - One fact quoted the investigation window's bounds.
    - A CIDR range read as an IP was a false flag, fixed since (it also failed on the
      window's bounds).
  - **Cost:** the findings call took 19–52% of an LLM run's time. Output tokens are now
    recorded (575–1,403 per LLM run, peak prompt 1,127–2,548 tokens).
- **After M3.2 (M3.3):**
  - When a call selects nothing, the next message tells the planner each condition's own count
    from the index, as `ask()` does.
  - Filters on fields the log lacks, made up rather than written in the goal, are dropped and
    named.
  - Durations are checked against the cited row's span. Rechecked, Gemma's ip facts go from 1
    to 4 of 6: the three right durations pass, the two wrong ones still fail.
- **GPU runs (M3.3, code `7b372fb`):**
  - **gap (C), Llama:**
    - In M3.2 it found nothing in three over-constrained calls and finished with no evidence.
    - In M3.3 the feedback after two empty calls showed which condition selected nothing. Llama
      relaxed it (`event.action contains password`), found the failures and grouped them by
      address.
    - Its open questions include "whether the password guessing was successful", which is the
      right answer for this log. Needed 1/1, facts 6/6.
  - **auth, Llama:** three calls with a Windows event code found nothing, each answered by the
    feedback. The fourth grouped jump01's actions and focused the login. Facts went 1 → 6 of 6.
  - **No field was dropped in any investigation:** the demo log mixes Sysmon and sshd, so every
    field the models used exists somewhere.
  - **Unchanged:** egress (Llama still used `source.ip`; Gemma still guessed addresses), B (both
    stayed on jump01), and Gemma's ip and auth runs.

All tests pass: 191 C++ test cases under ASan+UBSan and 46 Python tests.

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
