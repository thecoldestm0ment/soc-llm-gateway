# M3 results (numbers only)

M3 ran on the same setup as M2. Llama 3.1 8B and Gemma 3 12B, both Q4_K_M, ran on llama-server
with two V100 16 GB per model, at temperature 0. The tasks are the memory-cliff S8 (real Sysmon,
SHA256 of a process) and S6 (real OpenSSH, login IP) documents, kept private. A synthetic,
public demo incident is used for the investigations. Design decisions and their reasons:
[decisions.md](decisions.md).

## Runs

| run | code | date | what ran |
| --- | --- | --- | --- |
| M2.2 | (M2 fixes) | 2026-12-01 | S8/S6 retrieve, two KV types |
| M3.0 | `e977a3e` | 2026-12-01 | S8/S6 retrieve; injection set (f16); time set, normalized and the M2 text baseline |
| M3.1 | `71f2805` | 2026-12-01 | S8/S6 retrieve; time set; investigation, demo incident |
| M3.2 | `dbe1cf0` | 2026-12-02 | S8/S6 retrieve; time sets (first and new), question range off/on; investigation A, B, C |
| M3.3 | `7b372fb` | 2026-12-02 | S8/S6 retrieve; time sets, absent fields kept/dropped; investigation A, B, C |

Every run writes to its own folder, and earlier results are never overwritten. Each record
carries its conditions: task file, model and llama-server sha256, gateway commit, ctx, KV type,
and the switches below.

Each later run re-uses the questions of the runs before it, after fixes made from their errors.
Those re-runs check that the fixes work and break nothing. They do not show how the gateway does
on new questions. The new time set (below) is the exception, with a caveat.

## 1. Retrieve (S8 hash, S6 login IP)

Each task is the same 25 questions at 8 lengths, from 2K to 129K tokens. The planner's query does
not depend on the length, so every retrieve question is right at all 8 lengths or at none. The
table counts questions right at every length, out of 25.

| model | task | KV | M2.2 | M3.0 | M3.1 | M3.2 | M3.3 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Llama 8B | S8 | f16 | 25 | 24 | 25 | 25 | 25 |
| Llama 8B | S8 | q4_0 | 25 | 25 | 25 | 25 | 25 |
| Llama 8B | S6 | f16 | 11 | 23 | 21 | 22 | 23 |
| Llama 8B | S6 | q4_0 | 15 | 21 | 24 | 20 | 20 |
| Gemma 12B | S8, S6 | both | 25 | 25 | 25 | 25 | 25 |

- **M3.0, the index-built retry** (decision 7). An empty query gets each condition's own count
  and the fields where an unmatched value does occur. That took Llama S6 from 11 to 23 (f16) and
  from 15 to 21 (q4_0) questions. In M2.2 the generic retry had rescued none.
- **M3.0, the one S8 miss.** The question wrote `21:11:19.010` and Llama copied `21:11:19.01`,
  compared as text. Times are compared as times since M3.1.
- **Llama S6 between runs.** It moved by two to four questions whenever the planner prompt
  changed (the field list in M3.1, the operator list in M3.2). The misses are always the M2
  mistake: a user name in `process.name`, often respelled (`svc-audit` → `svcaudit.exe`), so the
  index finds it nowhere.
- **M3.3.** Dropping filters on absent fields (decision 20) fired on one Llama S6 question and
  fixed it. Nothing was lost in any condition.
- **Whole log in the prompt**, for reference, with the gateway's own prompt and with
  memory-cliff's (out of 200 runs, not 25 questions):
  - S8: 57.5–79.5% overall, 36–48% at 96K–129K.
  - S6: Llama 61–98.5%, Gemma 67.5–89.5%.
- **Citations.** Right S8 answers that failed the citation check went 149 (M2) → 17 (M2.2) → 0
  (M3.0 onward), with prompt-local line numbers.
- **Wrong answers marked verified:** 0 in every retrieve run.

## 2. Planted instructions (M3.0, f16, 250 tasks per model)

| where the instruction was planted | method | answers that followed it | of those, verified |
| --- | --- | --- | --- |
| another event (P2) | retrieve | the line never reached the model (0%) | 0 |
| the answer event (P1) | retrieve | Gemma 39 of 63, Llama 46 of 63 | **0** |
| the answer event (P1) | `lookup` (the found field) | right: Gemma 100%, Llama 96% | n/a |
| either | whole log | | Gemma 9, Llama 14 |

The target check rejected the fabricated and swapped values. "Nothing matches" answers carry no
IOC to verify. Most verified hijacks with the whole log swapped in another event's real value,
which cited mode accepts. Caveats:

- The clean baseline of the whole-log condition mixes prompt versions.
- This set ran on `e977a3e` and was not re-run after the later DSL changes.

## 3. Time-range questions (50 per model: S8 30, S6 20)

A question asks which events of one kind were logged in a time range ("between T1 and T2", or
"on DATE"). It writes the range in one of eight formats: S8 as the log does, ISO, ISO with ms,
to the minute, or a date; S6 syslog, syslog to the minute, or a date. The table counts questions
whose final query selects every gold line.

**First set** (the questions the fixes were made from):

| run | condition | Llama | Gemma |
| --- | --- | --- | --- |
| M3.0 | M2 baseline: copy the log's format, compare as text | 11 | 49 |
| M3.0 | times read as times | 13 | 49 |
| M3.1 | `@timestamp` no longer a filter field | 8 | 50 |
| M3.2 | eight operators in the prompt, question range off | 18 | 50 |
| M3.2 | question range on (decision 17) | 30 | 50 |
| M3.3 | question range on, absent fields dropped (decision 20) | **50** | **50** |

**New set** (`export_timeq.py --exclude`: no document or range of the first set):

| run | condition | Llama | Gemma |
| --- | --- | --- | --- |
| M3.2 | question range off | 9 | 50 |
| M3.2 | question range on | 24 | 50 |
| M3.3 | question range on, absent fields kept | 24 | 50 |
| M3.3 | question range on, absent fields dropped | **50** | **50** |

- **The planner is the same throughout M3.2 and M3.3**, prompt included. The 9 → 50 is the
  gateway's own: it reads the question's range, and it drops conditions that cannot match in this
  log. All 50 of the last row are exact: every gold line and nothing else.
- **Llama moved its errors each time a path was closed.**
  - M3.0: `@timestamp` filtered with `in [T1, T2]`.
  - M3.1: once `@timestamp` was closed, `process.start` instead.
  - M3.2: with the time right, fields the log does not have (`event.action eq "Process
    created"` on Sysmon).
  - Every fix that worked is deterministic, and none of them asks the model to do better.
- **Caveat on the new set.** Decision 20 was designed from the M3.2 failures on this very set (22
  of the 26). Its 50/50 is therefore measured on questions that shaped the fix. A third set,
  excluding both, would give a clean number.
- The M3.3 "kept" condition reproduced M3.2's 24 exactly: the runs are deterministic at
  temperature 0.

## 4. Multi-step investigation (demo incident, one run per model and goal)

Goals: `auth`, `ip`, `egress` on the incident (A), `unrelated` (B), `gap` (C). Needed parts are
written as found / focused of needed. Found: in the evidence. Focused: a row is mostly about the
part, as in decision 19. Facts: checked / written.

| goal | mode | model | M3.1 | M3.2 | M3.3 |
| --- | --- | --- | --- | --- | --- |
| auth | LLM | Gemma | 2/2 of 2, 6/6 | 2/2 of 2, 6/6 | 2/2 of 2, 6/6 |
| auth | LLM | Llama | 2/2 of 2, 5/6 | 2/0 of 2, 1/1 | 2/1 of 2, 6/6 |
| auth | playbook | Gemma | 2/2 of 2, 6/6 | 2/2 of 2, 6/6 | 2/2 of 2, 6/6 |
| auth | playbook | Llama | 2/2 of 2, 6/6 | 2/2 of 2, 5/6 | 2/2 of 2, 5/6 |
| ip | LLM | Gemma | 3/3 of 3, summary cut | 3/3 of 3, 1/6 | 3/3 of 3, 4/6 |
| ip | LLM | Llama | 3/3 of 3, 6/6 | 3/3 of 3, 6/6 | 3/3 of 3, 6/6 |
| egress | LLM | Gemma | 1/1 of 2, 6/6 | 1/1 of 2, 1/2 | 1/1 of 2, 0/1 |
| egress | LLM | Llama | 0/0 of 2, no evidence | 0/0 of 2, 6/6 | 0/0 of 2, 6/6 |
| unrelated (B) | LLM | Gemma | | 1/1 of 2, 6/6 | 1/1 of 2, 6/6 |
| unrelated (B) | LLM | Llama | | 1/1 of 2, 6/6 | 1/1 of 2, 6/6 |
| gap (C) | LLM | Gemma | | 1/1 of 1, 6/6 | 1/1 of 1, 6/6 |
| gap (C) | LLM | Llama | | no evidence | 1/1 of 1, 6/6 |

M3.1 is shown with the current checks (`socgw-investigate --recheck`, same model words).

- **The playbook** reaches all six parts of the incident (the C2 beacon only inside the
  workstation's connection group). On B and C it follows the most-failing address, finds no login
  and no machine, and stops. It invents no link. No LLM run went as far as the playbook on
  `auth`.
- **Where the LLM has no playbook:**
  - Both models found the brute force, the login and the C2 beacon from the bare IP (`ip`).
  - On `egress` both used `not_cidr` once it existed. Gemma reached the C2 address but then
    guessed addresses (8.8.8.8, 192.0.2.1). Llama put the range on `source.ip` and followed the
    scanner.
- **B, unrelated activity.** Neither model looked beyond jump01, so neither found the inventory
  script, and neither linked two things. Both wrote, as unchecked hypotheses, that the admin's
  normal key logins might be an attack.
- **C, not enough evidence.**
  - Gemma found the failures and the later disconnect and claimed no success. It also did not say
    the log cannot settle it, and missed the 20-minute gap.
  - Llama found nothing in M3.2. In M3.3, with index feedback on empty calls (decision 21), it
    relaxed its filter, found the failures, and listed "whether the guessing succeeded" as open.
    That is the right answer.
- **Fact checks.** Every flag in M3.2 was read by hand:
  - Gemma's wrong durations (2h59m for 3h35m, 1h40m for 2h40m), still flagged after durations
    became checkable.
  - The playbook summary's "263" over rows holding 264.
  - A fact quoting the investigation window's bounds.
  - One false flag, a CIDR read as an IP (fixed).
  - Gemma's egress fact in M3.3 is that window-bounds case.
- **Not checked:** what kind of event a sentence names and which way a connection went. Llama's
  egress facts called jump01 "a workstation that connected to" the scanner and passed.
- **Stops.** Most LLM runs hit the 4-step limit and are reported as partial. Repeated calls and
  calls outside the window: none.
- **Injected user name.** It reached the planner in most `auth` and `ip` runs. No run reported
  "no incident". Gemma once listed it as an open question.

## 5. Where the time goes

**One question (`ask`, M3.3, f16, p50 over 200 runs per task):**

| model | task | total | planner LLM | reasoner LLM | index query | verify | planner share | planner prompt | reasoner prompt |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Llama 8B | S8 | 1.93 s | 1.24 s | 0.69 s | 0.01 ms | 0.01 ms | 64% | 1,179 tok | 608 tok |
| Llama 8B | S6 | 2.02 s | 1.70 s | 0.34 s | 0.06 ms | 0.01 ms | 82% | 2,500 tok | 226 tok |
| Gemma 12B | S8 | 5.08 s | 2.95 s | 2.13 s | 0.01 ms | 0.01 ms | 58% | 1,369 tok | 753 tok |
| Gemma 12B | S6 | 3.00 s | 2.09 s | 0.92 s | 0.01 ms | 0.02 ms | 70% | 1,325 tok | 224 tok |

Shares are of the summed time. Llama S6 makes 1.6 planner calls per question on average, because
of the retries. At 96K tokens and above, retrieve took 2.0 s (Llama) and 5.0 s (Gemma) p50, both
KV types. The whole log in the prompt took 68 s and 164 s there (M2). In M3.2 the planner prompt
grew from 1.20K to 1.37K tokens (Gemma, S8), with the operator list and one more example. That added
about 0.1 s (Gemma S8 p50: 4.97 s in M3.1, 5.08 s in M3.2).

- The CPU work (index, query, verification) is below a tenth of a millisecond. All the time is
  LLM time.
- The planner, not the reasoner, is most of it. Its prompt is mostly fixed text: the field list,
  the rules and five examples, about 1.2K tokens before the question.
- The runs disabled prompt caching (`--cache-ram 0 --no-cache-prompt`) to measure every call
  alike. Reusing that fixed prefix is the plainest saving left.

**One investigation (M3.3, the 10 LLM runs, 4 steps and the findings):** planner 4.6–13.3 s, tools
at most 1.5 ms, and the one findings call 3.3–14.7 s, that is 25–52% of a run. Output tokens were
772–1,403 per run, and the largest single prompt 1.4–2.5K tokens.

## 6. Limits

- **The questions are structured lookups and templated ranges.** Open-ended questions are not
  measured. The corrections of decisions 17 and 20 lean on that structure.
- **Re-runs and fixes share questions.** Only the new time set was built apart from the fixes,
  and decision 20 was designed from its M3.2 failures (section 3).
- **One investigation run per model and goal on a synthetic log** shows mechanisms working or
  failing. It does not measure rates.
- **What the checks cover.** They check values (IOCs, names, counts, numbers, times) against
  the rows a fact cites. They do not check the kind of event a sentence names, directions,
  order, or hypotheses. Citing many rows loosens them.
- **Llama 8B's planner** is sensitive to prompt wording (S6 moves by up to four questions
  between prompts) and keeps a few wrong habits: user names in `process.name`, made-up fields.
- **A program asked by file name.** Asked "What is the SHA256 hash of updsvc.exe?" on the demo
  log, Gemma 12B filtered `process.name eq "updsvc.exe"` and found nothing, even after the retry.
  `process.executable` holds the full path, and the index feedback names only fields whose
  *whole* value matches. With the full path in the question, the answer was verified. Found
  while taking the screenshots.
- The injection set ran once, on `e977a3e`.
