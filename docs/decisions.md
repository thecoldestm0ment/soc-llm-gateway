# Design decisions and the issues behind them

The larger choices made while building the gateway: the problem, the options weighed, what was
chosen, and the numbers that led there or came after. New entries are added as decisions are
made; an entry is not rewritten when a later one changes it.

Milestones: M0 offline verifier, M1 the gateway, M2 GPU evaluation, M2.1–M2.3 fixes, M3
injection, time, report and investigation. Code versions of the GPU runs: M2.2, M3.0
(`e977a3e`), M3.1 (`71f2805`).

| # | Decision | When | Status |
| --- | --- | --- | --- |
| 1 | Look the events up first; the whole log in the prompt is only a baseline | M0 | kept |
| 2 | Check each IOC against the event it must come from | M0 | kept |
| 3 | The planner writes a constrained, read-only query | M1 | kept |
| 4 | Index Sysmon from its source fields, not from the rendered line | M2.1 | kept |
| 5 | A cut or malformed reply is never verified; LLM failures are system errors | M2.1 | kept |
| 6 | Number the lines shown from 1, in prompt order | M2.2–M2.3 | kept |
| 7 | Retry an empty query with feedback counted from the index | M2.3 | kept |
| 8 | Answer from the found field (`lookup`) as a planner-only baseline | M2.1 | kept |
| 9 | The planner sees no log text | M3 | kept, relaxed by 13 |
| 10 | Compare times as times, not as text | M3 | kept |
| 11 | Remove `@timestamp` as a filter field, and do not revert it | M3.1 | kept |
| 12 | Re-run in new folders and label re-runs as regression checks | M3.1 | kept |
| 13 | A gateway-controlled tool loop for multi-step investigation | M3 | proof of concept |
| 14 | Findings split into facts, hypotheses and open questions; facts checked | M3 | kept |
| 15 | Report why an investigation stopped, apart from what it found | M3 | kept |
| 16 | Negation and CIDR as query operators | M3 | kept (M3.2) |
| 17 | Times written in the question take precedence over the planner's | M3 | kept (M3.2) |
| 18 | Evaluation rules: numbers only, distinct questions, private data stays private | M0–M3 | kept |
| 19 | A part of the story counts as focused only when a row is mostly about it | M3.2 | kept |
| 20 | Drop filters on fields the log lacks, unless the question writes their value | M3.3 | kept |
| 21 | The investigation loop tells the planner why a call found nothing | M3.3 | kept |

## 1. Look the events up first; the whole log in the prompt is only a baseline

- **Problem.** Local 8–12B models fail when a whole long security log goes into the prompt
  (memory-cliff: S8 Sysmon hash questions, 36–48% at 96K–129K tokens with an uncompressed KV
  cache). Most wrong answers are hashes copied from another event.
- **Options.** (a) The whole log, or 32K chunks queried in parallel. (b) The LLM writes a
  constrained query, a C++ index finds the events, the model reads only those. (c) An existing
  search engine (Elastic, OpenSearch) with an LLM on top.
- **Decision.** (b). (a) stays as the baseline. (c) was rejected: a heavy install on a server
  without root, and it would hide the systems work this project is about. Commercial SOC
  assistants also query first and let the model read the results.
- **Evidence (M2).** S8 retrieve 200/200 at every length from 2K to 129K, against 57.5–79.5%
  for the whole log. At 96K and above, latency p50 was 1.9–4.0 s against 68–164 s.

## 2. Check each IOC against the event it must come from

- **Problem.** A wrong answer usually holds a real value from the log, so checking that the
  value occurs somewhere in the log passes it.
- **Decision.** Bind every hash and IP in the answer to an event the answer may rely on:
  - target mode: the single event the query found;
  - cited mode: the events the answer cites, which must be among those shown.
  Verdicts: verified, swapped (another event's value), fabricated (nowhere), algorithm
  confusion. Prose is not checked.
- **Evidence.** M0, offline on 800 real answers: 192 of 192 wrong answers blocked, 0 of 608
  right answers blocked. M2: no wrong retrieve answer passed as verified. With the whole log,
  16–20 wrong answers per model passed in cited mode, because they cited the line their wrong
  value came from. This is the known limit of cited checking.

## 3. The planner writes a constrained, read-only query

- **Decision.** llama-server's JSON-schema output, then the gateway checks the query again:
  allowed fields only, values always an array, bounded limits, no write operations.
- **Evidence (M1).** On a local 0.5B model and on Llama 8B, every planner reply was valid JSON
  that passed the checks.

## 4. Index Sysmon from its source fields, not from the rendered line

- **Problem (external review, M2.1).** Fields were inferred from the rendered `Name=value`
  text. A value containing `Hashes=...` could plant a fake hash field. On the real S8 lines, 47
  of 75,374 lines had values that contained field names.
- **Decision.** Export the fields with explicit boundaries (CSV to JSONL) and index those.

## 5. A cut or malformed reply is never verified; LLM failures are system errors

- **Decision (M2.1).** A reply cut at the token limit, or not the expected JSON, is
  `malformed`. When the LLM fails, the finished stages are kept, and the report counts the run
  as a system error, not as a verifier block or a planner miss.
- **Why.** Otherwise a crash or a context overflow would look like the verifier working.

## 6. Number the lines shown from 1, in prompt order

- **Problem (M2).** With 0-based ids, models cited `1` for `[E#0]`. 149 of 800 right S8 answers
  failed the citation check.
- **Decision.** Number the lines `[E#1]`…`[E#n]` in the order shown, and map cited numbers back
  through that list. The answer schema bounds the numbers and their count, after a 0.5B model
  looped on `1, 1, 1, …`.
- **Evidence.** Right answers failing the citation check: 149 → 17 (M2.2) → 0 (M3.0).

## 7. Retry an empty query with feedback counted from the index

- **Problem.** Llama 8B put user names in `process.name`, so S6 queries found nothing (44–60%).
  A retry that only said "nothing matched" rescued 0 of 192 (M2.2).
- **Options.** (a) A generic retry. (b) Drop or widen conditions automatically. (c) Tell the
  planner how many events each condition matches alone, and in which fields an unmatched value
  does occur.
- **Decision.** (c), worded as "move the value to the right field, never drop a condition the
  question states". Dropping a condition can answer with another user's IP. When the log lacks
  the value, "nothing matches" is the right answer.
- **Evidence (M3.0).** The retry rescued 104 of 120 and 88 of 120 empty queries, all finding
  the answer event. Llama S6: 44 → 92% (f16), 60 → 84% (q4_0).

## 8. Answer from the found field (`lookup`) as a planner-only baseline

- **Decision (M2.1).** Next to the model's answer, record the value of the query's
  `answer_field` in the found event. It measures the planner alone.
- **Evidence.** Under planted instructions inside the answer event (M3.0), `lookup` stayed
  right: Gemma 100%, Llama 96%. The planted text cannot change the hash field.

## 9. The planner sees no log text

- **Decision (M3).** The planner's prompt holds no text from the log. Before, it showed one of
  the log's timestamps as a format example; decision 10 made that unnecessary.
- **Evidence (M3.0 injection set).** An instruction planted in another event never reached the
  model in retrieve mode (0%). Planted in the answer event, it was followed in 39 of 63 (Gemma)
  and 46 of 63 (Llama) answers. None of those passed as verified. With the whole log in the
  prompt, 23 such answers passed.
- **Later.** The investigation loop (13) shows the planner tables of log values. That exposure
  is deliberate and limited (13).

## 10. Compare times as times, not as text

- **Problem.** A time range compared `@timestamp` as text, so the planner had to copy the log's
  format exactly. Real Sysmon documents mix `09:45:30` and `09:45:30.046848`.
- **Decision (M3).** Read times as times: ISO 8601 with any fraction digits, a date alone, the
  syslog form. A date covers the day, and a minute covers the minute. Syslog has no year, so it
  compares by month, day and time. Offsets other than `Z` are refused with the reason.
- **Evidence (M3.0, 50 time questions per model).** Gemma: 95–100% with text or time
  comparison. It rewrote the question's times into the log's format itself. Llama: 13–45% in
  both conditions, because it seldom wrote a time range at all. The set measured where the
  planner writes times more than the comparison.

## 11. Remove `@timestamp` as a filter field, and do not revert it

- **Problem (M3.0).** Llama filtered `@timestamp` with `in [from, to]` (which matches only the
  two ends), `eq` or `prefix`, often with a made-up year. A question's `21:11:19.010`, copied
  as `21:11:19.01`, missed an event because `process.start eq` compared text.
- **Decision.** `eq`/`in` on time fields compare as times. `@timestamp` is no longer a filter
  field, so `time` is the only way to write a range.
- **Evidence (M3.1).** S8 Llama f16 192 → 200/200. Offline, on the M3.0 run's own queries, the
  time-field fix alone finds the missed event 8 of 8. On the time set, Gemma 49 → 50 of 50.
  Llama 13 → 8 of 50: it moved to the next time-like field, `process.start`, in 41 of 50
  queries. No S6 event has that field.
- **Why not revert.** Six of Llama's nine S6 hits in M3.0 were date-only questions answered with
  `@timestamp prefix "0000-12-10"`, a path that works for whole days only. Reverting brings back
  13 of 50 and queries whose meaning is wrong, and tunes the same 50 questions a third time.
  Taking one wrong path away from a weak planner sent it down the next one. The fix in progress
  is decision 17.

## 12. Re-run in new folders and label re-runs as regression checks

- **Decision.** Results are never overwritten. A re-run after fixes goes to a new folder, and
  its numbers sit next to the originals.
- **Caveats written with the numbers.** The M3.1 numbers come from the same questions the
  fixes were made from: they show the fixes work there, not on new questions. The injection set
  was not re-run, so its numbers are from `e977a3e`. The whole-log baseline mixes prompt
  versions.

## 13. A gateway-controlled tool loop for multi-step investigation

- **Problem.** For one structured question, an index alone nearly suffices. The LLM earns its
  place when the next step depends on what the last one found. A free agent, though, can wander,
  repeat itself, and act on text planted in the log.
- **Decision (M3, proof of concept).**
  - The model picks one tool call per step: `group_by`, `search`, `count`, `finish`, with the
    query DSL's filters and time.
  - The gateway runs the call. It shows the result as a table of evidence rows built from fields,
    cut, inside a data block.
  - The gateway controls the loop: a step limit, no repeated calls, refusals with the reason, a
    character cap on results. If the LLM fails, what was found is kept.
  - A fixed rule-based playbook runs the same tools as a baseline.
- **Evidence (M3.1, demo incident, one run per model and goal).**
  - Needed parts found: Gemma 12B 2/2, 3/3, 1/2; Llama 8B 2/2, 3/3, 0/2.
  - The playbook reached all six parts of the story. Neither model followed the attacking IP
    back to its workstation.
  - The egress goal failed because the DSL could not say "outside 10.0.0.0/8" (decision 16).
  - The tools took under 1 ms per run. The one call that writes the findings took 47–58% of
    the run's time.

## 14. Findings split into facts, hypotheses and open questions; facts checked

- **Decision (M3).** The model writes JSON. Each fact cites evidence rows. The gateway checks:
  - every hash and IP belongs to a cited event;
  - every user, host and program name of the log that the fact names belongs to a cited event;
  - a stated count equals one cited row's count, or the number of distinct events of all cited
    rows;
  - every number in the sentence is such a count, a field value of a cited event, or a date
    part;
  - every time of day falls within a cited row's span.

  Hypotheses and open questions are shown apart, unchecked.
- **Issues found on real runs, and fixed.**
  - Counts were added across rows. In an investigation two rows can hold the same events: Llama
    cited the same 3 logins twice and wrote "6 logins".
  - The number in the sentence was not checked, only the separate `count` field.
  - `10.10.5.10:22` was read as the time 10:22.
- **Evidence.** Rechecking the recorded M3.1 runs without the LLM (`socgw-investigate
  --recheck`): 34 of 36 facts passed before, 35 of 36 after. No fact that passed now fails.
- **Limits.** Other words are not checked: a fact can call connections "process starts" and
  pass. M3.2: a fact called jump01 a workstation that connected to the scanner, and passed.
  Citing many rows loosens the checks.
- **Derived numbers (M3.2 → M3.3).** Gemma wrote durations of rows ("3 hours and 51 minutes").
  Durations are neither counts nor field values, so all five were flagged: three were right and
  two wrong (2h59m for a 3h35m span, 1h40m for 2h40m). Since M3.3 a number may be a part of a
  cited row's span (hours, minutes, seconds, minutes rounded). Rechecked, the three pass and the
  two still fail (Gemma ip: 1 → 4 of 6 facts).
- **A range is not an address (M3.2).** "10.0.0.0/8" in a sentence was checked as the IP 10.0.0.0
  and flagged. CIDR ranges are now left out of the IOC check.

## 15. Report why an investigation stopped, apart from what it found

- **Decision (M3, external review).** `stop` says why the loop ended. `finish` is the model's own
  judgment. A run that hit the step limit, the result cap or an LLM failure is marked partial,
  and its findings are not read as "nothing else happened". A call that writes its own time past
  the investigation window is run and marked.
- **Evidence.** Four of six LLM runs in M3.1 hit the 4-step limit.

## 16. Negation and CIDR as query operators

- **Problem.** "Did a workstation connect outside 10.0.0.0/8?" could not be written. Llama filtered
  `prefix 10.0.0.0` and found nothing in four steps.
- **Options.** (a) A `not` flag on every filter, plus a `cidr` operator. (b) More operators.
- **Decision.** (b): `eq`, `ne`, `in`, `not_in`, `prefix`, `contains`, `cidr`, `not_cidr`. A small
  model picks one operator, rather than an operator and a flag. `not_prefix` and `not_contains`
  wait until an investigation needs them.
- **Semantics.** `cidr` is true when a value is a valid IP inside a listed range. `not_cidr` is
  true when the field's values are valid IPs outside every listed range. A missing field or an
  invalid IP makes both false. `ne` and `not_in` are false when the field is missing.
- **Evidence (M3.2).** Both models used `not_cidr` on the egress goal.
  - Gemma counted the 17 connections outside 10/8 and reached the C2 address.
  - Llama put it on `source.ip` and reached the internet scanner instead.
  - The operator made the question writable. Choosing the right field is still the planner's
    job.
  - The S8 retrieve set stayed at 800/800 with the longer prompt. Llama's S6 moved from 21 and
    24 of 25 to 22 and 20, by the M2 mistake (user names in `process.name`).

## 17. Times written in the question take precedence over the planner's

- **Problem.** Decision 11.
- **Options.** (a) Fill `time` only when the planner wrote none. (b) Use the range the question
  states, correct the planner, and record the correction. (c) Remove `time` from the planner
  entirely.
- **Decision.** (b).
  - When the question states a range ("between T1 and T2", "on DATE"), that range is used.
  - A different planner `time`, or a time-field filter holding those times, is corrected, and the
    correction is recorded.
  - A question without a range expression (one `process.start` value) is left alone.
  - (a) misses Llama's queries that had both a range and a `process.start` filter (15 of 50).
    (c) loses ranges the code cannot read.
- **Evaluation.** New questions whose documents and ranges do not overlap the first set, with
  extraction off and on. The first 50 questions only check for regressions.
- **Checked offline.** The ranges of all 100 first-set questions and of all 100 new ones are read
  as written. None is read from the 1,600 bench questions, which state no range. The planner's
  prompt is unchanged, so off and on differ only in this step.
- **Evidence (M3.2).**
  - New questions: Llama 9 → 24 of 50, Gemma 50 of 50 both ways.
  - First set: Llama 18 → 30 of 50.
  - The bottleneck moved again. In 22 of Llama's 26 remaining misses the range was right, but
    the query also filtered a field the log does not have, with a made-up value (`event.action
    eq "Process created"` on Sysmon). That is decision 20.
  - Llama's first-set result with the range not read went from 8 (M3.1) to 18 of 50 with only
    the prompt's operator list changed. Comparisons across prompt versions are therefore weak.
    The new-questions off/on pair, same code and same prompt, is the measurement.

## 19. A part of the story counts as focused only when a row is mostly about it

- **Problem (M3.2).** "Found" meant that some evidence row held one of the part's lines. Gemma
  grouped all of alice's 266 events into one row. That made the tool, PowerShell and the phishing
  document "found", although the model only ever saw "user.name = CORP\alice, 266 events".
- **Decision.** Report two numbers.
  - Found: the line is in the evidence.
  - Focused: some row is mostly about the part, meaning at least half of the events the row
    lists are its lines.

  The needed parts are written as found / focused.
- **Effect.** M3.2: Gemma ip 3 / 3 of 3, and three more parts were only "in row". Llama auth went
  from 2 found to 0 focused. The playbook's C2 beacon was only inside the workstation's
  connection group.

## 18. Evaluation rules: numbers only, distinct questions, private data stays private

- **Numbers only.** Results are descriptive (no significance tests), per condition, with
  done/expected for every condition.
- **Distinct questions.** Each bench task is the same 25 questions at 8 lengths, and the
  retrieve planner's query does not depend on the length. Retrieve numbers are read as out of
  25.
- **Demo runs are not measurements.** One run per model and goal checks that the loop works.
- **Data.** The real-log tasks derive from GPL-3.0 data and stay in `data/private`, never
  committed. The demo incident is synthetic and public.

## 20. Drop filters on fields the log lacks, unless the question writes their value

- **Problem (M3.2).** With the time fixed, 22 of Llama's 26 remaining misses on the new time
  questions filtered a field that no event of the log has, with a made-up value:
  `event.action eq "Process created"` on Sysmon, a Sysmon event code on sshd lines. Such a filter
  always selects nothing. The index feedback said so, and Llama kept it.
- **Options.** (a) Stronger feedback only. (b) Drop such a filter, unless the question writes its
  value, and record the drop.
- **Decision.** (b), chosen by the user.
  - A filter whose field no event has is dropped when none of its values is in the question (or
    the investigation goal) as a whole word. The planner made it up.
  - One whose value the question writes stays. "Nothing matches" is then the answer, as the M2.3
    rule requires: never drop a condition the question states.
  - Nothing is dropped if that would leave no filter and no time.
  - The drop is recorded and shown.
- **Estimate (offline).** Applied to the recorded M3.2 planner queries (`socgw-reverify
  --drop-absent`):
  - new time questions: Llama 24 → 49 of 50;
  - first set: 30 → 50 of 50;
  - Gemma unchanged, as it never made such a filter.

  A live run can differ, because the retry then happens or not, so the GPU run decides.
- **Evidence (M3.3 run).**
  - New time questions: Llama 24 of 50 with such filters kept (the M3.2 result, reproduced
    exactly) and 50 of 50 with them dropped, all exact. First set: 50 of 50.
  - Together with decision 17, Llama's time questions went from 9 to 50 of 50, with the same
    planner and the same prompt.
  - S8/S6 retrieve: the drop fired on one Llama S6 question and fixed it. Nothing was lost.
- **Risk.** With the question's range not read, dropping the planner's only time-like filter
  (`process.start` on sshd lines) widens the result to every matching event of the log. The
  filter could never match, so the alternative was no result at all.

## 21. The investigation loop tells the planner why a call found nothing

- **Problem (M3.2).** Llama filtered jump01 with an invented event code, `/usr/sbin/sshd` and a
  message text three times. It found nothing each time and finished with no evidence. `ask()`
  already answers an empty query with index feedback (decision 7). The loop only said "selected 0
  events".
- **Decision.** When a call selects nothing, the next message carries each condition's own count
  and where an unmatched value does occur, from the index. Filters dropped by decision 20 are
  named too. Both are recorded per step and shown in the steps table.
- **Evidence (M3.3 run, one run per goal).**
  - gap (C), Llama: after two empty calls it relaxed the failing condition (`event.action
    contains password`), found the failures and left "whether it succeeded" open. Before, it had
    no evidence.
  - auth, Llama: three empty calls, then a useful one. Facts went 1 → 6 of 6.
  - Gemma kept guessing external addresses on egress despite the feedback.
  - One run per goal shows the mechanism works. It does not measure how often it does.

## 22. The planner is told what the log holds (M4)

- **Problem (M3.3).** All 10 LLM runs hit the step limit, and 21 of their 40 steps brought no new
  event. Most of the waste came from what the planner could not know: it guessed event codes,
  action names and addresses, and `count` answered a question about addresses with a number.
- **Decision.** Four additions, each of which can be switched off (`PlannerHelp`,
  `socgw-investigate --planner-help`):
  - `overview`: the goal message lists the window's hosts, event codes and sshd actions with
    their event counts. No user names: whoever tries to log in writes them.
  - `drop_values`: a condition is dropped when its value is nowhere in the log, nor in the goal,
    nor among the values the prompt lists. The planner is told. Unlike decision 20, a call never
    loses its last condition.
  - `count_tops`: `count` also names the most frequent hosts, addresses, users and programs.
  - `hints`: an empty `group_by` table says which field is missing and which ones the events
    have; values of an `in` that match nothing are named; `eq` with several values is read as `in`.
- **Estimate (offline).** The recorded M3.3 calls, run again by the new loop, put 15 of the 20
  needed parts in front of the planner instead of 12, and 6 calls find nothing instead of 11. With
  everything off, all 26 recorded LLM runs of M3 give the same evidence rows as before. The same
  calls were replayed, so this does not show what the models would do with the new messages.
- **Risk.** Dropping a condition widens the result, so its rows can answer another question than
  the call asked. The message, the steps table and, since decision 24, the report and the findings
  prompt name the dropped condition. On a large log, a made-up number is likely to occur somewhere (a port, a
  process ID); it is then kept, and the zero-result feedback says where it occurs.
- **Not covered.** A reversed direction (the attacker's address as the destination), and a planner
  that does not call `finish` once it has the evidence.

## 23. The planner help is measured on new logs, with the goals and the scoring fixed first (M4)

- **Problem.** Decision 22 was designed from the failures on the five demo goals. An improvement on
  the same goals would prove little. They also hold no goal whose right answer is "none", and that
  is where dropping conditions can do harm.
- **Decision.** `data/eval` holds four new synthetic logs with six goals each
  (`tools/make_eval_logs.py`; checked by `problems` in `tools/eval_log.py`):
  - `stolen_key`, `bad_installer` and `lateral` are incidents; on `quiet_day` nothing bad happens.
  - 7 goals start from a value, 7 are open, 4 need two or more hosts, and 6 ask about something that
    did not happen. Of those 6, three name a value and three only describe the activity.
  - The goals were written by a separate agent told only which tools the assistant has, not
    the fixes or the earlier failures. The answers were then checked against the raw logs by other code.
  - Every goal that needs parts can be answered in at most 4 calls, with the help off and on.
- **Measures, fixed before the first GPU run** (`tools/investigate_compare.py`):
  - Main: needed parts shown, 30 per model over 18 goals. A part is shown when a row is mostly about it
    and the row's text names it. "Found" and "focused" (decision 19) also counted a bare "17 events".
  - Goals are compared in pairs, help off against on, with an exact sign test over the goals that
    changed.
  - The six "none" goals: what the report says, read without knowing the model or the setting. The main
    count is false claims (it says the thing happened). No findings at all is counted apart, neither
    right nor wrong. The lines of decision 24 ("not found") are part of what is read; they were added, and
    the keyword lists for the rough verdict extended, before any model ran on these goals.
- **Settings** (`tools/run_eval.sh`): no help, all help, and all help but `drop_values`.
- **Known before the run.** For the three "none" goals that name no value, a correct query with a value of
  its own (port 3389, `mimikatz`, `xmrig`) finds 0 events without the help. With it, the condition is dropped and
  259, 91 and 48 unrelated events come back. Since decision 24 the
  report says in every setting that the value is nowhere in the log, so what is left to measure is
  whether the unrelated rows lead the findings model to a false claim.
- **Limits.**
  - Two models on the same 18 goals are not 36 independent samples.
  - Without a goal that gets worse, at least 6 must get better for p < 0.05.
  - The logs are synthetic, and the overview lists every host because there are at most 6.

## 24. The gateway reports what the searches did not find (M4)

- **Problem.** An investigation whose searches all matched nothing had no evidence rows, so no findings
  were written: the page ended empty, although "this log has none" was the answer. And when a
  condition had been dropped (decision 22), the findings model saw the wider rows without knowing it.
- **Decision.** The gateway writes a `not_found` list from the steps, without the LLM. Each entry names its
  step, and whether the search settles anything (`sure`):
  - sure: the value is in no field and no raw line ("nowhere in this log"), or every value is in the log
    but no event meets all the conditions ("no event matches ...").
  - not sure: the value is in the log but not where the step looked (a file name where the field holds a
    path), no event has the field, the value is empty, or it is an `event.action` the gateway never
    writes. The recorded runs held such a case: `login_failure` matches nothing in a log full of failed
    logins.
- The page and its Markdown show the list under "Not found". The findings prompt gets it as data, with the
  request not to contradict it. With no rows the findings model is still not asked.
- **Not a part of `PlannerHelp`.** It applies to every setting and to playbooks. The planner's messages and the
  evidence rows do not change: all 26 recorded M3 runs still give the same rows with the help off.
  The findings prompt does change, so findings are no longer comparable with M3's.
- **Checked.** Every "nowhere in this log" in the replayed M3 runs and in the reference calls of decision 23
  (48) was compared with the raw lines by separate code; none was false. With a stand-in server that
  answers with the reference calls, the six "none" goals now end in "says none" under all three settings;
  before, they ended with no findings unless unrelated rows came back.
- **Limits.** "Not found" covers the searches that were made and what the log records, not whether the thing
  happened. A value the planner made up is reported too ("4688 is nowhere in this log"): true, but it may
  not answer the goal. A prefix like `10.0.0.0` is compared as text, not as a network.

## 25. A program's file name selects its paths (M4, not yet run on a GPU)

- **Problem.** In the first GPU run of decision 23 (144 investigations), the help of decision 22 did not
  clearly raise the needed parts shown: Gemma 8 to 9 of 30, Llama 4 to 7 (both models together: 7 goals better, 3
  worse, p = 0.34). With all help on, 25 of the 46 steps that found nothing, over the 18 goals that need
  parts, asked a path field for a bare file name (`process.executable eq clipshelf.exe`). The log holds the
  full path, and the gateway's own timeline rows name programs without it.
- **Decision.** A fifth part of `PlannerHelp`, `file_names` (`read_file_names`). In an `eq`, `in`, `ne` or
  `not_in` on `process.executable`, `process.parent.executable`, `file.path` or `dll.path`, a value without a
  separator becomes every path of the log whose last part is that name, ignoring case. The whole name must
  match: `svc.exe` does not select `updsvc.exe`.
  - `process.name` is a field of sshd lines only. An `eq` or `in` on it moves to `process.executable` when it
    would select nothing as it is and a program has that name.
  - The query is rewritten before the repeat check, so the same program asked for by name and by path is
    one call. The steps table shows the paths that were searched and the condition as the planner wrote it,
    and the planner is told.
  - A name that no path ends in stays, so "nowhere in this log" (decision 24) is still reported.
- **Scope.** Investigations only. Ask queries and playbooks do not change, and `--planner-help none` is still
  the M3 loop (26 of 26 recorded runs give the same rows). In `tools/run_eval.sh`, `all` and `no_drop` now
  include this part, so their results are not comparable with the first run's.
- **Estimate (offline).** The recorded calls of the first GPU run, run again with the part on (18 goals that need
  parts, all help): steps that find nothing fall from 46 to 21, and needed parts shown go from 16 to 18 of 60.
  No goal loses a part. The same calls were replayed, so this does not show what the models would do after a
  search that now finds something. The fault was found on these goals: a fair measurement needs new ones.
- **Limits.** Programs of the same name in different folders are selected together, for example a fake
  `svchost.exe` in a Temp folder and the real one. The query lists each path, but a timeline row shows only
  the file name. A name found in so many folders that the filter would pass 16 values stays as written. `prefix` and names
  without their extension (`powershell`) are not handled; `contains` already finds those.

## 26. A fact may not name a file the log does not hold (M4)

- **Problem.** In the first GPU run of decision 23, Llama wrote that `exhibit_invoice.scr` "was sent to" five
  hosts: six facts, in the runs with all help and with all but `drop_values`. The log holds no such file, and
  the same report said so under "Not found", yet all six were marked checked. The "names" check compared only the users,
  hosts and programs that the log holds; a name the log lacks was skipped, so a made-up one passed.
- **Decision.** Two additions to the "names" check:
  - Each word of a fact that looks like a file name (a known extension: `exe`, `dll`, `scr`, `pdf`, `zip`, ...)
    must be held by an event of a cited row, in a field or in the raw line. The reason says whether the name is
    in another row or nowhere in the log. This also covers DLLs and documents, which were not checked at all.
  - A fact may not name a value that the investigation's own searches found nowhere in the log
    (`NotFound::values`, decision 24). That catches accounts and hosts, which have no recognizable form. The
    values are kept in the record, so `recheck` gives the same verdicts.
- **Checked.** All 673 facts of the 176 recorded M3 and M4 investigations went through the new check. 14 that
  passed are now flagged: the six above and one fact that mentions a `setup.exe` no cited row holds, each in two settings. No
  other fact changed because of it.
- **Limits.**
  - A user or host that neither the log holds nor a search looked for is still not noticed.
  - A true sentence such as "mimikatz.exe does not occur" is flagged too, as it already was for an address the
    log lacks. The findings prompt asks not to write these as facts: the gateway lists them itself.
  - A value that is also an ordinary word (a search for the user `support`) can flag an unrelated sentence. None
    of the recorded facts was.
  - Names with letters outside ASCII are not recognized as file names. Words about what happened ("was sent
    to") are still not checked.

## 27. The planner is not given the events per host twice (M4, not yet run on a GPU)

- **Problem.** The overview (decision 22) lists every host with its events. In the first GPU run of decision 23, 16 of
  the 48 investigations with all help still spent one of their 4 calls on exactly that: a `group_by` on `host.name`
  with no other condition. The call selects every event of the log, its rows settle no goal, and the findings model
  then writes about them. In two of the five reports that were worse than without the help on a goal whose
  answer is "none", those rows were all the findings model had, one of them the false claim.
- **Decision.** A sixth part of `PlannerHelp`, `skip_known`. The gateway does not run such a call. It tells the planner
  that the overview already lists the events of each host, and asks for a condition on what the goal is about. The
  call adds no rows. The first one does not count as a step; later ones do, so the loop still ends.
- **When.** Only if the overview answers the call completely:
  - the overview is on, and lists every host of the window (at most 10, all with plain names);
  - the conditions are on `host.name` only, and every host they name is in the log, so a made-up host is still reported;
  - the call's time, however it is written, selects the same events as the window. The window says `08:00` and
    the planner writes `T08:00:00Z`: compared as text, only 1 of the 16 calls was recognized.
- **Alternatives.** Refusing every search on hosts alone (33 steps) would lose one of the 16 parts those runs showed.
  Dropping the overview brings back made-up host names: 4 of the 22 used without it, 0 of 144 with it.
- **Estimate (offline).** The recorded calls of the first GPU run, run again with the part on: 16 of 48 runs get the call
  back, no needed part is lost, and the evidence shrinks from 425 to 392 rows over the 18 goals that need parts. What
  the models do with the free call needs a GPU run. `--planner-help none` is still the M3 loop.
- **Limits.** `search` and `count` on a host alone still run: their rows say more than the overview does. The other
  three of the five worse reports have other causes.

## 28. The second GPU comparison: 48 new goals, the help before and after decisions 25 to 27 (M4)

- **Problem.** Decisions 25 to 27 were made from the results on `data/eval`, so a better result there would prove
  little. That set was also small: 7 goals better and 3 worse over both models (p = 0.34) settled nothing.
- **Decision.** `data/eval2`: eight new synthetic logs with six goals each, written by two separate agents
  (`tools/make_eval_logs_b.py`, `tools/make_eval_logs_c.py`) under the rules of decision 23. They were told which
  stories and names were used before, not how the assistant works or failed. Six logs hold an incident; on `busy_day`
  and `night_shift` nothing bad happens. 14 goals start from a value, 14 are open, 8 need two or more hosts, and
  the answer to 12 is "none". The other 36 need 55 parts.
- **Settings** (`tools/run_eval.sh`): `none` (the M3 loop), `before` (`overview`, `drop_values`, `count_tops` and
  `hints`, the full help of the first comparison) and `all` (with `file_names` and `skip_known`). The checks of
  findings (decisions 24 and 26) are the same in all three.
- **Measures, fixed before any model ran on these goals.**
  - Main: needed parts shown, `before` against `all`, goal by goal, with the exact sign test of decision 23. Then
    `none` against `all`.
  - The 12 "none" goals are read without knowing the model or the setting. Counted: reports that claim the thing
    happened, and reports that do not say "none".
- **Checked before the run.**
  - The answers agree with the raw lines, read by separate code. No host and no goal id is in two of the 12 logs.
  - Reference calls written after the goals show all 55 parts in at most 4 calls per goal under each setting.
  - The whole run was rehearsed with a stand-in server: 288 investigations, two at a time.
  - One mark was shortened (`move-share.sh` to `move-share`): a timeline row cuts that command line two
    characters before its end, so a model that saw the script would not have been credited.
- **Limits.**
  - Without a goal that gets worse, at least 6 must get better for p < 0.05; with 4 worse, 13 must.
  - Two models on the same 36 goals are not 72 independent samples.
  - The goals, and the reference calls that check them, were written by models of one family.

## 29. A long result also shows its rarest rows (M4, not yet run on a GPU)

- **Problem.** In the second GPU run the full help showed 40 of the 110 needed parts. 33 of the other 70 were selected
  by a search and still not shown: 22 were merged into one row with many other events, most of them by a `count` or a
  `group_by`, and 11 lay beyond the first 10 rows. `search` showed the 10 earliest rows, so ordinary work at the
  start of the window filled the table. `count` was 67 of the 254 calls that ran, and 3 of them showed a needed part.
- **Decision.** A seventh part of `PlannerHelp`, `rare_rows`. The number of rows of a `search` or a `group_by` stays 10.
  - `search` with more than 10 rows shows the 5 earliest and, of the others, the 5 rarest, in time order.
  - `count` adds up to 5 rows of its events, the rarest that the evidence does not hold already.
  - `group_by` with more than 10 values shows the 5 most frequent and the 5 rarest.
  - The planner is told how many rows there are, and which of them it sees.
- **Rare** is counted by the gateway, without an LLM (`Rarity`): the events of the whole log with the same program (for a
  process start, the rarer of the program and its parent), login user, address of a failed login, or event code. The
  whole log and not the window, because a record does not keep the window and `recheck` must rebuild the same rows.
- **Alternatives**, estimated on the recorded calls before building (needed parts shown with all help; second run of
  110, first run of 60):

  | rows shown | second run | first run |
  | --- | --- | --- |
  | 10 earliest (as it was) | 40 | 16 |
  | 20 earliest | 43 | 19 |
  | 10 rarest | 42 | 20 |
  | 5 earliest and 5 rarest | 42 | 19 |
  | the same, and 5 rare rows for a count | 47 | 21 |
  | the same, and 5 + 5 for `group_by` (chosen) | 49 | 22 |

  The 10 rarest alone lose an attack at the start of a log: on a real log kept outside the repository, 4 rows of
  the attack's programs instead of 7.
- **Estimate (offline).** The recorded calls of both GPU runs (432 investigations) through the loop as built:
  - with the help each run had, every row is as recorded;
  - with the part added, the parts shown go from 25 to 34, 36 to 54 and 40 to 50 (`none`, `before`, `all` of the second
    run), and from 12 to 16, 16 to 22 and 15 to 21 (`none`, `all`, `no_drop` of the first);
  - one part is lost, in two settings of the first run: five failed logins from one address, behind rows of one or two
    events;
  - the evidence of `all` in the second run grows from 899 to 1,111 rows.
- **Real log** (the same one, about 144,000 events). Eight searches show at least as many rows of the attack's programs
  as before; over the whole log, 4 instead of 0. A count over the whole log takes 0.9 s instead of 0.5 s.
- **Scope.** Investigations that ask the planner. Playbooks and the report do not change, and `--planner-help none` is
  still the M3 loop.
- **Limits.**
  - It was chosen on the results of both goal sets, so neither can show that it helps. That needs new goals and a GPU
    run.
  - The replay keeps the recorded calls. What the models ask next once they see other rows is not known.
  - More rare rows may raise false suspicion on goals whose answer is "none".
  - 37 of the 70 parts were never selected by a search. This does not help them.

## 30. Conditions that cannot meet are explained (M4, not yet run on a GPU)

- **Problem.** In the second GPU run with all help, 116 of 335 calls that ran selected no event.
  - For 16 of them every condition matches events, only not together: an sshd action with a Sysmon event code, process
    starts on a Linux server, a program on hosts that never ran it. The planner was told that each condition matches
    some events and that none matches all. Llama then made the same search four times, with another tool each time.
  - Some calls ask for process starts whose `event.action` is *not* one of the SSH ones. A negation never selects an
    event that lacks the field, and no process start has that one.
  - 26 of the 116 had exactly the conditions of an earlier empty call, with another tool.
- **Decision.** An eighth part of `PlannerHelp`, `clashes`. For investigations only.
  - An empty call whose conditions each select events names the pairs that never meet, with what the events of each side
    have in the other's field, and the conditions without which the others do select events.
  - If a call is empty and a negated condition is on a field that none of the events the other conditions select has,
    the gateway drops it (`drop_idle_negations`) and says so: those events meet the negation as it was meant.
  - Conditions that selected nothing are not run again with another tool, nor with more conditions. This counts as a
    step, like a repeated call.
  - The planner is told at the start that sshd lines have no `event.code` and Sysmon events no `event.action`.
- **Not done.** The gateway does not drop a positive condition to get rows. "Nothing matches" is the right answer when the
  goal asks for all of the conditions, and rows without one of them invite a false claim on such goals.
- **Estimate (offline).** The recorded calls of both GPU runs, run again with `rare_rows` and with this added: no needed
  part is lost, and at most one per setting is gained. In the second run with all help, the empty calls that run go from
  116 to 79. What matters is what the models do with the explanation, which a replay cannot show.
- **Limits.** Most empty calls (100 of the 116) have a condition that matches nothing by itself. Many of those are
  right: the goal asks about something that is not there.

## 31. The third GPU comparison: 96 new goals for decisions 29 and 30 (M4)

- **Problem.** Decisions 29 and 30 were made from the results on `data/eval2`, and their estimates replay those runs. A
  fair result needs goals that nobody used to choose them. 48 goals would also be too few. If 14
  of 72 goal runs (36 goals with parts, two models) get better and 5 worse, the sign test shows it in 47% of such
  comparisons; with 96 goals it does in 81%.
- **Decision.** `data/eval3`: 16 new synthetic logs with six goals each, written by four separate agents
  (`tools/make_eval_logs_d.py` to `_g.py`) under the rules of decision 23. Again they were told which stories and
  names were used before, not how the assistant works or failed. Twelve logs hold an incident; on `exam_week`,
  `stock_count`, `new_branch` and `audit_day` nothing bad happens. 28 goals start from a value, 28 are open, 16 need
  two or more hosts, and the answer to 24 is "none". The other 72 need 117 parts.
- **New rule for the authors.** Each log holds at least 20 ordinary things that happen once, 12 of them programs, and
  none of them is evidence. Rare rows are what decision 29 shows, so a log where only the incident is rare would
  flatter it.
- **Settings** (`tools/run_eval.sh`): `before` (the six parts of `all` in decision 28), `rare` (with `rare_rows`) and
  `all` (with `clashes` too). The checks of findings are the same in all three.
- **Measures, fixed before any model ran on these goals.**
  - Main: needed parts shown, `before` against `all`, goal by goal over both models, with the exact sign test of
    decision 23. Then `before` against `rare`, and `rare` against `all`.
  - The 24 "none" goals are read without knowing the model or the setting. Counted: reports that claim the thing
    happened, and reports that do not say "none". More rows could mean more false suspicion.
- **Checked before the run.**
  - Times, addresses, names and counts in the 96 answers agree with the raw lines, read by separate code. No host and
    no goal id is in two of the 28 logs.
  - Reference calls written after the goals show all 117 parts in at most 4 calls per goal under each setting.
  - The whole run was rehearsed with a stand-in server: 576 investigations, two at a time.
  - Four parts of `lost_laptop` and `stock_count` were changed: three marks were shortened because a timeline row cuts
    the command line inside the name, and one part that held 75 minutes of a PC's activity now holds all of it.
- **Found while checking, not changed.** `search` words a file or DLL event by the start of its raw line, which is cut
  before the file name. Nine parts, needed by 10 goals, can only be shown by `group_by`, mostly on `file.path` or
  `dll.path`. This is the same in all three settings.
- **Limits.**
  - Two models on the same 72 goals are not 144 independent samples.
  - The goals, and the reference calls that check them, were written by models of one family.
