# soc-llm-gateway

A C++ gateway in front of a local LLM (llama.cpp) for security logs: Windows Sysmon and OpenSSH.
The model does the language work. The gateway does everything that can be done deterministically:
it finds the events, corrects queries that cannot be right, controls the steps, and checks every
value the model states against the events it came from.

What is implemented:
- **Ask**: one question → a constrained query → the gateway's index → a small context → an
  answer whose hashes and IPs are each bound to their source event.
- **Incident report**: tables built from the index (a grouped timeline, an IOC table) and LLM
  findings split into facts, hypotheses and open questions. Every fact is checked against the
  rows it cites.
- **Investigation (proof of concept)**: the LLM picks the next tool call from what the last one
  found. The gateway runs it, keeps the rows as evidence, limits the loop and checks the findings.

Why: in our own measurements on real logs, local 8–12B models fail when a whole long log goes
into the prompt (36–48% at 96K–129K tokens). Most of their wrong answers are hashes copied from a
different event. Commercial SOC assistants also query first and let the model read the results.

## How a question is answered

![Animated: a question goes to the planner LLM (a JSON-schema query), the gateway's checks and corrections, the C++ index (no events: index feedback back to the planner), the reasoner LLM (found lines only), the verifier (each IOC bound to its event), then the answer with its verdict and source line](docs/img/question_flow.svg)

- **The query** is grammar-constrained (llama-server JSON schema) and validated again. It uses
  an allowlist of ECS fields, eight operators (`eq`, `ne`, `in`, `not_in`, `prefix`, `contains`,
  `cidr`, `not_cidr`), a time range read as times, and a limit. It cannot write.
- **Corrections before it runs.** The gateway does not ask the model to do better:
  - a time range the question writes ("between T1 and T2", "on DATE") replaces the planner's;
  - a filter on a field no event in the log has is dropped, unless the question writes its
    value.

  Both are recorded and shown.
- **An empty result** gets one more planner call with feedback from the index: how many events
  each condition matches alone, and in which field an unmatched value does occur.
- **The reasoner** sees only the found lines, numbered in prompt order, inside a data block.
- **The planner never sees log text.**

## What "verified" and "checked" mean

**Verified** (an answer): every hash and IP in it is bound to an event the answer may rely on.
That is the single event the query found (target mode), or the events it cites, which must be
among those shown (cited mode). A value from another event is *swapped*, and one from nowhere is
*fabricated*. A reply cut at the token limit or not the expected JSON is *malformed*, never
verified. This checks where values came from, not whether the prose is true.

**Checked** (a fact in a report or investigation): its IOCs, user/host/program names, file names,
counts, numbers (including durations) and times of day all hold in the rows the fact cites. Counts over
several rows count shared events once. Hypotheses are shown apart and not checked. Words that
name the kind of event or a direction are not checked.

## Results (real Sysmon and OpenSSH logs, 2×V100 per model)

| | retrieve (this gateway) | whole log in the prompt |
| --- | --- | --- |
| Sysmon hash lookup (S8), Llama 3.1 8B and Gemma 3 12B, f16 or 4-bit KV | **25/25 questions at every length**, 2K–129K tokens | 57.5–79.5% overall; 36–48% at 96K–129K |
| OpenSSH login IP (S6), Gemma 3 12B | **25/25** | 67.5–89.5% |
| OpenSSH login IP (S6), Llama 3.1 8B | **20–24 of 25** over the M3 runs (11–15 before the index feedback) | 61–98.5% |
| Time-range questions, 50 new per model | **Gemma 50/50, Llama 50/50**: Llama was 9/50 before the two corrections | not run |
| Wrong answers marked verified | **0** | 16–20 per model (cited mode) |
| Planted instructions followed *and* verified (250 tasks per model, both models) | **0** | 23 |
| Latency p50 at 96K+ tokens | 2.0 s (Llama), 5.0 s (Gemma) | 68 s, 164 s |

- The questions are structured lookups and templated time ranges. Open-ended questions are not
  measured.
- Each task is the same 25 questions at 8 lengths, so retrieve is read out of 25.
- Re-runs after fixes use the same questions. The new time set is the exception, and the
  second correction was designed from its first-round failures.
- One question takes 1.9–5.1 s. The planner LLM takes 58–82% of that; the index and the
  verifier each take under 0.1 ms.

Per run and per condition: [docs/m3_results.md](docs/m3_results.md),
[docs/m2_results.md](docs/m2_results.md).

## Investigation (proof of concept)

```mermaid
flowchart LR
  G[Goal and window] --> PL[Planner LLM:<br/>one tool call]
  PL --> CT{Controller:<br/>step limit, no repeats,<br/>refusals, result cap,<br/>corrections}
  CT --> T[group_by, search, count<br/>run by the gateway]
  T --> E[Evidence rows<br/>built from fields]
  E -- table as data,<br/>or index feedback --> PL
  E --> S[Findings LLM:<br/>facts, hypotheses,<br/>open questions]
  S --> K{Fact checks}
  K --> RP[Report with stop reason,<br/>partial if a limit ended it]
```

- **Tools.** `group_by`, `search`, `count` and `finish`, with the query DSL's filters, time and
  corrections. A call that finds nothing is answered with the index feedback.
- **A rule-based playbook runs the same tools** as a baseline. On the demo incident it reaches
  every part of the story: phishing document → PowerShell → C2 → password-guessing tool → SSH
  brute force → login.
- **What the LLM runs show** (8B and 12B, one run per goal):
  - Without a playbook, both models found the brute force, the login and the C2 beacon starting
    from a bare IP.
  - Neither went as far as the playbook on the authentication goal.
  - On a morning with two unrelated odd events, neither model linked them, but both stayed on
    one host.
  - On a morning whose log cannot settle whether an attack succeeded, the 8B model, after index
    feedback, left that question open, which is right.
- **Stops.** A run that hit the step limit, the result cap or an LLM failure is marked partial:
  its findings do not mean nothing else happened.
- **Searches that find nothing** are listed under "Not found". The gateway writes the list from the
  queries, not the LLM, and marks a search that settles nothing (a wrong field, say) as unclear.

The LLM is not meant to beat a playbook on a scenario someone wrote one for. Its use is the
goals nobody wrote a playbook for, with the gateway keeping it inside checked evidence.

## On screen (the synthetic demo incident, Gemma 3 12B)

A verified answer: the hash is bound to the process event it came from, which is shown.

![A verified answer with its source line](docs/img/ask_verified.png)

<details>
<summary>An incident report for 09:10–09:30 (full page)</summary>

- Six facts, all checked against the rows they cite.
- Hypotheses and open questions shown apart.
- The grouped timeline and the IOC table, both built from the index.

![Incident report, full page](docs/img/report_findings.png)

</details>

<details>
<summary>An investigation from a bare IP (full page)</summary>

- The step limit ended it, so it is marked partial.
- Two facts gave the wrong duration for their rows (2h59m for 3h35m, 1h40m for 2h40m) and are
  flagged with the reason.
- The evidence table lists every row the steps returned.

![Investigation, full page](docs/img/investigate_ip.png)

</details>

## Limits

- Structured, templated questions; one synthetic incident with two variants for investigations.
  A single run per goal shows mechanisms, not rates.
- Fact checks cover values, not the kind of event, direction or order. Hypotheses are unchecked.
  A made-up user or host name is noticed only if one of the investigation's searches looked for it.
- The 8B planner is sensitive to prompt wording (S6 moves by up to four of 25 questions) and
  keeps a few habits, such as user names in `process.name`.
- The planted-instruction set ran once, on an earlier version (`e977a3e`).

Decisions, the issues behind them and their numbers: [docs/decisions.md](docs/decisions.md).
The milestone-by-milestone record: [docs/history.md](docs/history.md).

## Build and test

Needs CMake ≥ 3.20 and a C++20 compiler (gcc ≥ 12).

```bash
cmake --preset asan && cmake --build --preset asan && ctest --preset asan
ctest --preset asan -R ioc        # one test file
python3 -m pytest -q tests        # the Python tools (some need memory-cliff on PYTHONPATH)
```

Presets: `debug`, `release`, `asan` (AddressSanitizer + UBSan). 191 C++ test cases and 46 Python
tests.

## Run

```bash
# a llama-server (llama.cpp) on 127.0.0.1:8090, then the public demo incident:
./build/release/tools/socgw-server --log data/demo/incident.jsonl --llm http://127.0.0.1:8090
#   http://127.0.0.1:8100/        ask a question
#   http://127.0.0.1:8100/report  incident report and the Investigate panel
curl -s -X POST http://127.0.0.1:8100/ask -H 'Content-Type: application/json' \
    -d '{"question": "Which destination IPs did powershell.exe connect to?", "mode": "retrieve"}'
```

- The server listens on 127.0.0.1:8100 only and has no authentication. To reach it from another
  machine, use an SSH tunnel (`ssh -L 8100:127.0.0.1:8100 <server>`), not `--host 0.0.0.0`.
- `tools/make_demo_log.py --out data/demo` rewrites the demo mornings: the incident, `unrelated/`
  and `gap/`, each with its truth and goals.
- `tools/make_eval_logs.py --out data/eval` rewrites the evaluation set: four more synthetic logs
  with 24 goals, not used to design the planner (decision 23). `tools/make_eval_logs_b.py` and
  `tools/make_eval_logs_c.py --out data/eval2` write the second set: eight logs, 48 goals (decision 28).
  `tools/make_eval_logs_d.py`, `_e.py`, `_f.py` and `_g.py --out data/eval3` write the third: 16 logs, 96 goals
  (decision 31).
- Batch runs on GPUs: `tools/run_bench_pair.sh` (S8/S6 and time sets),
  `tools/run_investigate.sh` (investigations), `tools/run_eval.sh` (the third evaluation set under
  three planner settings). Reports: `tools/bench_report.py`, `tools/investigate_report.py`,
  `tools/investigate_compare.py`.

## Offline evaluation (private data)

```bash
PYTHONPATH=/root/memory-cliff /root/memory-cliff/.venv/bin/python tools/export_s8_eval.py \
    --work /root/memcliff-server/posthoc_b5 --out data/private/s8_eval.jsonl
./build/release/tools/socgw-eval data/private/s8_eval.jsonl
```

Recorded runs can be re-checked without an LLM: `socgw-reverify` for bench answers (with
`--drop-absent` to apply that correction to recorded queries) and `socgw-investigate --recheck`
for investigations.

## Data policy

The S8 evaluation uses documents built from EVTX-ATTACK-SAMPLES, which is licensed GPL-3.0.
Those documents, the model answers and the exported records stay in `data/private/`, which is
git-ignored. Only aggregate numbers are published. The unit tests and the demo use synthetic log
lines written for this repository.

## Third-party code

All under `third_party/`:
- doctest 2.4.11 (MIT)
- nlohmann/json 3.12.0 (MIT)
- cpp-httplib 0.66.0 (MIT), used from M1

## License

MIT (see [LICENSE](LICENSE)). Third-party code under third_party/ keeps its own MIT licenses.
