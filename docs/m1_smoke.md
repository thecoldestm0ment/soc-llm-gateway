# M1 smoke run: the whole stack on a real llama-server (2026-11-29, home, CPU)

## Setup

| Part | Detail |
| --- | --- |
| llama.cpp | b12342 `llama-server`, CPU only (WSL, 18 threads), `-c 16384` |
| Model | Qwen2.5-0.5B-Instruct Q4_K_M. A tiny stand-in, not the target model. Llama 3.1 8B on the lab GPUs comes next (M1 Task 8, M2). |
| Log | The pinned EVTX-ATTACK-SAMPLES CSV rendered by `tools/render_sysmon.py`: 4,633 lines in `data/private/` (GPL-3.0, not committed) |
| Gateway | `socgw-server` (release build): `--log data/private/sysmon_lines.txt --llm http://127.0.0.1:8090` |

Values from the log are not reproduced here. This page has verdicts and numbers only.

## What worked (the mechanics M1 is about)

- **Indexing.** The server indexed 4,633 lines in 0.43–0.55 s, with 0 lines unparsed.
- **Query JSON.** All 5 planner calls returned JSON that passed the gateway's own validation. The schema-constrained output (`response_format: json_schema`) held even for a 0.5B model, so no retry was needed.
- **Query speed.** Every query ran in under 2 ms on the index.
- **Bad citation caught.** In one answer the model cited an event it was never shown (`bad_citations`). The verifier rejected that answer, which is the behaviour M1 is designed for.
- **Error mapping.** The whole log in `stuff` mode is about 1.31 M prompt tokens, more than the 16K context. llama-server's HTTP 400 came back as **502**, with its message attached.
- **Routes.** `/health` and `/events/<id>` answered as specified.

## What did not (model quality, for M2)

| Question | Planner | Result |
| --- | --- | --- |
| S8-shaped: SHA256 of the process (image, start time, PID) | Dropped the date from `process.start` (`18:47:00.046`) | 0 events, so `not_found`. The reasoner was skipped as designed. |
| Network: destination IPs on port 443 | Left out the `destination.port` filter | 153 events, 50 shown. The answer cited an id outside the shown set, so it was **rejected** (bad citation). |
| Time range given in ISO form | First run: no time filter at all. After the fix: copied the question's ISO format, but the log's `@timestamp` is `YYYY-MM-DD HH:MM:SS.ffffff` | First run: 843 events, 22 shown, the answer cut off at `max_tokens`. After the fix: 0 events. |

## Two bugs found here and fixed in this commit

1. **Wrong time format in the planner prompt.** The prompt described `@timestamp` as ISO `…Z`, but this log's format differs. The planner prompt now shows an `@timestamp` taken from the indexed log itself, and the example uses the CSV format. Time range values then followed the log's format, except where the question itself gave an ISO time.
2. **Truncated answers went unreported.** An answer cut at `max_tokens` used to show up only as `parsed: false`. Now:
   - llama-server's `finish_reason` is read;
   - `answer.truncated` is reported;
   - the default `answer_max_tokens` is 512.

## Latency on CPU (for scale only)

| Stage | Time |
| --- | --- |
| Planner | 4–7 s (about 800–870 prompt tokens) |
| Reasoner | 85–100 s (10.7K–11.8K prompt tokens) |

CPU prefill is the bottleneck. The GPU numbers come from the lab server.

## Next

1. Run the same questions with Llama 3.1 8B on the lab V100s (plan M1 Task 8).
2. M2: measure planner recall on the S8/S6 tasks, and compare retrieve against stuff.
3. Possible fix, if M2 shows it matters: deterministic normalization of time values (ISO to the log's format), applied before the query runs.
