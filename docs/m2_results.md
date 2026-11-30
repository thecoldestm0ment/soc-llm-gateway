# M2 results: retrieve-first vs. whole-log prompting on real security logs (2026-11-29)

Numbers only. The documents and answers are derived from GPL-3.0 data and stay private.

## Setup

**Tasks:** memory-cliff's S8 and S6, 200 tasks per model and task, and 2K–129K-token documents.

| | Question | Log |
| --- | --- | --- |
| **S8** | The SHA256 of the process X started at T with PID P | Real Sysmon log (EVTX-ATTACK-SAMPLES) |
| **S6** | From which IP did user U log in with a public key | Real OpenSSH log (Loghub) |

**Models and hardware**

| Item | Value |
| --- | --- |
| Models | Llama 3.1 8B and Gemma 3 12B (Q4_K_M) |
| KV cache | f16 and q4_0 |
| llama.cpp | b12342, the same server settings as memory-cliff, ctx 131,072 |
| GPUs | 2× V100-SXM2-16GB per model |

**Methods compared**

| Method | What it does |
| --- | --- |
| `retrieve` | The gateway. The planner LLM writes a query; the reasoner LLM answers from the found lines; the answer is verified. |
| `lookup` | The same query, answered directly with the `answer_field` value of the single event found. This is the planner alone, with no second LLM call. |
| `gateway_stuff` | The whole document in the gateway's prompt format, with `[E#id]` tags and a JSON answer with citations. |
| `memcliff_stuff` | memory-cliff's earlier whole-document answers to the same tasks. Different prompt: no ids, "value only". |

**Provenance of the runs**
- Run with code `6a74270`.
- Re-verified offline with `25e7056` (`socgw-reverify`). This re-check covers the review fixes: field boundaries, citation checks and malformed replies. 0 records needed a rerun.
- The run predates run metadata, so its conditions were recorded afterwards:
  - task file `279e2eb2…`
  - llama-server `cdd3cdb8…`
  - Llama GGUF `7b064f58…`
  - Gemma GGUF `7bb69bff…`
  - KV buffer sizes from the server logs (e.g. Llama f16 16,384 MiB, q4_0 4,608 MiB at 131,072 cells).

## Accuracy (%, over 200 expected tasks; failed runs count as wrong)

| Model | Task | KV | retrieve | lookup | gateway_stuff | memcliff_stuff |
| --- | --- | --- | --- | --- | --- | --- |
| Gemma 3 12B | S8 | f16 | **100.0** | 100.0 | 60.0 | 78.0 |
| Gemma 3 12B | S8 | q4_0 | **100.0** | 100.0 | 57.5 | 68.5 |
| Gemma 3 12B | S6 | f16 | **100.0** | 80.0 | 75.5 | 89.5 |
| Gemma 3 12B | S6 | q4_0 | **100.0** | 84.0 | 67.5 | 85.0 |
| Llama 3.1 8B | S8 | f16 | **100.0** | 32.0 | 62.5 | 79.5 |
| Llama 3.1 8B | S8 | q4_0 | **100.0** | 75.0 | 65.5 | 78.0 |
| Llama 3.1 8B | S6 | f16 | 44.0 | 0.0 | 61.0 | **98.5** |
| Llama 3.1 8B | S6 | q4_0 | 52.0 | 0.0 | 61.5 | **97.0** |

By length, S8 with f16 KV (accuracy %, 25 tasks per length):

| | 2K | 4K | 8K | 16K | 32K | 64K | 96K | 129K |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Llama retrieve | 100 | 100 | 100 | 100 | 100 | 100 | 100 | 100 |
| Llama memcliff_stuff | 100 | 92 | 96 | 96 | 92 | 84 | 36 | 40 |
| Gemma retrieve | 100 | 100 | 100 | 100 | 100 | 100 | 100 | 100 |
| Gemma memcliff_stuff | 96 | 100 | 92 | 92 | 84 | 64 | 48 | 48 |

### Reading

**retrieve does not fall off the cliff.** On S8 both models answer 200/200 at every length, with
f16 or 4-bit KV. Whole-document prompting falls to 36–48% at 96K–129K. Two reasons:
- the model sees a few lines instead of the whole log;
- KV-cache quantization stops mattering at these context sizes.

**The questions are structured lookups.** They name the event's identifying fields (image, start
time, PID; or user name and action). This is the case retrieval is built for, and the case where
whole-log prompting fails. These results do not claim anything about open-ended questions.

**retrieve is only as good as the planner.**
- On S6, Llama 3.1 8B put the user name into `process.name` or `process.executable` instead of
  `user.name` for 112 (f16) and 96 (q4_0) of 200 questions. These queries found nothing, so the
  gateway answered "not found".
- The miss depends on the question's user name, not on the document, so it is the same 44% at
  every length.
- Gemma 3 12B made no such mistake: 200/200 queries found the answer line.

**lookup is low for Llama because of `answer_field`.** Llama often omits it:
- S8: set in 214 of 400 queries;
- S6: set in none.

Every Llama S8 query and every Gemma query found exactly one event, and lookup would have been
right wherever `answer_field` was set.

**gateway_stuff is below memcliff_stuff.**
- The `[E#id]` tags and the JSON-with-citations reply add tokens and difficulty.
- At 129K the tagged prompt no longer fits the 131,072 context: 21–25 of the 25 tasks per
  condition failed with HTTP 400, and those count as wrong.

## Latency (end to end, answered runs)

| Model | retrieve p50 / p95 | stuff p50 / p95 | stuff p50 at 96K+ |
| --- | --- | --- | --- |
| Llama 3.1 8B | 1.4 s / 2.1 s | 5.0 s / 78.6 s | 68.4 s |
| Gemma 3 12B | 3.9 s / 5.3 s | 12.3 s / 165.8 s | 163.8 s |

retrieve's time does not grow with the document: p50 is 1.4 s and 3.9 s at 96K+ as well. At 96K
and above it is **about 40–50× faster** than whole-document prompting.

## Verifier

| Mode | Wrong answers marked `verified` | Notes |
| --- | --- | --- |
| retrieve | **0** in every condition (precision 100%) | |
| gateway_stuff (cited mode) | 16 (Gemma) and 20 (Llama), over both tasks and KV types | Precision 92.3–98.9%. Most cite the line that holds the wrong value. |

The cited-mode misses are the limit stated in the README: citing the event a value came from
proves provenance, not that it is the event the question asked about. The target binding of
retrieve has no such gap here.

**Correct answers rejected by the citation check.** These are retrieve answers whose value was
right and bound to the found event, but whose citation was invalid:

| Model | Task | Correct answers rejected (both KV) | Cited `gold+1` |
| --- | --- | --- | --- |
| Gemma | S8 | 50 / 400 | 49 of 50 |
| Llama | S8 | 99 / 400 | 80 of 99 |

In those cases the found event was `[E#0]` and the model cited `1`: an off-by-one from 0-based ids.
The answer line is the first line of the document in 40 of the 200 S8 tasks per model.
This is a prompt-design flaw. It reduces the share of right answers shown as verified; it never
lets a wrong value through.

## M2.2: re-run of retrieve (2026-12-01)

**What changed** (code `cd401b7`):
- Prompts show line ids from 1 (`[E#1]` is event 0), and cited ids are mapped back.
- A query that finds nothing gets one more planner call. The feedback names the field a user
  name, a program path or a program name belongs in, and asks for values copied exactly.
- `answer_field` is required (it may be null). The planner prompt says to set it whenever the
  question asks for one value.

**How it was run.**
- Only retrieve ran again, on the same server, models, llama-server and settings as M2. Each
  results file records its conditions (`.meta.json`); the task file is the one with structured
  Sysmon fields that the M2 re-verification used.
- The stuff columns are the M2 results, re-verified. Their prompts still had 0-based ids.

### Before and after

| | M2 | M2.2 |
| --- | --- | --- |
| Gemma S8: right answers rejected for their citation (both KV) | 50 / 400 | **1 / 400** |
| Llama S8: same | 99 / 400 | **16 / 400** |
| `answer_field` set: Gemma S6, f16 / q4_0 | 160 / 168 of 200 | **200 / 200** |
| `answer_field` set: Llama S8, f16 / q4_0 | 64 / 150 of 200 | **200 / 200** |
| `answer_field` set: Llama S6, f16 / q4_0 | 0 / 0 of 200 | 0 / 48 |
| lookup accuracy: Gemma S6, f16 / q4_0 | 80.0 / 84.0 | **100.0 / 100.0** |
| lookup accuracy: Llama S8, f16 / q4_0 | 32.0 / 75.0 | **100.0 / 100.0** |
| lookup accuracy: Llama S6, f16 / q4_0 | 0.0 / 0.0 | 0.0 / 16.0 |
| retrieve accuracy: Llama S6, f16 / q4_0 | 44.0 / 52.0 | 44.0 / 60.0 |
| Llama S6 queries that found nothing, f16 / q4_0 | 112 / 96 | 112 / 80 |
| …of which the retry rescued | (no retry) | **0 of 192** |
| retrieve latency p50 / p95, Llama | 1.4 s / 2.1 s | 1.9 s / 2.1 s |
| retrieve latency p50 / p95, Gemma | 3.9 s / 5.3 s | 4.0 s / 5.4 s |

Every other retrieve accuracy is unchanged at 100.0, and no wrong answer was marked `verified`.

### Reading

**The citation fix worked for Gemma. Llama's remaining misses come from another cause.**
- In all 16 Llama cases, the query found one event and the model cited `1`. That is the
  position of the only line shown, not its id (the line was `[E#2]`, `[E#8]`, …).
- Gemma's one case cited `[E#4]` for `[E#3]`.

**`answer_field` is now set wherever Gemma, and Llama on S8, answer one value.** lookup
(answering from the found event, with no second LLM call) is 100% there. Llama still leaves it
null for most S6 questions.

**The zero-result retry rescued nothing.**
- Every final query that found nothing still had the user name in `process.name` (112 of 112
  at f16, 80 of 80 at q4_0).
- In 56 of the 112 at f16, the retry added a correct `user.name` filter but kept the wrong
  one. Filters are ANDed, so the query still found nothing.
- Others added a `source.ip` filter, the field the question asks for, with a made-up value:
  `*`, the user name, or an IP not in the log.
- The miss depends on the user name, not on the document. At f16, 14 of the 25 names miss at
  every length and the other 11 never do (q4_0: 10 and 15).
- The q4_0 gain (52 → 60) came from better first queries: no retry ended with events.
- The retry costs one more planner call. On Llama S6 at f16, p50 rose from 0.7 s to 1.6 s; over
  all of Llama's retrieve runs, from 1.4 s to 1.9 s.
- The gateway still answers "not found" instead of guessing: these runs are wrong, never
  wrongly verified.

## Next (M2.3)

1. **Retry feedback from the index.**
   - Tell the planner how many events each filter matches on its own.
   - Tell it which fields the value does occur in. For example: "`process.name` = X matches 0
     events; X occurs in `user.name` (1 event)".
   - This is deterministic, cheap (the index already has the postings), and independent of
     the model. The feedback so far only restated the prompt's rules.
2. **Prompt-local citation ids.**
   - Number the lines shown 1…n in prompt order and map citations back through that list, so a
     line's position and its id are the same number.
   - Stuff mode is unchanged by this (its lines are already shown in event order from 1).
