# M0 results: offline verifier on 800 real LLM answers (2026-11-29)

## What was run

**Answers.** memory-cliff batch 5, task S8: "what is the SHA256 of process X started at T with
PID P?", asked over a real Sysmon log (EVTX-ATTACK-SAMPLES) of 2K–129K tokens. 800 answers in
four groups of 200:
- Gemma 3 12B with f16 KV
- Gemma 3 12B with 4-bit KV
- Llama 3.1 8B with f16 KV
- Llama 3.1 8B with 4-bit KV

**Labels.** Each answer is labelled by memory-cliff's independent Python grader
(`s8_error_kind`).

**Verifier input.** For every answer, `iocgw-eval`:
1. indexes the document the model saw (151,352 log lines in all);
2. finds the asked event from the question's fields (`process.executable`, `process.start`,
   `process.pid`);
3. verifies the answer against `process.hash.sha256`.

Data stays in `data/private/` (GPL-3.0). This page has numbers only.

## Headline

| | Count |
| --- | --- |
| Wrong answers blocked | **192 of 192** |
| Correct answers blocked (false blocks) | **0 of 608** |

The counts per condition match memory-cliff's batch-5 accuracy exactly:

| Condition | Correct |
| --- | --- |
| Gemma f16 | 156 |
| Gemma 4-bit | 137 |
| Llama f16 | 159 |
| Llama 4-bit | 156 |

**What this does and does not show.**
- It shows that the parser, index and verifier agree with the independent grader on real data:
  every correct answer verifies, every wrong answer is rejected, and each one gets a reason
  and a source line.
- It does not measure the full LLM pipeline. Here the target event is known from a structured
  question, so blocking 100% of wrong answers is what a correct verifier must do. M1–M2 test
  the planner (natural language → query) and compare retrieve-first with whole-document
  prompting.

## Reasons (first IOC of each answer)

| Grader label | n | Verifier verdict |
| --- | --- | --- |
| correct | 608 | verified 608 |
| matched_distractor (another line's SHA256) | 122 | swapped 121, unbound 1 |
| fabricated | 40 | fabricated 37, unbound 3 |
| in_document (other hex in the document) | 15 | swapped 8, unbound 7 |
| partial | 9 | fabricated 8, unbound 1 |
| other_hash_same_line (SHA1/MD5/IMPHASH of the asked line) | 6 | wrong_algorithm 6 |

**The five cases that differ from the expected mapping.** All are still rejected.
- **4 unbound (3 fabricated, 1 partial).** The answer is a 62–63-digit hex string that occurs
  *inside* a real hash of the document: a hash copied with one or two characters dropped.
  - The grader looks for whole tokens, so it calls these values absent.
  - The verifier's text search finds them as substrings and reports them as unbound.
  - All four come from Gemma 12B with 4-bit KV. This fits the near-miss copies seen in the
    batch-5 descriptive statistics.
- **1 unbound (matched_distractor).** The other line's hash sits on the document's first line.
  The benchmark cut that line at the front to fit the token budget, so it does not start with
  a field name and is not parsed. The value is only found as text.
  - Possible fix: parse a cut line from its first full `Name=` field.

## Cost

Release build, one core, WSL:
- **Time:** 20.9 s for 800 documents and 151,352 lines (about 7,200 lines/s, parsing,
  indexing and verifying included).
- **Memory:** 7.7 MB peak RSS.

The parser tries every later field name at every field boundary. That is the first
optimization target (M2+, with a benchmark).

## Reproduce

```bash
PYTHONPATH=/root/memory-cliff /root/memory-cliff/.venv/bin/python tools/export_s8_eval.py \
    --work /root/memcliff-server/posthoc_b5 --out data/private/s8_eval.jsonl
cmake --preset release && cmake --build --preset release
./build/release/tools/iocgw-eval data/private/s8_eval.jsonl
```

Unit tests: 35 cases and 158 assertions, all passing under ASan and UBSan
(`ctest --preset asan`).
