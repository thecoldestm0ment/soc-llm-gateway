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

## Status

**M2 (evaluation tooling, metrics, UI) is built; the GPU runs are next.** All tests pass:
103 C++ test cases under ASan+UBSan and 8 Python tests.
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
