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

## Status: M0 done (offline verifier)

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

## Offline evaluation (private data)

```bash
PYTHONPATH=/root/memory-cliff /root/memory-cliff/.venv/bin/python tools/export_s8_eval.py \
    --work /root/memcliff-server/posthoc_b5 --out data/private/s8_eval.jsonl
./build/release/socgw-eval data/private/s8_eval.jsonl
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
