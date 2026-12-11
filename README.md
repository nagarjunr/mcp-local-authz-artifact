# mcp-local-authz: control-plane-optional authorization for MCP servers

Code, raw results and example policy for the manuscript "Control-Plane-Optional Authorization for AI Agents on Industrial MCP Servers: Design, Retrofit, and Measured Evaluation" (author: Nagarjun Rajendran).

The software authorizes tool calls from language-model agents on Model Context Protocol (MCP) servers with no control plane: credential issuance, policy authoring, enforcement and audit review all work offline.

## Contents
- `ca/`: locally rooted Ed25519 certificate authority for agent identity.
- `policy_engine/`: the decision function, signed policy documents, the FastMCP middleware, the hash-chained audit log, the signed audit checkpoints, operator-signed single-use confirmation tokens (`confirmation.py`) and a clock-trust signal that needs no time source (`clock_trust.py`).
- `retrofit/`: retrofits onto an Eclipse Ditto MCP server (48 tools) and an MQTT MCP server (7 tools). The two server files under `*_vendor/` are unmodified copies of the author's public `iot-mcp-servers` suite.
- `examples/policy.example.yaml`: the example policy used in the evaluation.
- `eval/`: benchmark and trial scripts (`bench.py`, `bench_v3.py`, `bench_v3b.py`, `bench_confirm.py`, `cert_bitflip_exhaustive.py`, `diag_checkpoint_accepted_flips.py`) and the raw results (`results_authz.json`, `results_v3.json`, `results_v3_ckpt_diag.json`, `results_cert_bitflip.txt`, `results_confirm.json`, `results_ab_overhead_2026-12-11.json`, `results_suite_jetson_2026-12-11.xml`).
- `tests/`: the test suite (141 tests).

Comments in the code mention `SCOPE.md` and `STRESS_TEST.md`. These are the author's internal design notes and are not part of this archive.

## Run the tests
```
uv sync
uv run pytest -v
```
Without a live Eclipse Ditto or Mosquitto instance, 130 tests pass and 11 are skipped (141 collected). With both live, 141 pass; the run on the Jetson on 2026-12-11 is recorded in `eval/results_suite_jetson_2026-12-11.xml`. To run the live tests, start Mosquitto and Ditto and set `MQTT_HOST`, `MQTT_PORT`, `DITTO_BASE_URL`, `DITTO_USERNAME` and `DITTO_PASSWORD` (see the docstrings of `tests/test_mqtt_retrofit.py` and `tests/test_ditto_retrofit.py`).

## What the results do and do not show
Measurements were taken on one NVIDIA Jetson Orin Nano (aarch64, Python 3.12, FastMCP 3.4.7, cryptography 50.0.1) with an in-process client. Results from `eval/` depend on that hardware; rerunning elsewhere gives different latencies. The end-to-end benchmarks call the vendored MQTT server against a live Mosquitto broker. `results_authz.json` and `results_v3.json` were measured before confirmation tokens, the clock signal and the scoped-value check were added; `results_ab_overhead_2026-12-11.json` is an interleaved rerun of the end-to-end latency benchmark for the earlier and the final code. The work is not a formal security proof.

## Known limitations
- **Confirmation tokens separate approver from caller only if the operator credential is kept off the agent host.** A caller that holds it can approve its own calls. The nonce store is in memory unless a file is given, so a token captured before a restart can be replayed until it expires. The older behavior, a caller-supplied `confirm_authorization` flag, remains available as `confirmation_mode="flag"` and does not separate the two.
- **The clock-trust signal is a floor on the time, not proof of it.** It detects a clock that reads earlier than the latest time the host has seen, or that steps. It cannot detect a consistently wrong clock, its state file is not signed, and an operator must anchor it on a new install and after a repair. Without a clock signal, time-window rules deny. Time windows use the host's UTC clock.
- **Argument-prefix scoping is a character filter.** Values containing `/`, `\`, `?`, `#`, `%`, whitespace, control characters or `..` are rejected, so a value such as `staging:x/../../policies/p` no longer passes a `staging:` scope. It is not a parser for Ditto's entity-ID grammar.
- Checkpoints are verified at their signing time, because agent certificates are short-lived. Credentials are bearer certificates, so a captured one can be replayed within its validity window.

## License
MIT (see `LICENSE`).
