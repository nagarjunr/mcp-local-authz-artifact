# mcp-local-authz: control-plane-optional authorization for MCP servers

Code, raw results and example policy for the manuscript "Control-Plane-Optional Authorization for AI Agents on Industrial MCP Servers: Design, Retrofit, and Measured Evaluation" (author: Nagarjun Rajendran).

The software authorizes tool calls from language-model agents on Model Context Protocol (MCP) servers with no control plane: credential issuance, policy authoring, enforcement and audit review all work offline.

## Contents
- `ca/`: locally rooted Ed25519 certificate authority for agent identity.
- `policy_engine/`: the decision function, signed policy documents, the FastMCP middleware, the hash-chained audit log and the signed audit checkpoints.
- `retrofit/`: retrofits onto an Eclipse Ditto MCP server (48 tools) and an MQTT MCP server (7 tools). The two server files under `*_vendor/` are unmodified copies of the author's public `iot-mcp-servers` suite.
- `examples/policy.example.yaml`: the example policy used in the evaluation.
- `eval/`: benchmark and trial scripts (`bench.py`, `bench_v3.py`, `bench_v3b.py`, `cert_bitflip_exhaustive.py`, `diag_checkpoint_accepted_flips.py`) and the raw results (`results_authz.json`, `results_v3.json`, `results_v3_ckpt_diag.json`, `results_cert_bitflip.txt`).
- `tests/`: the test suite (98 tests: the 88 evaluated in the manuscript plus 10 added afterwards for argument-scope hardening).

## Run the tests
```
uv sync
uv run pytest -v
```
Without a live Eclipse Ditto or Mosquitto instance, 87 tests pass and 11 are skipped (98 collected). The 88 tests reported in the manuscript are the original 77 plus the 11 live-service tests; the ten argument-scope tests were added after the measurements, and the five live-Ditto tests were not rerun on the final code.

## What the results do and do not show
Measurements were taken on one NVIDIA Jetson Orin Nano (aarch64, Python 3.12, FastMCP 3.4.7, cryptography 50.0.1) with an in-process client. Results from `eval/` depend on that hardware; rerunning elsewhere gives different latencies. The end-to-end benchmarks call the vendored MQTT server against a live Mosquitto broker. The work is not a formal security proof.

## Known limitations
- **Confirmation is caller-asserted.** A `require_confirm` rule is satisfied by a `confirm_authorization` flag in the caller's own request metadata. It does not prove that a second party approved the call.
- **Clock trust is fixed.** The middleware passes `clock_is_trusted=True` to the policy function. Fail-closed behaviour for an untrusted clock is tested at the policy function only, and time-window rules use the host's UTC clock.
- **Argument-prefix scoping is a character filter.** Values containing `/`, `\`, `?`, `#`, `%`, whitespace, control characters or `..` are rejected, so a value such as `staging:x/../../policies/p` no longer passes a `staging:` scope. It is not a parser for Ditto's entity-ID grammar.
- Checkpoints are verified at their signing time, because agent certificates are short-lived. Credentials are bearer certificates, so a captured one can be replayed within its validity window.

## License
MIT (see `LICENSE`).
