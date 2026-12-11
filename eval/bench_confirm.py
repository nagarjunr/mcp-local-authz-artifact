"""Cost of the confirmation token and the clock-trust check (in process, no MCP transport).

Verification consumes a single-use nonce, so a fresh token is minted outside the timed
interval for every verification. Writes eval/results_confirm.json.
"""

import json
import platform
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from ca.ca import generate_root_ca  # noqa: E402
from policy_engine.clock_trust import ClockTrust  # noqa: E402
from policy_engine.confirmation import (  # noqa: E402
    NonceStore,
    issue_confirmation_operator,
    mint_confirmation_token,
    verify_confirmation_token,
)

OUT = ROOT / "eval" / "results_confirm.json"
N_VERIFY, N_MINT, N_CLOCK = 2000, 1000, 100000
ARGS = {"topic": "plant/line1", "payload": "stop", "qos": 1}


def summ(ns):
    ms = sorted(x / 1e6 for x in ns)
    pct = lambda p: ms[min(len(ms) - 1, int(p * len(ms)))]  # noqa: E731
    return dict(n=len(ms), mean=round(statistics.mean(ms), 4), p50=round(pct(0.5), 4),
                p95=round(pct(0.95), 4), p99=round(pct(0.99), 4), max=round(ms[-1], 4))


def main():
    ca = generate_root_ca(site_id="bench")
    operator = issue_confirmation_operator(ca)
    nonces = NonceStore()

    mint = []
    for _ in range(N_MINT):
        t = time.perf_counter_ns()
        mint_confirmation_token(operator, agent_id="er-01", tool="publish_message", arguments=ARGS)
        mint.append(time.perf_counter_ns() - t)

    verify = []
    for _ in range(N_VERIFY):
        token = mint_confirmation_token(operator, agent_id="er-01", tool="publish_message", arguments=ARGS)
        t = time.perf_counter_ns()
        verify_confirmation_token(ca, token, agent_id="er-01", tool="publish_message", arguments=ARGS, nonces=nonces)
        verify.append(time.perf_counter_ns() - t)

    trust = ClockTrust()
    trust.anchor()
    clock = []
    for _ in range(N_CLOCK):
        t = time.perf_counter_ns()
        trust.is_trusted()
        clock.append(time.perf_counter_ns() - t)

    R = dict(
        mint_confirmation_token_ms=summ(mint),
        verify_confirmation_token_ms=summ(verify),
        clock_trust_check_ms=summ(clock),
        note="In process, no MCP transport, no warm-up; one operator credential; nonce store in memory.",
        env=dict(python=platform.python_version(), machine=platform.machine(), host=platform.node(),
                 time=time.strftime("%Y-%m-%dT%H:%M:%S%z")),
    )
    OUT.write_text(json.dumps(R, indent=1))
    print(json.dumps(R, indent=1))


if __name__ == "__main__":
    main()
