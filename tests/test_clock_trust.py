"""Tests for the clock-trust signal (policy_engine/clock_trust.py) and its use in the middleware."""

import base64
import copy
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastmcp import Client, FastMCP

from ca.ca import generate_root_ca, issue_agent_certificate
from policy_engine.audit_log import AuditLog
from policy_engine.clock_trust import ClockTrust
from policy_engine.middleware import LocalAuthorizationMiddleware
from policy_engine.policy import load_policy

EXAMPLE_POLICY = Path(__file__).parent.parent / "examples" / "policy.example.yaml"
T0 = datetime(2026, 12, 11, 12, 0, 0, tzinfo=timezone.utc)


class FakeClock:
    """Wall clock and monotonic clock that tests can move independently."""

    def __init__(self, wall=T0, mono=1000.0):
        self.wall, self.mono = wall, mono

    def advance(self, seconds):  # both clocks agree
        self.wall += timedelta(seconds=seconds)
        self.mono += seconds

    def set_wall(self, wall):  # a step change: only the wall clock moves
        self.wall = wall

    def trust(self, **kwargs):
        return ClockTrust(now_fn=lambda: self.wall, monotonic_fn=lambda: self.mono, **kwargs)


class TestClockTrust:
    def test_untrusted_until_anchored(self):
        clock = FakeClock()
        trust = clock.trust()
        assert trust.is_trusted() is False
        clock.advance(10)
        assert trust.is_trusted() is False  # reading alone never creates trust

    def test_trusted_after_anchor_and_stays_trusted_as_time_advances(self):
        clock = FakeClock()
        trust = clock.trust()
        trust.anchor()
        for _ in range(5):
            clock.advance(60)
            assert trust.is_trusted() is True

    def test_clock_going_backwards_is_untrusted(self):
        clock = FakeClock()
        trust = clock.trust()
        trust.anchor()
        clock.advance(3600)
        assert trust.is_trusted() is True
        clock.set_wall(T0 - timedelta(days=365))  # RTC reset
        assert trust.is_trusted() is False
        clock.advance(60)
        assert trust.is_trusted() is False  # still behind the mark

    def test_small_backward_step_within_tolerance_is_accepted(self):
        clock = FakeClock()
        trust = clock.trust(tolerance=timedelta(seconds=2))
        trust.anchor()
        clock.advance(100)
        trust.is_trusted()
        clock.set_wall(clock.wall - timedelta(seconds=1))
        clock.mono += 0.0
        assert trust.is_trusted() is True

    def test_reset_clock_recovers_only_by_anchor_or_catching_up(self):
        clock = FakeClock()
        trust = clock.trust()
        trust.anchor()
        clock.set_wall(T0 - timedelta(days=1))
        assert trust.is_trusted() is False
        trust.anchor()  # operator confirms the new reading
        clock.advance(30)
        assert trust.is_trusted() is True

    def test_step_change_forward_is_flagged_once_then_floor_blocks_correction(self):
        clock = FakeClock()
        trust = clock.trust()
        trust.anchor()
        clock.advance(10)
        trust.is_trusted()
        clock.set_wall(clock.wall + timedelta(days=30))  # pushed far ahead
        assert trust.is_trusted() is False  # elapsed wall time disagrees with the monotonic clock
        clock.advance(5)
        clock.set_wall(clock.wall - timedelta(days=30))  # then corrected back
        assert trust.is_trusted() is False  # now earlier than the highest reading seen

    def test_mark_survives_restart_via_state_file(self, tmp_path):
        state = tmp_path / "clock.json"
        clock = FakeClock()
        first = clock.trust(state_path=state, persist_interval=0)
        first.anchor()
        clock.advance(7200)
        assert first.is_trusted() is True
        # Power loss: a new process, clock reset to an earlier time.
        rebooted = FakeClock(wall=T0 - timedelta(days=3), mono=5.0)
        second = rebooted.trust(state_path=state)
        assert second.is_trusted() is False

    def test_mark_seeded_from_newest_audit_entry(self, tmp_path):
        log = tmp_path / "audit.jsonl"
        later = T0 + timedelta(hours=5)
        log.write_text(json.dumps({"timestamp": later.isoformat()}) + "\n", encoding="utf-8")
        clock = FakeClock()  # wall clock is before the last audit entry
        assert clock.trust(audit_log_path=log).is_trusted() is False
        clock.set_wall(later + timedelta(minutes=1))
        assert clock.trust(audit_log_path=log).is_trusted() is True  # a sane reading after the log

    def test_unreadable_state_file_never_raises_trust(self, tmp_path):
        state = tmp_path / "clock.json"
        state.write_text("{not json", encoding="utf-8")
        assert FakeClock().trust(state_path=state).is_trusted() is False

    def test_is_callable_for_the_middleware(self):
        clock = FakeClock()
        trust = clock.trust()
        trust.anchor()
        assert trust() is True


def _server(ca, tmp_path, **options):
    policy = copy.deepcopy(load_policy(EXAMPLE_POLICY))
    for rule in policy.roles["emergency-response-agent"].rules:
        if "time_window" in rule.conditions:
            rule.conditions = {"time_window": {"start": "00:00:00", "end": "23:59:59"}}
            rule.require_confirm = False
    log = AuditLog.open(tmp_path / "audit.jsonl")
    mcp = FastMCP("clock-server")

    @mcp.tool()
    def publish_message(topic: str, payload: str) -> dict:
        return {"published": topic}

    mcp.add_middleware(LocalAuthorizationMiddleware(ca=ca, policy=policy, audit_log=log, **options))
    return mcp


class TestMiddlewareClockTrust:
    ARGS = {"topic": "plant/line1", "payload": "stop"}

    def _meta(self, agent):
        return {"agent_cert_b64": base64.b64encode(agent.cert_pem).decode("ascii")}

    async def test_time_window_rule_denies_when_no_clock_signal_is_configured(self, tmp_path):
        ca = generate_root_ca(site_id="s")
        agent = issue_agent_certificate(ca, agent_id="er-01", role="emergency-response-agent")
        async with Client(_server(ca, tmp_path)) as client:
            with pytest.raises(Exception, match="denied"):
                await client.call_tool("publish_message", self.ARGS, meta=self._meta(agent))

    async def test_time_window_rule_allows_when_clock_is_trusted(self, tmp_path):
        ca = generate_root_ca(site_id="s")
        agent = issue_agent_certificate(ca, agent_id="er-01", role="emergency-response-agent")
        async with Client(_server(ca, tmp_path, clock_trust=lambda: True)) as client:
            result = await client.call_tool("publish_message", self.ARGS, meta=self._meta(agent))
        assert result.data["published"] == "plant/line1"

    async def test_time_window_rule_denies_when_clock_becomes_untrusted(self, tmp_path):
        ca = generate_root_ca(site_id="s")
        agent = issue_agent_certificate(ca, agent_id="er-01", role="emergency-response-agent")
        state = {"ok": True}
        async with Client(_server(ca, tmp_path, clock_trust=lambda: state["ok"])) as client:
            await client.call_tool("publish_message", self.ARGS, meta=self._meta(agent))
            state["ok"] = False
            with pytest.raises(Exception, match="denied"):
                await client.call_tool("publish_message", self.ARGS, meta=self._meta(agent))

    async def test_failing_clock_signal_fails_closed(self, tmp_path):
        ca = generate_root_ca(site_id="s")
        agent = issue_agent_certificate(ca, agent_id="er-01", role="emergency-response-agent")

        def broken():
            raise OSError("state file unreadable")

        async with Client(_server(ca, tmp_path, clock_trust=broken)) as client:
            with pytest.raises(Exception, match="denied"):
                await client.call_tool("publish_message", self.ARGS, meta=self._meta(agent))
