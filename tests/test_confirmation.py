"""Tests for operator-signed confirmation tokens and for their use in the middleware."""

import base64
import copy
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastmcp import Client, FastMCP

from ca.ca import generate_root_ca, issue_agent_certificate
from policy_engine.audit_log import AuditLog
from policy_engine.confirmation import (
    ConfirmationError,
    NonceStore,
    arguments_digest,
    issue_confirmation_operator,
    mint_confirmation_token,
    verify_confirmation_token,
)
from policy_engine.middleware import LocalAuthorizationMiddleware
from policy_engine.policy import load_policy

EXAMPLE_POLICY = Path(__file__).parent.parent / "examples" / "policy.example.yaml"
ARGS = {"topic": "plant/line1", "payload": "stop"}


@pytest.fixture()
def ca():
    return generate_root_ca(site_id="test-site")


@pytest.fixture()
def operator(ca):
    return issue_confirmation_operator(ca)


def _verify(ca, token, nonces, **overrides):
    kwargs = dict(agent_id="er-01", tool="publish_message", arguments=ARGS, nonces=nonces)
    kwargs.update(overrides)
    return verify_confirmation_token(ca, token, **kwargs)


class TestTokenUnit:
    def test_valid_token_verifies_and_names_operator(self, ca, operator):
        token = mint_confirmation_token(operator, agent_id="er-01", tool="publish_message", arguments=ARGS)
        result = _verify(ca, token, NonceStore())
        assert result.operator_id == "confirm-operator"

    def test_token_is_single_use(self, ca, operator):
        nonces = NonceStore()
        token = mint_confirmation_token(operator, agent_id="er-01", tool="publish_message", arguments=ARGS)
        _verify(ca, token, nonces)
        with pytest.raises(ConfirmationError, match="already used"):
            _verify(ca, token, nonces)

    def test_failed_check_does_not_consume_the_nonce(self, ca, operator):
        nonces = NonceStore()
        token = mint_confirmation_token(operator, agent_id="er-01", tool="publish_message", arguments=ARGS)
        with pytest.raises(ConfirmationError, match="different tool"):
            _verify(ca, token, nonces, tool="delete_thing")
        _verify(ca, token, nonces)  # still usable for the call it was issued for

    @pytest.mark.parametrize(
        "override,message",
        [
            ({"agent_id": "other-agent"}, "different agent"),
            ({"tool": "delete_thing"}, "different tool"),
            ({"arguments": {"topic": "plant/line1", "payload": "start"}}, "does not cover these arguments"),
            ({"arguments": {**ARGS, "extra": 1}}, "does not cover these arguments"),
        ],
    )
    def test_binding_to_agent_tool_and_arguments(self, ca, operator, override, message):
        token = mint_confirmation_token(operator, agent_id="er-01", tool="publish_message", arguments=ARGS)
        with pytest.raises(ConfirmationError, match=message):
            _verify(ca, token, NonceStore(), **override)

    def test_argument_order_does_not_matter(self, ca, operator):
        token = mint_confirmation_token(
            operator, agent_id="er-01", tool="publish_message", arguments={"payload": "stop", "topic": "plant/line1"}
        )
        _verify(ca, token, NonceStore())

    def test_expired_token_rejected(self, ca, operator):
        past = datetime.now(timezone.utc) - timedelta(minutes=10)
        token = mint_confirmation_token(
            operator, agent_id="er-01", tool="publish_message", arguments=ARGS, ttl=timedelta(minutes=5), now=past
        )
        with pytest.raises(ConfirmationError, match="expired"):
            _verify(ca, token, NonceStore())

    def test_token_issued_in_the_future_rejected(self, ca, operator):
        future = datetime.now(timezone.utc) + timedelta(minutes=10)
        token = mint_confirmation_token(operator, agent_id="er-01", tool="publish_message", arguments=ARGS, now=future)
        with pytest.raises(ConfirmationError, match="future"):
            _verify(ca, token, NonceStore())

    def test_lifetime_longer_than_max_is_refused_at_signing(self, operator):
        with pytest.raises(ConfirmationError):
            mint_confirmation_token(
                operator, agent_id="a", tool="t", arguments={}, ttl=timedelta(hours=2)
            )

    def test_agent_certificate_cannot_sign_a_confirmation(self, ca):
        agent = issue_agent_certificate(ca, agent_id="er-01", role="emergency-response-agent")
        token = mint_confirmation_token(agent, agent_id="er-01", tool="publish_message", arguments=ARGS)
        with pytest.raises(ConfirmationError, match="may not confirm"):
            _verify(ca, token, NonceStore())

    def test_operator_from_another_ca_rejected(self, ca):
        other = issue_confirmation_operator(generate_root_ca(site_id="other-site"))
        token = mint_confirmation_token(other, agent_id="er-01", tool="publish_message", arguments=ARGS)
        with pytest.raises(ConfirmationError, match="not trusted"):
            _verify(ca, token, NonceStore())

    def test_tampered_body_rejected(self, ca, operator):
        token = mint_confirmation_token(operator, agent_id="er-01", tool="publish_message", arguments=ARGS)
        doc = json.loads(base64.b64decode(token))
        doc["body"]["tool"] = "delete_thing"
        forged = base64.b64encode(json.dumps(doc).encode()).decode()
        with pytest.raises(ConfirmationError, match="signature invalid"):
            _verify(ca, forged, NonceStore(), tool="delete_thing")

    @pytest.mark.parametrize("token", [None, "", "not base64 !!", base64.b64encode(b"{}").decode(), 12345])
    def test_missing_or_malformed_token_rejected(self, ca, token):
        with pytest.raises(ConfirmationError):
            _verify(ca, token, NonceStore())

    def test_unserialisable_arguments_cannot_be_confirmed(self):
        with pytest.raises(ConfirmationError):
            arguments_digest({"value": float("nan")})
        with pytest.raises(ConfirmationError):
            arguments_digest({"value": object()})

    def test_nonce_store_survives_restart_when_persisted(self, ca, operator, tmp_path):
        path = tmp_path / "nonces.txt"
        token = mint_confirmation_token(operator, agent_id="er-01", tool="publish_message", arguments=ARGS)
        _verify(ca, token, NonceStore(path))
        with pytest.raises(ConfirmationError, match="already used"):
            _verify(ca, token, NonceStore(path))  # a new process loading the same file

    def test_nonce_store_without_path_forgets_on_restart(self, ca, operator):
        token = mint_confirmation_token(operator, agent_id="er-01", tool="publish_message", arguments=ARGS)
        _verify(ca, token, NonceStore())
        _verify(ca, token, NonceStore())  # documented limit: replayable until expiry


def _server(ca, tmp_path, **options):
    policy = copy.deepcopy(load_policy(EXAMPLE_POLICY))
    for rule in policy.roles["emergency-response-agent"].rules:
        rule.conditions = {k: v for k, v in rule.conditions.items() if k != "time_window"}
    log = AuditLog.open(tmp_path / "audit.jsonl")
    mcp = FastMCP("confirm-server")

    @mcp.tool()
    def publish_message(topic: str, payload: str) -> dict:
        return {"published": topic}

    mcp.add_middleware(LocalAuthorizationMiddleware(ca=ca, policy=policy, audit_log=log, **options))
    return mcp, log


def _meta(agent, **extra):
    return {"agent_cert_b64": base64.b64encode(agent.cert_pem).decode("ascii"), **extra}


def _entries(log):
    return [json.loads(line) for line in Path(log.log_path).read_text().splitlines() if line]


class TestMiddlewareConfirmation:
    async def test_call_without_token_is_refused_and_logged(self, ca, tmp_path):
        mcp, log = _server(ca, tmp_path)
        agent = issue_agent_certificate(ca, agent_id="er-01", role="emergency-response-agent")
        async with Client(mcp) as client:
            with pytest.raises(Exception, match="confirmation"):
                await client.call_tool("publish_message", ARGS, meta=_meta(agent))
        assert _entries(log)[-1]["decision"] == "CONFIRM_REQUIRED"

    async def test_valid_token_allows_one_call_and_is_audited(self, ca, operator, tmp_path):
        mcp, log = _server(ca, tmp_path)
        agent = issue_agent_certificate(ca, agent_id="er-01", role="emergency-response-agent")
        token = mint_confirmation_token(operator, agent_id="er-01", tool="publish_message", arguments=ARGS)
        async with Client(mcp) as client:
            result = await client.call_tool(
                "publish_message", ARGS, meta=_meta(agent, confirmation_token_b64=token)
            )
            assert result.data["published"] == "plant/line1"
            with pytest.raises(Exception, match="already used"):
                await client.call_tool("publish_message", ARGS, meta=_meta(agent, confirmation_token_b64=token))
        entries = _entries(log)
        assert entries[0]["decision"] == "ALLOW" and "confirmed by operator confirm-operator" in entries[0]["reason"]
        assert entries[1]["decision"] == "CONFIRM_REQUIRED" and "already used" in entries[1]["reason"]

    async def test_callers_own_flag_no_longer_confirms(self, ca, tmp_path):
        mcp, log = _server(ca, tmp_path)
        agent = issue_agent_certificate(ca, agent_id="er-01", role="emergency-response-agent")
        async with Client(mcp) as client:
            with pytest.raises(Exception, match="confirmation"):
                await client.call_tool(
                    "publish_message", ARGS, meta=_meta(agent, confirm_authorization=True)
                )

    async def test_token_for_other_arguments_refused(self, ca, operator, tmp_path):
        mcp, _ = _server(ca, tmp_path)
        agent = issue_agent_certificate(ca, agent_id="er-01", role="emergency-response-agent")
        token = mint_confirmation_token(
            operator, agent_id="er-01", tool="publish_message", arguments={"topic": "plant/line1", "payload": "x"}
        )
        async with Client(mcp) as client:
            with pytest.raises(Exception, match="does not cover"):
                await client.call_tool("publish_message", ARGS, meta=_meta(agent, confirmation_token_b64=token))

    async def test_token_cannot_be_used_by_another_agent(self, ca, operator, tmp_path):
        mcp, _ = _server(ca, tmp_path)
        agent = issue_agent_certificate(ca, agent_id="er-02", role="emergency-response-agent")
        token = mint_confirmation_token(operator, agent_id="er-01", tool="publish_message", arguments=ARGS)
        async with Client(mcp) as client:
            with pytest.raises(Exception, match="different agent"):
                await client.call_tool("publish_message", ARGS, meta=_meta(agent, confirmation_token_b64=token))

    async def test_legacy_flag_mode_still_available_when_requested(self, ca, tmp_path):
        mcp, log = _server(ca, tmp_path, confirmation_mode="flag")
        agent = issue_agent_certificate(ca, agent_id="er-01", role="emergency-response-agent")
        async with Client(mcp) as client:
            result = await client.call_tool("publish_message", ARGS, meta=_meta(agent, confirm_authorization=True))
        assert result.data["published"] == "plant/line1"
        assert _entries(log)[-1]["decision"] == "CONFIRM_REQUIRED"  # the log shows no operator

    def test_unknown_confirmation_mode_rejected(self, ca, tmp_path):
        with pytest.raises(ValueError):
            _server(ca, tmp_path, confirmation_mode="honour-system")
