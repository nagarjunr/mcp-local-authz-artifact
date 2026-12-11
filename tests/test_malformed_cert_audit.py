"""Regression tests for the malformed-certificate audit gap (exhaustive single-bit flips)."""

import asyncio
import base64
import collections
import warnings

import pytest
from fastmcp import Client, FastMCP

from ca.ca import CertificateError, generate_root_ca, issue_agent_certificate, verify_agent_certificate
from policy_engine.audit_log import AuditLog
from policy_engine.middleware import LocalAuthorizationMiddleware
from policy_engine.policy import load_policy
from pathlib import Path

POLICY = Path(__file__).parent.parent / "examples" / "policy.example.yaml"


def _flips(pem):
    for j in range(len(pem)):
        for bit in range(8):
            b = bytearray(pem)
            b[j] ^= 1 << bit
            yield bytes(b)


def test_every_single_bit_flip_yields_only_acceptance_or_certificate_error():
    warnings.filterwarnings("ignore")
    ca = generate_root_ca(site_id="reg")
    pem = issue_agent_certificate(ca, agent_id="a", role="predictive-maintenance-agent").cert_pem
    kinds = collections.Counter()
    for bad in _flips(pem):
        try:
            verify_agent_certificate(ca, bad)
            kinds["accepted"] += 1
        except CertificateError:
            kinds["CertificateError"] += 1
        except Exception as e:  # any other type is the bug this test guards against
            kinds[type(e).__name__] += 1
    assert set(kinds) <= {"accepted", "CertificateError"}, dict(kinds)


@pytest.mark.asyncio
async def test_malformed_certificate_is_denied_and_audited(tmp_path):
    warnings.filterwarnings("ignore")
    ca = generate_root_ca(site_id="reg2")
    pem = issue_agent_certificate(ca, agent_id="a", role="predictive-maintenance-agent").cert_pem
    # find a flip that used to raise a non-CertificateError (InvalidVersion / ValueError class)
    target = None
    for bad in _flips(pem):
        try:
            verify_agent_certificate(ca, bad)
        except CertificateError as e:
            if "could not be processed" in str(e):
                target = bad
                break
        except Exception:
            pytest.fail("non-CertificateError escaped")
    assert target is not None, "expected at least one library-exception flip to exercise"
    log = AuditLog.open(tmp_path / "audit.jsonl")
    mcp = FastMCP("t")

    @mcp.tool()
    def get_connection_status() -> dict:
        return {"ok": True}

    mcp.add_middleware(LocalAuthorizationMiddleware(ca=ca, policy=load_policy(POLICY), audit_log=log))
    async with Client(mcp) as c:
        with pytest.raises(Exception, match="denied"):
            await c.call_tool("get_connection_status", {}, meta={"agent_cert_b64": base64.b64encode(target).decode()})
    entries = (tmp_path / "audit.jsonl").read_text().strip().splitlines()
    assert len(entries) == 1 and '"unverified"' in entries[0]
