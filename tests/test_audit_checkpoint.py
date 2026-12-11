"""Tests for signed chain-head checkpoints (policy_engine/audit_checkpoint.py)."""

import json

import pytest

from ca.ca import generate_root_ca, issue_agent_certificate
from policy_engine.audit_checkpoint import (
    issue_checkpoint_signer,
    verify_against_checkpoint,
    write_checkpoint,
)
from policy_engine.audit_log import AuditLog


def _fill(log, n):
    for i in range(n):
        log.append(
            agent_id=f"a{i % 3}", role="r", tool=f"tool{i}", decision="ALLOW" if i % 2 else "DENY",
            matched_rule_index=i % 4, reason="x", policy_hash="0" * 64, arguments_summary={"i": i},
        )


@pytest.fixture()
def env(tmp_path):
    ca = generate_root_ca(site_id="ckpt-site")
    signer = issue_checkpoint_signer(ca)
    log = AuditLog.open(tmp_path / "audit.jsonl")
    return ca, signer, log, tmp_path / "audit.jsonl", tmp_path / "audit.ckpt"


def test_intact_log_verifies(env):
    ca, signer, log, lp, cp = env
    _fill(log, 20)
    write_checkpoint(log, signer, cp)
    r = verify_against_checkpoint(lp, cp, ca)
    assert r.valid and r.checkpoint_count == 20 and r.log_count == 20


def test_tail_truncation_before_checkpoint_is_detected(env):
    ca, signer, log, lp, cp = env
    _fill(log, 20)
    write_checkpoint(log, signer, cp)
    lines = lp.read_text().splitlines()
    lp.write_text("\n".join(lines[:-3]) + "\n")
    r = verify_against_checkpoint(lp, cp, ca)
    assert not r.valid and "truncated" in r.reason


def test_full_rewrite_with_recomputed_chain_is_detected(env, tmp_path):
    ca, signer, log, lp, cp = env
    _fill(log, 20)
    write_checkpoint(log, signer, cp)
    forged = AuditLog.open(tmp_path / "forged.jsonl")
    for i in range(20):
        forged.append(agent_id="a", role="r", tool=f"tool{i}", decision="ALLOW", matched_rule_index=0,
                      reason="x", policy_hash="0" * 64, arguments_summary={})
    r = verify_against_checkpoint(tmp_path / "forged.jsonl", cp, ca)
    assert not r.valid and "rewritten" in r.reason


def test_checkpoint_signed_by_wrong_key_is_rejected(env):
    ca, signer, log, lp, cp = env
    _fill(log, 5)
    other_ca = generate_root_ca(site_id="other")
    evil = issue_checkpoint_signer(other_ca)
    write_checkpoint(log, evil, cp)
    assert not verify_against_checkpoint(lp, cp, ca).valid


def test_ordinary_agent_certificate_cannot_sign_checkpoints(env):
    ca, _signer, log, lp, cp = env
    _fill(log, 5)
    agent = issue_agent_certificate(ca, agent_id="rogue", role="predictive-maintenance-agent")
    write_checkpoint(log, agent, cp)
    r = verify_against_checkpoint(lp, cp, ca)
    assert not r.valid and "may not sign" in r.reason


def test_edited_checkpoint_is_rejected(env):
    ca, signer, log, lp, cp = env
    _fill(log, 10)
    write_checkpoint(log, signer, cp)
    d = json.loads(cp.read_text()); d["entry_count"] = 3
    cp.write_text(json.dumps(d))
    assert not verify_against_checkpoint(lp, cp, ca).valid


def test_missing_checkpoint_is_not_valid(env):
    ca, signer, log, lp, cp = env
    _fill(log, 3)
    assert not verify_against_checkpoint(lp, cp, ca).valid


# ---- documented limits, asserted so the paper's claims stay true ----

def test_entries_after_latest_checkpoint_are_not_protected(env):
    """Truncating entries written after the last checkpoint is NOT detected. This is the
    bounded exposure (at most checkpoint_every - 1 entries) stated in the paper."""
    ca, signer, log, lp, cp = env
    _fill(log, 10)
    write_checkpoint(log, signer, cp)
    _fill(log, 4)  # 4 more entries, no new checkpoint
    lines = lp.read_text().splitlines()
    lp.write_text("\n".join(lines[:-4]) + "\n")  # drop exactly the unprotected tail
    assert verify_against_checkpoint(lp, cp, ca).valid


def test_rollback_to_older_checkpoint_needs_a_trusted_copy(env):
    """An attacker who can write both files restores an older, validly signed checkpoint
    and truncates the log to match. Undetected unless the verifier holds a trusted count."""
    ca, signer, log, lp, cp = env
    _fill(log, 10)
    write_checkpoint(log, signer, cp)
    old = cp.read_text()
    _fill(log, 10)
    write_checkpoint(log, signer, cp)
    lines = lp.read_text().splitlines()
    lp.write_text("\n".join(lines[:10]) + "\n")
    cp.write_text(old)
    assert verify_against_checkpoint(lp, cp, ca).valid  # rollback not caught alone
    r = verify_against_checkpoint(lp, cp, ca, trusted_min_count=20)  # caught with a trusted copy
    assert not r.valid and "rollback" in r.reason
