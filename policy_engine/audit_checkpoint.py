"""
audit_checkpoint.py -- signed chain-head checkpoints for the audit log.

Why this exists: a bare hash chain proves internal consistency, not completeness or
authenticity. Measured on the reference implementation (eval/bench.py, E5), truncating the
last entries of the log, or rewriting the entire log with a recomputed chain, both verify.
A signed checkpoint closes both gaps up to a stated bound.

A checkpoint records (entry_count, tip_hash, timestamp) and is signed by a dedicated
audit-checkpoint key, not by the root CA key. The signing key's certificate is issued by the
root CA at commissioning with role "audit-checkpoint", so verification needs only the root
certificate and works offline, in keeping with control-plane-optional operation.

What a verifier can conclude from a valid checkpoint:
  * Rewrite: a log rewritten with a recomputed chain has a different tip hash at the
    checkpointed position, or is shorter, so it fails. An attacker without the signing key
    cannot produce a matching checkpoint.
  * Truncation: removing any entry at or before the checkpointed position is detected.
    Removing entries written AFTER the latest checkpoint is NOT detected; that exposure is
    bounded by the checkpoint interval (checkpoint every N decisions leaves at most N-1
    unprotected entries).
  * Rollback: an attacker who can write both the log and the checkpoint file can truncate
    the log and restore an older, still validly signed checkpoint. Detecting that needs a
    copy of the latest checkpoint held somewhere the attacker cannot write (printed, on
    write-once media, or on a second device). verify_against_checkpoint accepts a
    `trusted_min_count` for exactly that purpose.
"""

from __future__ import annotations

import base64
import json
import os
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from ca.ca import AgentCertificate, CertificateError, RootCA, issue_agent_certificate, verify_agent_certificate
from policy_engine.audit_log import AuditLog, verify_chain

CHECKPOINT_ROLE = "audit-checkpoint"
CHECKPOINT_SIGNER_VALIDITY = timedelta(days=365)


class CheckpointError(Exception):
    """Raised when a checkpoint cannot be created, read, or authenticated."""


@dataclass
class CheckpointVerification:
    valid: bool
    reason: str | None = None
    checkpoint_count: int | None = None
    log_count: int | None = None


def issue_checkpoint_signer(ca: RootCA, agent_id: str = "audit-checkpoint-signer") -> AgentCertificate:
    """Issue the dedicated checkpoint-signing credential at commissioning time."""
    return issue_agent_certificate(ca, agent_id=agent_id, role=CHECKPOINT_ROLE, validity=CHECKPOINT_SIGNER_VALIDITY)


def _payload_bytes(count: int, tip_hash: str, timestamp: str) -> bytes:
    return json.dumps(
        {"entry_count": count, "tip_hash": tip_hash, "timestamp": timestamp}, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def write_checkpoint(log: AuditLog, signer: AgentCertificate, path: str | Path) -> dict:
    """Sign the log's current head and write it atomically (temp file, then rename)."""
    count, tip = log._next_sequence, log._last_hash
    ts = datetime.now(timezone.utc).isoformat()
    signature = signer.private_key.sign(_payload_bytes(count, tip, ts))
    doc = {
        "entry_count": count,
        "tip_hash": tip,
        "timestamp": ts,
        "signature": base64.b64encode(signature).decode("ascii"),
        "signer_cert_b64": base64.b64encode(signer.cert_pem).decode("ascii"),
    }
    path = Path(path)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(doc, sort_keys=True), encoding="utf-8")
    os.replace(tmp, path)
    return doc


def verify_against_checkpoint(
    log_path: str | Path, checkpoint_path: str | Path, ca: RootCA, *, trusted_min_count: int | None = None
) -> CheckpointVerification:
    """Authenticate the checkpoint, then check the log against it. Never raises for a
    tampered input; returns valid=False with a reason."""
    try:
        doc = json.loads(Path(checkpoint_path).read_text(encoding="utf-8"))
        count, tip, ts = int(doc["entry_count"]), str(doc["tip_hash"]), str(doc["timestamp"])
        signature = base64.b64decode(doc["signature"])
        cert_pem = base64.b64decode(doc["signer_cert_b64"])
    except Exception as e:  # missing, unreadable, or malformed checkpoint
        return CheckpointVerification(False, f"checkpoint unreadable: {type(e).__name__}")

    try:
        signed_at = datetime.fromisoformat(ts)
        identity = verify_agent_certificate(ca, cert_pem, now=signed_at)
    except (CertificateError, ValueError) as e:
        return CheckpointVerification(False, f"checkpoint signer not trusted: {e}")
    if identity.role != CHECKPOINT_ROLE:
        return CheckpointVerification(False, f"signer role {identity.role!r} may not sign checkpoints")

    from cryptography import x509

    try:
        pub = x509.load_pem_x509_certificate(cert_pem).public_key()
        assert isinstance(pub, Ed25519PublicKey)
        pub.verify(signature, _payload_bytes(count, tip, ts))
    except Exception:
        return CheckpointVerification(False, "checkpoint signature invalid", checkpoint_count=count)

    if trusted_min_count is not None and count < trusted_min_count:
        return CheckpointVerification(
            False,
            f"checkpoint covers {count} entries but a trusted copy covers {trusted_min_count} (rollback)",
            checkpoint_count=count,
        )

    chain = verify_chain(log_path)
    if not chain.valid:
        return CheckpointVerification(False, f"hash chain invalid: {chain.failure_reason}", count, chain.entry_count)
    if chain.entry_count < count:
        return CheckpointVerification(
            False, f"log has {chain.entry_count} entries but checkpoint covers {count} (truncated)", count, chain.entry_count
        )
    if count > 0:
        with Path(log_path).open("r", encoding="utf-8") as f:
            lines = [ln for ln in f.read().split("\n") if ln]
        if json.loads(lines[count - 1]).get("entry_hash") != tip:
            return CheckpointVerification(False, "entry at checkpoint position differs (log rewritten)", count, chain.entry_count)
    return CheckpointVerification(True, None, count, chain.entry_count)
