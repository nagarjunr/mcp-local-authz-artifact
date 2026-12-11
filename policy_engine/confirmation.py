"""
confirmation.py -- operator-signed, single-use confirmation tokens.

Why this exists: a rule with require_confirm used to be satisfied by a boolean flag in the
caller's own request metadata, so a caller could approve its own call. A confirmation token
moves the approval to a second principal. An operator credential (a certificate issued by
the root CA with role "confirm-operator") signs a statement that one named agent may make
one named tool call with one exact set of arguments, before a short expiry. The middleware
verifies the token offline against the root certificate, so control-plane-optional
operation is preserved.

What a valid token establishes:
  * the signer holds a certificate issued by the local root CA with role confirm-operator
    (the operator role cannot be self-asserted: it is in the signed certificate);
  * the approval covers this agent, this tool and this exact argument set (a SHA-256 over
    canonical JSON), so it cannot be reused for another call;
  * it has not expired, its lifetime was at most MAX_TTL when signed, and its nonce has
    not been used before (single use).

What it does not establish: that the operator understood the call, that the operator
credential is uncompromised, or anything about the protected resource afterwards. A caller
that holds an operator credential can still approve its own calls; separating the two
credentials is an operational discipline, not a property of the code. Single use is
enforced by a nonce store; without a persistence path it is forgotten on restart, so a
token captured before a restart is replayable until it expires (at most MAX_TTL).
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from ca.ca import AgentCertificate, CertificateError, RootCA, issue_agent_certificate, verify_agent_certificate

CONFIRM_ROLE = "confirm-operator"
OPERATOR_VALIDITY = timedelta(days=365)
DEFAULT_TTL = timedelta(minutes=5)
MAX_TTL = timedelta(hours=1)
CLOCK_SKEW = timedelta(seconds=30)


class ConfirmationError(Exception):
    """Raised when a confirmation token is missing, malformed, expired, mis-bound or reused."""


def issue_confirmation_operator(ca: RootCA, agent_id: str = "confirm-operator") -> AgentCertificate:
    """Issue the operator credential at commissioning time (keep it off the agent host)."""
    return issue_agent_certificate(ca, agent_id=agent_id, role=CONFIRM_ROLE, validity=OPERATOR_VALIDITY)


def arguments_digest(arguments: dict[str, Any] | None) -> str:
    """SHA-256 over canonical JSON of the call arguments. Raises ConfirmationError for
    arguments that cannot be canonicalised, so such a call can never be confirmed."""
    try:
        canonical = json.dumps(arguments or {}, sort_keys=True, separators=(",", ":"), allow_nan=False)
    except (TypeError, ValueError) as e:
        raise ConfirmationError(f"arguments cannot be canonicalised: {e}") from e
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _payload_bytes(body: dict[str, Any]) -> bytes:
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")


def mint_confirmation_token(
    operator: AgentCertificate,
    *,
    agent_id: str,
    tool: str,
    arguments: dict[str, Any] | None,
    ttl: timedelta = DEFAULT_TTL,
    now: datetime | None = None,
) -> str:
    """Return a base64 token approving one call by `agent_id` to `tool` with `arguments`."""
    if ttl <= timedelta(0) or ttl > MAX_TTL:
        raise ConfirmationError(f"ttl must be positive and at most {MAX_TTL}")
    now = now or datetime.now(timezone.utc)
    body = {
        "agent_id": agent_id,
        "tool": tool,
        "args_sha256": arguments_digest(arguments),
        "nonce": secrets.token_hex(16),
        "iat": now.isoformat(),
        "exp": (now + ttl).isoformat(),
    }
    signature = operator.private_key.sign(_payload_bytes(body))
    doc = {
        "body": body,
        "signature": base64.b64encode(signature).decode("ascii"),
        "operator_cert_b64": base64.b64encode(operator.cert_pem).decode("ascii"),
    }
    return base64.b64encode(json.dumps(doc, sort_keys=True).encode("utf-8")).decode("ascii")


class NonceStore:
    """Remembers consumed nonces until their token would have expired. With a path, each
    consumption is appended to a file and reloaded on start, so single use survives a
    restart. A failed write raises, which the middleware turns into a denial."""

    def __init__(self, path: str | Path | None = None) -> None:
        self._path = Path(path) if path else None
        self._seen: dict[str, datetime] = {}
        if self._path and self._path.exists():
            for line in self._path.read_text(encoding="utf-8").splitlines():
                try:
                    nonce, exp = line.split(" ", 1)
                    self._seen[nonce] = datetime.fromisoformat(exp)
                except ValueError:
                    continue

    def consume(self, nonce: str, expires: datetime, now: datetime) -> bool:
        """Mark a nonce used. Returns False if it was already used."""
        self._seen = {n: e for n, e in self._seen.items() if e > now}
        if nonce in self._seen:
            return False
        if self._path:
            with self._path.open("a", encoding="utf-8") as f:
                f.write(f"{nonce} {expires.isoformat()}\n")
                f.flush()
                os.fsync(f.fileno())
        self._seen[nonce] = expires
        return True


@dataclass
class VerifiedConfirmation:
    operator_id: str
    nonce: str
    expires: datetime


def verify_confirmation_token(
    ca: RootCA,
    token_b64: Any,
    *,
    agent_id: str,
    tool: str,
    arguments: dict[str, Any] | None,
    nonces: NonceStore,
    now: datetime | None = None,
) -> VerifiedConfirmation:
    """Verify and consume a token for this exact call. Raises ConfirmationError on any
    failure. The nonce is consumed only after every other check has passed."""
    now = now or datetime.now(timezone.utc)
    if not token_b64 or not isinstance(token_b64, str):
        raise ConfirmationError("no confirmation token supplied")
    try:
        doc = json.loads(base64.b64decode(token_b64, validate=True))
        body = doc["body"]
        signature = base64.b64decode(doc["signature"], validate=True)
        cert_pem = base64.b64decode(doc["operator_cert_b64"], validate=True)
        iat = datetime.fromisoformat(body["iat"])
        exp = datetime.fromisoformat(body["exp"])
        nonce = str(body["nonce"])
        body_agent, body_tool, body_digest = str(body["agent_id"]), str(body["tool"]), str(body["args_sha256"])
    except Exception as e:
        raise ConfirmationError(f"confirmation token malformed ({type(e).__name__})") from e

    try:
        operator = verify_agent_certificate(ca, cert_pem, now=now)
    except CertificateError as e:
        raise ConfirmationError(f"operator certificate not trusted: {e}") from e
    if operator.role != CONFIRM_ROLE:
        raise ConfirmationError(f"signer role {operator.role!r} may not confirm calls")

    try:
        pub = x509.load_pem_x509_certificate(cert_pem).public_key()
        assert isinstance(pub, Ed25519PublicKey)
        pub.verify(signature, _payload_bytes(body))
    except Exception as e:
        raise ConfirmationError("confirmation signature invalid") from e

    if exp <= iat or exp - iat > MAX_TTL:
        raise ConfirmationError("confirmation lifetime out of range")
    if iat > now + CLOCK_SKEW:
        raise ConfirmationError("confirmation issued in the future")
    if exp <= now:
        raise ConfirmationError("confirmation expired")
    if body_agent != agent_id:
        raise ConfirmationError("confirmation was issued for a different agent")
    if body_tool != tool:
        raise ConfirmationError("confirmation was issued for a different tool")
    if body_digest != arguments_digest(arguments):
        raise ConfirmationError("confirmation does not cover these arguments")
    if not nonces.consume(nonce, exp, now):
        raise ConfirmationError("confirmation already used")
    return VerifiedConfirmation(operator_id=operator.agent_id, nonce=nonce, expires=exp)
