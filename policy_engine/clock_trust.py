"""
clock_trust.py -- a clock-trust signal that needs no time source.

Time-windowed rules are only as good as the host clock. A device without a battery-backed
real-time clock can come back from a power loss with its clock reset to an earlier time, and
an air-gapped site has no NTP to correct it. This module does not try to know the true time.
It keeps a high-water mark, the latest time this host has seen, and calls the clock untrusted
whenever it reads earlier than that mark:

  * the mark is the maximum of the newest audit-log entry time found at start, the mark
    persisted by the previous run, and the latest reading taken since;
  * a reading earlier than the mark by more than `tolerance` is untrusted (the clock went
    backwards, for example after an RTC reset);
  * a reading whose change since the previous reading differs from the elapsed monotonic
    time by more than `jump_tolerance` is untrusted for that call (a step change);
  * with no mark at all (a new install, no audit entries, no state file) the clock is
    untrusted until an operator calls anchor().

What it does not do: detect a clock that is wrong but consistent, or one set forward (a
forward jump raises the mark, and the host then stays untrusted until the real time catches
up or an operator re-anchors). The state file is not signed, so an attacker who can write it
can lower the mark; that is the same filesystem-write adversary the audit log already assumes
away. Trust is therefore a floor on the clock, not a proof of the time.
"""

from __future__ import annotations

import json
import os
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path


def _last_audit_timestamp(log_path: Path) -> datetime | None:
    try:
        with log_path.open("rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - 65536))
            tail = f.read().decode("utf-8", errors="replace").splitlines()
        for line in reversed(tail):
            if line.strip():
                return datetime.fromisoformat(json.loads(line)["timestamp"])
    except Exception:
        return None
    return None


class ClockTrust:
    def __init__(
        self,
        *,
        audit_log_path: str | Path | None = None,
        state_path: str | Path | None = None,
        tolerance: timedelta = timedelta(seconds=2),
        jump_tolerance: timedelta = timedelta(seconds=5),
        persist_interval: float = 1.0,
        now_fn=None,
        monotonic_fn=None,
    ) -> None:
        self._state_path = Path(state_path) if state_path else None
        self._tolerance = tolerance
        self._jump_tolerance = jump_tolerance
        self._persist_interval = persist_interval
        self._now = now_fn or (lambda: datetime.now(timezone.utc))
        self._mono = monotonic_fn or time.monotonic
        self._mark: datetime | None = None
        self._last_wall: datetime | None = None
        self._last_mono: float | None = None
        self._last_persist = float("-inf")
        if audit_log_path:
            self._raise_mark(_last_audit_timestamp(Path(audit_log_path)))
        if self._state_path and self._state_path.exists():
            try:
                self._raise_mark(datetime.fromisoformat(json.loads(self._state_path.read_text())["high_water"]))
            except Exception:
                pass  # an unreadable state file contributes nothing; it never raises trust

    def _raise_mark(self, value: datetime | None) -> None:
        if value is not None and (self._mark is None or value > self._mark):
            self._mark = value

    def _persist(self) -> None:
        if not self._state_path or self._mark is None:
            return
        tmp = self._state_path.with_suffix(self._state_path.suffix + ".tmp")
        tmp.write_text(json.dumps({"high_water": self._mark.isoformat()}), encoding="utf-8")
        os.replace(tmp, self._state_path)

    def anchor(self) -> None:
        """Operator action: accept the current reading as the new mark (new install, or
        after a confirmed clock repair). It is the only way to lower the mark."""
        self._mark = self._now()
        self._last_wall, self._last_mono = self._mark, self._mono()
        self._last_persist = float("-inf")
        self._persist()

    def is_trusted(self) -> bool:
        now, mono = self._now(), self._mono()
        trusted = self._mark is not None and now >= self._mark - self._tolerance
        if trusted and self._last_wall is not None and self._last_mono is not None:
            drift = abs((now - self._last_wall).total_seconds() - (mono - self._last_mono))
            if drift > self._jump_tolerance.total_seconds():
                trusted = False
        self._last_wall, self._last_mono = now, mono
        if self._mark is not None:
            # Every reading raises the mark, even a flagged forward jump: if the clock was
            # pushed forward and later corrected, the correction then reads as backwards.
            self._raise_mark(now)
            if mono - self._last_persist >= self._persist_interval:
                self._persist()
                self._last_persist = mono
        return trusted

    __call__ = is_trusted
