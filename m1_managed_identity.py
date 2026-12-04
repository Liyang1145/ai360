"""In-memory identity authority and session coordination for ADR-0005.

The caller of IdentityAuthority.handler must supply the client identity obtained
from the authenticated Windows pipe.  The authority stores no user credentials.
"""
from __future__ import annotations

from contextlib import contextmanager
import math
import re
import secrets
import threading
import time

from m1_windows_identity import WindowsIdentity


_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
_SID = re.compile(r"^S-1-[0-9]+(?:-[0-9]+)+$")
_LOGON = re.compile(r"^[0-9a-f]{16}$")
_TOKEN = re.compile(r"^[A-Za-z0-9_-]{43}$")
_BOOTSTRAP_LIFETIME = 60.0
_SESSION_LIFETIME = 900.0
_OBSERVATION_LIFETIME = 900.0
_MAX_OBSERVATIONS = 32
_MAX_BOOTSTRAPS = 128
_MAX_SESSIONS = 128
_BINDING_FIELDS = frozenset({
    "run_id", "employee_sid", "logon_id", "authority_id", "generation", "policy_version",
})


def _identifier(value):
    return type(value) is str and _ID.fullmatch(value) is not None


def _sid(value):
    return type(value) is str and len(value) <= 184 and _SID.fullmatch(value) is not None


def _logon(value):
    return type(value) is str and _LOGON.fullmatch(value) is not None


def _token(value):
    return type(value) is str and _TOKEN.fullmatch(value) is not None


def _binding(value):
    return (
        type(value) is dict
        and set(value) == _BINDING_FIELDS
        and _identifier(value["run_id"])
        and _sid(value["employee_sid"])
        and _logon(value["logon_id"])
        and _token(value["authority_id"])
        and _token(value["generation"])
        and _identifier(value["policy_version"])
    )


class IdentityAuthority:
    """Authorize a previously observed Windows logon for one local run."""

    def __init__(self, run_id, employee_sid, submit_sid, manager_sid, policy_version,
                 *, clock=time.monotonic):
        if not _identifier(run_id) or not _identifier(policy_version):
            raise ValueError("invalid experiment or policy identifier")
        if not all(_sid(value) for value in (employee_sid, submit_sid, manager_sid)):
            raise ValueError("invalid Windows SID")
        if len({employee_sid, submit_sid, manager_sid}) != 3:
            raise ValueError("employee, submit and manager identities must differ")
        if not callable(clock):
            raise ValueError("clock must be callable")
        self.run_id = run_id
        self.employee_sid = employee_sid
        self.submit_sid = submit_sid
        self.manager_sid = manager_sid
        self.policy_version = policy_version
        self._clock = clock
        self._lock = threading.RLock()
        self._authority_id = secrets.token_urlsafe(32)
        self._observations = {}
        self._enrollment = None
        self._bootstraps = {}

    def _purge(self, now):
        self._observations = {
            logon: expires for logon, expires in self._observations.items() if now < expires
        }
        self._bootstraps = {
            token: record for token, record in self._bootstraps.items()
            if now < record[1]
        }
        if self._enrollment is not None and now >= self._enrollment[1]:
            self._enrollment = None
            self._bootstraps.clear()

    def handler(self, identity: WindowsIdentity, payload: dict) -> dict:
        """Handle a request authenticated by the local named-pipe transport."""
        if (type(identity) is not WindowsIdentity or not _sid(identity.sid)
                or not _logon(identity.logon_id) or type(payload) is not dict):
            return {"ok": False}
        action = payload.get("action")
        if type(action) is not str:
            return {"ok": False}
        fields = {
            "inspect": {"action"},
            "observed": {"action"},
            "enroll": {"action", "logon_id"},
            "issue": {"action"},
            "exchange": {"action", "bootstrap"},
            "validate": {"action", "binding"},
            "deactivate": {"action"},
        }
        if action not in fields or set(payload) != fields[action]:
            return {"ok": False}

        with self._lock:
            now = self._clock()
            self._purge(now)
            if action == "inspect" and identity.sid == self.employee_sid:
                if (identity.logon_id not in self._observations
                        and len(self._observations) >= _MAX_OBSERVATIONS):
                    return {"ok": False}
                self._observations[identity.logon_id] = now + _OBSERVATION_LIFETIME
                return {"ok": True, "logon_id": identity.logon_id}

            if action == "observed" and identity.sid == self.manager_sid:
                return {"ok": True, "logon_ids": sorted(self._observations)}

            if action == "enroll" and identity.sid == self.manager_sid:
                logon_id = payload["logon_id"]
                if (self._enrollment is not None or not _logon(logon_id)
                        or logon_id not in self._observations):
                    return {"ok": False}
                binding = {
                    "run_id": self.run_id,
                    "employee_sid": self.employee_sid,
                    "logon_id": logon_id,
                    "authority_id": self._authority_id,
                    "generation": secrets.token_urlsafe(32),
                    "policy_version": self.policy_version,
                }
                self._enrollment = (binding, min(
                    self._observations[logon_id], now + _SESSION_LIFETIME))
                self._bootstraps.clear()
                return {"ok": True}

            if action == "issue" and identity.sid == self.employee_sid:
                if (self._enrollment is None
                        or self._enrollment[0]["logon_id"] != identity.logon_id
                        or len(self._bootstraps) >= _MAX_BOOTSTRAPS):
                    return {"ok": False}
                token = secrets.token_urlsafe(32)
                self._bootstraps[token] = (
                    dict(self._enrollment[0]),
                    min(self._enrollment[1], now + _BOOTSTRAP_LIFETIME),
                )
                return {"ok": True, "bootstrap": token}

            if action == "exchange" and identity.sid == self.submit_sid:
                token = payload["bootstrap"]
                if not _token(token):
                    return {"ok": False}
                record = self._bootstraps.pop(token, None)
                if (record is None or self._enrollment is None
                        or record[0] != self._enrollment[0]):
                    return {"ok": False}
                return {"ok": True, "binding": dict(record[0])}

            if action == "validate" and identity.sid == self.submit_sid:
                binding = payload["binding"]
                if (not _binding(binding) or self._enrollment is None
                        or binding != self._enrollment[0]):
                    return {"ok": False}
                return {"ok": True, "expires_at": self._enrollment[1]}

            if action == "deactivate" and identity.sid == self.submit_sid:
                self._enrollment = None
                self._bootstraps.clear()
                self._observations.clear()
                return {"ok": True}

            return {"ok": False}


class ManagedSessions:
    """Coordinate application sessions, identity checks and revocation.

    The broker callback runs while the lock is held.  It must impose a bounded
    transport timeout.  The gate must cover the SQLite execution claim.
    """

    def __init__(self, broker_callback, expected_run, expected_employee_sid,
                 policy_version, *, clock=time.monotonic):
        if not callable(broker_callback) or not callable(clock):
            raise ValueError("broker and clock must be callable")
        if (not _identifier(expected_run) or not _sid(expected_employee_sid)
                or not _identifier(policy_version)):
            raise ValueError("invalid expected identity scope")
        self._broker = broker_callback
        self._expected_run = expected_run
        self._employee_sid = expected_employee_sid
        self._policy_version = policy_version
        self._clock = clock
        self._lock = threading.RLock()
        self._sessions = {}
        self._frozen = False

    def _purge(self, now):
        self._sessions = {
            cookie: record for cookie, record in self._sessions.items() if now < record[1]
        }

    def _call(self, payload):
        try:
            result = self._broker(payload)
        except Exception:
            return {"ok": False}
        if type(result) is not dict:
            return {"ok": False}
        return result

    def exchange(self, bootstrap: str) -> str | None:
        """Consume a one-time bootstrap and return a new opaque cookie."""
        if not _token(bootstrap):
            return None
        with self._lock:
            now = self._clock()
            self._purge(now)
            if self._frozen or len(self._sessions) >= _MAX_SESSIONS:
                return None
            response = self._call({"action": "exchange", "bootstrap": bootstrap})
            binding = response.get("binding")
            if (response.get("ok") is not True or not _binding(binding)
                    or binding["run_id"] != self._expected_run
                    or binding["employee_sid"] != self._employee_sid
                    or binding["policy_version"] != self._policy_version):
                return None
            cookie = secrets.token_urlsafe(32)
            self._sessions[cookie] = (dict(binding), now + _SESSION_LIFETIME)
            return cookie

    def _verified_deadline_locked(self, cookie: str) -> float | None:
        now = self._clock()
        self._purge(now)
        if self._frozen or not _token(cookie):
            return None
        record = self._sessions.get(cookie)
        if record is None:
            return None
        result = self._call({"action": "validate", "binding": dict(record[0])})
        deadline = result.get("expires_at")
        now = self._clock()
        if (result.get("ok") is not True or type(deadline) not in (int, float)
                or not math.isfinite(deadline) or now >= deadline or now >= record[1]):
            self._sessions.pop(cookie, None)
            return None
        return min(deadline, record[1])

    def _check_locked(self, cookie: str) -> bool:
        return self._verified_deadline_locked(cookie) is not None

    def check(self, cookie: str) -> bool:
        """Check the session and current authority state."""
        with self._lock:
            return self._check_locked(cookie)

    @contextmanager
    def gate(self, cookie: str):
        """Serialize session validation and the caller's claim with revocation."""
        with self._lock:
            yield self._check_locked(cookie)

    @contextmanager
    def claim_gate(self, cookie: str):
        """Hold the revocation lock and allow a deadline check after SQLite obtains its lock."""
        with self._lock:
            deadline = self._verified_deadline_locked(cookie)
            yield None if deadline is None else lambda: self._clock() < deadline

    def revoke(self) -> bool:
        """Clear sessions and bootstraps; freeze if the authority cannot confirm."""
        with self._lock:
            self._sessions.clear()
            result = self._call({"action": "deactivate"})
            if result.get("ok") is not True:
                self._frozen = True
                return False
            return True
