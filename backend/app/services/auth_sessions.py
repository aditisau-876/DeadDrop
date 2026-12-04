"""Refresh-token sessions: rotation, reuse detection and family revocation.

Refresh tokens are opaque 384-bit random strings (not JWTs).  Only their SHA-256 is
stored.  Every refresh rotates the token inside a *family*; presenting an already
rotated token (outside a short race window) revokes the whole family, so a stolen
token that is replayed after the legitimate client has refreshed ends the session.

The service is storage-agnostic (``SessionStore``) so the security-critical logic is
tested without a database; ``auth_sql_store.SqlSessionStore`` is the production store.
"""
from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from typing import Callable, Protocol


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)  # naive UTC, matching DateTime columns


def hash_refresh_token(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


@dataclass
class SessionRecord:
    id: str
    family_id: str
    user_id: str
    token_hash: str
    token_version: int
    created_at: datetime
    idle_expires_at: datetime
    absolute_expires_at: datetime
    rotated_at: datetime | None = None
    revoked_at: datetime | None = None
    revoked_reason: str | None = None
    replaced_by: str | None = None
    user_agent: str | None = None


class SessionStore(Protocol):
    def add(self, record: SessionRecord) -> None: ...
    def get_by_hash(self, token_hash: str) -> SessionRecord | None: ...
    def get_by_id(self, session_id: str) -> SessionRecord | None: ...
    def mark_rotated(self, session_id: str, replaced_by: str, now: datetime) -> bool:
        """Atomic compare-and-set: succeed only if the row is neither rotated nor revoked."""
    def revoke_family(self, family_id: str, reason: str, now: datetime) -> int: ...
    def revoke_user(self, user_id: str, reason: str, now: datetime) -> int: ...


class InMemorySessionStore:
    def __init__(self) -> None:
        self.by_id: dict[str, SessionRecord] = {}

    def add(self, record: SessionRecord) -> None:
        self.by_id[record.id] = replace(record)

    def get_by_hash(self, token_hash: str) -> SessionRecord | None:
        for rec in self.by_id.values():
            if rec.token_hash == token_hash:
                return replace(rec)
        return None

    def get_by_id(self, session_id: str) -> SessionRecord | None:
        rec = self.by_id.get(session_id)
        return replace(rec) if rec else None

    def mark_rotated(self, session_id: str, replaced_by: str, now: datetime) -> bool:
        rec = self.by_id.get(session_id)
        if rec is None or rec.rotated_at is not None or rec.revoked_at is not None:
            return False
        rec.rotated_at, rec.replaced_by = now, replaced_by
        return True

    def revoke_family(self, family_id: str, reason: str, now: datetime) -> int:
        n = 0
        for rec in self.by_id.values():
            if rec.family_id == family_id and rec.revoked_at is None:
                rec.revoked_at, rec.revoked_reason = now, reason
                n += 1
        return n

    def revoke_user(self, user_id: str, reason: str, now: datetime) -> int:
        n = 0
        for rec in self.by_id.values():
            if rec.user_id == user_id and rec.revoked_at is None:
                rec.revoked_at, rec.revoked_reason = now, reason
                n += 1
        return n


class RefreshError(Exception):
    """``code``: invalid | expired | revoked | reuse | race | user_unavailable."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass
class IssuedSession:
    token: str  # opaque refresh token, shown to the client exactly once
    record: SessionRecord


# (is_active, token_version) for a user id, or None if unknown
UserLookup = Callable[[str], "tuple[bool, int] | None"]


class SessionService:
    def __init__(
        self,
        store: SessionStore,
        *,
        idle_ttl: timedelta,
        absolute_ttl: timedelta,
        reuse_grace: timedelta,
        clock: Callable[[], datetime] = utcnow,
    ) -> None:
        self.store = store
        self.idle_ttl, self.absolute_ttl, self.reuse_grace = idle_ttl, absolute_ttl, reuse_grace
        self.clock = clock

    def _new(self, *, user_id: str, family_id: str, token_version: int, absolute: datetime,
             now: datetime, user_agent: str | None) -> IssuedSession:
        raw = secrets.token_urlsafe(48)
        rec = SessionRecord(
            id=secrets.token_urlsafe(16),
            family_id=family_id,
            user_id=user_id,
            token_hash=hash_refresh_token(raw),
            token_version=token_version,
            created_at=now,
            idle_expires_at=min(now + self.idle_ttl, absolute),
            absolute_expires_at=absolute,
            user_agent=(user_agent or "")[:200] or None,
        )
        self.store.add(rec)
        return IssuedSession(raw, rec)

    def start(self, user_id: str, token_version: int, user_agent: str | None = None) -> IssuedSession:
        now = self.clock()
        return self._new(
            user_id=user_id, family_id=secrets.token_urlsafe(16), token_version=token_version,
            absolute=now + self.absolute_ttl, now=now, user_agent=user_agent,
        )

    def rotate(self, raw_token: str, lookup: UserLookup, user_agent: str | None = None) -> IssuedSession:
        now = self.clock()
        rec = self.store.get_by_hash(hash_refresh_token(raw_token or ""))
        if rec is None:
            raise RefreshError("invalid")
        if rec.revoked_at is not None:
            raise RefreshError("revoked")
        if rec.rotated_at is not None:
            return self._handle_replay(rec, now)
        if now >= rec.idle_expires_at or now >= rec.absolute_expires_at:
            raise RefreshError("expired")
        user = lookup(rec.user_id)
        if user is None or not user[0]:
            self.store.revoke_family(rec.family_id, "user_unavailable", now)
            raise RefreshError("user_unavailable")
        if user[1] != rec.token_version:
            self.store.revoke_family(rec.family_id, "token_version_changed", now)
            raise RefreshError("revoked")
        issued = self._new(
            user_id=rec.user_id, family_id=rec.family_id, token_version=rec.token_version,
            absolute=rec.absolute_expires_at, now=now, user_agent=user_agent,
        )
        if not self.store.mark_rotated(rec.id, issued.record.id, now):
            # Lost a race with a concurrent refresh of the same token.
            self.store.revoke_family(rec.family_id, "rotation_conflict", now)
            raise RefreshError("reuse")
        return issued

    def _handle_replay(self, rec: SessionRecord, now: datetime) -> IssuedSession:
        assert rec.rotated_at is not None
        if now - rec.rotated_at <= self.reuse_grace:
            raise RefreshError("race")  # benign double submit (e.g. two tabs); nothing issued
        self.store.revoke_family(rec.family_id, "reuse_detected", now)
        raise RefreshError("reuse")

    def is_session_active(self, session_id: str, user_id: str | None = None) -> bool:
        rec = self.store.get_by_id(session_id)
        now = self.clock()
        return bool(
            rec
            and rec.revoked_at is None
            and now < rec.absolute_expires_at
            and (user_id is None or rec.user_id == user_id)
        )

    def end(self, raw_token: str) -> bool:
        now = self.clock()
        rec = self.store.get_by_hash(hash_refresh_token(raw_token or ""))
        if rec is None:
            return False
        self.store.revoke_family(rec.family_id, "logout", now)
        return True

    def end_all(self, user_id: str, reason: str = "logout_all") -> int:
        return self.store.revoke_user(user_id, reason, self.clock())
