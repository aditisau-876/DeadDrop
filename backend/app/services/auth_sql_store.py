"""SQLAlchemy implementation of ``SessionStore`` (each mutation commits atomically)."""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.models.auth_session import AuthSession
from app.services.auth_sessions import SessionRecord

_FIELDS = (
    "id", "family_id", "user_id", "token_hash", "token_version", "created_at", "idle_expires_at",
    "absolute_expires_at", "rotated_at", "revoked_at", "revoked_reason", "replaced_by", "user_agent",
)


def _to_record(row: AuthSession) -> SessionRecord:
    return SessionRecord(**{f: getattr(row, f) for f in _FIELDS})


class SqlSessionStore:
    def __init__(self, db: Session) -> None:
        self.db = db

    def add(self, record: SessionRecord) -> None:
        self.db.add(AuthSession(**{f: getattr(record, f) for f in _FIELDS}))
        self.db.commit()

    def get_by_hash(self, token_hash: str) -> SessionRecord | None:
        row = self.db.scalar(select(AuthSession).where(AuthSession.token_hash == token_hash))
        return _to_record(row) if row else None

    def get_by_id(self, session_id: str) -> SessionRecord | None:
        row = self.db.get(AuthSession, session_id)
        return _to_record(row) if row else None

    def mark_rotated(self, session_id: str, replaced_by: str, now: datetime) -> bool:
        # Single conditional UPDATE: exactly one concurrent request can win.
        result = self.db.execute(
            update(AuthSession)
            .where(
                AuthSession.id == session_id,
                AuthSession.rotated_at.is_(None),
                AuthSession.revoked_at.is_(None),
            )
            .values(rotated_at=now, replaced_by=replaced_by)
        )
        self.db.commit()
        return result.rowcount == 1

    def revoke_family(self, family_id: str, reason: str, now: datetime) -> int:
        result = self.db.execute(
            update(AuthSession)
            .where(AuthSession.family_id == family_id, AuthSession.revoked_at.is_(None))
            .values(revoked_at=now, revoked_reason=reason)
        )
        self.db.commit()
        return int(result.rowcount or 0)

    def revoke_user(self, user_id: str, reason: str, now: datetime) -> int:
        result = self.db.execute(
            update(AuthSession)
            .where(AuthSession.user_id == user_id, AuthSession.revoked_at.is_(None))
            .values(revoked_at=now, revoked_reason=reason)
        )
        self.db.commit()
        return int(result.rowcount or 0)
