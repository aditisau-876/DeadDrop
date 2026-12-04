"""Refresh-token rotation, reuse detection and revocation (in-memory store, no database)."""
from datetime import datetime, timedelta

import pytest

from app.services.auth_sessions import (
    InMemorySessionStore,
    RefreshError,
    SessionService,
    hash_refresh_token,
)

T0 = datetime(2026, 12, 1, 12, 0, 0)


class Clock:
    def __init__(self):
        self.now = T0

    def __call__(self):
        return self.now

    def advance(self, **kw):
        self.now += timedelta(**kw)


def make(**over):
    clock = Clock()
    store = over.pop("store", None) or InMemorySessionStore()
    svc = SessionService(
        store,
        idle_ttl=over.pop("idle", timedelta(days=7)),
        absolute_ttl=over.pop("absolute", timedelta(days=30)),
        reuse_grace=over.pop("grace", timedelta(seconds=5)),
        clock=clock,
    )
    return svc, store, clock


def users(active=True, tv=0, known=True):
    return lambda uid: ((active, tv) if known else None)


def code(fn):
    with pytest.raises(RefreshError) as info:
        fn()
    return info.value.code


def test_start_stores_only_a_hash():
    svc, store, _ = make()
    issued = svc.start("u1", 0, "UA/1.0")
    assert len(issued.token) >= 60
    assert issued.record.token_hash == hash_refresh_token(issued.token)
    assert issued.token not in repr(store.by_id.values())
    assert issued.record.user_agent == "UA/1.0"


def test_rotation_keeps_family_and_absolute_lifetime_and_marks_old():
    svc, store, clock = make()
    first = svc.start("u1", 0)
    clock.advance(hours=1)
    second = svc.rotate(first.token, users())
    assert second.token != first.token
    assert second.record.family_id == first.record.family_id
    assert second.record.absolute_expires_at == first.record.absolute_expires_at
    old = store.get_by_id(first.record.id)
    assert old.rotated_at == clock.now and old.replaced_by == second.record.id
    third = svc.rotate(second.token, users())
    assert third.record.family_id == first.record.family_id


def test_replay_after_grace_revokes_the_whole_family():
    svc, store, clock = make()
    stolen = svc.start("u1", 0)
    legit = svc.rotate(stolen.token, users())          # victim refreshes normally
    clock.advance(seconds=60)
    assert code(lambda: svc.rotate(stolen.token, users())) == "reuse"   # attacker replays the old token
    assert code(lambda: svc.rotate(legit.token, users())) == "revoked"  # ...and the victim's newest token is dead too
    assert not svc.is_session_active(legit.record.id)
    assert {r.revoked_reason for r in store.by_id.values()} == {"reuse_detected"}


def test_replay_within_grace_is_a_benign_race_and_issues_nothing():
    svc, store, clock = make()
    first = svc.start("u1", 0)
    second = svc.rotate(first.token, users())
    clock.advance(seconds=2)
    count = len(store.by_id)
    assert code(lambda: svc.rotate(first.token, users())) == "race"
    assert len(store.by_id) == count                    # nothing issued for the raced request
    assert svc.is_session_active(second.record.id)       # family untouched
    svc.rotate(second.token, users())                    # legitimate chain continues


def test_expiry_idle_and_absolute():
    svc, _, clock = make(idle=timedelta(days=1), absolute=timedelta(days=3))
    issued = svc.start("u1", 0)
    clock.advance(days=1, seconds=1)
    assert code(lambda: svc.rotate(issued.token, users())) == "expired"
    svc, _, clock = make(idle=timedelta(days=2), absolute=timedelta(days=3))
    tok = svc.start("u1", 0)
    for _ in range(2):                                    # keep refreshing inside the idle window
        clock.advance(days=1)
        tok = svc.rotate(tok.token, users())
    assert tok.record.idle_expires_at == tok.record.absolute_expires_at  # idle capped by absolute
    clock.advance(days=1, seconds=1)
    assert code(lambda: svc.rotate(tok.token, users())) == "expired"     # absolute lifetime reached


def test_unknown_or_empty_tokens():
    svc, _, _ = make()
    for junk in ["", "nope", "A" * 100, None]:
        assert code(lambda j=junk: svc.rotate(j, users())) == "invalid"


def test_deactivated_user_revokes_family():
    svc, store, _ = make()
    issued = svc.start("u1", 0)
    assert code(lambda: svc.rotate(issued.token, users(active=False))) == "user_unavailable"
    assert code(lambda: svc.rotate(issued.token, users())) == "revoked"
    assert code(lambda: svc.rotate(issued.token, users(known=False))) == "revoked"


def test_token_version_change_revokes_family():
    svc, _, _ = make()
    issued = svc.start("u1", 3)
    assert code(lambda: svc.rotate(issued.token, users(tv=4))) == "revoked"
    assert not svc.is_session_active(issued.record.id)


def test_logout_revokes_family_and_access_session():
    svc, _, _ = make()
    a = svc.start("u1", 0)
    b = svc.rotate(a.token, users())
    assert svc.is_session_active(b.record.id)
    assert svc.end(b.token) is True
    assert not svc.is_session_active(b.record.id) and not svc.is_session_active(a.record.id)
    assert code(lambda: svc.rotate(b.token, users())) == "revoked"
    assert svc.end("unknown-token") is False


def test_end_all_revokes_every_session_of_one_user_only():
    svc, _, _ = make()
    mine1, mine2, other = svc.start("u1", 0), svc.start("u1", 0), svc.start("u2", 0)
    assert svc.end_all("u1") == 2
    assert not svc.is_session_active(mine1.record.id) and not svc.is_session_active(mine2.record.id)
    assert svc.is_session_active(other.record.id)
    svc.rotate(other.token, users())


def test_concurrent_rotation_conflict_revokes_family():
    class RacyStore(InMemorySessionStore):
        def mark_rotated(self, *a, **k):  # a concurrent request won the compare-and-set
            return False

    svc, store, _ = make(store=RacyStore())
    issued = svc.start("u1", 0)
    assert code(lambda: svc.rotate(issued.token, users())) == "reuse"
    assert all(r.revoked_at is not None for r in store.by_id.values())


def test_is_session_active_respects_absolute_expiry_and_unknown_ids():
    svc, _, clock = make(absolute=timedelta(days=1))
    issued = svc.start("u1", 0)
    assert svc.is_session_active(issued.record.id)
    clock.advance(days=1, seconds=1)
    assert not svc.is_session_active(issued.record.id)
    assert not svc.is_session_active("missing")
