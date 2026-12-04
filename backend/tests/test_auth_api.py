"""HTTP-level authentication tests: cookies, rotation, CSRF, lockout, revocation.

These run against an in-memory SQLite database (``get_db`` is overridden) and need the
full backend dependency set (FastAPI, SQLAlchemy, pydantic-settings).  The pure token,
password and session logic is covered separately in test_auth_tokens.py and
test_auth_sessions.py, which need no database.
"""
import os
import time
from datetime import timedelta

os.environ.setdefault("JWT_SECRET_KEY", "t" * 64)

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core import passwords
from app.core.config import settings
from app.db.database import Base, get_db
from app.main import app
from app.models import *  # noqa: F401,F403  (register every table)
from app.models.user import User
from app.services.auth_sessions import utcnow

ORIGIN = settings.cors_origin_list[0]
CSRF = {"Origin": ORIGIN, "X-DeadDrop-CSRF": "1"}
PASSWORD = "Correct-Horse-Battery-2026!"


@pytest.fixture()
def env():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, autoflush=False, autocommit=False)

    def override():
        db = Session()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override
    client = TestClient(app, base_url="http://testserver")
    yield client, Session
    app.dependency_overrides.pop(get_db, None)


def register(client, email="owner@example.org"):
    r = client.post("/api/auth/register", json={"email": email, "password": PASSWORD, "full_name": "Owner"})
    assert r.status_code == 201, r.text
    return r


def bearer(response):
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def test_register_sets_strict_httponly_scoped_cookie_and_never_returns_refresh_token(env):
    client, _ = env
    r = register(client)
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie and "path=/api/auth" in cookie
    assert settings.refresh_cookie_name in cookie
    body = r.json()
    assert set(body) >= {"access_token", "expires_in", "user"}
    assert "refresh" not in str(body).lower()
    assert body["expires_in"] == settings.access_token_expire_minutes * 60


def test_access_token_has_no_role_and_me_reads_role_from_database(env):
    import jwt as pyjwt

    client, Session = env
    r = register(client)
    claims = pyjwt.decode(r.json()["access_token"], options={"verify_signature": False})
    assert "role" not in claims and claims["iss"] == settings.jwt_issuer and claims["aud"] == settings.jwt_audience
    assert client.get("/api/auth/me", headers=bearer(r)).json()["role"] == "owner"
    with Session() as db:  # privilege change is effective immediately, no stale role in the token
        db.query(User).update({"role": "trustee"})
        db.commit()
    assert client.get("/api/auth/me", headers=bearer(r)).json()["role"] == "trustee"


def test_login_errors_are_identical_for_unknown_wrong_and_locked_accounts(env):
    client, Session = env
    register(client)
    bad_unknown = client.post("/api/auth/login", json={"email": "nobody@example.org", "password": PASSWORD})
    bad_wrong = client.post("/api/auth/login", json={"email": "owner@example.org", "password": "wrong-password-1"})
    assert bad_unknown.status_code == bad_wrong.status_code == 401
    assert bad_unknown.json() == bad_wrong.json()
    for _ in range(settings.login_max_failures):
        client.post("/api/auth/login", json={"email": "owner@example.org", "password": "wrong-password-1"})
    locked = client.post("/api/auth/login", json={"email": "owner@example.org", "password": PASSWORD})
    assert locked.status_code == 401 and locked.json() == bad_wrong.json()  # correct password, still refused
    with Session() as db:  # lock expires
        db.query(User).update({"locked_until": utcnow() - timedelta(seconds=1)})
        db.commit()
    assert client.post("/api/auth/login", json={"email": "owner@example.org", "password": PASSWORD}).status_code == 200


def test_old_password_hash_is_upgraded_on_login(env):
    client, Session = env
    register(client)
    import base64, hashlib

    salt = b"0123456789abcdef"
    legacy = "scrypt$%s$%s" % tuple(
        base64.urlsafe_b64encode(x).rstrip(b"=").decode()
        for x in (salt, hashlib.scrypt(PASSWORD.encode(), salt=salt, n=2**14, r=8, p=1, dklen=64))
    )
    with Session() as db:
        db.query(User).update({"password_hash": legacy})
        db.commit()
    assert client.post("/api/auth/login", json={"email": "owner@example.org", "password": PASSWORD}).status_code == 200
    with Session() as db:
        assert not passwords.needs_rehash(db.query(User).one().password_hash)


def test_refresh_requires_origin_and_csrf_header(env):
    client, _ = env
    register(client)
    assert client.post("/api/auth/refresh").status_code == 403
    assert client.post("/api/auth/refresh", headers={"Origin": ORIGIN}).status_code == 403
    assert client.post("/api/auth/refresh", headers={"Origin": "https://evil.example", "X-DeadDrop-CSRF": "1"}).status_code == 403
    assert client.post("/api/auth/refresh", headers=CSRF).status_code == 200


def test_refresh_rotates_cookie_and_replay_revokes_the_family(env, monkeypatch):
    client, _ = env
    register(client)
    stolen = client.cookies.get(settings.refresh_cookie_name, path="/api/auth")
    monkeypatch.setattr(settings, "refresh_reuse_grace_seconds", 0)
    ok = client.post("/api/auth/refresh", headers=CSRF)
    assert ok.status_code == 200
    legit_cookie = client.cookies.get(settings.refresh_cookie_name, path="/api/auth")
    assert legit_cookie != stolen
    time.sleep(0.05)
    client.cookies.set(settings.refresh_cookie_name, stolen, path="/api/auth")  # attacker replays the old token
    assert client.post("/api/auth/refresh", headers=CSRF).status_code == 401
    client.cookies.set(settings.refresh_cookie_name, legit_cookie, path="/api/auth")  # victim is logged out too
    assert client.post("/api/auth/refresh", headers=CSRF).status_code == 401
    assert client.get("/api/auth/me", headers=bearer(ok)).status_code == 401  # access token tied to the family


def test_double_submit_inside_grace_window_is_a_retryable_409_not_a_revocation(env):
    client, _ = env
    register(client)
    first = client.cookies.get(settings.refresh_cookie_name, path="/api/auth")
    assert client.post("/api/auth/refresh", headers=CSRF).status_code == 200
    newest = client.cookies.get(settings.refresh_cookie_name, path="/api/auth")
    client.cookies.set(settings.refresh_cookie_name, first, path="/api/auth")
    assert client.post("/api/auth/refresh", headers=CSRF).status_code == 409
    client.cookies.set(settings.refresh_cookie_name, newest, path="/api/auth")
    assert client.post("/api/auth/refresh", headers=CSRF).status_code == 200


def test_logout_kills_session_and_access_token_immediately(env):
    client, _ = env
    r = register(client)
    assert client.get("/api/auth/me", headers=bearer(r)).status_code == 200
    assert client.post("/api/auth/logout").status_code == 403  # CSRF protected
    assert client.post("/api/auth/logout", headers=CSRF).status_code == 200
    assert client.get("/api/auth/me", headers=bearer(r)).status_code == 401
    assert client.post("/api/auth/refresh", headers=CSRF).status_code == 401


def test_logout_all_and_change_password_revoke_other_sessions(env):
    client, _ = env
    first = register(client)
    second = client.post("/api/auth/login", json={"email": "owner@example.org", "password": PASSWORD})
    assert client.post("/api/auth/logout-all", headers=bearer(second)).status_code == 200
    assert client.get("/api/auth/me", headers=bearer(first)).status_code == 401
    assert client.get("/api/auth/me", headers=bearer(second)).status_code == 401
    third = client.post("/api/auth/login", json={"email": "owner@example.org", "password": PASSWORD})
    changed = client.post(
        "/api/auth/change-password", headers=bearer(third),
        json={"current_password": PASSWORD, "new_password": "Another-Strong-Passphrase-77"},
    )
    assert changed.status_code == 200
    assert client.get("/api/auth/me", headers=bearer(third)).status_code == 401      # old token dead
    assert client.get("/api/auth/me", headers=bearer(changed)).status_code == 200    # new session works
    assert client.post("/api/auth/login", json={"email": "owner@example.org", "password": PASSWORD}).status_code == 401
    wrong = client.post("/api/auth/change-password", headers=bearer(changed),
                        json={"current_password": "nope-nope-nope-1", "new_password": "Yet-Another-Passphrase-88"})
    assert wrong.status_code == 403


def test_deactivation_takes_effect_immediately(env):
    client, Session = env
    r = register(client)
    with Session() as db:
        user = db.query(User).one()
        user.is_active = False
        db.commit()
    assert client.get("/api/auth/me", headers=bearer(r)).status_code == 401
    assert client.post("/api/auth/refresh", headers=CSRF).status_code == 401


def test_tampered_and_foreign_tokens_are_rejected(env):
    client, _ = env
    r = register(client)
    token = r.json()["access_token"]
    for bad in [token[:-3] + "abc", "garbage", token.split(".")[0] + ".e30." + token.split(".")[2]]:
        assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {bad}"}).status_code == 401
    assert client.get("/api/auth/me").status_code == 401


def test_cors_only_allows_configured_origins_with_credentials(env):
    client, _ = env
    ok = client.options("/api/auth/refresh", headers={
        "Origin": ORIGIN, "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": "x-deaddrop-csrf",
    })
    assert ok.headers.get("access-control-allow-origin") == ORIGIN
    assert ok.headers.get("access-control-allow-credentials") == "true"
    bad = client.options("/api/auth/refresh", headers={
        "Origin": "https://evil.example", "Access-Control-Request-Method": "POST",
    })
    assert "access-control-allow-origin" not in bad.headers


def test_security_headers_present_and_auth_responses_not_cached(env):
    client, _ = env
    r = register(client)
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["cache-control"] == "no-store"
