"""Integration of app.core.security with the PyJWT token layer (see test_auth_tokens.py for depth)."""
import os

os.environ.setdefault("JWT_SECRET_KEY", "t" * 64)

import pytest
from fastapi import HTTPException

from app.core.security import (
    create_access_token, decode_access_token, hash_password, verify_password,
)
from app.models.user import User


def make_user() -> User:
    return User(
        id="test-user-id", email="owner@example.com", password_hash="unused",
        full_name="Test Owner", role="owner", is_active=True, token_version=3,
    )


def test_scrypt_password_hashing():
    password = "Correct-Horse-Battery-2026!"
    encoded = hash_password(password)
    assert encoded.startswith("scrypt$")
    assert verify_password(password, encoded)
    assert not verify_password("not-the-password", encoded)


def test_access_token_binds_subject_session_and_token_version_but_not_role():
    claims = decode_access_token(create_access_token(make_user(), "session-1"))
    assert claims["sub"] == "test-user-id" and claims["sid"] == "session-1" and claims["tv"] == 3
    assert "role" not in claims


def test_tampered_access_token_is_rejected_with_401():
    token = create_access_token(make_user(), "session-1")
    parts = token.split(".")
    parts[1] = parts[1][:-1] + ("A" if parts[1][-1] != "A" else "B")
    with pytest.raises(HTTPException) as info:
        decode_access_token(".".join(parts))
    assert info.value.status_code == 401
