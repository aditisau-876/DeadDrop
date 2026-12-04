from __future__ import annotations
import functools, hashlib, hmac, secrets
from datetime import timedelta
from typing import Any
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session
from app.core import passwords as _passwords
from app.core import tokens as _tokens
from app.core.config import settings
from app.db.database import get_db
from app.models.user import User
from app.services.auth_sessions import SessionService
from app.services.auth_sql_store import SqlSessionStore

bearer_scheme = HTTPBearer(auto_error=False)
ROLES = {"admin", "owner", "trustee"}

def hash_password(password: str) -> str:
    return _passwords.hash_password(password)


def verify_password(password: str, encoded: str) -> bool:
    return _passwords.verify_password(password, encoded)


@functools.lru_cache(maxsize=1)
def token_config() -> _tokens.TokenConfig:
    return _tokens.build_config(
        algorithm=settings.jwt_algorithm,
        key_id=settings.jwt_key_id,
        issuer=settings.jwt_issuer,
        audience=settings.jwt_audience,
        access_ttl_seconds=settings.access_token_expire_minutes * 60,
        leeway_seconds=settings.jwt_leeway_seconds,
        secret=settings.jwt_secret_key,
        private_key_pem=settings.jwt_private_key_pem,
        extra_public_keys_json=settings.jwt_extra_public_keys_json,
    )


def session_service(db: Session) -> SessionService:
    return SessionService(
        SqlSessionStore(db),
        idle_ttl=timedelta(days=settings.refresh_token_idle_days),
        absolute_ttl=timedelta(days=settings.refresh_token_absolute_days),
        reuse_grace=timedelta(seconds=settings.refresh_reuse_grace_seconds),
    )


def create_access_token(user: User, session_id: str) -> str:
    return _tokens.create_access_token(
        token_config(), subject=user.id, session_id=session_id, token_version=user.token_version
    )


def decode_access_token(token: str) -> dict[str, Any]:
    try:
        return _tokens.decode_access_token(token_config(), token)
    except _tokens.TokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired access token.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc


def _unauthorized(detail: str = "Invalid or expired access token.") -> HTTPException:
    return HTTPException(status_code=401, detail=detail, headers={"WWW-Authenticate": "Bearer"})


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    if credentials is None:
        raise _unauthorized("Authentication required.")
    claims = decode_access_token(credentials.credentials)
    user = db.get(User, claims["sub"])
    # Role and permissions always come from the database, never from the token; the token
    # version and session id make logout, password change and deactivation take effect at once.
    if user is None or not user.is_active or user.token_version != claims["tv"]:
        raise _unauthorized()
    if not session_service(db).is_session_active(claims["sid"], user.id):
        raise _unauthorized()
    return user


def require_roles(*roles: str):
    def dependency(user: User = Depends(get_current_user)) -> User:
        if user.role not in roles:
            raise HTTPException(status_code=403, detail="You do not have permission to perform this action.")
        return user
    return dependency

def ensure_owner_or_admin(user: User, owner_user_id: str | None) -> None:
    # Unowned legacy records are deliberately admin-only until explicitly assigned.
    if user.role != "admin" and (owner_user_id is None or owner_user_id != user.id):
        raise HTTPException(status_code=404, detail="Resource not found.")

def generate_random_bytes(length: int) -> bytes:
    if length <= 0: raise ValueError("Length must be greater than zero.")
    return secrets.token_bytes(length)

def generate_nonce(length: int = 32) -> str:
    if length <= 0: raise ValueError("Length must be greater than zero.")
    return secrets.token_hex(length)

def sha256_hex(data: bytes) -> str: return hashlib.sha256(data).hexdigest()
def sha256_bytes(data: bytes) -> bytes: return hashlib.sha256(data).digest()
def secure_compare(left: str, right: str) -> bool: return hmac.compare_digest(left, right)
def generate_identifier() -> str: return secrets.token_urlsafe(24)
