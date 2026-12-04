"""Password hashing (scrypt, self-describing parameters, transparent upgrade).

Format:  scrypt$<n>$<r>$<p>$<salt_b64url>$<hash_b64url>
Legacy:  scrypt$<salt_b64url>$<hash_b64url>   (n=2**14, r=8, p=1) - still verifies and is
         re-hashed on the next successful login (``needs_rehash``).

Parameters are bounded when *verifying* so a crafted stored value cannot be used to
exhaust memory.  If argon2-cffi is added later, Argon2id should replace scrypt here
behind the same three functions.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets

MIN_LENGTH = 12
MAX_LENGTH = 256
DEFAULT_N, DEFAULT_R, DEFAULT_P = 2**16, 8, 2
_MAX_N, _MAX_R, _MAX_P = 2**20, 16, 8
_MAXMEM = 512 * 1024 * 1024
_LEGACY = (2**14, 8, 1)


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _unb64(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _scrypt(password: str, salt: bytes, n: int, r: int, p: int, dklen: int) -> bytes:
    return hashlib.scrypt(
        password.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=dklen, maxmem=_MAXMEM
    )


def hash_password(password: str, *, n: int = DEFAULT_N, r: int = DEFAULT_R, p: int = DEFAULT_P) -> str:
    if len(password) < MIN_LENGTH:
        raise ValueError(f"Password must contain at least {MIN_LENGTH} characters.")
    if len(password) > MAX_LENGTH:
        raise ValueError(f"Password must contain at most {MAX_LENGTH} characters.")
    salt = secrets.token_bytes(16)
    derived = _scrypt(password, salt, n, r, p, 64)
    return f"scrypt${n}${r}${p}${_b64(salt)}${_b64(derived)}"


def _parse(encoded: str) -> tuple[int, int, int, bytes, bytes]:
    parts = encoded.split("$")
    if parts[0] != "scrypt":
        raise ValueError("unsupported scheme")
    if len(parts) == 6:
        n, r, p = int(parts[1]), int(parts[2]), int(parts[3])
        salt, expected = _unb64(parts[4]), _unb64(parts[5])
    elif len(parts) == 3:
        n, r, p = _LEGACY
        salt, expected = _unb64(parts[1]), _unb64(parts[2])
    else:
        raise ValueError("malformed hash")
    if not (2**10 <= n <= _MAX_N and n & (n - 1) == 0 and 1 <= r <= _MAX_R and 1 <= p <= _MAX_P):
        raise ValueError("parameters out of bounds")
    if not (8 <= len(salt) <= 64 and 16 <= len(expected) <= 128):
        raise ValueError("lengths out of bounds")
    return n, r, p, salt, expected


def verify_password(password: str, encoded: str) -> bool:
    try:
        n, r, p, salt, expected = _parse(encoded)
        if len(password) > MAX_LENGTH:
            return False
        actual = _scrypt(password, salt, n, r, p, len(expected))
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False


def needs_rehash(encoded: str, *, n: int = DEFAULT_N, r: int = DEFAULT_R, p: int = DEFAULT_P) -> bool:
    try:
        cn, cr, cp, _, _ = _parse(encoded)
    except ValueError:
        return True
    return (cn, cr, cp) != (n, r, p)


_DUMMY: str | None = None


def verify_dummy(password: str) -> None:
    """Spend the same work as a real verification (unknown user / locked account)."""
    global _DUMMY
    if _DUMMY is None:
        _DUMMY = hash_password("dummy-password-for-timing-equalisation")
    verify_password(password, _DUMMY)
