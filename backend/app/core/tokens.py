"""Access tokens with PyJWT.

* The algorithm comes from configuration, never from the token header.
* Header ``typ`` must be ``at+jwt`` (RFC 9068) and ``kid`` must name a configured key.
* ``iss``, ``aud``, ``exp``, ``nbf``, ``iat``, ``sub``, ``jti``, ``sid`` and ``tv`` are all
  required; ``role`` and other privileges are deliberately NOT carried (they are read
  from the database on every request).
* HS256 (shared secret) and EdDSA (Ed25519, public verification keys, ``kid`` rotation)
  are supported; ``none`` and everything else is refused.
"""
from __future__ import annotations

import json
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Mapping

import jwt
from cryptography.hazmat.primitives import serialization

ALGORITHMS = ("HS256", "EdDSA")
REQUIRED_CLAIMS = ["exp", "nbf", "iat", "iss", "aud", "sub", "jti", "sid", "tv"]
TOKEN_TYPE = "at+jwt"
MIN_HS256_KEY_BYTES = 32


class TokenError(Exception):
    """Any reason an access token cannot be trusted. Details are never shown to clients."""


@dataclass(frozen=True)
class TokenConfig:
    algorithm: str
    key_id: str
    issuer: str
    audience: str
    access_ttl_seconds: int
    leeway_seconds: int = 30
    signing_key: Any = None  # bytes (HS256) or PEM (EdDSA private key)
    verification_keys: Mapping[str, Any] = field(default_factory=dict)  # kid -> key


def build_config(
    *,
    algorithm: str,
    key_id: str,
    issuer: str,
    audience: str,
    access_ttl_seconds: int,
    leeway_seconds: int = 30,
    secret: str = "",
    private_key_pem: str = "",
    extra_public_keys_json: str = "",
) -> TokenConfig:
    if algorithm not in ALGORITHMS:
        raise ValueError(f"JWT algorithm must be one of {ALGORITHMS}.")
    if access_ttl_seconds <= 0 or access_ttl_seconds > 3600:
        raise ValueError("Access tokens must live between 1 second and 1 hour.")
    verification: dict[str, Any] = {}
    if algorithm == "HS256":
        key = secret.encode("utf-8")
        if len(key) < MIN_HS256_KEY_BYTES:
            raise ValueError("HS256 secret must be at least 32 bytes.")
        signing: Any = key
        verification[key_id] = key
    else:
        if not private_key_pem:
            raise ValueError("EdDSA requires JWT_PRIVATE_KEY_PEM.")
        pem = private_key_pem.replace("\\n", "\n").encode("utf-8")
        private = serialization.load_pem_private_key(pem, password=None)
        public_pem = private.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        signing = pem
        verification[key_id] = public_pem
        if extra_public_keys_json:
            for kid, value in json.loads(extra_public_keys_json).items():
                verification[str(kid)] = str(value).replace("\\n", "\n").encode("utf-8")
    return TokenConfig(
        algorithm=algorithm,
        key_id=key_id,
        issuer=issuer,
        audience=audience,
        access_ttl_seconds=access_ttl_seconds,
        leeway_seconds=leeway_seconds,
        signing_key=signing,
        verification_keys=verification,
    )


def create_access_token(
    cfg: TokenConfig,
    *,
    subject: str,
    session_id: str,
    token_version: int,
    now: int | None = None,
) -> str:
    issued = int(time.time()) if now is None else now
    claims = {
        "iss": cfg.issuer,
        "aud": cfg.audience,
        "sub": subject,
        "iat": issued,
        "nbf": issued,
        "exp": issued + cfg.access_ttl_seconds,
        "jti": uuid.uuid4().hex,
        "sid": session_id,
        "tv": token_version,
    }
    return jwt.encode(
        claims,
        cfg.signing_key,
        algorithm=cfg.algorithm,
        headers={"typ": TOKEN_TYPE, "kid": cfg.key_id},
    )


def decode_access_token(cfg: TokenConfig, token: str) -> dict[str, Any]:
    try:
        header = jwt.get_unverified_header(token)
        if header.get("typ") != TOKEN_TYPE or header.get("alg") != cfg.algorithm:
            raise TokenError("unexpected header")
        key = cfg.verification_keys.get(header.get("kid"))
        if key is None:
            raise TokenError("unknown key id")
        claims = jwt.decode(
            token,
            key,
            algorithms=[cfg.algorithm],
            audience=cfg.audience,
            issuer=cfg.issuer,
            leeway=cfg.leeway_seconds,
            options={"require": REQUIRED_CLAIMS},
        )
    except TokenError:
        raise
    except Exception as exc:  # PyJWT errors, malformed input, bad key material
        raise TokenError("invalid token") from exc
    sub, sid, tv = claims.get("sub"), claims.get("sid"), claims.get("tv")
    if not isinstance(sub, str) or not sub or not isinstance(sid, str) or not sid:
        raise TokenError("invalid subject or session")
    if isinstance(tv, bool) or not isinstance(tv, int) or tv < 0:
        raise TokenError("invalid token version")
    return claims
