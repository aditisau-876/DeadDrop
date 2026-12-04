"""PyJWT access tokens, password hashing, CSRF check (pure modules, no database)."""
import json
import time
import warnings

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.core import passwords as P
from app.core import tokens as T
from app.core.csrf import CsrfError, check_csrf

SECRET = "s" * 48


def hs_cfg(**over):
    kw = dict(algorithm="HS256", key_id="k1", issuer="deaddrop-api", audience="deaddrop-console",
              access_ttl_seconds=600, secret=SECRET)
    kw.update(over)
    return T.build_config(**kw)


def ed_pem():
    key = Ed25519PrivateKey.generate()
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption()).decode()


def mint(cfg, **over):
    kw = dict(subject="user-1", session_id="sess-1", token_version=0)
    kw.update(over)
    return T.create_access_token(cfg, **kw)


def forge(claims, key=SECRET, alg="HS256", headers=None):
    return jwt.encode(claims, key, algorithm=alg, headers=headers or {"typ": "at+jwt", "kid": "k1"})


def good_claims(**over):
    now = int(time.time())
    base = {"iss": "deaddrop-api", "aud": "deaddrop-console", "sub": "user-1", "iat": now, "nbf": now,
            "exp": now + 600, "jti": "j", "sid": "s", "tv": 0}
    base.update(over)
    return base


# ---------------------------------------------------------------- tokens
def test_roundtrip_has_required_claims_and_no_role():
    claims = T.decode_access_token(hs_cfg(), mint(hs_cfg()))
    assert claims["sub"] == "user-1" and claims["sid"] == "sess-1" and claims["tv"] == 0
    assert claims["iss"] == "deaddrop-api" and claims["aud"] == "deaddrop-console"
    assert "role" not in claims and "email" not in claims
    assert claims["exp"] - claims["iat"] == 600


def test_header_type_and_kid():
    header = jwt.get_unverified_header(mint(hs_cfg()))
    assert header["typ"] == "at+jwt" and header["kid"] == "k1" and header["alg"] == "HS256"


def test_tampered_token_rejected():
    parts = mint(hs_cfg()).split(".")
    parts[1] = parts[1][:-2] + ("AA" if not parts[1].endswith("AA") else "BB")
    with pytest.raises(T.TokenError):
        T.decode_access_token(hs_cfg(), ".".join(parts))


def test_alg_none_and_wrong_secret_rejected():
    cfg = hs_cfg()
    unsigned = jwt.encode(good_claims(), None, algorithm="none", headers={"typ": "at+jwt", "kid": "k1"})
    with pytest.raises(T.TokenError):
        T.decode_access_token(cfg, unsigned)
    with pytest.raises(T.TokenError):
        T.decode_access_token(cfg, forge(good_claims(), key="x" * 48))


def _hs256_by_hand(claims, key: bytes, headers):
    """Build an HS256 token manually (PyJWT refuses PEM keys as HMAC secrets, attackers do not)."""
    import base64, hashlib, hmac

    enc = lambda obj: base64.urlsafe_b64encode(json.dumps(obj, separators=(",", ":")).encode()).rstrip(b"=")
    signing_input = enc({**headers, "alg": "HS256"}) + b"." + enc(claims)
    sig = base64.urlsafe_b64encode(hmac.new(key, signing_input, hashlib.sha256).digest()).rstrip(b"=")
    return (signing_input + b"." + sig).decode()


def test_algorithm_confusion_rejected():
    # server expects HS256; attacker presents an EdDSA token
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    token = jwt.encode(good_claims(), pem, algorithm="EdDSA", headers={"typ": "at+jwt", "kid": "k1"})
    with pytest.raises(T.TokenError):
        T.decode_access_token(hs_cfg(), token)
    # server expects EdDSA; attacker signs HS256 using the server's PUBLIC key as the HMAC secret
    eddsa = T.build_config(algorithm="EdDSA", key_id="k1", issuer="deaddrop-api", audience="deaddrop-console",
                           access_ttl_seconds=600, private_key_pem=ed_pem())
    public = eddsa.verification_keys["k1"]
    attack = _hs256_by_hand(good_claims(), public, {"typ": "at+jwt", "kid": "k1"})
    assert jwt.get_unverified_header(attack)["alg"] == "HS256"
    with pytest.raises(T.TokenError):
        T.decode_access_token(eddsa, attack)


@pytest.mark.parametrize("over", [{"iss": "evil"}, {"aud": "other"}])
def test_issuer_and_audience_enforced(over):
    with pytest.raises(T.TokenError):
        T.decode_access_token(hs_cfg(), forge(good_claims(**over)))


@pytest.mark.parametrize("missing", ["exp", "nbf", "iat", "iss", "aud", "sub", "jti", "sid", "tv"])
def test_every_required_claim_is_required(missing):
    claims = good_claims()
    del claims[missing]
    with pytest.raises(T.TokenError):
        T.decode_access_token(hs_cfg(), forge(claims))


def test_expired_and_not_yet_valid_rejected():
    cfg = hs_cfg()
    expired = T.create_access_token(cfg, subject="u", session_id="s", token_version=0, now=int(time.time()) - 5000)
    future = T.create_access_token(cfg, subject="u", session_id="s", token_version=0, now=int(time.time()) + 5000)
    for token in (expired, future):
        with pytest.raises(T.TokenError):
            T.decode_access_token(cfg, token)


def test_header_confusion_rejected():
    cfg = hs_cfg()
    for headers in [{"typ": "JWT", "kid": "k1"}, {"kid": "k1"}, {"typ": "at+jwt", "kid": "unknown"}, {"typ": "at+jwt"}]:
        with pytest.raises(T.TokenError):
            T.decode_access_token(cfg, forge(good_claims(), headers=headers))


@pytest.mark.parametrize("over", [{"sub": ""}, {"sub": 5}, {"sid": ""}, {"tv": "0"}, {"tv": True}, {"tv": -1}])
def test_claim_type_checks(over):
    with pytest.raises(T.TokenError):
        T.decode_access_token(hs_cfg(), forge(good_claims(**over)))


def test_garbage_input_rejected():
    for junk in ["", "a.b.c", "not-a-jwt", "x" * 5000, "..", None]:
        with pytest.raises(T.TokenError):
            T.decode_access_token(hs_cfg(), junk)  # type: ignore[arg-type]


def test_config_validation():
    with pytest.raises(ValueError):
        hs_cfg(secret="short")
    with pytest.raises(ValueError):
        hs_cfg(algorithm="none")
    with pytest.raises(ValueError):
        hs_cfg(access_ttl_seconds=0)
    with pytest.raises(ValueError):
        hs_cfg(access_ttl_seconds=7200)
    with pytest.raises(ValueError):
        T.build_config(algorithm="EdDSA", key_id="k", issuer="i", audience="a", access_ttl_seconds=60)


def test_eddsa_roundtrip_and_key_rotation():
    old_pem, new_pem = ed_pem(), ed_pem()
    old = T.build_config(algorithm="EdDSA", key_id="old", issuer="deaddrop-api", audience="deaddrop-console",
                         access_ttl_seconds=600, private_key_pem=old_pem)
    old_token = mint(old)
    # rotate: new signing key, old public key kept for verification until its tokens expire
    new = T.build_config(algorithm="EdDSA", key_id="new", issuer="deaddrop-api", audience="deaddrop-console",
                         access_ttl_seconds=600, private_key_pem=new_pem,
                         extra_public_keys_json=json.dumps({"old": old.verification_keys["old"].decode()}))
    assert T.decode_access_token(new, old_token)["sub"] == "user-1"
    assert T.decode_access_token(new, mint(new))["sid"] == "sess-1"
    assert jwt.get_unverified_header(mint(new))["kid"] == "new"
    with pytest.raises(T.TokenError):  # without the old public key the old token is rejected
        T.decode_access_token(T.build_config(algorithm="EdDSA", key_id="new", issuer="deaddrop-api",
                              audience="deaddrop-console", access_ttl_seconds=600, private_key_pem=new_pem), old_token)


def test_no_pyjwt_warnings_for_default_config():
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        T.decode_access_token(hs_cfg(), mint(hs_cfg()))


# ------------------------------------------------------------- passwords
FAST = dict(n=2**10, r=8, p=1)


def test_password_roundtrip_and_format():
    encoded = P.hash_password("Correct-Horse-Battery-2026!", **FAST)
    assert encoded.startswith("scrypt$1024$8$1$")
    assert P.verify_password("Correct-Horse-Battery-2026!", encoded)
    assert not P.verify_password("wrong-password-123", encoded)
    assert P.hash_password("Correct-Horse-Battery-2026!", **FAST) != encoded  # random salt


def test_default_parameters_are_modern():
    assert (P.DEFAULT_N, P.DEFAULT_R, P.DEFAULT_P) == (2**16, 8, 2)


def test_legacy_hash_verifies_and_is_flagged_for_rehash():
    import base64, hashlib
    salt = b"0123456789abcdef"
    derived = hashlib.scrypt(b"Correct-Horse-Battery-2026!", salt=salt, n=2**14, r=8, p=1, dklen=64)
    b = lambda x: base64.urlsafe_b64encode(x).rstrip(b"=").decode()
    legacy = f"scrypt${b(salt)}${b(derived)}"
    assert P.verify_password("Correct-Horse-Battery-2026!", legacy)
    assert P.needs_rehash(legacy)
    assert not P.needs_rehash(P.hash_password("Correct-Horse-Battery-2026!"))


def test_hostile_stored_values_cannot_exhaust_resources_or_crash():
    for bad in ["", "scrypt", "bcrypt$a$b", "scrypt$99999999999$8$1$AAAAAAAAAAAAAAAAAAAAAA$" + "A" * 40,
                "scrypt$1024$8$99$AAAAAAAAAAAAAAAAAAAAAA$" + "A" * 40, "scrypt$1000$8$1$AAAAAAAAAAAAAAAAAAAAAA$" + "A" * 40,
                "scrypt$1024$8$1$!!$??"]:
        assert not P.verify_password("whatever-password-1", bad)


def test_password_length_limits():
    with pytest.raises(ValueError):
        P.hash_password("short", **FAST)
    with pytest.raises(ValueError):
        P.hash_password("x" * 257, **FAST)
    assert not P.verify_password("x" * 257, P.hash_password("y" * 20, **FAST))


# ------------------------------------------------------------------ CSRF
ORIGINS = ["http://localhost:5173", "https://app.example.org/"]


def test_csrf_accepts_allowed_origin_with_header():
    check_csrf({"Origin": "http://localhost:5173", "X-DeadDrop-CSRF": "1"}, ORIGINS)
    check_csrf({"origin": "https://app.example.org", "x-deaddrop-csrf": "1"}, ORIGINS)


@pytest.mark.parametrize("headers", [
    {"X-DeadDrop-CSRF": "1"},                                              # no Origin
    {"Origin": "https://evil.example", "X-DeadDrop-CSRF": "1"},            # foreign origin
    {"Origin": "http://localhost:5173"},                                   # no custom header
    {"Origin": "http://localhost:5173", "X-DeadDrop-CSRF": "0"},           # wrong value
    {"Origin": "http://localhost:5173.evil.example", "X-DeadDrop-CSRF": "1"},
    {"Origin": "null", "X-DeadDrop-CSRF": "1"},
])
def test_csrf_rejections(headers):
    with pytest.raises(CsrfError):
        check_csrf(headers, ORIGINS)
