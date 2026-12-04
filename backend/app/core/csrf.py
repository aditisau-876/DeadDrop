"""CSRF defence for the cookie-authenticated endpoints (refresh / logout).

Defence in depth on top of ``SameSite=Strict``:
  1. the ``Origin`` header must be present and be one of the configured origins, and
  2. a custom request header must be present (forces a CORS preflight cross-origin).
Bearer-authenticated endpoints are not cookie-authenticated and need neither.
"""
from __future__ import annotations

from typing import Iterable, Mapping

CSRF_HEADER = "x-deaddrop-csrf"
CSRF_VALUE = "1"


class CsrfError(Exception):
    pass


def check_csrf(headers: Mapping[str, str], allowed_origins: Iterable[str]) -> None:
    lowered = {k.lower(): v for k, v in headers.items()}
    origin = lowered.get("origin")
    allowed = {o.rstrip("/") for o in allowed_origins}
    if not origin or origin.rstrip("/") not in allowed:
        raise CsrfError("Origin not allowed.")
    if lowered.get(CSRF_HEADER) != CSRF_VALUE:
        raise CsrfError("Missing CSRF header.")
