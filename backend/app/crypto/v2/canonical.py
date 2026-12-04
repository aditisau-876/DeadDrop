"""Canonical, unambiguous binary encodings shared by Python and TypeScript.

Every composite value is a sequence of length-prefixed items:
    item = u32_be(len) || bytes
Integers are u64 big-endian; strings are UTF-8.  No JSON canonicalisation is
ever hashed or signed.
"""
from __future__ import annotations

import hashlib
import struct

MAX_ITEM = 1 << 20


def u32(n: int) -> bytes:
    if not 0 <= n < 2**32:
        raise ValueError("u32 out of range")
    return struct.pack(">I", n)


def u64(n: int) -> bytes:
    if not 0 <= n < 2**64:
        raise ValueError("u64 out of range")
    return struct.pack(">Q", n)


def item(data: bytes) -> bytes:
    if len(data) > MAX_ITEM:
        raise ValueError("item too large")
    return u32(len(data)) + data


def encode(*parts: bytes | str | int) -> bytes:
    """Encode parts: bytes as-is, str as UTF-8, int as u64."""
    out = bytearray()
    for part in parts:
        if isinstance(part, bool):
            raise TypeError("bool is not a canonical field")
        if isinstance(part, int):
            part = u64(part)
        elif isinstance(part, str):
            part = part.encode("utf-8")
        out += item(part)
    return bytes(out)


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()
