"""ristretto255 (RFC 9496) - REFERENCE ORACLE for tests and vectors.

This is a straightforward, non-constant-time Python implementation of the
RFC 9496 decoding, encoding and hash-to-group maps over edwards25519.  It is
used to generate and check cross-language test vectors.

It MUST NOT be the production secret-handling path: production code uses
libsodium (via PyNaCl) behind the same ``Group`` interface, and the
differential test in tests/test_v2_group_differential.py (run in a networked
environment) compares both.  Secret-dependent branches here are not
side-channel safe.
"""
from __future__ import annotations

import hashlib

P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493  # group order
D = (-121665 * pow(121666, P - 2, P)) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)


def _is_negative(x: int) -> bool:
    return (x % P) & 1 == 1


def _abs(x: int) -> int:
    x %= P
    return (P - x) % P if _is_negative(x) else x


def _sqrt_ratio_m1(u: int, v: int) -> tuple[bool, int]:
    u %= P
    v %= P
    v3 = v * v % P * v % P
    v7 = v3 * v3 % P * v % P
    r = u * v3 % P * pow(u * v7 % P, (P - 5) // 8, P) % P
    check = v * r % P * r % P
    correct = check == u
    flipped = check == (-u) % P
    flipped_i = check == (-u * SQRT_M1) % P
    if flipped or flipped_i:
        r = SQRT_M1 * r % P
    r = _abs(r)
    return (correct or flipped), r


INVSQRT_A_MINUS_D = _sqrt_ratio_m1(1, (-1 - D) % P)[1]
# RFC 9496 section 4.2 constant (the odd/"negative" root, exactly as published).
SQRT_AD_MINUS_ONE = (
    25063068953384623474111414158702152701244531502492656460079210482610430750235
)
ONE_MINUS_D_SQ = (1 - D * D) % P
D_MINUS_ONE_SQ = pow(D - 1, 2, P)
D2 = 2 * D % P
assert pow(SQRT_AD_MINUS_ONE, 2, P) == (-D - 1) % P  # sqrt(a*d - 1), a = -1


class RistrettoError(ValueError):
    pass


class Point:
    """Extended Edwards coordinates (X, Y, Z, T), a = -1."""

    __slots__ = ("x", "y", "z", "t")

    def __init__(self, x: int, y: int, z: int, t: int):
        self.x, self.y, self.z, self.t = x % P, y % P, z % P, t % P

    # -- group law -----------------------------------------------------
    def __add__(self, o: "Point") -> "Point":
        a = (self.y - self.x) * (o.y - o.x) % P
        b = (self.y + self.x) * (o.y + o.x) % P
        c = self.t * D2 % P * o.t % P
        d = self.z * 2 * o.z % P
        e, f, g, h = b - a, d - c, d + c, b + a
        return Point(e * f, g * h, f * g, e * h)

    def __neg__(self) -> "Point":
        return Point(-self.x, self.y, self.z, -self.t)

    def __sub__(self, o: "Point") -> "Point":
        return self + (-o)

    def mul(self, k: int) -> "Point":
        k %= L
        result, addend = IDENTITY, self
        while k:
            if k & 1:
                result = result + addend
            addend = addend + addend
            k >>= 1
        return result

    # ristretto equality (RFC 9496 4.3.3)
    def __eq__(self, o: object) -> bool:
        if not isinstance(o, Point):
            return NotImplemented
        return (self.x * o.y - self.y * o.x) % P == 0 or (
            self.y * o.y - self.x * o.x
        ) % P == 0

    def __hash__(self) -> int:  # pragma: no cover
        return hash(self.encode())

    # -- encoding ------------------------------------------------------
    def encode(self) -> bytes:
        x0, y0, z0, t0 = self.x, self.y, self.z, self.t
        u1 = (z0 + y0) * (z0 - y0) % P
        u2 = x0 * y0 % P
        _, invsqrt = _sqrt_ratio_m1(1, u1 * u2 % P * u2 % P)
        den1 = invsqrt * u1 % P
        den2 = invsqrt * u2 % P
        z_inv = den1 * den2 % P * t0 % P
        ix0 = x0 * SQRT_M1 % P
        iy0 = y0 * SQRT_M1 % P
        enchanted = den1 * INVSQRT_A_MINUS_D % P
        rotate = _is_negative(t0 * z_inv % P)
        x = iy0 if rotate else x0
        y = ix0 if rotate else y0
        z = z0
        den_inv = enchanted if rotate else den2
        if _is_negative(x * z_inv % P):
            y = (-y) % P
        s = _abs(den_inv * (z - y) % P)
        return s.to_bytes(32, "little")


IDENTITY = Point(0, 1, 1, 0)


def decode(data: bytes) -> Point:
    """Strict RFC 9496 decoding; raises RistrettoError on any invalid input."""
    if not isinstance(data, (bytes, bytearray)) or len(data) != 32:
        raise RistrettoError("A ristretto255 encoding must be exactly 32 bytes.")
    s = int.from_bytes(data, "little")
    if s >= P:
        raise RistrettoError("Non-canonical field encoding.")
    if _is_negative(s):
        raise RistrettoError("Negative field element.")
    ss = s * s % P
    u1 = (1 - ss) % P
    u2 = (1 + ss) % P
    u2_sqr = u2 * u2 % P
    v = (-(D * u1 % P * u1) - u2_sqr) % P
    was_square, invsqrt = _sqrt_ratio_m1(1, v * u2_sqr % P)
    den_x = invsqrt * u2 % P
    den_y = invsqrt * den_x % P * v % P
    x = _abs(2 * s * den_x % P)
    y = u1 * den_y % P
    t = x * y % P
    if not was_square or _is_negative(t) or y == 0:
        raise RistrettoError("Not a valid ristretto255 encoding.")
    return Point(x, y, 1, t)


def _map(t: int) -> Point:
    r = SQRT_M1 * t % P * t % P
    u = (r + 1) * ONE_MINUS_D_SQ % P
    v = (-1 - r * D) % P * ((r + D) % P) % P
    was_square, s = _sqrt_ratio_m1(u, v)
    if not was_square:
        s = (-_abs(s * t % P)) % P
    c = P - 1 if was_square else r
    n = (c * (r - 1) % P * D_MINUS_ONE_SQ - v) % P
    w0 = 2 * s * v % P
    w1 = n * SQRT_AD_MINUS_ONE % P
    w2 = (1 - s * s) % P
    w3 = (1 + s * s) % P
    return Point(w0 * w3, w2 * w1, w1 * w3, w0 * w2)


def from_uniform_bytes(data: bytes) -> Point:
    """RFC 9496 4.3.4 element derivation from 64 uniform bytes."""
    if len(data) != 64:
        raise RistrettoError("Expected 64 bytes.")
    r0 = (int.from_bytes(data[:32], "little") & ((1 << 255) - 1)) % P
    r1 = (int.from_bytes(data[32:], "little") & ((1 << 255) - 1)) % P
    return _map(r0) + _map(r1)


def on_curve(p: Point) -> bool:
    """Extended-coordinate curve and consistency check (-X^2+Y^2 = Z^2+d T^2)."""
    lhs = (-p.x * p.x + p.y * p.y) % P
    rhs = (p.z * p.z + D * p.t % P * p.t) % P
    return lhs == rhs and (p.x * p.y - p.z * p.t) % P == 0


_BX = 15112221349535400772501151409588531511454012693041857206046113283949847762202
_BY = 46316835694926478169428394003475163141307993866256225615783033603165251855960
BASE = Point(_BX, _BY, 1, _BX * _BY % P)


# -- scalar helpers ---------------------------------------------------------
def scalar_from_wide(data64: bytes) -> int:
    if len(data64) != 64:
        raise RistrettoError("Expected 64 bytes.")
    return int.from_bytes(data64, "little") % L


def scalar_to_bytes(k: int) -> bytes:
    return (k % L).to_bytes(32, "little")


def scalar_from_bytes(data: bytes) -> int:
    """Strict canonical scalar parsing (reject >= L)."""
    if len(data) != 32:
        raise RistrettoError("A scalar must be exactly 32 bytes.")
    k = int.from_bytes(data, "little")
    if k >= L:
        raise RistrettoError("Non-canonical scalar.")
    return k


def derive_generator_h() -> Point:
    """Nothing-up-my-sleeve second Pedersen generator."""
    return from_uniform_bytes(hashlib.sha512(b"DeadDrop/v2/pedersen/h").digest())
