"""Deterministic randomness for TEST VECTORS ONLY. Never use in production."""
import hashlib
import struct

from . import ristretto255 as R


class Drbg:
    def __init__(self, seed: bytes):
        self.seed = seed
        self.counter = 0

    def scalar(self) -> int:
        digest = hashlib.sha512(self.seed + struct.pack(">Q", self.counter)).digest()
        self.counter += 1
        return R.scalar_from_wide(digest)

    def bytes(self, n: int) -> bytes:
        out = b""
        while len(out) < n:
            out += hashlib.sha512(self.seed + struct.pack(">Q", self.counter)).digest()
            self.counter += 1
        return out[:n]
