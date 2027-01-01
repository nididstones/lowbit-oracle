"""Minimal secp256k1 public-key helper using the system libsecp256k1 via ctypes."""

from __future__ import annotations

import ctypes
import ctypes.util
from functools import lru_cache

SECP256K1_FLAGS_TYPE_CONTEXT = 1 << 0
SECP256K1_CONTEXT_NONE = SECP256K1_FLAGS_TYPE_CONTEXT
SECP256K1_EC_COMPRESSED = (1 << 1) | (1 << 8)
SECP256K1_EC_UNCOMPRESSED = 1 << 1

SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


class SecpError(RuntimeError):
    pass


@lru_cache(maxsize=1)
def _lib():
    name = ctypes.util.find_library("secp256k1") or "libsecp256k1.so.1"
    lib = ctypes.CDLL(name)
    lib.secp256k1_context_create.argtypes = [ctypes.c_uint]
    lib.secp256k1_context_create.restype = ctypes.c_void_p
    lib.secp256k1_context_destroy.argtypes = [ctypes.c_void_p]
    lib.secp256k1_context_destroy.restype = None
    lib.secp256k1_ec_pubkey_create.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    lib.secp256k1_ec_pubkey_create.restype = ctypes.c_int
    lib.secp256k1_ec_pubkey_serialize.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_size_t),
        ctypes.c_void_p,
        ctypes.c_uint,
    ]
    lib.secp256k1_ec_pubkey_serialize.restype = ctypes.c_int
    return lib


_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8


def _pure_pubkey(priv: int, compressed: bool) -> bytes:
    # Pure-Python fallback when system libsecp256k1 is absent (slow, fine for tests).
    def add(a, b):
        if a is None: return b
        if b is None: return a
        x1, y1 = a; x2, y2 = b
        if x1 == x2 and (y1 + y2) % _P == 0: return None
        m = ((3 * x1 * x1) * pow(2 * y1, -1, _P) if a == b
             else (y2 - y1) * pow(x2 - x1, -1, _P)) % _P
        x = (m * m - x1 - x2) % _P
        return x, (m * (x1 - x) - y1) % _P
    pt, base, k = None, (_GX, _GY), priv
    while k:
        if k & 1: pt = add(pt, base)
        base = add(base, base); k >>= 1
    x, y = pt
    return (bytes([2 | (y & 1)]) + x.to_bytes(32, "big") if compressed
            else b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big"))


class Secp:
    def __init__(self) -> None:
        try:
            self._lib = _lib()
            self._ctx = self._lib.secp256k1_context_create(SECP256K1_CONTEXT_NONE)
            if not self._ctx:
                raise SecpError("secp256k1_context_create failed")
        except OSError:
            self._lib = None
            self._ctx = None

    def __del__(self) -> None:  # pragma: no cover - interpreter shutdown
        try:
            if getattr(self, "_ctx", None):
                self._lib.secp256k1_context_destroy(self._ctx)
                self._ctx = None
        except Exception:
            pass

    def pubkey(self, priv: int | bytes, compressed: bool = True) -> bytes:
        if isinstance(priv, int):
            if not 1 <= priv < SECP256K1_N:
                raise SecpError("private scalar outside [1, n)")
            seckey = priv.to_bytes(32, "big")
        else:
            seckey = bytes(priv)
            if len(seckey) != 32:
                raise SecpError("private key must be 32 bytes")
        if self._lib is None:
            return _pure_pubkey(int.from_bytes(seckey, "big"), compressed)
        pub = ctypes.create_string_buffer(64)
        if not self._lib.secp256k1_ec_pubkey_create(self._ctx, pub, seckey):
            raise SecpError("invalid private key")
        out = ctypes.create_string_buffer(65)
        length = ctypes.c_size_t(65)
        flags = SECP256K1_EC_COMPRESSED if compressed else SECP256K1_EC_UNCOMPRESSED
        if not self._lib.secp256k1_ec_pubkey_serialize(
            self._ctx, out, ctypes.byref(length), pub, flags
        ):
            raise SecpError("pubkey serialization failed")
        return out.raw[: length.value]


_SECP: Secp | None = None


def secp() -> Secp:
    global _SECP
    if _SECP is None:
        _SECP = Secp()
    return _SECP


if __name__ == "__main__":
    # Sanity vector: private key 1 -> generator compressed.
    expected = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
    got = secp().pubkey(1, compressed=True).hex()
    print("pubkey(1):", got)
    assert got == expected
    print("OK")
