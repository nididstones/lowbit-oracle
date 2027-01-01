"""Generic low-entropy deterministic-sequence hypotheses to test with the oracle.

Each scheme maps (seed bytes, n) -> 256-bit source key K_n.  These are not
claims about the creator's wallet; they are cheap null hypotheses that the
known low bits can falsify (or, improbably, accept).
"""

from __future__ import annotations

import hashlib
import hmac

SCHEMES = {
    "sha256(seed+dec(n))": lambda s, n: hashlib.sha256(s + str(n).encode()).digest(),
    "sha256(seed+dec(n-1))": lambda s, n: hashlib.sha256(s + str(n - 1).encode()).digest(),
    "sha256(dec(n)+seed)": lambda s, n: hashlib.sha256(str(n).encode() + s).digest(),
    "sha256(seed+u32be(n))": lambda s, n: hashlib.sha256(s + n.to_bytes(4, "big")).digest(),
    "sha256(seed+u32le(n))": lambda s, n: hashlib.sha256(s + n.to_bytes(4, "little")).digest(),
    "sha256(u32be(n)+seed)": lambda s, n: hashlib.sha256(n.to_bytes(4, "big") + s).digest(),
    "sha256(seed+':'+dec(n))": lambda s, n: hashlib.sha256(s + b":" + str(n).encode()).digest(),
    "sha256/double(seed+dec(n))": lambda s, n: hashlib.sha256(
        hashlib.sha256(s + str(n).encode()).digest()
    ).digest(),
    "hmac_sha256(seed,dec(n))": lambda s, n: hmac.new(s, str(n).encode(), hashlib.sha256).digest(),
    "hmac_sha512_hi(seed,dec(n))": lambda s, n: hmac.new(
        s, str(n).encode(), hashlib.sha512
    ).digest()[:32],
    "hmac_sha256(seed,u32be(n))": lambda s, n: hmac.new(
        s, n.to_bytes(4, "big"), hashlib.sha256
    ).digest(),
}


def check_chain(seed: bytes, oracle, label_prefix: str = ""):
    """Test the direct counter schemes; returns list of CheckResults."""
    results = []
    for name, fn in SCHEMES.items():
        res = oracle.check(lambda n, f=fn: int.from_bytes(f(seed, n), "big"),
                           label=f"{label_prefix}{name}")
        results.append(res)
    return results


def check_hash_chain(seed: bytes, oracle, label_prefix: str = ""):
    """Test K_n = SHA256 iterated (n-1+shift) times from the seed bytes."""
    results = []
    for shift in (1, 0):
        cache: list[bytes] = [seed]

        def at(t: int) -> bytes:
            while len(cache) <= t:
                cache.append(hashlib.sha256(cache[-1]).digest())
            return cache[t]

        def get_key(n: int, sh=shift) -> int:
            return int.from_bytes(at(n - 1 + sh), "big")

        res = oracle.check(
            get_key, label=f"{label_prefix}sha256_chain(shift={shift})"
        )
        results.append(res)
    return results
